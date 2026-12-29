package stogas

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/money"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

const (
	// The hosted tool calls that a hold covers when the client sets no cap. The provider receives
	// no cap either, so the model decides how many it makes and settlement charges those.
	defaultResponsesHostedToolCalls = 10
	// The content that a hold covers for each hosted call whose results the provider bills as
	// input. One search read 8,549 input tokens on GPT-5.5 and 9,590 on Claude Sonnet 4.6, prompt
	// included (live, July 28, 2026). Larger results settle above the hold.
	hostedCallContentTokens = 8000
)

func baseHoldEstimate(state *State) (HoldEstimate, error) {
	if state == nil || state.Resolution == nil {
		return HoldEstimate{}, nil
	}
	resolution := state.Resolution
	deployment := resolution.Deployment
	inputTokenLimit := resolution.InputTokenLimit()
	outputTokenLimit := resolution.HeldOutputTokens()
	if deployment.ContextWindowTokens > 0 && inputTokenLimit > deployment.ContextWindowTokens {
		inputTokenLimit = deployment.ContextWindowTokens
	}
	if inputTokenLimit < 0 {
		inputTokenLimit = 0
	}
	meters := []catalog.MeterEstimate{}
	pricing := holdPricingForState(state)
	if inputTokenLimit > 0 {
		meters = appendInputTokenHoldCost(meters, pricing, inputTokenLimit, openAICacheWriteHoldMeters(state)...)
	}
	meters = appendOutputTokenHoldCost(meters, pricing, outputTokenLimit)
	meters, estimatedUpstreamCostUSD, err := canonicalizeHoldMeters(meters, pricing)
	if err != nil {
		return HoldEstimate{}, err
	}
	return HoldEstimate{
		EstimatedUpstreamCostUSD: estimatedUpstreamCostUSD,
		ReservedTokens:           HeldTokens{Input: int64(inputTokenLimit), Output: int64(outputTokenLimit)},
		ProductKey:               resolution.Deployment.ID,
		ProviderKey:              string(resolution.Provider),
		Meters:                   meters,
	}, nil
}

func calculateBaseUpstreamCost(state *State, extraMeters []catalog.MeterEstimate) (string, error) {
	if state == nil {
		return billing.ZeroChargeUSD, nil
	}
	return calculateUpstreamCost(state, state.Signals, extraMeters)
}

// calculateUpstreamCost prices the usage that the provider bills, which can be less than what it reported.
func calculateUpstreamCost(state *State, billed Signals, extraMeters []catalog.MeterEstimate) (string, error) {
	if !hasMeasuredUsage(billed) && len(extraMeters) == 0 {
		state.FinalMeters = nil
		return billing.ZeroChargeUSD, nil
	}
	pricing := catalog.Pricing{}
	var meters []catalog.MeterEstimate
	if state.Resolution != nil {
		deployment := ExecutionDeployment(state)
		pricing = effectivePricingForDeployment(deployment)
		meters = appendUsageCost(meters, pricing, billed)
		if usage, ok := billed.(*StandardSignals); ok && usage != nil && deployment.Advisor != nil {
			for _, pass := range usage.Advisor {
				meters = append(meters, advisorMeters(appendUsageCost(nil, effectivePricingForDeployment(*deployment.Advisor), pass))...)
			}
		}
	}
	meters = append(meters, extraMeters...)
	meters, upstreamCostUSD, err := canonicalizeMeters(meters, pricing)
	if err != nil {
		return "", err
	}
	state.FinalMeters = meters
	return upstreamCostUSD, nil
}

// appendUsageCost prices the tokens of one report of usage.
func appendUsageCost(meters []catalog.MeterEstimate, pricing catalog.Pricing, billed Signals) []catalog.MeterEstimate {
	if !hasMeasuredUsage(billed) {
		return meters
	}
	promptTokens, completionTokens := billed.PromptTokens(), billed.CompletionTokens()
	rateMode := billing.TokenRateForPrompt(promptTokens)
	inputs := []struct {
		meterKey string
		quantity int
	}{
		{billing.MeterCachedInputTokens, billed.CachedInputTokens()},
		{billing.MeterCacheWriteInputTokens, billed.CacheWriteInputTokens()},
		{billing.MeterCacheWrite5mInputTokens, billed.CacheWrite5mInputTokens()},
		{billing.MeterCacheWrite1hInputTokens, billed.CacheWrite1hInputTokens()},
		{billing.MeterCacheWrite12hInputTokens, billed.CacheWrite12hInputTokens()},
	}
	partitionedInputTokens, partitioned := 0, true
	for i := range inputs {
		cache := &inputs[i]
		// A provider can add a cache detail before its price reaches the catalog. Keep
		// the usable prompt aggregate as ordinary input instead of subtracting an
		// unpriced partition and silently losing billable usage.
		if _, _, priced := billing.PricingRate(pricing, cache.meterKey, rateMode); !priced {
			cache.quantity = 0
		}
		if partitioned {
			partitionedInputTokens, partitioned = addTokenCounts(partitionedInputTokens, cache.quantity)
		}
	}
	inputTokens := promptTokens - partitionedInputTokens
	if !partitioned || inputTokens < 0 {
		// The aggregate prompt count is still usable when optional cache detail
		// is contradictory. Bill the aggregate as ordinary input and discard only
		// the invalid partition instead of failing or losing the whole prompt.
		inputTokens, inputs = promptTokens, nil
	}
	// A reasoning count above its completion total contradicts it, so the total bills at the
	// output rate, as signal normalization already decides.
	reasoningTokens := billed.ReasoningTokens()
	if reasoningTokens < 0 || reasoningTokens > completionTokens {
		reasoningTokens = 0
	}
	meters = billing.AppendTokenMeterCost(meters, pricing, billing.MeterInputTokens, inputTokens, false, rateMode)
	for _, cache := range inputs {
		meters = billing.AppendTokenMeterCost(meters, pricing, cache.meterKey, cache.quantity, false, rateMode)
	}
	meters = billing.AppendTokenMeterCost(meters, pricing, billing.MeterOutputTokens, completionTokens-reasoningTokens, false, rateMode)
	return billing.AppendTokenMeterCost(meters, pricing, billing.MeterReasoningTokens, reasoningTokens, false, rateMode)
}

func cacheReadSavingsUSD(state *State) (*string, error) {
	if state == nil || state.Resolution == nil {
		return nil, nil
	}
	quantity, cachedCost, err := cacheMeterTotals(
		state.FinalMeters,
		func(meterKey string) bool { return meterKey == billing.MeterCachedInputTokens },
	)
	if err != nil {
		return nil, fmt.Errorf("cached input %w", err)
	}
	uncachedCost, err := ordinaryInputMarginalCost(state, quantity)
	if err != nil {
		return nil, fmt.Errorf("calculate uncached input counterfactual: %w", err)
	}
	savings := new(money.USD)
	if uncachedCost.Cmp(cachedCost) > 0 {
		savings.Sub(uncachedCost, cachedCost)
	}
	value := savings.String()
	return &value, nil
}

// cacheWriteOverheadUSD reports only the extra cost of cache
// creation compared with sending the same tokens as ordinary input. The full
// cache-write charge remains in FinalMeters and the request pricing bag.
func cacheWriteOverheadUSD(state *State) (*string, error) {
	if state == nil || state.Resolution == nil {
		return nil, nil
	}
	quantity, writeCost, err := cacheMeterTotals(
		state.FinalMeters,
		func(meterKey string) bool {
			switch meterKey {
			case billing.MeterCacheWriteInputTokens,
				billing.MeterCacheWrite5mInputTokens,
				billing.MeterCacheWrite1hInputTokens,
				billing.MeterCacheWrite12hInputTokens:
				return true
			default:
				return false
			}
		},
	)
	if err != nil {
		return nil, fmt.Errorf("cache write %w", err)
	}
	ordinaryCost, err := ordinaryInputMarginalCost(state, quantity)
	if err != nil {
		return nil, fmt.Errorf("calculate ordinary input counterfactual: %w", err)
	}
	overhead := new(money.USD)
	if writeCost.Cmp(ordinaryCost) > 0 {
		overhead.Sub(writeCost, ordinaryCost)
	}
	value := overhead.String()
	return &value, nil
}

func cacheMeterTotals(
	meters []catalog.MeterEstimate,
	matches func(string) bool,
) (*big.Int, *money.USD, error) {
	quantity := big.NewInt(0)
	amount := new(money.USD)
	for _, meter := range meters {
		if !matches(meter.MeterKey) {
			continue
		}
		meterQuantity, ok := new(big.Int).SetString(meter.Quantity, 10)
		if !ok || meterQuantity.Sign() <= 0 {
			return nil, nil, fmt.Errorf("meter has an invalid quantity")
		}
		meterAmount, err := billing.ParseUSD(meter.AmountUSD)
		if err != nil {
			return nil, nil, fmt.Errorf("meter has an invalid amount: %w", err)
		}
		quantity.Add(quantity, meterQuantity)
		amount.Add(amount, meterAmount)
	}
	return quantity, amount, nil
}

func ordinaryInputMarginalCost(state *State, quantity *big.Int) (*money.USD, error) {
	if quantity == nil || quantity.Sign() == 0 {
		return new(money.USD), nil
	}
	mode := billing.TokenRateStandard
	if state.Signals != nil {
		mode = billing.TokenRateForPrompt(state.Signals.PromptTokens())
	}
	rateKey, rate, ok := billing.PricingRate(
		effectivePricingForState(state),
		billing.MeterInputTokens,
		mode,
	)
	if !ok {
		return nil, fmt.Errorf("cache meter has no comparable ordinary input rate")
	}
	ordinaryQuantity, _, err := cacheMeterTotals(
		state.FinalMeters,
		func(meterKey string) bool { return meterKey == billing.MeterInputTokens },
	)
	if err != nil {
		return nil, fmt.Errorf("ordinary input %w", err)
	}
	combinedQuantity := new(big.Int).Add(ordinaryQuantity, quantity)
	combinedCost, err := calculatedMeterAmount(rateKey, combinedQuantity, rate)
	if err != nil {
		return nil, err
	}
	ordinaryCost, err := calculatedMeterAmount(rateKey, ordinaryQuantity, rate)
	if err != nil {
		return nil, err
	}
	return combinedCost.Sub(combinedCost, ordinaryCost), nil
}

func appendInputTokenHoldCost(
	meters []catalog.MeterEstimate,
	pricing catalog.Pricing,
	quantity int,
	alternatives ...string,
) []catalog.MeterEstimate {
	meterKey := highestInputHoldMeter(pricing, alternatives...)
	return billing.AppendTokenMeterCost(meters, pricing, meterKey, quantity, true, billing.TokenRateHighest)
}

func highestInputHoldMeter(pricing catalog.Pricing, alternatives ...string) string {
	meterKey := billing.MeterInputTokens
	_, highestRate, hasRate := billing.PricingRate(pricing, meterKey, billing.TokenRateHighest)
	for _, alternative := range alternatives {
		_, rate, available := billing.PricingRate(pricing, alternative, billing.TokenRateHighest)
		if available && (!hasRate || rate.Cmp(highestRate) > 0) {
			meterKey, highestRate, hasRate = alternative, rate, true
		}
	}
	return meterKey
}

// openAICacheWriteHoldMeters are the meters of the cache writes that a request in OpenAI's format
// can make, which the hold prices where the deployment does: a mark on content writes, Claude's as
// OpenAI's (catalog.ResolvedRequest.KeepCarriedPreferences), and the implicit mode writes without
// one. A write lasts 12 hours where a breakpoint, the request or the policy asks for it and the
// deployment writes that lifetime.
func openAICacheWriteHoldMeters(state *State) []string {
	if state == nil ||
		state.Resolution == nil ||
		state.Resolution.UsesClaudeWire() {
		return nil
	}
	raw := state.Resolution.RawBody()
	breakpoints, err := readPromptCacheBreakpoints(rawPromptContent(state.Resolution.Route, raw))
	if err != nil || state.promptCache == policy.PromptCaching12h {
		return []string{billing.MeterCacheWriteInputTokens, billing.MeterCacheWrite12hInputTokens}
	}
	mode, ttl := "implicit", ""
	if options, ok := rawObject(raw["prompt_cache_options"]); ok {
		if configured := rawString(options["mode"]); configured != "" {
			mode = configured
		}
		ttl = rawString(options["ttl"])
	}
	if mode == "explicit" && breakpoints.total == 0 && len(contentCacheControls(state.Resolution.Route, raw)) == 0 {
		return nil
	}
	if state.Resolution.WritesLongPromptCache() &&
		(breakpoints.twelveHours > 0 || ttl == promptCacheTTL12h && (mode == "implicit" || breakpoints.inherited > 0)) {
		return []string{billing.MeterCacheWriteInputTokens, billing.MeterCacheWrite12hInputTokens}
	}
	return []string{billing.MeterCacheWriteInputTokens}
}

func effectivePricingForState(state *State) catalog.Pricing {
	if state == nil || state.Resolution == nil {
		return nil
	}
	return effectivePricingForDeployment(ExecutionDeployment(state))
}

// advisorMeterPrefix begins the names of the token meters of a request's advisor (catalog.HostedToolAdvisor),
// whose tokens bill at the prices of its own model's deployment.
const advisorMeterPrefix = "advisor_"

// advisorMeters gives meters of the advisor's own prices the names that tell them from the request's.
func advisorMeters(meters []catalog.MeterEstimate) []catalog.MeterEstimate {
	for i := range meters {
		meters[i].MeterKey = advisorMeterPrefix + meters[i].MeterKey
	}
	return meters
}

// effectivePricingForDeployment is the price list that every hold and charge has to match.
func effectivePricingForDeployment(deployment catalog.Deployment) catalog.Pricing {
	pricing := billing.WithReasoningTokenFallback(clonePricing(deployment.Pricing))
	if deployment.Advisor != nil {
		for meterKey, rates := range effectivePricingForDeployment(*deployment.Advisor) {
			if isInputTokenMeter(meterKey) || isOutputTokenMeter(meterKey) {
				pricing[advisorMeterPrefix+meterKey] = rates
			}
		}
	}
	return pricing
}

// Authorization uses the deployment selected by the request. Paid execution
// upgrades are explicit deployments; documented Fast-to-Standard fallback can
// only reduce the final charge.
func holdPricingForState(state *State) catalog.Pricing {
	if state == nil || state.Resolution == nil {
		return nil
	}
	return effectivePricingForDeployment(state.Resolution.Deployment)
}

func appendOutputTokenHoldCost(meters []catalog.MeterEstimate, pricing catalog.Pricing, quantity int) []catalog.MeterEstimate {
	_, outputRate, hasOutputRate := billing.PricingRate(pricing, billing.MeterOutputTokens, billing.TokenRateHighest)
	_, reasoningRate, hasReasoningRate := billing.PricingRate(pricing, billing.MeterReasoningTokens, billing.TokenRateHighest)
	if hasReasoningRate && (!hasOutputRate || reasoningRate.Cmp(outputRate) > 0) {
		return billing.AppendTokenMeterCost(meters, pricing, billing.MeterReasoningTokens, quantity, true, billing.TokenRateHighest)
	}
	if hasOutputRate {
		return billing.AppendTokenMeterCost(meters, pricing, billing.MeterOutputTokens, quantity, true, billing.TokenRateHighest)
	}
	return meters
}

func clonePricing(pricing catalog.Pricing) catalog.Pricing {
	if len(pricing) == 0 {
		return nil
	}
	copied := make(catalog.Pricing, len(pricing))
	for meterKey, rates := range pricing {
		copied[meterKey] = copyRates(rates)
	}
	return copied
}

func copyRates(rates map[string]string) map[string]string {
	if len(rates) == 0 {
		return nil
	}
	return maps.Clone(rates)
}

// ExecutionDeployment returns the deployment that prices the request. A Fast or Ultrafast request that
// the provider ran at Standard gets the Standard price; any other report keeps the authorized
// deployment, so provider metadata cannot raise the price or retarget the request.
func ExecutionDeployment(state *State) catalog.Deployment {
	if state == nil || state.Resolution == nil {
		return catalog.Deployment{}
	}
	selected := state.Resolution.Deployment
	if state.ActualTier != catalog.TierStandard || !catalog.FallsBackToStandard(selected.Upstream.ServiceTier) {
		return selected
	}
	if standard, ok := catalog.StandardTierDeployment(state.Resolution.Provider, state.Resolution.WireRoute(), selected); ok {
		return standard
	}
	return selected
}

// heldTokens is the input and output that meters hold.
func heldTokens(meters []catalog.MeterEstimate) HeldTokens {
	var held HeldTokens
	for _, meter := range meters {
		input, output := isInputTokenMeter(meter.MeterKey), isOutputTokenMeter(meter.MeterKey)
		if !input && !output {
			continue
		}
		quantity, err := strconv.ParseInt(meter.Quantity, 10, 64)
		if err != nil || quantity <= 0 {
			continue
		}
		if input {
			held.Input += quantity
		} else {
			held.Output += quantity
		}
	}
	return held
}

// heldInputCostUSD is the part of a hold's cost that its input tokens cost, those that an advisor
// reads included. Everything else that the hold prices, output tokens and hosted tool calls, is
// output cost, so the two parts add up to the hold.
func heldInputCostUSD(meters []catalog.MeterEstimate) (string, error) {
	total := new(money.USD)
	for _, meter := range meters {
		if !isInputTokenMeter(strings.TrimPrefix(meter.MeterKey, advisorMeterPrefix)) {
			continue
		}
		amount, err := billing.ParseUSD(meter.AmountUSD)
		if err != nil {
			return "", fmt.Errorf("meter %s has an invalid amount", meter.MeterKey)
		}
		total.Add(total, amount)
	}
	return total.String(), nil
}

// canonicalizeHoldMeters prices a hold's tokens at the tier that its own input
// reaches, as settlement prices usage at the tier of the reported prompt. Hold
// meters choose between alternatives at the highest tier before this.
func canonicalizeHoldMeters(meters []catalog.MeterEstimate, pricing catalog.Pricing) ([]catalog.MeterEstimate, string, error) {
	quantities := make([]int, len(meters))
	prompt := 0
	for i, meter := range meters {
		quantity, err := strconv.Atoi(meter.Quantity)
		if err != nil {
			return nil, "", fmt.Errorf("meter %s has an invalid quantity", meter.MeterKey)
		}
		quantities[i] = quantity
		if isInputTokenMeter(meter.MeterKey) {
			prompt = saturatingTokenTotal(prompt, quantity)
		}
	}
	tiered := make([]catalog.MeterEstimate, 0, len(meters))
	for i, meter := range meters {
		if !isInputTokenMeter(meter.MeterKey) && !isOutputTokenMeter(meter.MeterKey) {
			tiered = append(tiered, meter)
			continue
		}
		tiered = billing.AppendTokenMeterCost(tiered, pricing, meter.MeterKey, quantities[i], meter.HoldRequired, billing.TokenRateForPrompt(prompt))
	}
	return canonicalizeMeters(tiered, pricing)
}

func canonicalizeMeters(meters []catalog.MeterEstimate, pricing catalog.Pricing) ([]catalog.MeterEstimate, string, error) {
	if len(meters) == 0 {
		return nil, billing.ZeroChargeUSD, nil
	}
	type meterGroup struct {
		meter    catalog.MeterEstimate
		quantity *big.Int
		rate     *money.USD
	}
	order := make([]string, 0, len(meters))
	groups := map[string]*meterGroup{}
	for _, meter := range meters {
		if meter.MeterKey == "" || strings.TrimSpace(meter.MeterKey) != meter.MeterKey ||
			meter.RateKey == "" || strings.TrimSpace(meter.RateKey) != meter.RateKey {
			return nil, "", fmt.Errorf("meter identity is invalid")
		}
		quantity, err := billing.ParseNonnegativeInteger(meter.Quantity)
		if err != nil || quantity.Sign() <= 0 || !quantity.IsUint64() {
			return nil, "", fmt.Errorf("meter %s has an invalid quantity", meter.MeterKey)
		}
		rates, meterExists := pricing[meter.MeterKey]
		catalogRateRaw, rateExists := rates[meter.RateKey]
		if !meterExists || !rateExists || catalogRateRaw == "" {
			return nil, "", fmt.Errorf("meter %s has no catalog rate", meter.MeterKey)
		}
		rateRaw := meter.RateUSD
		if rateRaw == "" {
			rateRaw = catalogRateRaw
		}
		rate, rateErr := billing.ParseUSD(rateRaw)
		amount, amountErr := billing.ParseUSD(meter.AmountUSD)
		if rateErr != nil || amountErr != nil {
			return nil, "", fmt.Errorf("meter %s has an invalid rate or amount", meter.MeterKey)
		}
		catalogRate, err := billing.ParseUSD(catalogRateRaw)
		if err != nil || catalogRate.Cmp(rate) != 0 {
			return nil, "", fmt.Errorf("meter %s does not match its catalog rate", meter.MeterKey)
		}
		expected, err := calculatedMeterAmount(meter.RateKey, quantity, rate)
		if err != nil || expected.Cmp(amount) != 0 {
			return nil, "", fmt.Errorf("meter %s has an inconsistent amount", meter.MeterKey)
		}
		key := meter.MeterKey + "\x00" + meter.RateKey + "\x00" + boolKey(meter.HoldRequired)
		group := groups[key]
		if group == nil {
			order = append(order, key)
			meter.RateUSD = rate.String()
			groups[key] = &meterGroup{meter: meter, quantity: quantity, rate: rate}
			continue
		}
		if group.rate.Cmp(rate) != 0 {
			return nil, "", fmt.Errorf("meter %s uses conflicting rates", meter.MeterKey)
		}
		group.quantity.Add(group.quantity, quantity)
		if !group.quantity.IsUint64() {
			return nil, "", fmt.Errorf("meter %s quantity exceeds the supported range", meter.MeterKey)
		}
	}
	compacted := make([]catalog.MeterEstimate, 0, len(groups))
	total := new(money.USD)
	for _, key := range order {
		group := groups[key]
		meter := group.meter
		meter.Quantity = group.quantity.String()
		amount, err := calculatedMeterAmount(meter.RateKey, group.quantity, group.rate)
		if err != nil {
			return nil, "", err
		}
		if _, err := billing.ParseUSD(amount.String()); err != nil {
			return nil, "", fmt.Errorf("meter %s amount exceeds the settlement limit", meter.MeterKey)
		}
		meter.AmountUSD = amount.String()
		total.Add(total, amount)
		compacted = append(compacted, meter)
	}
	if _, err := billing.ParseUSD(total.String()); err != nil {
		return nil, "", fmt.Errorf("meter total exceeds the settlement limit")
	}
	return compacted, total.String(), nil
}

func calculatedMeterAmount(rateKey string, quantity *big.Int, rate *money.USD) (*money.USD, error) {
	var divisor int64
	switch {
	case strings.HasPrefix(rateKey, "per_mill"):
		divisor = billing.MillionTokens
	case strings.HasPrefix(rateKey, "per_1k"):
		divisor = billing.ThousandCalls
	default:
		return nil, fmt.Errorf("unsupported meter rate key %s", rateKey)
	}
	return new(money.USD).MulRatioCeil(rate, quantity, divisor), nil
}

func validateCanonicalMeterSummary(meters []catalog.MeterEstimate, pricing catalog.Pricing, total string) error {
	canonical, canonicalTotal, err := canonicalizeMeters(meters, pricing)
	if err != nil {
		return err
	}
	if canonicalTotal != total || !slices.Equal(canonical, meters) {
		return fmt.Errorf("meter summary is not canonical")
	}
	return nil
}

func boolKey(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

// responsesHostedToolChoiceAllowsCalls reports whether tool_choice lets the model call a hosted tool.
func responsesHostedToolChoiceAllowsCalls(raw map[string]json.RawMessage) bool {
	switch choice := raw["tool_choice"]; rawjson.Kind(choice) {
	case '"':
		return rawString(choice) != "none"
	case '{':
		object, _ := rawObject(choice)
		if kind := rawString(object["type"]); kind != "allowed_tools" {
			return catalog.SelectsHostedTool(raw, kind)
		}
		for _, item := range rawjson.Items(object["tools"]) {
			if tool, _ := rawObject(item); catalog.SelectsHostedTool(raw, rawString(tool["type"])) {
				return true
			}
		}
		return false
	}
	return true
}
