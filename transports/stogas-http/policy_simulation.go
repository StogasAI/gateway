package stogashttp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const policySimulationPath = "/v1/policies/simulate"

type simulationOrigin struct {
	Scope policy.Scope `json:"scope"`
	ID    string       `json:"id"`
	Rule  string       `json:"rule,omitempty"`
	Limit string       `json:"limit,omitempty"`
}

type simulationPair struct {
	Provider   schemas.ModelProvider `json:"provider"`
	Deployment string                `json:"deployment"`
	// Chain is the hash of the catalog chain that the pair calls through, as a
	// request log names each attempt's.
	Chain      string `json:"chain"`
	Model      string `json:"model"`
	Credential int    `json:"credential"`
	// Reached marks a pair that a request calls after some run of failures, within its
	// fallbacks.
	Reached bool `json:"reached"`
	Retries int  `json:"retries"`
	// ReplacedDefaults is set on each pair that a request reaches, and lists
	// the settings of its matched default rules that a requirement or a nearer default replaces.
	ReplacedDefaults []simulationReplacedDefault `json:"replacedDefaults,omitzero"`
}

// simulationReplacedDefault is a default rule's setting that another setting
// replaces on one pair, with the first requirement in the pair's policy chain
// that does, or else the nearest default, and how many others do too.
type simulationReplacedDefault struct {
	Setting string           `json:"setting"`
	Default simulationOrigin `json:"default"`
	By      simulationOrigin `json:"by"`
	Others  int              `json:"others,omitempty"`
}

type simulationRemoval struct {
	Reason     string                `json:"reason"`
	Provider   schemas.ModelProvider `json:"provider"`
	Deployment string                `json:"deployment,omitempty"`
	Model      string                `json:"model,omitempty"`
	Credential *int                  `json:"credential,omitempty"`
	Origin     *simulationOrigin     `json:"origin,omitempty"`
	Expression string                `json:"expression,omitempty"`
	Unknown    bool                  `json:"unknown,omitempty"`
	Code       string                `json:"code,omitempty"`
	Message    string                `json:"message,omitempty"`
	Labels     []string              `json:"labels,omitempty"`
	Tools      []string              `json:"tools,omitempty"`
	Parameters []string              `json:"parameters,omitempty"`
	// AccountOptions are the IDs of the account options that the deployment requires and the
	// credential does not hold.
	AccountOptions []string `json:"accountOptions,omitempty"`
}

type simulationCredential struct {
	Mode            string `json:"mode"`
	ID              string `json:"id,omitempty"`
	EncryptionKeyID string `json:"encryptionKeyId,omitempty"`
	Weight          *int   `json:"weight"`
}

type simulationError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Origin locates the deny period of a schedule_denied error, or the
	// policy that fails a request without an encryption key it needs.
	Origin *simulationOrigin `json:"origin,omitempty"`
}

// billingSimulationError returns the code and the message that a request gets for a billing error.
func billingSimulationError(err error) *simulationError {
	public := stogas.PublicBillingErrorFor(err)
	return &simulationError{Code: billing.NormalizeStogasErrorCode(public.Code, public.StatusCode), Message: public.Message}
}

// routingSimulationError returns the code and the message that a request gets for a routing error.
func routingSimulationError(err error) *simulationError {
	public := catalog.PublicError(err)
	return &simulationError{Code: billing.NormalizeStogasErrorCode(public.Code, public.StatusCode), Message: public.Message}
}

// policySimulation answers what a request with these settings, encryption keys
// and arrival would try, and what removed every other candidate.
type policySimulation struct {
	Draft           string            `json:"draft,omitempty"`
	Pairs           []simulationPair  `json:"pairs"`
	Fallbacks       int               `json:"fallbacks"`
	FallbacksOrigin *simulationOrigin `json:"fallbacksOrigin"`
	// FallbackOrder is the routing.fallbackOrder that applies, failure when no policy sets one.
	FallbackOrder       string                            `json:"fallbackOrder"`
	FallbackOrderOrigin *simulationOrigin                 `json:"fallbackOrderOrigin"`
	Order               *simulationOrigin                 `json:"order"`
	Sort                []simulationCriterion             `json:"sort"`
	Removed             []simulationRemoval               `json:"removed"`
	Truncated           int                               `json:"truncated"`
	Ambiguous           []string                          `json:"ambiguous"`
	Credentials         map[string][]simulationCredential `json:"credentials"`
	Error               *simulationError                  `json:"error"`
}

// simulationCriterion is one routing.sort criterion that the key's policies
// combine, in the order that they apply, with the policy that sets it.
type simulationCriterion struct {
	Criterion policy.Sort       `json:"criterion"`
	Origin    *simulationOrigin `json:"origin"`
}

type simulationCandidate struct {
	provider schemas.ModelProvider
	index    int
}

// simulationRequest is the body that asks for a simulation.
type simulationRequest struct {
	Interface string
	// Request is a body of the interface without its prompt and its encryption keys.
	Request map[string]json.RawMessage
	Policy  *billing.PolicyValidationSource
	// EncryptionKeys lists the labels of the keys that the simulated
	// request sends. Without it, the request sends every registered key.
	EncryptionKeys *[]string
}

// readSimulationRequest reads the decoded fields of a body and the route of the interface that it names.
func readSimulationRequest(fields map[string]json.RawMessage) (input simulationRequest, route catalog.Route, valid bool) {
	for name, raw := range fields {
		var target any
		switch name {
		case "interface":
			target = &input.Interface
		case "request":
			target = &input.Request
		case "policy":
			target = &input.Policy
		case "encryptionKeys":
			target = &input.EncryptionKeys
		default:
			return input, route, false
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) != nil {
			return input, route, false
		}
	}
	route, valid = catalog.RouteForInterface(input.Interface)
	for _, field := range append(route.PromptFields(), "encryption_keys") {
		if _, sent := input.Request[field]; sent {
			valid = false
		}
	}
	if draft := input.Policy; draft != nil {
		valid = valid && draft.Scope.Valid() && draft.ID != "" && len(draft.ID) <= 64 && len(draft.Config) > 0
	}
	return input, route, valid
}

// simulatePolicy runs routing for a key that a dashboard user can see, with a
// policy draft in place of its saved policy. It prepares no credential and
// calls no provider.
func (s *Server) simulatePolicy(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if credential.Token == nil || credential.Token.WorkloadIdentityID != "" {
		s.writeError(ctx, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "permission_denied", "message": "Routing simulations need a dashboard session", "type": "permission_denied"}})
		return
	}
	fields, ok := s.decodeBody(ctx, credential)
	if !ok {
		return
	}
	defer func() { ctx.share.leave() }()
	input, route, ok := readSimulationRequest(fields)
	if !ok || ctx.request.URL.RawQuery != "" {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "Provide interface as chat_completions, responses or messages, an optional request as a body of that interface without its prompt and encryption_keys, optional encryptionKeys as a list of registered labels and an optional policy with scope, id and config", "type": "invalid_request_error"}})
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	ctx.share.leave()
	config, applied, err := s.runtime.Billing().SimulationConfig(ctx.request.Context(), credential.Token, input.Policy)
	if errors.Is(err, billing.ErrInvalidAPIKey) || errors.Is(err, billing.ErrDashboardKeyDenied) || errors.Is(err, billing.ErrRateLimit) ||
		errors.Is(err, billing.ErrGatewayUnavailable) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		s.writeBillingError(ctx, err)
		return
	}
	result := &policySimulation{
		Pairs: []simulationPair{}, Removed: []simulationRemoval{}, Sort: []simulationCriterion{}, Ambiguous: []string{},
		Credentials: map[string][]simulationCredential{}, FallbackOrder: policy.FallbackOrderFailure,
	}
	if input.Policy != nil {
		result.Draft = "not_applicable"
		if applied {
			result.Draft = "applied"
		}
	}
	// Requests get the same error, so it is the simulation's result.
	if err != nil {
		result.Error = billingSimulationError(err)
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	ctx.claims = config.Claims
	if !s.enterShare(ctx, shareOrganization(credential, config)) {
		return
	}
	if labels := input.EncryptionKeys; labels != nil {
		if len(slices.Compact(slices.Sorted(slices.Values(*labels)))) != len(*labels) {
			s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "List each encryption key label once", "type": "invalid_request_error"}})
			return
		}
		// A request that sends a key under a label that the organization
		// does not register fails, so the simulated one does too.
		if slices.ContainsFunc(*labels, func(label string) bool { _, registered := config.EncryptionKeys[label]; return !registered }) {
			result.Error = billingSimulationError(customerkey.ErrKey)
			s.writeJSON(ctx, http.StatusOK, result)
			return
		}
	}
	result.listCredentials(config)
	now := time.Now().UTC()
	if config.Config.DeniedAt(now) {
		result.Error = routingSimulationError(catalog.ErrScheduleDenied)
		if origin, ok := config.Config.DenyOrigin(now); ok {
			result.Error.Origin, _ = originFor(&origin, config.Versions, input.Policy)
		}
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	chains := map[simulationCandidate]*billing.PolicyVersions{}
	routing := simulatedRoutingInput(config, now, chains)
	// A simulation runs from a dashboard and not from the client that sends the request, so
	// access lists admit it, and conditions read this request's own country and connection, and
	// the key's secret as the method.
	routing.Arrival, routing.Pause = s.arrival(ctx, credential), ctx.share.pause
	routing.Arrival.Authentication = policy.AuthenticationSecret
	routing.OrderCredentials = orderByWeight(config)
	routing.CheckRoots = func(pairs []catalog.PlannedPair, _ bool) error {
		ids, err := neededRoots(config, pairs)
		if err == nil && input.EncryptionKeys != nil {
			err = customerkey.MissingLabels(config.EncryptionKeys, *input.EncryptionKeys, ids...)
		}
		if err != nil {
			return publicCatalogError(err)
		}
		return nil
	}
	routing.Body = fields["request"]
	if input.Request == nil {
		routing.Body = []byte("{}")
	}
	simulation := catalog.SimulateRouting(routing, route)
	if cancelledLocally(simulation.Err) {
		return
	}
	result.show(simulation, simulationView{key: config.Versions, chains: chains, draft: input.Policy})
	s.writeJSON(ctx, http.StatusOK, result)
}

// simulatedRoutingInput is the routing input of a key's simulated requests at now: every credential in
// assignment order, and the policy that each one adds, whose chain it records in chains when chains is
// not nil.
func simulatedRoutingInput(config *billing.KeyConfigSnapshot, now time.Time, chains map[simulationCandidate]*billing.PolicyVersions) catalog.RequestInput {
	input := routingInput(config, now)
	input.AvailableCredentials = map[string][]int{}
	for provider, selections := range config.Credentials {
		for index := range selections {
			input.AvailableCredentials[provider] = append(input.AvailableCredentials[provider], index)
		}
	}
	input.CredentialPolicy = func(provider schemas.ModelProvider, index int) (catalog.RequestPolicy, error) {
		selected, err := config.SimulatedPolicyForCredential(string(provider), index, now)
		if err != nil {
			return catalog.RequestPolicy{}, publicCatalogError(err)
		}
		if chains != nil {
			chains[simulationCandidate{provider, index}] = selected.Versions
		}
		return catalog.RequestPolicy{Config: selected.Config, Versions: selected.Versions}, nil
	}
	return input
}

// orderByWeight orders the credentials of a balanced list by weight, the one that most often comes
// first at the top. A request draws its order instead.
func orderByWeight(config *billing.KeyConfigSnapshot) func(schemas.ModelProvider, []int, func() uint64) []int {
	return func(provider schemas.ModelProvider, indexes []int, _ func() uint64) []int {
		selections := config.Credentials[string(provider)]
		weight := func(index int) int {
			if index < len(selections) && selections[index].Weight != nil {
				return *selections[index].Weight
			}
			return 0
		}
		ordered := slices.Clone(indexes)
		slices.SortStableFunc(ordered, func(a, b int) int { return cmp.Compare(weight(b), weight(a)) })
		return ordered
	}
}

// listCredentials names the key's credentials, whose places the pairs state.
func (s *policySimulation) listCredentials(config *billing.KeyConfigSnapshot) {
	for provider, selections := range config.Credentials {
		list := make([]simulationCredential, len(selections))
		for i, selection := range selections {
			list[i] = simulationCredential{Mode: selection.Mode, ID: selection.ID, Weight: selection.Weight}
			if selection.Mode == "encrypted" && selection.Credential != nil {
				list[i].EncryptionKeyID = selection.Credential.EncryptionKeyID
			}
		}
		s.Credentials[provider] = list
	}
}

// show takes over what routing did with the simulated request.
func (s *policySimulation) show(simulation *catalog.RoutingSimulation, view simulationView) {
	for _, removed := range simulation.Removed {
		s.Removed = append(s.Removed, view.removal(removed))
	}
	s.Truncated = simulation.Truncated
	// The key's policy chain sets every criterion.
	for _, criterion := range simulation.Sort {
		s.Sort = append(s.Sort, simulationCriterion{Criterion: criterion.Sort, Origin: view.origin(&criterion.Origin, view.key)})
	}
	s.Order = view.origin(simulation.Order, view.key)
	if simulation.Ambiguous != nil {
		s.Ambiguous = simulation.Ambiguous
	}
	if simulation.Err != nil {
		s.Error = view.failure(simulation.Err)
		return
	}
	for _, pair := range simulation.Pairs {
		s.Pairs = append(s.Pairs, view.pair(pair))
	}
	first := view.chains[simulationCandidate{simulation.Pairs[0].Provider, simulation.Pairs[0].Credential}]
	s.Fallbacks, s.FallbacksOrigin = simulation.Fallbacks, view.origin(simulation.FallbacksOrigin, first)
	s.FallbackOrder, s.FallbackOrderOrigin = simulation.FallbackOrder, view.origin(simulation.FallbackOrderOrigin, first)
}

// simulationView names the policy behind each result: key is the key's own chain, chains holds the
// chain of each credential, and draft is the policy that the caller sent.
type simulationView struct {
	key    *billing.PolicyVersions
	chains map[simulationCandidate]*billing.PolicyVersions
	draft  *billing.PolicyValidationSource
}

func (v simulationView) origin(origin *policy.Origin, versions *billing.PolicyVersions) *simulationOrigin {
	named, _ := originFor(origin, versions, v.draft)
	return named
}

func (v simulationView) removal(removed catalog.RemovedCandidate) simulationRemoval {
	versions := v.key
	if removed.Credential != nil {
		versions = v.chains[simulationCandidate{removed.Provider, *removed.Credential}]
	}
	origin, hidden := originFor(removed.Origin, versions, v.draft)
	entry := simulationRemoval{
		Reason: removed.Reason, Provider: removed.Provider, Deployment: removed.Deployment, Model: removed.Model,
		Credential: removed.Credential, Origin: origin, Expression: removed.Expression, Unknown: removed.Unknown,
		Code: removed.Code, Message: removed.Message, Labels: removed.Labels, Tools: removed.Tools,
		Parameters: removed.Parameters, AccountOptions: removed.Options,
	}
	if hidden {
		entry.Expression = ""
	}
	return entry
}

func (v simulationView) pair(pair catalog.SimulatedPair) simulationPair {
	entry := simulationPair{
		Provider: pair.Provider, Deployment: pair.Deployment.ID, Chain: pair.Deployment.ChainHash, Model: pair.Deployment.ModelID,
		Credential: pair.Credential, Reached: pair.Reached, Retries: pair.Retries,
	}
	if !pair.Reached {
		return entry
	}
	chain := v.chains[simulationCandidate{pair.Provider, pair.Credential}]
	entry.ReplacedDefaults = []simulationReplacedDefault{}
	for _, replaced := range pair.ReplacedDefaults {
		defaults, by := v.origin(&replaced.Default, chain), v.origin(&replaced.By, chain)
		if defaults != nil && by != nil {
			entry.ReplacedDefaults = append(entry.ReplacedDefaults, simulationReplacedDefault{Setting: replaced.Setting, Default: *defaults, By: *by, Others: replaced.Others})
		}
	}
	return entry
}

// failure is the error that the simulated request gets, with the policy that causes it where one does.
func (v simulationView) failure(err error) *simulationError {
	result := routingSimulationError(err)
	if limit := (*catalog.WorkLimitError)(nil); errors.As(err, &limit) {
		versions := v.key
		if limit.Pair != nil {
			versions = v.chains[simulationCandidate{limit.Pair.Provider, limit.Pair.Credential}]
		}
		result.Origin = v.origin(&limit.Origin, versions)
	}
	if missing := (*catalog.MissingKeysError)(nil); errors.As(err, &missing) {
		result.Origin = v.origin(&missing.Origin, v.chains[simulationCandidate{missing.Pair.Provider, missing.Pair.Credential}])
	}
	return result
}

// publicCatalogError gives routing a billing error with the public error that requests get.
func publicCatalogError(err error) error {
	public := stogas.PublicBillingErrorFor(err)
	return errors.Join(err, catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message, RefusedBy: refusedBy(err)})
}

// originFor names the policy that holds a setting. A key's viewer may not
// see the policies of its credentials, so originFor hides a credential
// policy's rules and limits and reports that its expressions are hidden too, unless the
// caller sent that policy as the draft.
func originFor(origin *policy.Origin, versions *billing.PolicyVersions, draft *billing.PolicyValidationSource) (*simulationOrigin, bool) {
	if origin == nil || versions == nil || origin.Source < 0 || origin.Source >= len(*versions) {
		return nil, false
	}
	version := (*versions)[origin.Source]
	if version.Scope == policy.CredentialScope && (draft == nil || draft.Scope != version.Scope || draft.ID != version.ID) {
		return &simulationOrigin{Scope: version.Scope, ID: version.ID}, true
	}
	return &simulationOrigin{Scope: version.Scope, ID: version.ID, Rule: origin.Rule, Limit: origin.Limit}, false
}
