package stogas

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const (
	advisedHaiku = "deployment:anthropic-claude-haiku-5-5"
	askAdvisor   = "Ask your advisor once whether 91 is a prime number. Then reply with yes or no alone."
)

// recordedAdvice is a recorded request of capture anthropic/advisor for a deployment, whose Region and tier say
// what the request's own fields did.
func recordedAdvice(t *testing.T, recorded providerExchange, deployment string) map[string]json.RawMessage {
	t.Helper()
	var request map[string]json.RawMessage
	if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
		t.Fatal(err)
	}
	request["model"] = json.RawMessage(strconv.Quote("deployment:" + deployment))
	delete(request, "inference_geo")
	return request
}

// adviceOnResponses is a recorded request with one message in the words of the Responses API.
func adviceOnResponses(t *testing.T, messages map[string]json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	request := map[string]json.RawMessage{
		"model": messages["model"], "max_output_tokens": messages["max_tokens"],
		"input": json.RawMessage(gjson.GetBytes(messages["messages"], "0.content").Raw),
		"tools": json.RawMessage(strings.ReplaceAll(string(messages["tools"]), `"advisor_20260301"`, `"advisor"`)),
	}
	if _, chosen := messages["tool_choice"]; chosen {
		request["tool_choice"] = json.RawMessage(`{"type":"advisor"}`)
	}
	if stream, set := messages["stream"]; set {
		request["stream"] = stream
	}
	return request
}

func meterQuantities(meters []catalog.MeterEstimate) map[string]string {
	quantities := make(map[string]string, len(meters))
	for _, meter := range meters {
		quantities[meter.MeterKey] = meter.Quantity
	}
	return quantities
}

// TestAdviceBillsAtTheAdvisorsPrices replays the recorded replies on both APIs that take an advisor. Claude lists
// each pass of the advisor apart from the reply's own tokens. The reply bills at the prices of its deployment, and the
// advisor at those of its model's deployment in the same Region. The totals that count toward token limits hold both,
// while the client reads Claude's own usage.
func TestAdviceBillsAtTheAdvisorsPrices(t *testing.T) {
	recorded := providerCapture(t, "anthropic/advisor")
	const global = "anthropic-claude-haiku-5-5"
	for _, test := range []struct {
		exchange, deployment, cost string
		meters                     map[string]string
		totals                     [3]string
	}{
		// $0.10 for a million input tokens and $0.50 for a million output tokens, for both.
		{"encrypted advice", global, "0.0006594", map[string]string{"input_tokens": "2220", "output_tokens": "30", "reasoning_tokens": "58",
			"advisor_input_tokens": "2624", "advisor_output_tokens": "262"}, [3]string{"4844", "350", "5194"}},
		{"a choice that names the tool", global, "0.0007168", map[string]string{"input_tokens": "2439", "output_tokens": "37", "reasoning_tokens": "22",
			"advisor_input_tokens": "2734", "advisor_output_tokens": "340"}, [3]string{"5173", "399", "5572"}},
		// The United States cost a tenth more, for the advisor too: $0.11, $0.011 from the cache and $0.55.
		{"advice streamed from the United States", global + "-us", "0.000567457", map[string]string{"input_tokens": "2327", "output_tokens": "30", "reasoning_tokens": "145",
			"advisor_input_tokens": "177", "advisor_cached_input_tokens": "2447", "advisor_output_tokens": "307"}, [3]string{"4951", "482", "5433"}},
		// Claude Haiku 4.5 at $1 and $5 asks Claude Sonnet 4.6 at $3 and $15.
		{"advice as text", "anthropic-claude-haiku-4-5", "0.008065", map[string]string{"input_tokens": "2062", "output_tokens": "54",
			"advisor_input_tokens": "1891", "advisor_output_tokens": "4"}, [3]string{"3953", "58", "4011"}},
		// The call waits for the client's own, so nothing ran yet.
		{"a call beside the client's", global, "0.0001468", map[string]string{"input_tokens": "1098", "output_tokens": "74"}, [3]string{"1098", "74", "1172"}},
	} {
		exchange := exchange(t, recorded, test.exchange)
		messages := recordedAdvice(t, exchange, test.deployment)
		for api, request := range map[string]map[string]json.RawMessage{"/v1/messages": messages, "/v1/responses": adviceOnResponses(t, messages)} {
			t.Run(test.exchange+" "+api, func(t *testing.T) {
				if api == "/v1/responses" && test.exchange == "a call beside the client's" {
					request["tools"] = json.RawMessage(`[{"type":"advisor","model":"claude-haiku-5-5"},{"type":"function","name":"get_weather"}]`)
				}
				state, err := recordedState(t, api, request)
				if err != nil {
					t.Fatal(err)
				}
				call, err := runCall(t, state, answerWithEventNames(exchange))
				if err != nil || call.failure != nil {
					t.Fatalf("the reply failed: %v %+v", err, call.failure)
				}
				if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
					t.Fatal(err)
				}
				if got := meterQuantities(state.FinalMeters); state.UpstreamCostUSD != test.cost || !maps.Equal(got, test.meters) {
					t.Errorf("charged $%s for %v, want $%s for %v", state.UpstreamCostUSD, got, test.cost, test.meters)
				}
				meters := metersForState(state)
				for i, key := range []string{billing.MeterTotalInputTokens, billing.MeterTotalOutputTokens, billing.MeterTotalTokens} {
					if got := meters[key].Quantity; got != test.totals[i] {
						t.Errorf("%s is %s, want %s", key, got, test.totals[i])
					}
				}
				if api == "/v1/responses" {
					input, output := state.Signals.PromptTokens(), state.Signals.CompletionTokens()
					if usage := call.responses(t).Usage; usage == nil || usage.InputTokens != input || usage.OutputTokens != output || strconv.Itoa(input) != test.meters["input_tokens"] {
						t.Errorf("the client reads the usage %+v, want %d and %d tokens", usage, input, output)
					}
				}
			})
		}
	}
}

// TestEachPassOfAnAdvisorBillsByItsOwnSize gives the recorded advisor a longer conversation. Claude Haiku 5.5 costs
// five times as much above 100,000 tokens, and a pass takes that price by what it reads itself.
func TestEachPassOfAnAdvisorBillsByItsOwnSize(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "anthropic/advisor"), "encrypted advice")
	body := strings.Replace(string(recorded.Response.Body), `"input_tokens": 2624`, `"input_tokens": 150000`, 1)
	if body == string(recorded.Response.Body) {
		body = strings.Replace(body, `"input_tokens":2624`, `"input_tokens":150000`, 1)
	}
	recorded.Response.Body = json.RawMessage(body)
	state, err := recordedState(t, "/v1/messages", recordedAdvice(t, recorded, "anthropic-claude-haiku-5-5"))
	if err != nil {
		t.Fatal(err)
	}
	if call, err := runCall(t, state, answerWithEventNames(recorded)); err != nil || call.failure != nil {
		t.Fatalf("the reply failed: %v %+v", err, call.failure)
	}
	// The reply at $0.10 and $0.50 is $0.000266, and the advice at $0.50 and $2.50 is $0.075655.
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil || state.UpstreamCostUSD != "0.075921" {
		t.Errorf("charged $%s (%v) for %+v, want $0.075921", state.UpstreamCostUSD, err, state.FinalMeters)
	}
}

// TestAdvisorHold covers what the model and its advisor may read and write. F stands for the request as the first
// pass reads it, with Anthropic's instructions on the tool.
func TestAdvisorHold(t *testing.T) {
	const input, output, advisorInput, advisorOutput = "input_tokens", "output_tokens", "advisor_input_tokens", "advisor_output_tokens"
	const waiting = `[{"role":"user","content":"Ask."},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"f","input":{}},
		{"type":"server_tool_use","id":"srvtoolu_1","name":"advisor","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"OK"}]}]`
	for _, test := range []struct {
		name, api, fields string
		// reads and content count the times that the first pass's input is held and what is added to it.
		reads, content, advisorReads, advisorContent, advice int
		advisorMeter                                         string
	}{
		{name: "two calls without a cap", api: "/v1/messages", fields: `"messages":[{"role":"user","content":"Ask."}],"tools":[{ADVISOR}]`,
			reads: 3, content: 6000, advisorReads: 2, advisorContent: 6000, advice: 4000},
		{name: "the tool's caps", api: "/v1/messages", fields: `"messages":[{"role":"user","content":"Ask."}],"tools":[{ADVISOR,"max_uses":3,"max_tokens":1024}]`,
			reads: 4, content: 6144, advisorReads: 3, advisorContent: 9072, advice: 3072},
		{name: "ten calls at most", api: "/v1/messages", fields: `"messages":[{"role":"user","content":"Ask."}],"tools":[{ADVISOR,"max_uses":50,"max_tokens":1024}]`,
			reads: 10, content: 46080, advisorReads: 10, advisorContent: 66080, advice: 10240},
		{name: "a cache of an hour", api: "/v1/messages", fields: `"messages":[{"role":"user","content":"Ask."}],"tools":[{ADVISOR,"caching":{"type":"ephemeral","ttl":"1h"}}]`,
			reads: 3, content: 6000, advisorReads: 2, advisorContent: 6000, advice: 4000, advisorMeter: "advisor_cache_write_1h_input_tokens"},
		{name: "a cache of five minutes", api: "/v1/messages", fields: `"messages":[{"role":"user","content":"Ask."}],"tools":[{ADVISOR,"caching":{"type":"ephemeral"}}]`,
			reads: 3, content: 6000, advisorReads: 2, advisorContent: 6000, advice: 4000, advisorMeter: "advisor_cache_write_5m_input_tokens"},
		{name: "no cache", api: "/v1/messages", fields: `"messages":[{"role":"user","content":"Ask."}],"tools":[{ADVISOR,"caching":null}]`,
			reads: 3, content: 6000, advisorReads: 2, advisorContent: 6000, advice: 4000},
		{name: "one call of all tools", api: "/v1/responses", fields: `"input":"Ask.","max_tool_calls":1,"tools":[{ADVISOR}]`,
			reads: 2, content: 2000, advisorReads: 1, advisorContent: 2000, advice: 2000},
		{name: "no call allowed", api: "/v1/messages", fields: `"messages":[{"role":"user","content":"Ask."}],"tool_choice":{"type":"none"},"tools":[{ADVISOR}]`, reads: 1},
		{name: "a call that waits", api: "/v1/messages", fields: `"messages":` + waiting + `,"tool_choice":{"type":"none"},"tools":[{ADVISOR},{"name":"f","input_schema":{"type":"object"}}]`,
			reads: 1, content: 2000, advisorReads: 1, advisorContent: 4000, advice: 2000},
		{name: "a call that waits and more", api: "/v1/messages", fields: `"messages":` + waiting + `,"tools":[{ADVISOR},{"name":"f","input_schema":{"type":"object"}}]`,
			reads: 3, content: 6000 + 6000, advisorReads: 3, advisorContent: 6000 + 6000 + 6000, advice: 6000},
	} {
		t.Run(test.name, func(t *testing.T) {
			tool, limit := `"type":"advisor","model":"claude-haiku-5-5"`, `"max_output_tokens":500`
			if test.api == "/v1/messages" {
				tool, limit = `"type":"advisor_20260301","name":"advisor","model":"claude-haiku-5-5"`, `"max_tokens":500`
			}
			var request map[string]json.RawMessage
			if err := json.Unmarshal([]byte(`{"model":"`+advisedHaiku+`",`+limit+`,`+strings.ReplaceAll(test.fields, "ADVISOR", tool)+`}`), &request); err != nil {
				t.Fatal(err)
			}
			state, err := recordedState(t, test.api, request)
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			first := state.Resolution.InputTokenLimit() + anthropicAdvisorToolTokens
			want := map[string]string{input: strconv.Itoa(test.reads*first + test.content), output: "500"}
			held := HeldTokens{Input: int64(test.reads*first + test.content), Output: 500}
			if test.advisorReads > 0 {
				read := test.advisorReads*first + test.advisorContent
				meter := advisorInput
				if test.advisorMeter != "" {
					meter = test.advisorMeter
				}
				want[meter], want[advisorOutput] = strconv.Itoa(read), strconv.Itoa(test.advice)
				held = held.plus(HeldTokens{Input: int64(read), Output: int64(test.advice)})
			}
			if got := meterQuantities(state.Hold.Meters); !maps.Equal(got, want) {
				t.Errorf("holds %v, want %v", got, want)
			}
			if state.Hold.ReservedTokens != held {
				t.Errorf("reserves %+v, want %+v", state.Hold.ReservedTokens, held)
			}
			// A limit on input cost counts what the advisor reads too.
			inputCost := new(money.USD)
			for _, meter := range state.Hold.Meters {
				if strings.HasSuffix(meter.MeterKey, "input_tokens") {
					amount, err := billing.ParseUSD(meter.AmountUSD)
					if err != nil {
						t.Fatal(err)
					}
					inputCost.Add(inputCost, amount)
				}
			}
			if got, err := heldInputCostUSD(state.Hold.Meters); err != nil || got != inputCost.String() {
				t.Errorf("the input costs $%s (%v), want $%s", got, err, inputCost)
			}
		})
	}
}

// TestAPolicyCoversTheAdvisorsModel sends requests whose advisor is a model that a policy leaves out. The advisor
// reads the whole conversation, so the policy has to admit its deployment as it does the request's own, and the
// request's data handling is that of both.
func TestAPolicyCoversTheAdvisorsModel(t *testing.T) {
	const haiku, asking, sonnet = "anthropic-claude-haiku-4-5", "anthropic-claude-haiku-5-5", "claude-sonnet-4-6"
	credentials := map[string][]int{"anthropic": {0}}
	for _, test := range []struct {
		name, policy, model, advisor, fields string
		// reason is that of the dry run, which names the advisor unless its own deployment stays.
		reason string
	}{
		{name: "a list with both models", policy: `"nodes":{"allow":["model:claude-haiku-4-5","model:claude-sonnet-4-6"]}`, model: haiku, advisor: sonnet},
		{name: "a list without the advisor's", policy: `"nodes":{"allow":["model:claude-haiku-4-5"]}`, model: haiku, advisor: sonnet, reason: catalog.RemovedLists},
		{name: "a list that denies the advisor's", policy: `"nodes":{"deny":["model:claude-sonnet-4-6"]}`, model: haiku, advisor: sonnet, reason: catalog.RemovedLists},
		{name: "a price that both keep", policy: `"filter":"deployment.pricing.input_tokens.per_mill_tokens <= decimal('3')"`, model: haiku, advisor: sonnet},
		{name: "a price that the advisor's passes", policy: `"filter":"deployment.pricing.input_tokens.per_mill_tokens < decimal('3')"`, model: haiku, advisor: sonnet, reason: catalog.RemovedFilter},
		{name: "a retention that both keep", policy: `"filter":"deployment.dataHandling.retentionDays == 0"`, model: asking, advisor: "claude-haiku-5-5"},
		{name: "a retention that the advisor's passes", policy: `"filter":"deployment.dataHandling.retentionDays == 0"`, model: asking, advisor: "claude-fable-5-1", reason: catalog.RemovedFilter},
		{name: "a retention of an advisor that may not be called", policy: `"filter":"deployment.dataHandling.retentionDays == 0"`, model: asking, advisor: "claude-fable-5-1",
			fields: `,"tool_choice":"none"`, reason: catalog.RemovedFilter},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := catalog.RequestInput{Method: "POST", Path: "/v1/responses", AvailableCredentials: credentials, Policy: organizationPolicy(t, `{"routing":{`+test.policy+`}}`),
				Body: []byte(`{"model":"deployment:` + test.model + `","input":"Ask.","tools":[{"type":"advisor","model":"` + test.advisor + `"}]` + test.fields + `}`)}
			resolved, err := catalog.ResolveRequest(input)
			input.Body = []byte(strings.Replace(string(input.Body), `"input":"Ask.",`, "", 1))
			simulation := catalog.SimulateRouting(input, catalog.RouteResponses)
			if test.reason == "" {
				if err != nil || resolved.Deployment.ID != test.model || simulation.Err != nil {
					t.Fatalf("refused: %v, simulated %v", err, simulation.Err)
				}
				return
			}
			if err == nil || catalog.PublicError(err).Code != "model_unavailable" {
				t.Fatalf("the policy let the request through: %v", err)
			}
			if len(simulation.Removed) != 1 || simulation.Removed[0].Reason != test.reason || !slices.Equal(simulation.Removed[0].Tools, []string{"advisor with " + test.advisor}) {
				t.Errorf("the dry run removed %+v, want the advisor with %s by %s", simulation.Removed, test.advisor, test.reason)
			}
		})
	}
}

// TestRulesAndLimitsOnTheAdvisorsModelHold sends a request to Claude Haiku 4.5 with Claude Sonnet 4.6 as its advisor
// under rules and limits whose condition only Sonnet meets. A client could otherwise reach a model past them by asking
// it for advice. What such a rule says about how its model runs, or where a request may go, is about Sonnet alone.
func TestRulesAndLimitsOnTheAdvisorsModelHold(t *testing.T) {
	const sonnet, haiku = `"when":"model.id == 'claude-sonnet-4-6'",`, `"when":"model.id == 'claude-haiku-4-5'",`
	const everyDay = `"access":{"schedule":{"deny":[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]}}`
	const office, noSonnet = `"access":{"networks":{"allow":["198.51.100.0/24"]}}`, `"routing":{"nodes":{"deny":["model:claude-sonnet-4-6"]}}`
	rule := func(settings string) string { return `{"rules":{"trial":{` + settings + `}}}` }
	for _, test := range []struct {
		name, policy string
		// code is that of the refusal, or none for a request that goes through.
		code string
		// limits count the request, reported is the code that a report-only rule gives it, and output the most
		// that Haiku may write.
		limits   []string
		reported string
		output   int
	}{
		{name: "a limit", policy: `{"limits":{"haiku":{"usd":"5",` + haiku + `"each":"key"},"opus":{"usd":"5","when":"model.id == 'claude-opus-5-5'"},"sonnet":{"usd":"5",` + sonnet + `"each":"key"}}}`, limits: []string{"haiku", "sonnet"}},
		{name: "networks", policy: rule(sonnet + office), code: "network_denied"},
		{name: "a deny period", policy: rule(sonnet + everyDay), code: "schedule_denied"},
		{name: "text that a redaction refuses", policy: rule(sonnet + `"plugins":{"redaction":{"literals":[{"values":["Atlas"]}],"action":"refuse"}}`), code: "redaction_refused"},
		{name: "a report on networks", policy: rule(`"mode":"report_only",` + sonnet + office), reported: "network_denied"},
		{name: "a report on the list that leaves the advisor's out", policy: rule(`"mode":"report_only",` + noSonnet), reported: "model_unavailable"},
		{name: "a report on another model", policy: rule(`"mode":"report_only","when":"model.id == 'claude-opus-5-5'",` + office)},
		{name: "a cap on what Sonnet writes", policy: rule(sonnet + `"output":{"maxTokens":100}`)},
		{name: "a cap on what Haiku writes", policy: rule(haiku + `"output":{"maxTokens":100}`), output: 100},
		{name: "a list for Haiku alone", policy: rule(haiku + `"routing":{"nodes":{"allow":["model:claude-haiku-4-5"]}}`)},
		{name: "a list for Sonnet that Haiku is not on", policy: rule(sonnet + `"routing":{"nodes":{"allow":["model:claude-sonnet-4-6"]}}`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			arrival := policy.Arrival{Client: policy.Client{Address: netip.MustParseAddr("203.0.113.9")}, Transport: policy.TransportHTTPS,
				KeyExchange: policy.KeyExchangeSecP384r1, Authentication: policy.AuthenticationSecret}
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Arrival: arrival,
				AvailableCredentials: map[string][]int{"anthropic": {0}}, Policy: organizationPolicy(t, test.policy), PolicyVersions: &billing.PolicyVersions{{ID: "org"}},
				Body: []byte(`{"model":"deployment:anthropic-claude-haiku-4-5","max_output_tokens":2000,"input":"About Atlas.","tools":[{"type":"advisor","model":"claude-sonnet-4-6"}]}`)})
			if test.code != "" {
				if err == nil || catalog.PublicError(err).Code != test.code {
					t.Fatalf("got %v, want %s", err, test.code)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var limits, reported []string
			for _, limit := range resolved.ActiveLimits() {
				limits = append(limits, limit.Name)
			}
			for _, refusal := range resolved.ReportOnlyRefusals() {
				reported = append(reported, refusal.Code)
			}
			if !slices.Equal(limits, test.limits) || strings.Join(reported, " ") != test.reported {
				t.Errorf("the limits %v count it and the reports say %v, want %v and %q", limits, reported, test.limits, test.reported)
			}
			if want := cmp.Or(test.output, 2000); resolved.HeldOutputTokens() != want {
				t.Errorf("Haiku may write %d tokens, want %d", resolved.HeldOutputTokens(), want)
			}
		})
	}
}

// TestACredentialHasToReachTheAdvisorsModel assigns credentials that all reach Claude Haiku 5.5 and not always the
// model that it asks. Claude Mythos 5.1 runs only for accounts that Anthropic approved for one of two programs.
func TestACredentialHasToReachTheAdvisorsModel(t *testing.T) {
	const mythos = "claude-mythos-5-1"
	noMythos := organizationPolicy(t, `{"routing":{"nodes":{"deny":["model:`+mythos+`"]}}}`).Routing.Nodes[0]
	type credential struct {
		options []string
		access  *policy.NodeLists
	}
	approved, science := credential{options: []string{"claude-mythos-access"}}, credential{options: []string{"life-sciences-verification-program"}}
	for _, test := range []struct {
		name, policy string
		credentials  []credential
		// index is the credential that serves, or -1 for none, and reasons are why the dry run leaves the others.
		index   int
		reasons []string
	}{
		{name: "an approved account", credentials: []credential{approved}},
		{name: "an account without the program", credentials: []credential{{}}, index: -1, reasons: []string{catalog.RemovedAccountOption}},
		{name: "an owner who keeps the model from it", credentials: []credential{{approved.options, noMythos}}, index: -1, reasons: []string{catalog.RemovedModelAccess}},
		{name: "the second account of three", credentials: []credential{{}, approved, {approved.options, noMythos}}, index: 1, reasons: []string{catalog.RemovedAccountOption, catalog.RemovedModelAccess}},
		// A policy reads the options that apply to the advisor's deployment, which differ where Haiku has none.
		{name: "a policy for one program", credentials: []credential{approved, science}, index: 1, reasons: []string{catalog.RemovedFilter},
			policy: `{"routing":{"filter":"model.id != '` + mythos + `' || 'life-sciences-verification-program' in credential.accountOptions"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			indexes := make([]int, len(test.credentials))
			for i := range indexes {
				indexes[i] = i
			}
			input := catalog.RequestInput{Method: "POST", Path: "/v1/responses", AvailableCredentials: map[string][]int{"anthropic": indexes},
				CredentialKind:   func(schemas.ModelProvider, int) string { return catalog.CredentialStored },
				CredentialAccess: func(_ schemas.ModelProvider, index int) *policy.NodeLists { return test.credentials[index].access },
				CredentialOptions: func(_ schemas.ModelProvider, index int, _ catalog.Deployment) []string {
					return test.credentials[index].options
				},
				Policy: organizationPolicy(t, cmp.Or(test.policy, `{}`)),
				Body:   []byte(`{"model":"` + advisedHaiku + `","input":"Ask.","tools":[{"type":"advisor","model":"` + mythos + `"}]}`)}
			resolved, err := catalog.ResolveRequest(input)
			if test.index < 0 {
				const want = "No deployment that your credentials reach runs advisor with " + mythos + ". Remove the tool or check each credential's Region, hostings, model access, account options and Azure deployments."
				if err == nil || catalog.PublicError(err).Code != "unsupported_tool" || catalog.PublicError(err).Message != want {
					t.Errorf("got %v, want %s", err, want)
				}
			} else if err != nil || resolved.CredentialIndex != test.index {
				t.Errorf("credential %d does not serve: %v", test.index, err)
			}
			input.Body = []byte(strings.Replace(string(input.Body), `"input":"Ask.",`, "", 1))
			var reasons []string
			for _, removed := range catalog.SimulateRouting(input, catalog.RouteResponses).Removed {
				if !slices.Equal(removed.Tools, []string{"advisor with " + mythos}) {
					t.Errorf("the dry run names %v for %s", removed.Tools, removed.Reason)
				}
				reasons = append(reasons, removed.Reason)
			}
			if !slices.Equal(reasons, test.reasons) {
				t.Errorf("the dry run gives %v, want %v", reasons, test.reasons)
			}
		})
	}
}

// TestAnAdvisorsDataHandlingJoinsTheRequests asks a model that keeps content for 30 days from one that keeps none.
func TestAnAdvisorsDataHandlingJoinsTheRequests(t *testing.T) {
	resolve := func(fields string) *catalog.ResolvedRequest {
		t.Helper()
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses",
			Body: []byte(`{"model":"` + advisedHaiku + `","input":"Ask.","tools":[{"type":"advisor","model":"claude-fable-5-1"}]` + fields + `}`)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved
	}
	resolved := resolve("")
	alone, joined := resolved.InferenceDataHandling(), resolved.EffectiveDataHandling()
	if alone.RetentionDays == nil || *alone.RetentionDays != 0 || !slices.Contains(alone.Certifications, "hipaa-eligible") {
		t.Fatalf("the request's own model keeps %+v", alone)
	}
	if joined.RetentionDays == nil || *joined.RetentionDays != 30 || joined.StorageLocation != "unknown" || !slices.Equal(joined.Certifications, []string{"soc2-type2", "iso-27001", "iso-42001"}) {
		t.Errorf("with the advisor the request keeps %+v", joined)
	}
	if called := resolved.CalledDataHandling(func(catalog.HostedTool) bool { return false }); called.RetentionDays == nil || *called.RetentionDays != 0 {
		t.Errorf("a reply without a call of the advisor keeps %+v", called)
	}
	if none := resolve(`,"tool_choice":"none"`).EffectiveDataHandling(); none.RetentionDays == nil || *none.RetentionDays != 0 {
		t.Errorf("an advisor that the model may not call keeps %+v", none)
	}
}

// TestAdvisorRefusals names what a request gets whose advisor no deployment runs, or that means nothing on Claude.
func TestAdvisorRefusals(t *testing.T) {
	const advisor = `{"type":"advisor","model":"claude-haiku-5-5"}`
	const none = "No deployment for this request runs advisor with claude-haiku-5-5. Remove the tool or choose another model."
	for _, test := range []struct{ name, model, tools, fields, want string }{
		{"a model that nobody knows", "anthropic-claude-haiku-5-5", `{"type":"advisor","model":"claude-nobody"}`, "", strings.Replace(none, "claude-haiku-5-5", "claude-nobody", 1)},
		{"a model of another company", "anthropic-claude-haiku-5-5", `{"type":"advisor","model":"gpt-5.5"}`, "", strings.Replace(none, "claude-haiku-5-5", "gpt-5.5", 1)},
		{"no model", "anthropic-claude-haiku-5-5", `{"type":"advisor"}`, "", "Missing required parameter: 'tools[0].model'."},
		{"a deployment with another price for speed", "anthropic-claude-opus-5-5-fast", advisor, "", none},
		{"a model that takes no advisor", "anthropic-claude-opus-4-5", advisor, "", none},
		{"a cloud that runs none", "aws-claude-haiku-5-5", advisor, "", none},
		{"a model of OpenAI's", "openai-gpt-5.5-2026-04-23", advisor, "", none},
		{"one cap for the calls of two tools", "anthropic-claude-haiku-5-5", advisor + `,{"type":"web_search"}`, `,"max_tool_calls":2`,
			"max_tool_calls is not supported beside both web_search and advisor on Claude, which caps each tool's calls separately. Set max_uses on each tool."},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := requestCheckError(t, "/v1/responses", `{"model":"deployment:`+test.model+`","input":"Ask.","tools":[`+test.tools+`]`+test.fields+`}`)
			if err == nil || catalog.PublicError(err).Message != test.want {
				t.Errorf("got %v, want %s", err, test.want)
			}
		})
	}
}

// TestAnAdvisorReachesEachHostingOfClaude sends the tool to each hosting that runs it, from both APIs. A request can
// name the advisor's model as the catalog does, and Claude gets its own name for it, the choice of the tool in its
// own words and the beta that the tool is in.
func TestAnAdvisorReachesEachHostingOfClaude(t *testing.T) {
	for _, test := range []struct {
		deployment, advisor, name string
		// Claude Fable 5.1 cannot be forced to call a tool.
		forced bool
	}{
		{"anthropic-claude-haiku-4-5", "claude-4.6-sonnet", "claude-sonnet-4-6", true},
		{"anthropic-claude-haiku-5-5-us", "claude-haiku-5-5", "claude-haiku-5-5", true},
		{"aws-claude-fable-5-1-anthropic-hosted", "claude-fable-5-1", "claude-fable-5-1", false},
		{"google-cloud-claude-fable-5-1-anthropic-hosted", "claude-fable-5-1", "claude-fable-5-1", false},
		{"google-cloud-claude-haiku-4-5-anthropic-hosted", "claude-haiku-4-5", "claude-haiku-4-5-20251001", true},
	} {
		for api, request := range map[string]string{
			"/v1/messages": `"max_tokens":2048,"messages":[{"role":"user","content":"Ask."}],"tools":[{"type":"advisor_20260301","name":"advisor","model":"` + test.advisor +
				`","max_uses":3,"max_tokens":1024,"caching":{"type":"ephemeral","ttl":"1h"}}]`,
			"/v1/responses": `"max_output_tokens":2048,"input":"Ask.","tools":[{"type":"advisor","model":"` + test.advisor +
				`","max_uses":3,"max_tokens":1024,"caching":{"type":"ephemeral","ttl":"1h"}}]`,
		} {
			t.Run(test.deployment+api, func(t *testing.T) {
				choice := ""
				if test.forced {
					choice = `{"type":"tool","name":"advisor"}`
					request += `,"tool_choice":` + map[string]string{"/v1/messages": choice, "/v1/responses": `{"type":"advisor"}`}[api]
				}
				body, ctx, _ := providerBody(t, api, `{"model":"deployment:`+test.deployment+`",`+request+`}`)
				tool := `[{"type":"advisor_20260301","name":"advisor","model":"` + test.name + `","max_uses":3,"max_tokens":1024,"caching":{"type":"ephemeral","ttl":"1h"}}]`
				if !sameJSON(t, body["tools"], []byte(tool)) || string(body["tool_choice"]) != choice {
					t.Errorf("Claude got the tools %s and the choice %s, want %s and %s", body["tools"], body["tool_choice"], tool, choice)
				}
				if headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string); !slices.Contains(headers["anthropic-beta"], "advisor-tool-2026-03-01") {
					t.Errorf("the call names the betas %v", headers["anthropic-beta"])
				}
			})
		}
	}
}

// TestAConversationGoesOnWithAdvice takes the recorded turns of a call that waits for the client's own through the
// Responses API: Claude gets back what it wrote and answers the call before it goes on, and the turn after that
// holds the advice as Claude encrypted it.
func TestAConversationGoesOnWithAdvice(t *testing.T) {
	recorded := providerCapture(t, "anthropic/advisor")
	first := exchange(t, recorded, "a call beside the client's")
	const tools = `[{"type":"advisor","model":"claude-haiku-5-5","max_uses":1,"max_tokens":1024},{"type":"function","name":"get_weather","description":"The weather in a city.",` +
		`"parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}]`
	ask := func(input []any, answer providerExchange, stream bool) geminiCall {
		t.Helper()
		state, err := recordedState(t, "/v1/responses", map[string]json.RawMessage{"model": json.RawMessage(strconv.Quote(advisedHaiku)),
			"max_output_tokens": json.RawMessage("500"), "input": json.RawMessage(encodeJSON(t, input)), "tools": json.RawMessage(tools), "stream": json.RawMessage(strconv.FormatBool(stream))})
		if err != nil {
			t.Fatal(err)
		}
		call, err := runCall(t, state, answerWithEventNames(answer))
		if err != nil || call.failure != nil {
			t.Fatalf("the reply failed: %v %+v", err, call.failure)
		}
		return call
	}
	prompt := map[string]any{"role": "user", "content": json.RawMessage(gjson.GetBytes(first.Request.Body, "messages.0.content").Raw)}
	opened := ask([]any{prompt}, first, false).responses(t)
	if calls := opened.Output; len(calls) != 2 || *calls[1].Type != schemas.ResponsesMessageTypeAdvisorCall || *calls[1].Status != "in_progress" {
		t.Fatalf("the first reply holds %s", encodeJSON(t, calls))
	}
	const weather, advice = "toolu_01MVJqgQ6not64HniLiacFu5", "srvtoolu_01QR9nFJCNaWsp1m93uECBAW"
	next := []any{prompt, opened.Output[0], opened.Output[1], map[string]any{"type": "function_call_output", "call_id": weather, "output": "Sunny, 12 °C"}}
	turns := `{"role":"user","content":[{"type":"text","text":` + gjson.GetBytes(first.Request.Body, "messages.0.content").Raw + `}]},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"` + weather + `","name":"get_weather","input":{"city":"Oslo"}},` +
		`{"type":"server_tool_use","id":"` + advice + `","name":"advisor","input":{},"caller":{"type":"direct"}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"` + weather + `","content":"Sunny, 12 °C"}]}`
	for name, stream := range map[string]bool{"the advice that opens the next reply": false, "the advice that opens the next reply, streamed": true} {
		t.Run(name, func(t *testing.T) {
			second := exchange(t, recorded, name)
			call := ask(next, second, stream)
			if sent := gjson.GetBytes(call.sent, "messages").Raw; !sameJSON(t, []byte(sent), []byte("["+turns+"]")) {
				t.Errorf("Claude got %s, want %s", sent, turns)
			}
			answer := call.responses(t).Output
			if len(answer) != 2 || *answer[0].Type != schemas.ResponsesMessageTypeAdvisorCall || *answer[0].CallID != advice || *answer[0].Status != "completed" {
				t.Fatalf("the second reply holds %s", encodeJSON(t, answer))
			}
			result := gjson.GetBytes(second.Response.Body, "content.0").Raw
			if stream {
				for _, event := range second.Response.Events {
					if block := gjson.GetBytes(event, "content_block"); block.Get("type").String() == "advisor_tool_result" {
						result = block.Raw
					}
				}
			}
			state, err := recordedState(t, "/v1/responses", map[string]json.RawMessage{"model": json.RawMessage(strconv.Quote(advisedHaiku)),
				"input": json.RawMessage(encodeJSON(t, append(slices.Clone(next), answer[0], answer[1], map[string]any{"role": "user", "content": "Thanks."})))})
			if err != nil {
				t.Fatal(err)
			}
			body, _, _ := stateBody(t, state)
			// Anthropic reads two turns of one role in a row as one.
			want := "[" + turns + `,{"role":"assistant","content":[` + result + `]},{"role":"assistant","content":[{"type":"text","text":"OK"}]},` +
				`{"role":"user","content":[{"type":"text","text":"Thanks."}]}]`
			if !sameJSON(t, body["messages"], []byte(want)) {
				t.Errorf("Claude got %s, want %s", body["messages"], want)
			}
		})
	}
}
