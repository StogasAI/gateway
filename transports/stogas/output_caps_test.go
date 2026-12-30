package stogas

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/tidwall/gjson"
)

// TestCapsHoldOnEveryDeployment sends requests to each deployment of the catalog that the gateway embeds, with and
// without the caps of a policy (policy.Output), and compares what its provider gets. A request that stays under the
// caps keeps its body. Any other runs at the caps, and the record names what they lowered. Where the policy refuses
// what is above a cap, a request that states more fails with the field that does, and any other gets the same body.
func TestCapsHoldOnEveryDeployment(t *testing.T) {
	catalogtest.UseFallback(t)
	// Each setting with the effort that it asks for, or the budget.
	type setting struct {
		fields, effort string
		budget         int
	}
	requests := map[string][]setting{
		"/v1/chat/completions": {{}, {fields: `"max_tokens":20000`}, {`"reasoning_effort":"none"`, "none", 0}, {`"max_completion_tokens":20000,"reasoning_effort":"low"`, "low", 0},
			{`"reasoning_effort":"max"`, "max", 0}, {`"reasoning":{"enabled":true}`, "medium", 0}, {`"reasoning":{"enabled":false}`, "none", 0},
			{`"max_completion_tokens":20000,"reasoning_max_tokens":16000`, "", 16000}},
		"/v1/responses": {{}, {fields: `"max_output_tokens":20000`}, {`"reasoning":{"effort":"none"}`, "none", 0}, {`"reasoning":{"effort":"max"}`, "max", 0},
			{`"max_output_tokens":20000,"reasoning":{"max_tokens":16000}`, "", 16000}},
		"/v1/messages": {{fields: `"max_tokens":20000`}, {`"max_tokens":20000,"thinking":{"type":"disabled"}`, "none", 0}, {fields: `"max_tokens":20000,"thinking":{"type":"adaptive"}`},
			{`"max_tokens":20000,"thinking":{"type":"enabled","budget_tokens":16000}`, "", 16000}, {`"max_tokens":20000,"output_config":{"effort":"max"}`, "max", 0}},
	}
	caps := []policy.Output{{MaxTokens: new(4000)}, {MaxReasoningEffort: "medium"}, {MaxReasoningEffort: "minimal", MaxTokens: new(30000)}, {MaxReasoningEffort: "max"}}
	policies, refusing := make([]*policy.Config, len(caps)), make([]*policy.Config, len(caps))
	for i, most := range caps {
		policies[i] = organizationPolicy(t, `{"output":`+encodeJSON(t, most)+`}`)
		most.OnExceed = policy.OnExceedRefuse
		refusing[i] = organizationPolicy(t, `{"output":`+encodeJSON(t, most)+`}`)
	}
	deployments, ok := catalog.ServedDeployments(&catalog.RequestInput{}, time.Now())
	if !ok || len(deployments) == 0 {
		t.Fatal("the catalog lists no deployment")
	}
	for _, deployment := range deployments {
		t.Run(deployment, func(t *testing.T) {
			t.Parallel()
			for api, settings := range requests {
				prompt := `"messages":[{"role":"user","content":"hi"}]`
				if api == "/v1/responses" {
					prompt = `"input":"hi"`
				}
				for _, setting := range settings {
					request := map[string]json.RawMessage{}
					decodeExactly(t, []byte(strings.Replace(`{`+setting.fields+`,`+prompt+`}`, "{,", "{", 1)), &request)
					request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+deployment))
					call := func(saved *policy.Config) (*catalog.ResolvedRequest, string, error) {
						state, err := stateUnder(t, api, request, saved)
						if err != nil {
							return nil, "", err
						}
						_, sent, err := sentFields(t, state)
						return state.Resolution, sent, err
					}
					plain, sent, err := call(nil)
					if err != nil {
						continue
					}
					limit, effort := settingsSent(gjson.Parse(sent), plain.Deployment)
					for i, most := range caps {
						capped, body, err := call(policies[i])
						if err != nil {
							t.Errorf("%s with %s under %s: %v", api, setting.fields, encodeJSON(t, most), err)
							continue
						}
						fail := func(what string, got, want any) {
							t.Errorf("%s with %s under %s: %s %v instead of %v: %s", api, setting.fields, encodeJSON(t, most), what, got, want, body)
						}
						wantLimit, names := limit, []string{}
						if most.MaxTokens != nil && *most.MaxTokens < limit {
							wantLimit, names = *most.MaxTokens, append(names, "max_output_tokens")
						}
						gotLimit, gotEffort := settingsSent(gjson.Parse(body), plain.Deployment)
						if gotLimit != wantLimit || capped.OutputTokenLimit() != wantLimit {
							fail("a limit and one for the hold of", []int{gotLimit, capped.OutputTokenLimit()}, wantLimit)
						}
						efforts := plain.Deployment.ReasoningEfforts
						if got := gjson.Get(body, "thinking.budget_tokens"); got.Exists() {
							// An effort stands for its share of the limit, and a budget keeps its own share of it.
							asked, scale := plain.Deployment.NearestReasoningEffort(setting.effort), efforts
							if len(scale) == 0 {
								scale = policy.ReasoningEfforts
							}
							want := budgetOf(cappedEffort(scale, asked, most.MaxReasoningEffort), wantLimit)
							switch share := setting.budget * wantLimit / limit; {
							case setting.budget == 0 && cappedEffort(scale, asked, most.MaxReasoningEffort) != asked:
								names = append(names, "reasoning_effort")
							case setting.budget == 0:
							default:
								if want = share; most.MaxReasoningEffort != "" {
									want = min(want, budgetOf(most.MaxReasoningEffort, wantLimit))
								}
								if want < setting.budget {
									names = append(names, "reasoning_max_tokens")
								}
							}
							if int(got.Int()) != want {
								fail("a budget of", got.Int(), want)
							}
						} else {
							want := effort
							if effort != "none" && len(efforts) > 0 {
								want = cappedEffort(efforts, effort, most.MaxReasoningEffort)
							}
							if gotEffort != want {
								fail("the effort", gotEffort, want)
							}
							if want != effort && setting.budget > 0 {
								names = append(names, "reasoning_max_tokens")
							} else if want != effort {
								names = append(names, "reasoning_effort")
							}
						}
						if got := capped.CappedParams(); !slices.Equal(got, names) {
							fail("the record names", got, names)
						}
						if len(names) == 0 && body != sent {
							fail("a call under the caps that was", sent, "itself")
						}
						above := statedAbove(gjson.Parse(`{`+setting.fields+`}`), most)
						_, strict, err := call(refusing[i])
						if public := catalog.PublicError(err); above != "" && (public.StatusCode != http.StatusBadRequest || public.Code != "parameter_limit_exceeded" || public.Param != above) {
							fail("a policy that refuses says", err, above)
						} else if above == "" && (err != nil || strict != body) {
							fail("a policy that refuses changes", strict, err)
						}
					}
				}
			}
		})
	}
}

// statedAbove is the first field of a request that is above the caps, or nothing. Its budgets are four fifths of its
// limits, which only the efforts from high on allow.
func statedAbove(request gjson.Result, most policy.Output) string {
	first := func(above func(gjson.Result) bool, fields ...string) string {
		for _, field := range fields {
			if value := request.Get(field); value.Exists() && above(value) {
				return field
			}
		}
		return ""
	}
	rank := func(effort string) int { return slices.Index(policy.ReasoningEfforts, effort) }
	field := ""
	if most.MaxTokens != nil {
		field = first(func(limit gjson.Result) bool { return int(limit.Int()) > *most.MaxTokens }, "max_tokens", "max_completion_tokens", "max_output_tokens")
	}
	if field == "" && most.MaxReasoningEffort != "" {
		field = cmp.Or(first(func(effort gjson.Result) bool { return rank(effort.Str) > rank(most.MaxReasoningEffort) }, "reasoning_effort", "reasoning.effort", "output_config.effort"),
			first(func(gjson.Result) bool { return rank(most.MaxReasoningEffort) < rank("high") }, "reasoning_max_tokens", "reasoning.max_tokens", "thinking.budget_tokens"))
	}
	return field
}

// budgetOf is the reasoning budget that stands for an effort under an output limit on Claude, whose least is 1,024.
func budgetOf(effort string, limit int) int {
	share := map[string]float64{"minimal": 0.025, "low": 0.15, "medium": 0.425, "high": 0.8, "xhigh": 0.92, "max": 1}[effort]
	return min(1024+int(share*float64(limit-1024)), limit-1)
}

// cappedEffort is what a deployment with efforts runs for one of them under a cap, if there is one: the effort itself,
// or the highest under the cap, or its lowest. An effort that nobody states is above every cap that is below the
// deployment's highest.
func cappedEffort(efforts []string, effort, most string) string {
	if most == "" {
		return effort
	}
	rank := func(effort string) int { return slices.Index(policy.ReasoningEfforts, effort) }
	ordered := slices.SortedFunc(slices.Values(efforts), func(a, b string) int { return rank(a) - rank(b) })
	if rank(ordered[len(ordered)-1]) <= rank(most) || rank(effort) >= 0 && rank(effort) <= rank(most) {
		return effort
	}
	highest := ordered[0]
	for _, own := range ordered {
		if rank(own) <= rank(most) {
			highest = own
		}
	}
	return highest
}

// TestCapsLowerWhatARequestSets sends one request in each form of a limit and of an effort, and compares the fields of
// the provider's body. The record names what a cap lowered in the words of a policy, and names nothing where the
// request stays under the caps.
func TestCapsLowerWhatARequestSets(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat, responses, messages = "/v1/chat/completions", "/v1/responses", "/v1/messages"
		tokens, effort, budget    = "max_output_tokens", "reasoning_effort", "reasoning_max_tokens"
	)
	for name, test := range map[string]struct {
		api, deployment, request, caps string
		wire                           map[string]string
		names                          []string
	}{
		"no limit on Chat Completions":                   {chat, "openai-gpt-5.5-2026-04-23", ``, `"maxTokens":100`, map[string]string{"max_completion_tokens": "100"}, []string{tokens}},
		"an older name of the limit":                     {chat, "openai-gpt-5.5-2026-04-23", `"max_tokens":5000`, `"maxTokens":100`, map[string]string{"max_completion_tokens": "100", "max_tokens": ""}, []string{tokens}},
		"a limit under the cap":                          {chat, "openai-gpt-5.5-2026-04-23", `"max_completion_tokens":50`, `"maxTokens":100`, map[string]string{"max_completion_tokens": "50"}, nil},
		"a limit at the cap":                             {chat, "openai-gpt-5.5-2026-04-23", `"max_completion_tokens":100`, `"maxTokens":100`, map[string]string{"max_completion_tokens": "100"}, nil},
		"no limit on Responses":                          {responses, "openai-gpt-5.5-2026-04-23", ``, `"maxTokens":100`, map[string]string{"max_output_tokens": "100"}, []string{tokens}},
		"a limit on Messages":                            {messages, "anthropic-claude-opus-5-6", `"max_tokens":5000`, `"maxTokens":100`, map[string]string{"max_tokens": "100"}, []string{tokens}},
		"a limit of 0, which has Claude write its cache": {messages, "anthropic-claude-opus-5-6", `"max_tokens":0`, `"maxTokens":100`, map[string]string{"max_tokens": "0"}, nil},
		"a limit of 0, which says nothing elsewhere":     {chat, "aws-gpt-oss-120b-us", `"max_tokens":0`, `"maxTokens":100`, map[string]string{"max_completion_tokens": "100"}, []string{tokens}},
		"a cap over the deployment's own limit":          {chat, "openai-gpt-5.5-2026-04-23", ``, `"maxTokens":9007199254740991`, map[string]string{"max_completion_tokens": ""}, nil},

		"an effort over the cap":          {chat, "openai-gpt-5.5-2026-04-23", `"reasoning_effort":"high"`, `"maxReasoningEffort":"low"`, map[string]string{"reasoning_effort": `"low"`}, []string{effort}},
		"an effort under the cap":         {chat, "openai-gpt-5.5-2026-04-23", `"reasoning_effort":"low"`, `"maxReasoningEffort":"medium"`, map[string]string{"reasoning_effort": `"low"`}, nil},
		"an effort on Responses":          {responses, "openai-gpt-5.5-2026-04-23", `"reasoning":{"effort":"xhigh","summary":"auto"}`, `"maxReasoningEffort":"medium"`, map[string]string{"reasoning.effort": `"medium"`, "reasoning.summary": `"auto"`}, []string{effort}},
		"no effort beside a summary":      {responses, "openai-gpt-5.5-2026-04-23", `"reasoning":{"summary":"auto"}`, `"maxReasoningEffort":"low"`, map[string]string{"reasoning.effort": `"low"`, "reasoning.summary": `"auto"`}, []string{effort}},
		"no effort under the default":     {responses, "openai-gpt-5.5-2026-04-23", ``, `"maxReasoningEffort":"medium"`, map[string]string{"reasoning.effort": ""}, nil},
		"reasoning that is off":           {responses, "openai-gpt-5.5-2026-04-23", `"reasoning":{"effort":"none"}`, `"maxReasoningEffort":"low"`, map[string]string{"reasoning.effort": `"none"`}, nil},
		"a cap under every effort":        {messages, "anthropic-claude-opus-5-6", `"max_tokens":5000`, `"maxReasoningEffort":"minimal"`, map[string]string{"output_config.effort": `"low"`}, []string{effort}},
		"a model whose default is higher": {messages, "anthropic-claude-opus-5-6", `"max_tokens":5000`, `"maxReasoningEffort":"low"`, map[string]string{"output_config.effort": `"low"`, "thinking.type": `"adaptive"`}, []string{effort}},
		"adaptive thinking": {messages, "anthropic-claude-opus-4-8", `"max_tokens":5000,"thinking":{"type":"adaptive"}`, `"maxReasoningEffort":"medium"`,
			map[string]string{"output_config.effort": `"medium"`, "thinking.type": `"adaptive"`}, []string{effort}},
		"a model that does not think by default": {messages, "anthropic-claude-opus-4-8", `"max_tokens":5000`, `"maxReasoningEffort":"low"`, map[string]string{"output_config.effort": "", "thinking": ""}, nil},
		// Claude writes with an effort also where it does not think.
		"an effort without thinking": {messages, "anthropic-claude-opus-5", `"max_tokens":5000,"thinking":{"type":"disabled"},"output_config":{"effort":"high"}`, `"maxReasoningEffort":"low"`,
			map[string]string{"output_config.effort": `"low"`, "thinking.type": `"disabled"`}, []string{effort}},
		"a low effort without thinking": {messages, "anthropic-claude-opus-5", `"max_tokens":5000,"thinking":{"type":"disabled"},"output_config":{"effort":"low"}`, `"maxReasoningEffort":"medium"`,
			map[string]string{"output_config.effort": `"low"`, "thinking.type": `"disabled"`}, nil},
		"an effort alone": {messages, "anthropic-claude-opus-4-8", `"max_tokens":5000,"output_config":{"effort":"max"}`, `"maxReasoningEffort":"medium"`,
			map[string]string{"output_config.effort": `"medium"`, "thinking": ""}, []string{effort}},

		"a budget over the cap's share": {messages, "anthropic-claude-haiku-4-5", `"max_tokens":11024,"thinking":{"type":"enabled","budget_tokens":9000}`, `"maxReasoningEffort":"low"`,
			map[string]string{"max_tokens": "11024", "thinking.budget_tokens": "2524"}, []string{budget}},
		"a budget under the cap's share": {messages, "anthropic-claude-haiku-4-5", `"max_tokens":11024,"thinking":{"type":"enabled","budget_tokens":2000}`, `"maxReasoningEffort":"low"`,
			map[string]string{"thinking.budget_tokens": "2000"}, nil},
		"a budget under a lower limit": {messages, "anthropic-claude-haiku-4-5", `"max_tokens":20000,"thinking":{"type":"enabled","budget_tokens":10000}`, `"maxTokens":4000`,
			map[string]string{"max_tokens": "4000", "thinking.budget_tokens": "2000"}, []string{tokens, budget}},
		"a limit without room for a budget": {messages, "anthropic-claude-haiku-4-5", `"max_tokens":20000,"thinking":{"type":"enabled","budget_tokens":10000}`, `"maxTokens":1000`,
			map[string]string{"max_tokens": "1000", "thinking.budget_tokens": ""}, []string{tokens}},
		"an effort for a model with budgets": {chat, "anthropic-claude-haiku-4-5", `"max_completion_tokens":11024,"reasoning_effort":"high"`, `"maxReasoningEffort":"low"`,
			map[string]string{"thinking.budget_tokens": "2524"}, []string{effort}},
		"a budget for a model with efforts": {responses, "openai-gpt-5.5-2026-04-23", `"max_output_tokens":10000,"reasoning":{"max_tokens":8000}`, `"maxReasoningEffort":"low"`,
			map[string]string{"reasoning.effort": `"low"`}, []string{budget}},
		"a budget and an effort": {messages, "anthropic-claude-opus-4-6", `"max_tokens":11024,"thinking":{"type":"enabled","budget_tokens":9000},"output_config":{"effort":"max"}`, `"maxReasoningEffort":"medium"`,
			map[string]string{"thinking.budget_tokens": "5274", "output_config.effort": `"medium"`}, []string{effort, budget}},

		"tools, which Chat Completions serve through Responses": {chat, "openai-gpt-5.5-2026-04-23",
			`"reasoning_effort":"high","tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}]`, `"maxReasoningEffort":"low","maxTokens":200`,
			map[string]string{"reasoning.effort": `"low"`, "max_output_tokens": "200"}, []string{tokens, effort}},
		"Responses that Chat Completions serve": {responses, "aws-gpt-oss-120b-us", `"max_output_tokens":900,"reasoning":{"effort":"max"}`, `"maxReasoningEffort":"medium","maxTokens":200`,
			map[string]string{"reasoning_effort": `"medium"`, "max_completion_tokens": "200"}, []string{tokens, effort}},
		"a model whose default nobody states": {chat, "aws-gpt-oss-120b-us", ``, `"maxReasoningEffort":"medium"`, map[string]string{"reasoning_effort": `"medium"`}, []string{effort}},
		"Gemini": {chat, "google-cloud-gemini-3.8-flash", `"max_tokens":900,"reasoning_effort":"high"`, `"maxReasoningEffort":"low","maxTokens":200`,
			map[string]string{"generationConfig.maxOutputTokens": "200", "generationConfig.thinkingConfig.thinkingLevel": `"low"`}, []string{tokens, effort}},
		"a model with only a switch": {chat, "aws-qwen3-32b-us", `"reasoning":{"enabled":true}`, `"maxReasoningEffort":"minimal"`,
			map[string]string{"reasoning_effort": `"high"`}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			prompt := `"messages":[{"role":"user","content":"hi"}]`
			if test.api == responses {
				prompt = `"input":"hi"`
			}
			request := map[string]json.RawMessage{}
			decodeExactly(t, []byte(strings.Replace(`{`+test.request+`,`+prompt+`}`, "{,", "{", 1)), &request)
			request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+test.deployment))
			state, err := stateUnder(t, test.api, request, organizationPolicy(t, `{"output":{`+test.caps+`}}`))
			if err != nil {
				t.Fatal(err)
			}
			_, sent, err := sentFields(t, state)
			if err != nil {
				t.Fatal(err)
			}
			for path, want := range test.wire {
				if got := gjson.Get(sent, path).Raw; got != want {
					t.Errorf("%s is %s instead of %s: %s", path, got, want, sent)
				}
			}
			if got := state.Resolution.CappedParams(); !slices.Equal(got, test.names) {
				t.Errorf("the record names %v instead of %v", got, test.names)
			}
		})
	}
}

// TestARequestAboveACapIsRefused sends a request in each form of a limit, an effort and a budget to an organization that
// refuses what is above its caps. The error names the client's own field, what the cap leaves it and the policy, and a
// request that states no more than the caps keeps every value that it states.
func TestARequestAboveACapIsRefused(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat, responses, messages = "/v1/chat/completions", "/v1/responses", "/v1/messages"
		gpt, opus, haiku          = "openai-gpt-5.5-2026-04-23", "anthropic-claude-opus-5-6", "anthropic-claude-haiku-4-5"
		tokens, effort            = `"maxTokens":8192`, `"maxReasoningEffort":"medium"`
	)
	for name, test := range map[string]struct {
		api, deployment, request, caps string
		// field and message are those of the refusal, or wire what the provider gets of a request that is served.
		field, message string
		wire           map[string]string
	}{
		"a limit on Chat Completions": {api: chat, deployment: gpt, request: `"max_completion_tokens":8193`, caps: tokens, field: "max_completion_tokens",
			message: "max_completion_tokens must be at most 8192, as output.maxTokens of the organization policy requires"},
		"an older name of the limit": {api: chat, deployment: gpt, request: `"max_tokens":20000`, caps: tokens, field: "max_tokens",
			message: "max_tokens must be at most 8192, as output.maxTokens of the organization policy requires"},
		"a limit on Responses": {api: responses, deployment: gpt, request: `"max_output_tokens":20000`, caps: tokens + `,` + effort, field: "max_output_tokens",
			message: "max_output_tokens must be at most 8192, as output.maxTokens of the organization policy requires"},
		"a limit on Messages": {api: messages, deployment: opus, request: `"max_tokens":20000`, caps: tokens, field: "max_tokens",
			message: "max_tokens must be at most 8192, as output.maxTokens of the organization policy requires"},
		"a limit that the deployment would lower itself": {api: chat, deployment: gpt, request: `"max_tokens":9000000`, caps: `"maxTokens":8000000`, field: "max_tokens",
			message: "max_tokens must be at most 8000000, as output.maxTokens of the organization policy requires"},
		"a limit at the cap": {api: chat, deployment: gpt, request: `"max_completion_tokens":8192`, caps: tokens, wire: map[string]string{"max_completion_tokens": "8192"}},
		"no limit":           {api: chat, deployment: gpt, caps: tokens, wire: map[string]string{"max_completion_tokens": "8192"}},

		"an effort on Chat Completions": {api: chat, deployment: gpt, request: `"reasoning_effort":"high"`, caps: effort, field: "reasoning_effort",
			message: "reasoning_effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},
		"an effort in the reasoning object": {api: chat, deployment: gpt, request: `"reasoning":{"effort":"xhigh"}`, caps: effort, field: "reasoning.effort",
			message: "reasoning.effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},
		"an effort on Responses": {api: responses, deployment: gpt, request: `"reasoning":{"effort":"max","summary":"auto"}`, caps: effort, field: "reasoning.effort",
			message: "reasoning.effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},
		"an effort on Messages": {api: messages, deployment: opus, request: `"max_tokens":5000,"output_config":{"effort":"high"}`, caps: effort, field: "output_config.effort",
			message: "output_config.effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},
		"an effort without thinking": {api: messages, deployment: "anthropic-claude-opus-5", request: `"max_tokens":5000,"thinking":{"type":"disabled"},"output_config":{"effort":"high"}`, caps: effort, field: "output_config.effort",
			message: "output_config.effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},
		"an effort for a model with only a switch": {api: chat, deployment: "aws-qwen3-32b-us", request: `"reasoning_effort":"high"`, caps: effort, field: "reasoning_effort",
			message: "reasoning_effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},
		"an effort at the cap":         {api: chat, deployment: gpt, request: `"reasoning_effort":"medium"`, caps: effort, wire: map[string]string{"reasoning_effort": `"medium"`}},
		"no effort":                    {api: messages, deployment: opus, request: `"max_tokens":5000`, caps: `"maxReasoningEffort":"low"`, wire: map[string]string{"output_config.effort": `"low"`}},
		"reasoning that is off":        {api: chat, deployment: gpt, request: `"reasoning_effort":"none"`, caps: effort, wire: map[string]string{"reasoning_effort": `"none"`}},
		"reasoning without an effort":  {api: chat, deployment: gpt, request: `"reasoning":{"enabled":true}`, caps: `"maxReasoningEffort":"low"`, wire: map[string]string{"reasoning_effort": `"low"`}},
		"an effort under a cap of max": {api: chat, deployment: gpt, request: `"reasoning_effort":"max"`, caps: `"maxReasoningEffort":"max"`, wire: map[string]string{"reasoning_effort": `"xhigh"`}},
		"an effort of a message": {api: messages, deployment: opus, caps: effort, field: "output_config.effort",
			request: `"max_tokens":5000,"messages":[{"role":"user","content":"a"},{"role":"assistant","content":"b"},{"role":"user","content":"c"},{"role":"system","output_config":{"effort":"max"}}]`,
			message: "output_config.effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},
		"an earlier effort of a conversation": {api: messages, deployment: opus, caps: effort, wire: map[string]string{`messages.#(role=="system")#.output_config.effort`: `["medium","low"]`},
			request: `"max_tokens":5000,"messages":[{"role":"user","content":"a"},{"role":"system","output_config":{"effort":"max"}},{"role":"assistant","content":"b"},{"role":"user","content":"c"},{"role":"system","output_config":{"effort":"low"}}]`},
		"an update of a conversation": {api: responses, deployment: "openai-gpt-5.6-sol", caps: effort, field: "reasoning.effort",
			request: `"input":[{"role":"user","content":"a"},{"type":"configuration_update","reasoning":{"effort":"xhigh"}},{"role":"user","content":"b"}]`,
			message: "reasoning.effort must be at most medium, as output.maxReasoningEffort of the organization policy requires"},

		"a budget as large as the cap on tokens": {api: chat, deployment: haiku, request: `"reasoning_max_tokens":8192`, caps: tokens, field: "reasoning_max_tokens",
			message: "reasoning_max_tokens must be less than 8192, as output.maxTokens of the organization policy requires"},
		"a budget under the cap on tokens": {api: chat, deployment: haiku, request: `"reasoning_max_tokens":4000`, caps: tokens, wire: map[string]string{"max_tokens": "8192", "thinking.budget_tokens": "4000"}},
		"a budget over the effort's share": {api: messages, deployment: haiku, request: `"max_tokens":11024,"thinking":{"type":"enabled","budget_tokens":5275}`, caps: effort, field: "thinking.budget_tokens",
			message: "thinking.budget_tokens must be at most 5274, as output.maxReasoningEffort of the organization policy requires"},
		"a budget at the effort's share": {api: messages, deployment: haiku, request: `"max_tokens":11024,"thinking":{"type":"enabled","budget_tokens":5274}`, caps: effort, wire: map[string]string{"thinking.budget_tokens": "5274"}},
		"a budget for a model with efforts": {api: responses, deployment: gpt, request: `"max_output_tokens":10000,"reasoning":{"max_tokens":4251}`, caps: effort, field: "reasoning.max_tokens",
			message: "reasoning.max_tokens must be at most 4250, as output.maxReasoningEffort of the organization policy requires"},
		"a budget for a model with efforts at the share": {api: responses, deployment: gpt, request: `"max_output_tokens":10000,"reasoning":{"max_tokens":4250}`, caps: effort, wire: map[string]string{"reasoning.effort": `"medium"`}},
		"a budget under both caps": {api: chat, deployment: haiku, request: `"reasoning_max_tokens":5000`, caps: tokens + `,` + effort, field: "reasoning_max_tokens",
			message: "reasoning_max_tokens must be at most 4070, as output.maxReasoningEffort of the organization policy requires"},
	} {
		t.Run(name, func(t *testing.T) {
			request := map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}
			if test.api == responses {
				request = map[string]json.RawMessage{"input": json.RawMessage(`"hi"`)}
			}
			decodeExactly(t, []byte(`{`+test.request+`}`), &request)
			request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+test.deployment))
			state, err := stateUnder(t, test.api, request, organizationPolicy(t, `{"output":{`+test.caps+`,"onExceed":"refuse"}}`))
			if test.field != "" {
				want := catalog.APIError{StatusCode: http.StatusBadRequest, Code: "parameter_limit_exceeded", Type: catalog.ErrorTypeInvalidRequest, Message: test.message, Param: test.field}
				got := catalog.PublicError(err)
				if scope := got.RefusedBy.Policy.Scope; scope != policy.OrganizationScope {
					t.Errorf("the record names the policy of the scope %q", scope)
				}
				if got.RefusedBy = want.RefusedBy; got != want {
					t.Fatalf("the refusal is %+v instead of %+v", got, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, sent, err := sentFields(t, state)
			if err != nil {
				t.Fatal(err)
			}
			for path, want := range test.wire {
				if got := gjson.Get(sent, path).Raw; got != want {
					t.Errorf("%s is %s instead of %s: %s", path, got, want, sent)
				}
			}
		})
	}
}

// TestCapsHoldInsideAConversation covers the efforts that a conversation sets for the turns after them: a system
// message of a Messages request and a configuration update of a Responses request, on a deployment that takes them
// there and on one that gets the last at the top.
func TestCapsHoldInsideAConversation(t *testing.T) {
	catalogtest.UseFallback(t)
	const caps = `{"output":{"maxReasoningEffort":"medium"}}`
	update := func(effort string) string {
		return `{"type":"configuration_update","reasoning":{"effort":"` + effort + `"}}`
	}
	system := func(effort string) string { return `{"role":"system","output_config":{"effort":"` + effort + `"}}` }
	for name, test := range map[string]struct {
		api, deployment, request string
		wire                     map[string]string
		names                    []string
	}{
		"updates on OpenAI": {"/v1/responses", "openai-gpt-5.6-sol", `"reasoning":{"effort":"max"},"input":[{"role":"user","content":"a"},` + update("low") + `,{"role":"user","content":"b"},` + update("xhigh") + `,{"role":"user","content":"c"}]`,
			map[string]string{"reasoning.effort": `"medium"`, `input.#(type=="configuration_update")#.reasoning.effort`: `["low","medium"]`}, []string{"reasoning_effort"}},
		"an update under the cap": {"/v1/responses", "openai-gpt-5.6-sol", `"input":[{"role":"user","content":"a"},` + update("low") + `,{"role":"user","content":"b"}]`,
			map[string]string{`input.#(type=="configuration_update")#.reasoning.effort`: `["low"]`}, nil},
		"an update that ends at the top": {"/v1/responses", "openai-gpt-5.5-2026-04-23", `"input":[{"role":"user","content":"a"},` + update("xhigh") + `,{"role":"user","content":"b"}]`,
			map[string]string{"reasoning.effort": `"medium"`, "input.#": "2"}, []string{"reasoning_effort"}},
		"a system message that Claude takes": {"/v1/messages", "anthropic-claude-opus-5-6", `"max_tokens":5000,"messages":[{"role":"user","content":"a"},{"role":"assistant","content":"b"},{"role":"user","content":"c"},` + system("max") + `]`,
			map[string]string{`messages.#(role=="system").output_config.effort`: `"medium"`}, []string{"reasoning_effort"}},
		"a system message that ends at the top": {"/v1/messages", "anthropic-claude-opus-4-8", `"max_tokens":5000,"messages":[{"role":"user","content":"a"},{"role":"assistant","content":"b"},{"role":"user","content":"c"},` + system("max") + `]`,
			map[string]string{"output_config.effort": `"medium"`, `messages.#(role=="system")`: ""}, []string{"reasoning_effort"}},
	} {
		t.Run(name, func(t *testing.T) {
			request := map[string]json.RawMessage{}
			decodeExactly(t, []byte(`{`+test.request+`}`), &request)
			request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+test.deployment))
			state, err := stateUnder(t, test.api, request, organizationPolicy(t, caps))
			if err != nil {
				t.Fatal(err)
			}
			_, sent, err := sentFields(t, state)
			if err != nil {
				t.Fatal(err)
			}
			for path, want := range test.wire {
				if got := gjson.Get(sent, path).Raw; got != want {
					t.Errorf("%s is %s instead of %s: %s", path, got, want, sent)
				}
			}
			if got := state.Resolution.CappedParams(); !slices.Equal(got, test.names) {
				t.Errorf("the record names %v instead of %v", got, test.names)
			}
		})
	}
}

// TestACapNeverLowersTheHoldOfAModelThatReasonsPastItsLimit keeps the hold of SpaceXSI's reasoning models, which apply
// an output limit to the answer alone, at what they can write.
func TestACapNeverLowersTheHoldOfAModelThatReasonsPastItsLimit(t *testing.T) {
	catalogtest.UseFallback(t)
	request := map[string]json.RawMessage{"model": json.RawMessage(`"deployment:azure-grok-4.7-v1"`), "messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}
	state, err := stateUnder(t, "/v1/chat/completions", request, organizationPolicy(t, `{"output":{"maxTokens":100}}`))
	if err != nil {
		t.Fatal(err)
	}
	if limit, held := state.Resolution.OutputTokenLimit(), state.Resolution.HeldOutputTokens(); limit != 100 || held != state.Resolution.Deployment.MaxOutputTokens {
		t.Fatalf("a limit of %d with a hold of %d", limit, held)
	}
}

// TestARequestsOwnPolicyJoinsTheSavedOnes sends a request with a policy field. It can lower a saved cap and add to the
// saved instructions, but it cannot raise or drop either, except where the saved policy states only a default. A
// rule's condition reads the limit that the client wrote, whatever another cap makes of it.
func TestARequestsOwnPolicyJoinsTheSavedOnes(t *testing.T) {
	catalogtest.UseFallback(t)
	const free, told = `"delegation":{"requests":true}`, `"plugins":{"instructions":{"text":"Be careful."}}`
	rule := func(rule string) string { return `"rules":{"capped":{` + rule + `}}` }
	for name, test := range map[string]struct {
		saved, own           string
		limit                int
		effort, instructions string
		refused              string
	}{
		"no policy of its own":            {saved: `"output":{"maxTokens":1000,"maxReasoningEffort":"medium"},` + free, limit: 1000, effort: "medium"},
		"lower caps":                      {saved: `"output":{"maxTokens":1000,"maxReasoningEffort":"medium"},` + free, own: `{"output":{"maxTokens":500,"maxReasoningEffort":"low"}}`, limit: 500, effort: "low"},
		"higher caps":                     {saved: `"output":{"maxTokens":1000,"maxReasoningEffort":"medium"},` + free, own: `{"output":{"maxTokens":2000,"maxReasoningEffort":"max"}}`, limit: 1000, effort: "medium"},
		"caps over a default":             {saved: rule(`"mode":"default","output":{"maxTokens":1000,"maxReasoningEffort":"low"}`) + `,` + free, own: `{"output":{"maxTokens":2000,"maxReasoningEffort":"max"}}`, limit: 2000, effort: "high"},
		"a default alone":                 {saved: rule(`"mode":"default","output":{"maxTokens":1000,"maxReasoningEffort":"low"}`), limit: 1000, effort: "low"},
		"instructions of both":            {saved: told + `,` + free, own: `{"plugins":{"instructions":{"text":"Be brief."}}}`, limit: 5000, effort: "high", instructions: "Be careful.\n\nBe brief."},
		"no way to drop them":             {saved: told + `,` + free, own: `{"plugins":{"instructions":{}}}`, limit: 5000, effort: "high", instructions: "Be careful."},
		"a rule on the limit":             {saved: rule(`"when":"request.maxOutputTokens > 4000","output":{"maxTokens":300}`) + `,` + free, own: `{"output":{"maxTokens":2000}}`, limit: 300, effort: "high"},
		"a rule on the effort":            {saved: rule(`"when":"request.reasoningEffort == 'high'","output":{"maxReasoningEffort":"low"}`), limit: 5000, effort: "low"},
		"a rule on the provider":          {saved: rule(`"when":"provider.id == 'openai'",` + told + `,"output":{"maxTokens":300}`), limit: 300, effort: "high", instructions: "Be careful."},
		"a rule on another":               {saved: rule(`"when":"provider.id == 'azure'",` + told + `,"output":{"maxTokens":300}`), limit: 5000, effort: "high"},
		"caps without permission":         {saved: `"delegation":{"requests":{"deny":["output"]}}`, own: `{"output":{"maxTokens":500}}`, refused: "output.maxTokens"},
		"one cap of two":                  {saved: `"delegation":{"requests":{"allow":["output.maxTokens"]}}`, own: `{"output":{"maxTokens":500,"maxReasoningEffort":"low"}}`, refused: "output.maxReasoningEffort"},
		"instructions without permission": {saved: `"delegation":{"requests":{"allow":["output"]}}`, own: `{"plugins":{"instructions":{"text":"Be brief."}}}`, refused: "plugins.instructions"},
	} {
		t.Run(name, func(t *testing.T) {
			request := map[string]json.RawMessage{"model": json.RawMessage(`"deployment:openai-gpt-5.5-2026-04-23"`), "input": json.RawMessage(`"hi"`),
				"max_output_tokens": json.RawMessage(`5000`), "reasoning": json.RawMessage(`{"effort":"high"}`)}
			if test.own != "" {
				request["policy"] = json.RawMessage(test.own)
			}
			state, err := stateUnder(t, "/v1/responses", request, organizationPolicy(t, `{`+test.saved+`}`))
			if test.refused != "" {
				if public := catalog.PublicError(err); err == nil || public.StatusCode >= 500 || !strings.HasSuffix(public.Message, test.refused+".") {
					t.Fatalf("the refusal is %+v, %v", public, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, sent, err := sentFields(t, state)
			if err != nil {
				t.Fatal(err)
			}
			body := gjson.Parse(sent)
			if limit, effort, instructions := int(body.Get("max_output_tokens").Int()), body.Get("reasoning.effort").Str, body.Get("instructions").Str; limit != test.limit || effort != test.effort || instructions != test.instructions {
				t.Errorf("the provider reads %s", sent)
			}
		})
	}
}
