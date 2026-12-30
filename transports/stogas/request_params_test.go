package stogas

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// TestPoliciesReadWhatEachProviderGets sends requests to each deployment of the catalog that the gateway embeds and
// compares what a policy decides by their settings with the provider's body: the output limit, how much the model
// reasons, and whether it samples at the temperature and top_p of the request.
func TestPoliciesReadWhatEachProviderGets(t *testing.T) {
	catalogtest.UseFallback(t)
	requests := map[string][]string{
		"/v1/chat/completions": {``, `"max_completion_tokens":20000`, `"reasoning_effort":"none"`, `"max_completion_tokens":20000,"reasoning_effort":"low"`,
			`"reasoning_effort":"max"`, `"reasoning":{"enabled":true}`, `"reasoning":{"enabled":false}`, `"max_completion_tokens":20000,"reasoning_max_tokens":3000`},
		"/v1/responses": {``, `"max_output_tokens":20000`, `"reasoning":{"effort":"none"}`, `"max_output_tokens":20000,"reasoning":{"effort":"low"}`,
			`"reasoning":{"effort":"max"}`, `"max_output_tokens":20000,"reasoning":{"max_tokens":3000}`},
		"/v1/messages": {`"max_tokens":20000`, `"max_tokens":20000,"thinking":{"type":"disabled"}`, `"max_tokens":20000,"thinking":{"type":"adaptive"}`,
			`"max_tokens":20000,"thinking":{"type":"enabled","budget_tokens":3000}`, `"max_tokens":20000,"output_config":{"effort":"low"}`,
			`"max_tokens":20000,"output_config":{"effort":"low"},"thinking":{"type":"enabled","budget_tokens":9000}`},
	}
	deployments, ok := catalog.ServedDeployments(&catalog.RequestInput{}, time.Now())
	if !ok || len(deployments) == 0 {
		t.Fatal("the catalog lists no deployment")
	}
	for _, deployment := range deployments {
		t.Run(deployment, func(t *testing.T) {
			t.Parallel()
			compared := 0
			for api, settings := range requests {
				prompt := `"messages":[{"role":"user","content":"hi"}]`
				if api == "/v1/responses" {
					prompt = `"input":"hi"`
				}
				for _, setting := range settings {
					request := map[string]any{}
					decodeExactly(t, []byte(strings.Replace(`{"temperature":0.5,"top_p":0.9,`+setting+`,`+prompt+`}`, ",,", ",", 1)), &request)
					_, sent, err := fieldsSent(t, api, deployment, request)
					if err != nil {
						continue
					}
					compared++
					under := func(routing string) (*catalog.ResolvedRequest, error) {
						request["model"] = "deployment:" + deployment
						return catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: api, Body: []byte(encodeJSON(t, request)),
							Policy: organizationPolicy(t, `{"routing":`+routing+`}`)})
					}
					holds := func(condition string) (*catalog.ResolvedRequest, error) {
						return under(`{"filter":` + encodeJSON(t, condition) + `}`)
					}
					resolution, err := holds("true")
					if err != nil {
						t.Fatal(err)
					}
					limit, effort := settingsSent(gjson.Parse(sent), resolution.Deployment)
					conditions := []string{fmt.Sprintf("request.maxOutputTokens == %d", limit)}
					if effort != "" {
						conditions = append(conditions, fmt.Sprintf("request.reasoningEffort == '%s'", effort))
					}
					for name, paths := range map[string][]string{"temperature": {"temperature", "generationConfig.temperature"}, "top_p": {"top_p", "generationConfig.topP"}} {
						gets := slices.ContainsFunc(gjson.GetMany(sent, paths...), gjson.Result.Exists)
						if _, err := under(`{"dropParameters":{"deny":["` + name + `"]}}`); gets != (err == nil) {
							t.Errorf("%s with %s: the provider gets a %s: %t, and a policy that keeps it answers %v", api, setting, name, gets, err)
						}
					}
					condition := strings.Join(conditions, " && ")
					if _, err := holds(condition); err != nil {
						t.Errorf("%s with %s: not %s for %s: %v", api, setting, condition, sent, err)
					}
					if effort == "" {
						// Nobody states whether the model reasons, so no condition on it holds.
						if _, err := holds("request.reasoningEffort == 'none' || request.reasoningEffort != 'none'"); err == nil {
							t.Errorf("%s with %s: a policy knows whether the model reasons", api, setting)
						}
					}
				}
			}
			if compared == 0 {
				t.Error("the deployment serves none of the requests")
			}
		})
	}
}

// settingsSent reads the output limit and how much the model reasons from a provider's body and, where it says
// nothing, from what the catalog says of the deployment.
func settingsSent(body gjson.Result, deployment catalog.Deployment) (limit int, effort string) {
	first := func(paths ...string) gjson.Result {
		for _, path := range paths {
			if value := body.Get(path); value.Exists() && value.Type != gjson.Null {
				return value
			}
		}
		return gjson.Result{}
	}
	limit = deployment.MaxOutputTokens
	if sent := first("max_tokens", "max_completion_tokens", "max_output_tokens", "generationConfig.maxOutputTokens"); sent.Exists() {
		limit = int(sent.Int())
	}
	word := strings.ToLower(first("reasoning_effort", "reasoning.effort", "output_config.effort", "generationConfig.thinkingConfig.thinkingLevel").String())
	budget := first("thinking.budget_tokens", "generationConfig.thinkingConfig.thinkingBudget")
	thinking, on := first("thinking.type").String(), first("chat_template_kwargs.enable_thinking")
	switch {
	case deployment.Reasoning == "unsupported", thinking == "disabled", thinking == "between_tools", on.Type == gjson.False:
		return limit, "none"
	case word != "" && len(deployment.ReasoningEfforts) > 0:
		return limit, word
	case budget.Exists():
		return limit, providerUtils.GetReasoningEffortFromBudgetTokens(int(budget.Int()), 0, limit)
	case word == "none":
		return limit, word
	}
	if deployment.ReasoningDefault != nil {
		effort = *deployment.ReasoningDefault
	}
	if thinks := thinking != "" || on.Bool() || word != "" || deployment.Reasoning == "required"; thinks && (effort == "" || effort == "none") {
		effort = "enabled"
	}
	return limit, effort
}

// TestAToolLosesOnlyWhatNobodyKnows sends tools with an option that no such tool has, one of them at the place of an
// option that another tool has. OpenAI, which writes the interface, gets the tool as the client wrote it. Azure gets the
// rest of the tool, and a dry run names the option. An approval that nobody knows leaves an MCP server asking before each
// call there.
func TestAToolLosesOnlyWhatNobodyKnows(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, test := range map[string]struct{ sent, wire, dropped string }{
		"another search's filter": {`{"type":"web_search_preview","search_context_size":"low","filters":{"allowed_domains":["example.com"]}}`,
			`{"type":"web_search_preview","search_context_size":"low"}`, "tools.filters"},
		"a filter inside filters": {`{"type":"file_search","vector_store_ids":["vs_1"],"filters":{"type":"and","filters":[{"type":"eq","key":"a","value":1,"case":true}]}}`,
			`{"type":"file_search","vector_store_ids":["vs_1"],"filters":{"type":"and","filters":[{"type":"eq","key":"a","value":1}]}}`, "tools.filters.filters.case"},
		"a container's volumes": {`{"type":"code_interpreter","container":{"type":"auto","memory_limit":"4g","volumes":["v"]}}`,
			`{"type":"code_interpreter","container":{"type":"auto","memory_limit":"4g"}}`, "tools.container.volumes"},
		"an approval of an MCP server": {`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":{"maybe":{}}}`,
			`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":null}`, "tools.require_approval.maybe"},
	} {
		t.Run(name, func(t *testing.T) {
			for deployment, want := range map[string]struct {
				tool  string
				names []string
			}{"openai-gpt-5.5-2026-04-23": {test.sent, nil}, "azure-gpt-5.6-sol": {test.wire, []string{test.dropped}}} {
				body, _, state, err := sentToProvider(t, catalog.RequestInput{Path: "/v1/responses", Body: []byte(`{"model":"deployment:` + deployment + `","input":"hi","tools":[` + test.sent + `]}`)})
				if err != nil {
					t.Fatal(err)
				}
				if sent := body.Get("tools").Raw; !sameJSON(t, []byte(sent), []byte("["+want.tool+"]")) || !slices.Equal(state.Resolution.UnknownFields(), want.names) {
					t.Errorf("%s gets %s without %v", deployment, sent, state.Resolution.UnknownFields())
				}
			}
		})
	}
}
