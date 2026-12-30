package catalog

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestCatalogCapabilitiesFilterBeforeCredentialPreparation(t *testing.T) {
	for _, route := range []Route{RouteChat, RouteResponses} {
		for _, tc := range []struct {
			name, chat, responses string
			disable               func(*Capabilities)
			// params are the fields that a refusal names on each route.
			params map[Route]string
		}{
			{"stream", `"stream":true`, `"stream":true`, func(c *Capabilities) { c.Streaming = false }, map[Route]string{RouteChat: "stream", RouteResponses: "stream"}},
			{"functions", `"tools":[{"type":"function","function":{"name":"test","parameters":{"type":"object"}}}]`, `"tools":[{"type":"function","name":"test","parameters":{"type":"object"}}]`, func(c *Capabilities) { c.FunctionCalling = false }, map[Route]string{RouteChat: "tools", RouteResponses: "tools"}},
			{"tool choice", `"tool_choice":"required"`, `"tool_choice":"required"`, func(c *Capabilities) { c.ToolChoice = false }, map[Route]string{RouteChat: "tool_choice", RouteResponses: "tool_choice"}},
			{"structured output", `"response_format":{"type":"json_schema","json_schema":{"name":"test","schema":{"type":"object"}}}`, `"text":{"format":{"type":"json_schema","name":"test","schema":{"type":"object"}}}`, func(c *Capabilities) { c.StructuredOutputs = false }, map[Route]string{RouteChat: "response_format", RouteResponses: "text"}},
		} {
			for _, pinned := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/pinned=%t", route, tc.name, pinned), func(t *testing.T) {
					snap := loadTestCatalog(t)
					capable := snap.graph.Deployments["openai-gpt-5.6-sol"].Routes["openai-responses"].Capabilities
					capable.ExplicitPromptCaching = true
					lacking := capable
					tc.disable(&lacking)
					setTestCapabilities(snap.graph.Deployments["openai-gpt-5.6-sol"], lacking)
					setTestCapabilities(snap.graph.Deployments["anthropic-claude-sonnet-4-6"], capable)
					config := policyConfig(1)
					config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6")
					fields := map[string]json.RawMessage{}
					extra, path := tc.chat, "/v1/chat/completions"
					fields["messages"] = json.RawMessage(`[{"role":"user","content":"hello"}]`)
					if route == RouteResponses {
						extra, path = tc.responses, "/v1/responses"
						delete(fields, "messages")
						fields["input"] = json.RawMessage(`"hello"`)
					}
					if err := json.Unmarshal([]byte("{"+extra+"}"), &fields); err != nil {
						t.Fatal(err)
					}
					if pinned {
						fields["model"] = json.RawMessage(`"deployment:openai-gpt-5.6-sol"`)
					}
					body, _ := json.Marshal(fields)
					checks := 0
					resolved, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, Policy: config,
						CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
							checks++
							if provider != schemas.Anthropic {
								t.Fatal("prepared an incompatible credential")
							}
							return nil
						}})
					if pinned {
						refusal := PublicError(err)
						if err == nil || refusal.StatusCode != 400 || refusal.Param != tc.params[route] || checks != 0 ||
							!strings.HasPrefix(refusal.Message, "Deployment openai-gpt-5.6-sol ") {
							t.Fatalf("incompatible pinned request was not rejected early: %+v, %d", refusal, checks)
						}
					} else if err != nil || checks != 1 || resolved.Deployment.ID != "anthropic-claude-sonnet-4-6" {
						t.Fatalf("compatible deployment was not selected: %v, %d", err, checks)
					}
				})
			}
		}
	}
}

// tool_choice none with tools goes to a deployment that holds its model to it, whatever the policy's order, and
// where none of the candidates does, to the first one of them.
func TestToolChoiceNonePrefersADeploymentThatKeepsToIt(t *testing.T) {
	order := []string{"openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6"}
	for _, tc := range []struct {
		name, choice string
		// keeps says which of the two deployments hold their model to none.
		keeps [2]bool
		want  string
	}{
		{"auto", "auto", [2]bool{false, true}, order[0]},
		{"none where the second keeps to it", "none", [2]bool{false, true}, order[1]},
		{"none where both keep to it", "none", [2]bool{true, true}, order[0]},
		{"none where neither keeps to it", "none", [2]bool{false, false}, order[0]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := loadTestCatalog(t)
			for i, id := range order {
				capabilities := snap.graph.Deployments[order[0]].Routes["openai-responses"].Capabilities
				capabilities.ToolChoiceNone = tc.keeps[i]
				setTestCapabilities(snap.graph.Deployments[id], capabilities)
			}
			config := policyConfig(1)
			config.Routing.Nodes = allowDeployments(order...)
			config.Routing.Query = orderedQuery(t, "", order...)
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(`{"messages":[{"role":"user","content":"hello"}],"tool_choice":"` + tc.choice +
					`","tools":[{"type":"function","function":{"name":"test","parameters":{"type":"object"}}}]}`),
				Method: "POST", Path: "/v1/chat/completions", Policy: config,
				CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { return nil },
			})
			if err != nil || resolved.Deployment.ID != tc.want || string(resolved.RawBody()["tool_choice"]) != strconv.Quote(tc.choice) {
				t.Fatalf("want %s: %v, %v", tc.want, resolved, err)
			}
		})
	}
}

// logit_bias decides which tokens the reply holds, so routing leaves out each deployment whose
// record states no logit_bias, such as GLM 5.2 on Chutes, before it prepares a credential, and the
// request spends none of its fallbacks there.
func TestRoutingLeavesOutDeploymentsWithoutLogitBias(t *testing.T) {
	order := []string{"chutes-glm-5.2", "azure-glm-5.2-v1-fireworks-hosted-us"}
	for _, tc := range []struct{ name, model, fields, want string }{
		{name: "without logit_bias", model: "glm-5.2", want: order[0]},
		{name: "with logit_bias", model: "glm-5.2", fields: `,"logit_bias":{"42":1}`, want: order[1]},
		{name: "pinned to a deployment without it", model: "deployment:" + order[0], fields: `,"logit_bias":{"42":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := loadTestCatalog(t)
			if snap.graph.Deployments[order[0]].Routes["chutes-chat-completions-tee"].Sampling.LogitBias ||
				!snap.graph.Deployments[order[1]].Routes["azure-chat-completions"].Sampling.LogitBias {
				t.Fatal("the test catalog no longer states logit_bias for the Azure deployment alone")
			}
			config := policyConfig(1)
			if tc.want != "" {
				config.Routing.Nodes = allowDeployments(order...)
				config.Routing.Query = orderedQuery(t, "", order...)
			}
			checks := 0
			resolved, err := ResolveRequest(RequestInput{
				Body:   []byte(`{"model":"` + tc.model + `","messages":[{"role":"user","content":"hi"}]` + tc.fields + `}`),
				Method: "POST", Path: "/v1/chat/completions", Policy: config,
				CheckCandidate: func(schemas.ModelProvider, int, Deployment) error {
					checks++
					return nil
				},
			})
			if tc.want == "" {
				if public := PublicError(err); err == nil || public.StatusCode != 400 || public.Param != "logit_bias" || checks != 0 {
					t.Fatalf("want a refusal of logit_bias before any credential: %v, %d", err, checks)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != tc.want || checks != 1 {
				t.Fatalf("want %s after one check: %v, %v, %d", tc.want, resolved, err, checks)
			}
		})
	}
}

// JSON mode guarantees a reply that is valid JSON, and Claude's interface has it only together with a schema. So the
// request goes to another model that can serve it, and fails with a way out where Claude alone can.
func TestJSONModeGoesToAModelThatHasIt(t *testing.T) {
	loadTestCatalog(t)
	const (
		claude, gpt = "anthropic-claude-sonnet-5-5", "openai-gpt-6-luna"
		ask         = `{"role":"user","content":"Reply in JSON."}`
		update      = `{"type":"configuration_update","text":{"format":`
		schema      = `{"type":"json_schema","name":"a","schema":{"type":"object"}}`
	)
	for _, test := range []struct{ name, path, fields, want string }{
		{"no format", "/v1/chat/completions", `"messages":[` + ask + `]`, claude},
		{"a schema", "/v1/responses", `"input":[` + ask + `],"text":{"format":` + schema + `}`, claude},
		{"JSON mode on Chat Completions", "/v1/chat/completions", `"messages":[` + ask + `],"response_format":{"type":"json_object"}`, gpt},
		{"JSON mode on Responses", "/v1/responses", `"input":[` + ask + `],"text":{"format":{"type":"json_object"}}`, gpt},
		{"JSON mode from an update", "/v1/responses", `"input":[` + ask + `,` + update + `{"type":"json_object"}}},` + ask + `]`, gpt},
		{"a schema that replaces JSON mode", "/v1/responses", `"text":{"format":{"type":"json_object"}},"input":[` + ask + `,` + update + schema + `}},` + ask + `]`, claude},
	} {
		config := policyConfig(1)
		config.Routing.Nodes = allowDeployments(claude, gpt)
		config.Routing.Query = orderedQuery(t, "", claude, gpt)
		resolved, err := ResolveRequest(RequestInput{Body: []byte(`{` + test.fields + `}`), Method: "POST", Path: test.path, Policy: config})
		if err != nil || resolved.Deployment.ID != test.want {
			t.Errorf("%s: got %v, %v, want %s", test.name, resolved, err, test.want)
		}
		_, err = ResolveRequest(RequestInput{Body: []byte(`{"model":"deployment:` + claude + `",` + test.fields + `}`), Method: "POST", Path: test.path})
		if refusal := PublicError(err); (err != nil) != (test.want == gpt) ||
			err != nil && (refusal.StatusCode != 400 || refusal.Message != "Deployment "+claude+" has no JSON mode. Use the type `json_schema` with a schema, or choose another model.") {
			t.Errorf("%s on Claude alone: %v", test.name, err)
		}
	}
}

// setTestCapabilities gives every route of a loaded deployment the same capabilities.
func setTestCapabilities(deployment *compiledDeployment, capabilities Capabilities) {
	for routeID, route := range deployment.Routes {
		route.Capabilities = capabilities
		deployment.Routes[routeID] = route
	}
}

func TestNeutralControlsDoNotRequireCatalogCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		route      Route
	}{
		{"chat text", `{"stream":false,"parallel_tool_calls":false,"tool_choice":"none","tools":[],"response_format":{"type":"text"},"messages":[{"role":"user","content":"hello"}]}`, RouteChat},
		{"chat JSON mode", `{"response_format":{"type":"json_object"},"tool_choice":"auto","messages":[{"role":"assistant","content":"hello"}]}`, RouteChat},
		{"responses JSON mode", `{"text":{"format":{"type":"json_object"}},"input":"hello","instructions":"","tools":[],"tool_choice":"auto"}`, RouteResponses},
		{"responses text blocks", `{"text":{"format":{"type":"text"}},"input":[{"role":"user","content":[{"type":"input_text","text":"hello"}]}]}`, RouteResponses},
		{"null controls", `{"stream":null,"parallel_tool_calls":null,"tool_choice":null,"tools":null,"response_format":null,"prompt_cache_key":null,"prompt_cache_retention":null,"prompt_cache_options":null,"instructions":null}`, RouteResponses},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := DecodeRequestBody([]byte(tc.body), nil)
			if err != nil {
				t.Fatal(err)
			}
			required, err := requestCapabilities(raw, tc.route, Capabilities{})
			if err != nil || capabilityRefusal(nil, false, required, Deployment{}) != nil {
				t.Fatalf("neutral controls require unsupported capabilities: %+v, %v", required, err)
			}
		})
	}
}

func TestNamespaceToolsRequireFunctionCalling(t *testing.T) {
	raw, err := DecodeRequestBody([]byte(`{"input":"hello","tools":[{"type":"namespace","name":"crm","description":"CRM tools.","tools":[{"type":"function","name":"find"}]}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	required, err := requestCapabilities(raw, RouteResponses, Capabilities{})
	if err != nil || !required.FunctionCalling {
		t.Fatalf("required %+v, %v", required, err)
	}
}

// A custom tool goes to every model that calls functions, as a function where the model has none of its own.
func TestCustomToolsRequireFunctionCalling(t *testing.T) {
	for name, tc := range map[string]struct {
		body  string
		route Route
	}{
		"Chat Completions": {`{"messages":[{"role":"user","content":"hello"}],"tools":[{"type":"custom","custom":{"name":"dial"}}]}`, RouteChat},
		"Responses":        {`{"input":"hello","tools":[{"type":"custom","name":"dial"}]}`, RouteResponses},
		"an escaped type":  {`{"input":"hello","tools":[{"type":"\u0063ustom","name":"dial"}]}`, RouteResponses},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := DecodeRequestBody([]byte(tc.body), nil)
			if err != nil {
				t.Fatal(err)
			}
			required, err := requestCapabilities(raw, tc.route, Capabilities{})
			if err != nil || required != (Capabilities{FunctionCalling: true}) {
				t.Fatalf("required %+v, %v", required, err)
			}
			if err := capabilityRefusal(nil, false, required, Deployment{}); PublicError(err).Param != "tools" {
				t.Fatalf("a deployment without functions: %v", err)
			}
		})
	}
}

func TestCapabilityProjectionSkipsOnlyUniversallySupportedFeatures(t *testing.T) {
	for _, route := range []Route{RouteChat, RouteResponses} {
		body := `{"stream":true,"tool_choice":"required","tools":[{"type":"function"}],"response_format":{"type":"json_schema"},"text":{"format":{"type":"json_schema"}},"messages":[{"role":"user","content":"hello"}],"input":"hello"}`
		raw, err := DecodeRequestBody([]byte(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		all := Capabilities{Streaming: true, ToolChoice: true, FunctionCalling: true, StructuredOutputs: true}
		for _, shared := range []Capabilities{{}, all} {
			required, err := requestCapabilities(raw, route, shared)
			if err != nil || capabilityRefusal(nil, false, required, Deployment{Capabilities: all}) != nil {
				t.Fatalf("supported request failed: %+v, %v", required, err)
			}
			if !shared.Streaming && (!required.Streaming || !required.ToolChoice || !required.FunctionCalling || !required.StructuredOutputs) {
				t.Fatalf("projection omitted a requested feature: %+v", required)
			}
		}
	}
}
