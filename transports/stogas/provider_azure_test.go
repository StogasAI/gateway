package stogas

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

func TestAzureGPT56CacheFieldsReachBothReviewedWireFormats(t *testing.T) {
	tests := []struct {
		body string
		path string
	}{
		{
			path: "/v1/chat/completions",
			body: `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":64,"prompt_cache_key":"tenant-a","prompt_cache_retention":"24h"}`,
		},
		{
			path: "/v1/responses",
			body: `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","input":"hi","max_output_tokens":64,"prompt_cache_key":"tenant-a","prompt_cache_retention":"24h"}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			state := resolveAzureState(t, tc.path, tc.body)
			request, err := state.Resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			var wire any
			switch {
			case request.ChatRequest != nil:
				wire = openaiprovider.ToOpenAIChatRequest(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), request.ChatRequest)
			case request.ResponsesRequest != nil:
				wire = openaiprovider.ToOpenAIResponsesRequest(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), request.ResponsesRequest)
			default:
				t.Fatalf("unexpected Azure request: %#v", request)
			}
			encoded, err := sonic.Marshal(wire)
			if err != nil {
				t.Fatalf("marshal Azure wire request: %v", err)
			}
			var raw map[string]json.RawMessage
			if err := sonic.Unmarshal(encoded, &raw); err != nil {
				t.Fatalf("decode Azure wire request: %v", err)
			}
			if rawString(raw["prompt_cache_key"]) != "tenant-a" || rawString(raw["prompt_cache_retention"]) != "24h" {
				t.Fatalf("Azure cache fields missing from wire request: %s", encoded)
			}
			if rawString(raw["model"]) != "gpt-5.6-sol" {
				t.Fatalf("Azure wire model must be the customer deployment alias source, got %s", encoded)
			}
		})
	}
}

// A cache lifetime that no price covers is refused before funds are held, and so is a value of another type. Any
// other value is Azure's to judge (TestProvidersAnswerForTheirOwnRules).
func TestAzureCacheParametersThatNoPriceCoversAreRefused(t *testing.T) {
	const request = `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":64`
	// The request passes without the field, so each refusal is the field's.
	if err := validateResolvedChat(t, request+`}`); err != nil {
		t.Fatalf("the Azure request without a cache field was refused: %v", err)
	}
	for field, want := range map[string]string{
		`"prompt_cache_key":1`:                                  "Invalid type for 'prompt_cache_key': expected a string, but got an integer instead.",
		`"prompt_cache_retention":{"ttl":"24h"}`:                "Invalid type for 'prompt_cache_retention': expected a string, but got an object instead.",
		`"prompt_cache_options":{"mode":"explicit","ttl":"1h"}`: "Invalid value: '1h'. Supported values are: '30m' and '12h'.",
	} {
		if err := validateResolvedChat(t, request+`,`+field+`}`); err == nil || err.Error() != want {
			t.Errorf("%s: got %v, want %q", field, err, want)
		}
	}
}

func TestAzureTakesOnlyToolsThatItOffers(t *testing.T) {
	valid := []struct {
		body string
		path string
	}{
		{
			path: "/v1/chat/completions",
			body: `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`,
		},
		{
			path: "/v1/responses",
			body: `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","input":"hi","tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]}`,
		},
	}
	for _, tc := range valid {
		t.Run("valid "+tc.path, func(t *testing.T) {
			resolveAzureState(t, tc.path, tc.body)
		})
	}

	invalid := []struct {
		body string
		path string
	}{
		{
			path: "/v1/chat/completions",
			body: `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom","name":"shell","format":{"type":"text"}}]}`,
		},
	}
	for _, tc := range invalid {
		t.Run("invalid "+tc.path+tc.body, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Body: []byte(tc.body), Method: "POST", Path: tc.path})
			if err != nil {
				return
			}
			state := NewState(resolution, "sk-test")
			if err := ValidateRequest(state); err == nil {
				t.Fatal("unsupported Azure tool was accepted")
			}
		})
	}
}

func TestAzureClaudeUsesAnthropicPolicyAndExactMessagesWireFormat(t *testing.T) {
	tests := []struct {
		path string
		body string
	}{
		{
			path: "/v1/chat/completions",
			body: `{"model":"deployment:azure-claude-opus-4-8-v1-anthropic-hosted","messages":[{"role":"user","content":"hi"}],"cache_control":{"type":"ephemeral","ttl":"1h"},"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":{"type":"thinking_turns","value":2}},{"type":"clear_tool_uses_20250919","clear_at_least":{"type":"input_tokens","value":5000},"clear_tool_inputs":true,"exclude_tools":["preserve"],"keep":{"type":"tool_uses","value":3},"trigger":{"type":"tool_uses","value":4}}]},"max_completion_tokens":64,"stop_sequences":["END"],"top_k":40}`,
		},
		{
			path: "/v1/responses",
			body: `{"model":"deployment:azure-claude-opus-4-8-v1-anthropic-hosted","input":"hi","cache_control":{"type":"ephemeral","ttl":"1h"},"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":{"type":"thinking_turns","value":2}},{"type":"clear_tool_uses_20250919","clear_at_least":{"type":"input_tokens","value":5000},"clear_tool_inputs":true,"exclude_tools":["preserve"],"keep":{"type":"tool_uses","value":3},"trigger":{"type":"tool_uses","value":4}},{"type":"compact_20260112","instructions":"keep summary","pause_after_compaction":true,"trigger":{"type":"input_tokens","value":50000}}]},"max_output_tokens":64,"stop_sequences":["END"],"top_k":40}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			state := resolveAzureState(t, tc.path, tc.body)
			if !state.Resolution.UsesClaudeWire() {
				t.Fatalf("Azure Claude deployment did not select Anthropic policy: %#v", state.Resolution.Deployment.Upstream)
			}

			bifrostContext := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			bifrostContext.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.RequestType)
			request, err := state.Resolution.ToBifrost(bifrostContext)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			if err := PrepareProviderRequest(bifrostContext, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}

			body := preparedProviderBody(t, bifrostContext)
			var wire map[string]any
			if err := sonic.Unmarshal(body, &wire); err != nil {
				t.Fatalf("decode Azure Claude wire request: %v", err)
			}
			if wire["model"] != "claude-opus-4-8" || wire["max_tokens"] != float64(64) {
				t.Fatalf("Azure Claude wire fields were not preserved: %s", body)
			}
			// The model refuses every top_k, so the request reaches it without one.
			if _, sent := wire["top_k"]; sent {
				t.Fatalf("Azure Claude got top_k: %s", body)
			}
			stops, ok := wire["stop_sequences"].([]any)
			if !ok || len(stops) != 1 || stops[0] != "END" {
				t.Fatalf("Azure Claude stop_sequences were not preserved: %s", body)
			}
			cacheControl, ok := wire["cache_control"].(map[string]any)
			if !ok || cacheControl["type"] != "ephemeral" || cacheControl["ttl"] != "1h" {
				t.Fatalf("Azure Claude cache_control was not preserved: %s", body)
			}
			var sent, received struct {
				ContextManagement json.RawMessage `json:"context_management"`
			}
			if json.Unmarshal([]byte(tc.body), &sent) != nil || json.Unmarshal(body, &received) != nil ||
				!sameJSON(t, sent.ContextManagement, received.ContextManagement) {
				t.Fatalf("Azure Claude context_management changed on provider wire: %s", body)
			}
			for _, field := range []string{"max_completion_tokens", "max_output_tokens", "prompt_cache_key", "service_tier", "store", "task_budget"} {
				if _, exists := wire[field]; exists {
					t.Fatalf("Azure Claude wire retained OpenAI-only field %q: %s", field, body)
				}
			}
		})
	}
}

// Foundry enforces a JSON schema itself on both Claude hostings, so Azure Claude gets
// output_config.format as Anthropic does. A synthetic tool would leave the schema unenforced,
// go unforced with thinking on, and take over tool_choice from the client's own tools.
func TestAzureClaudeSendsStructuredOutputsNatively(t *testing.T) {
	const schema = `{"type":"object","properties":{"city":{"type":"string"}},"required":["city"],"additionalProperties":false}`
	const parameters = `{"type":"object","properties":{"q":{"type":"string"}},"required":["q"],"additionalProperties":false}`
	for _, model := range []string{"azure-claude-opus-4-8-v2", "azure-claude-opus-4-8-v1-anthropic-hosted"} {
		for path, body := range map[string]string{
			"/v1/chat/completions": `{"model":"deployment:` + model + `","messages":[{"role":"user","content":"hi"}],"tool_choice":"auto",` +
				`"tools":[{"type":"function","function":{"name":"lookup","parameters":` + parameters + `,"strict":true}}],` +
				`"response_format":{"type":"json_schema","json_schema":{"name":"place","strict":true,"schema":` + schema + `}}}`,
			"/v1/responses": `{"model":"deployment:` + model + `","input":"hi","tool_choice":"auto",` +
				`"tools":[{"type":"function","name":"lookup","parameters":` + parameters + `,"strict":true}],` +
				`"text":{"format":{"type":"json_schema","name":"place","strict":true,"schema":` + schema + `}}}`,
		} {
			t.Run(model+path, func(t *testing.T) {
				state := resolveAzureState(t, path, body)
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.RequestType)
				request, err := state.Resolution.ToBifrost(ctx)
				if err != nil {
					t.Fatalf("ToBifrost returned error: %v", err)
				}
				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatalf("PrepareProviderRequest returned error: %v", err)
				}
				var wire []byte
				if request.ChatRequest != nil {
					wire = preparedProviderBody(t, ctx)
				} else {
					wire = preparedProviderBody(t, ctx)
				}
				var decoded struct {
					OutputConfig struct {
						Format struct {
							Type   string          `json:"type"`
							Schema json.RawMessage `json:"schema"`
						} `json:"format"`
					} `json:"output_config"`
					ToolChoice map[string]any `json:"tool_choice"`
					Tools      []struct {
						Name   string `json:"name"`
						Strict bool   `json:"strict"`
					} `json:"tools"`
				}
				if err := sonic.Unmarshal(wire, &decoded); err != nil {
					t.Fatalf("decode Azure Claude wire request: %v", err)
				}
				if decoded.OutputConfig.Format.Type != "json_schema" || !strings.Contains(string(decoded.OutputConfig.Format.Schema), `"city"`) {
					t.Fatalf("output_config.format missing: %s", wire)
				}
				if strings.Contains(string(wire), "bf_so_") || len(decoded.Tools) != 1 || decoded.Tools[0].Name != "lookup" || !decoded.Tools[0].Strict {
					t.Fatalf("tools are not the client's strict tool alone: %s", wire)
				}
				if decoded.ToolChoice["type"] != "auto" {
					t.Fatalf("tool_choice = %v, want the client's auto: %s", decoded.ToolChoice, wire)
				}
			})
		}
	}
}

// Customers name their Azure deployments, so core must take the wire format from the catalog model.
func TestAzureClaudeWithCustomDeploymentNameUsesAnthropicEndpoint(t *testing.T) {
	const deploymentName = "sonnet-prod"
	var path, model string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		path, model = r.URL.Path, body.Model
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"hi"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	t.Cleanup(server.Close)

	state := resolveAzureState(t, "/v1/chat/completions", `{"model":"deployment:azure-claude-opus-4-8-v1-anthropic-hosted","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":64}`)
	if err := state.Resolution.SetWireModel(deploymentName); err != nil {
		t.Fatal(err)
	}
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.RequestType)
	request, err := state.Resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	if _, failure := testProviders(t, schemas.Azure, server.URL).Call(ctx, request); failure != nil {
		t.Fatalf("Azure Claude request failed: %+v", failure.Error)
	}
	if path != "/anthropic/v1/messages" || model != deploymentName {
		t.Fatalf("Azure Claude request went to %s for model %q", path, model)
	}
}

func TestAzureClaudeHoldCoversAnthropicCacheWriteAndToolOverhead(t *testing.T) {
	state := resolveAzureState(
		t,
		"/v1/chat/completions",
		`{"model":"deployment:azure-claude-opus-4-8-v1-anthropic-hosted","messages":[{"role":"user","content":"hi"}],"cache_control":{"type":"ephemeral","ttl":"1h"},"max_completion_tokens":64,"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`,
	)
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	cacheWrite := findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens)
	if cacheWrite == nil {
		t.Fatalf("Azure Claude hold omitted the one-hour cache-write rate: %#v", state.Hold.Meters)
	}
	if wantQuantity := state.Resolution.InputTokenLimit(); cacheWrite.Quantity != strconv.Itoa(wantQuantity) {
		t.Fatalf("Azure Claude hold took %s tokens at the cache write rate, want %d", cacheWrite.Quantity, wantQuantity)
	}

	state.Signals = &StandardSignals{
		Prompt:       state.Resolution.InputTokenLimit(),
		Completion:   state.Resolution.OutputTokenLimit(),
		CacheWrite1h: state.Resolution.InputTokenLimit(),
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("Azure Claude hold does not cover cache-write execution: hold=%s final=%s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
	}
}

// Claude on Azure runs Anthropic's web search, which Foundry bills per call, so Azure counts and
// prices the calls as Anthropic's API does.
func TestAzureClaudeBillsWebSearchCallsAsAnthropicDoes(t *testing.T) {
	state := resolveAzureState(t, "/v1/responses", `{"model":"deployment:azure-claude-opus-4-8-v1-anthropic-hosted","input":"Search the news.","tools":[{"type":"web_search_20250305","name":"web_search"}],"max_tool_calls":3,"max_output_tokens":64}`)
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	response := validUnaryResponsesProviderResponse("resp_1")
	response.Output = []schemas.ResponsesMessage{
		providerWebSearchOutputItem("ws_1", "https://example.com/a"),
		providerWebSearchOutputItem("ws_2", "https://example.com/b"),
	}
	state.Signals = &StandardSignals{Prompt: 10, Completion: 10}
	if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: response}, nil); err != nil {
		t.Fatalf("IngestResponse returned error: %v", err)
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if meter := findMeterEstimate(state.FinalMeters, meterAnthropicWebSearchCalls); meter == nil || meter.Quantity != "2" {
		t.Fatalf("web search calls were not billed: %#v", state.FinalMeters)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
	}
}

// TestAzureOtherFormatsSendWhatAzureTook prepares a client's request in OpenAI's own fields, with
// the customer's own credential, for each recorded Azure model format. Azure OpenAI models would
// receive user, safety_identifier and store from it, but the body must equal the request that Azure
// took in the recording (capture azure/other-model-formats-request-fields).
func TestAzureOtherFormatsSendWhatAzureTook(t *testing.T) {
	recorded := providerCapture(t, "azure/other-model-formats-request-fields")
	for deployment, model := range map[string]string{
		"azure-grok-4.7-v1":           "grok-4.7",
		"azure-kimi-k3.1-pro":         "kimi-k3.1-pro",
		"azure-mistral-large-2512-v1": "mistral-large-3",
		"azure-mistral-large-4-v1":    "mistral-large-4",
	} {
		t.Run(model, func(t *testing.T) {
			took := exchange(t, recorded, model+" max_tokens and a system message")
			body := azureCustomerChatBody(t, `{"model":"deployment:`+deployment+`","messages":[{"role":"developer","content":"Answer in one word."},{"role":"user","content":"Say OK."}],"max_completion_tokens":400,"user":"user-1","safety_identifier":"user-hash","store":false}`)
			if sent, accepted := withoutModel(t, body), withoutModel(t, took.Request.Body); !sameChatJSON(t, []byte(sent), []byte(accepted)) {
				t.Fatalf("sent %s, Azure took %s", sent, accepted)
			}
		})
	}
}

// TestAzureMistralRequestsLeaveOutWhatAzureRefused sends each request that Azure refused for a
// Mistral model as a client's request, with the customer's own credential. The gateway leaves the
// refused field out of the body. The name of a message goes on, because only its writer can say what
// the message means without it.
func TestAzureMistralRequestsLeaveOutWhatAzureRefused(t *testing.T) {
	recorded := providerCapture(t, "azure/other-model-formats-request-fields")
	for deployment, model := range map[string]string{"azure-mistral-large-2512-v1": "mistral-large-3", "azure-mistral-large-4-v1": "mistral-large-4"} {
		names := []string{"safety_identifier", "store", "user", "developer message", "assistant reasoning_content", "assistant reasoning"}
		if model == "mistral-large-3" {
			names = append(names, "max_completion_tokens")
		}
		for _, name := range names {
			t.Run(model+" "+name, func(t *testing.T) {
				refused := exchange(t, recorded, model+" "+name)
				if refused.Response.Status < 400 || len(refusedChatFields(t, refused.Request.Body)) == 0 {
					t.Fatalf("the recording shows no refused field: %d %s", refused.Response.Status, refused.Request.Body)
				}
				request := map[string]json.RawMessage{}
				if err := json.Unmarshal(refused.Request.Body, &request); err != nil {
					t.Fatal(err)
				}
				request["model"], _ = json.Marshal("deployment:" + deployment)
				client, _ := json.Marshal(request)
				if fields := refusedChatFields(t, azureCustomerChatBody(t, string(client))); len(fields) > 0 {
					t.Fatalf("the body keeps %v", fields)
				}
			})
		}
	}
}

// TestMistralAnswersEachToolBeforeTheUser sends the conversations in which the user follows a tool's result right
// away. Azure refused them for Mistral Large 3 and took them for each model with an assistant message of a space.
func TestMistralAnswersEachToolBeforeTheUser(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "azure/mistral-message-order")
	for _, model := range []string{"mistral-large-3", "mistral-large-4", "mistral-medium-3-5"} {
		written, took := exchange(t, recorded, model+", nothing"), exchange(t, recorded, model+", a space")
		if refused := written.Response.Status == http.StatusBadRequest; refused != (model == "mistral-large-3") || took.Response.Status != http.StatusOK {
			t.Fatalf("Azure answered %s %d and %d", model, written.Response.Status, took.Response.Status)
		}
		client, _ := sjson.SetBytes(written.Request.Body, "model", "deployment:"+azureOtherFormatDeployments[model])
		body, _, _ := providerBody(t, "/v1/chat/completions", string(client))
		if want := gjson.GetBytes(took.Request.Body, "messages").Raw; !sameChatJSON(t, body["messages"], []byte(want)) {
			t.Errorf("%s gets\n%s\nwant\n%s", model, body["messages"], want)
		}
	}
}

// TestAzureModelsSeeTheImageOfATool sends the image of a function's result to Azure's models of other authors.
// Each gets the conversation in a form in which it named the color of the image.
func TestAzureModelsSeeTheImageOfATool(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "azure/tool-result-images")
	for model, deployment := range azureOtherFormatDeployments {
		client, _ := sjson.SetBytes(exchange(t, recorded, model+", in the tool message").Request.Body, "model", "deployment:"+deployment)
		body, _, _ := providerBody(t, "/v1/chat/completions", string(client))
		if !slices.ContainsFunc([]string{"in the tool message", "behind it"}, func(form string) bool {
			took := exchange(t, recorded, model+", "+form)
			text := gjson.GetBytes(took.Response.Body, "choices.0.message.content").Str
			return took.Response.Status == http.StatusOK && strings.Contains(strings.ToLower(text), "red") &&
				sameChatJSON(t, body["messages"], []byte(gjson.GetBytes(took.Request.Body, "messages").Raw))
		}) {
			t.Errorf("%s gets %.900s", model, body["messages"])
		}
	}
}

// TestAzureOtherFormatsHoldWhatTheyGenerate replays the recorded replies of Azure's reasoning
// models of other formats to an output limit of 12 (capture azure/other-model-formats-output-limits).
// Grok reasons past either limit field, so its hold is the deployment's output limit, while Kimi and
// Mistral stay within the limit, so theirs is the client's. Billing counts every generated token.
func TestAzureOtherFormatsHoldWhatTheyGenerate(t *testing.T) {
	for name, reply := range providerCapture(t, "azure/other-model-formats-output-limits") {
		t.Run(name, func(t *testing.T) {
			usage := recordedChatReply(t, reply).Usage
			generated := usage.TotalTokens - usage.PromptTokens
			request := map[string]json.RawMessage{}
			var model string
			if err := json.Unmarshal(reply.Request.Body, &request); err != nil || json.Unmarshal(request["model"], &model) != nil {
				t.Fatalf("decode request: %v", err)
			}
			// The recording's Azure deployments ran version 1 of the models whose versions are numbered.
			deployment := map[string]string{
				"grok-4.6": "azure-grok-4.6-v1", "grok-4.7": "azure-grok-4.7-v1",
				"kimi-k3.1-pro": "azure-kimi-k3.1-pro", "mistral-large-4": "azure-mistral-large-4-v1",
			}[model]
			request["model"], _ = json.Marshal("deployment:" + deployment)
			body, _ := json.Marshal(request)
			state := resolveAzureState(t, "/v1/chat/completions", string(body))
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			want := 12
			if strings.HasPrefix(model, "grok") {
				want = state.Resolution.Deployment.MaxOutputTokens
			}
			held := findMeterEstimate(state.Hold.Meters, billing.MeterOutputTokens)
			if held == nil || held.Quantity != strconv.Itoa(want) || want < generated {
				t.Fatalf("output hold = %#v, want %d tokens, at least the %d generated", held, want, generated)
			}
			ingestReportedUsage(state, usage)
			if got := state.Signals.CompletionTokens(); got != generated {
				t.Fatalf("completion tokens = %d billed, want the %d generated", got, generated)
			}
		})
	}
}

// azureOtherFormatDeployments names the catalog deployment of each model that the recordings of
// Azure's other model formats call by its Azure deployment name.
var azureOtherFormatDeployments = map[string]string{
	"grok-4.6":           "azure-grok-4.6-v1",
	"grok-4.7":           "azure-grok-4.7-v1",
	"kimi-k3.1-pro":      "azure-kimi-k3.1-pro",
	"mistral-large-3":    "azure-mistral-large-2512-v1",
	"mistral-large-4":    "azure-mistral-large-4-v1",
	"mistral-medium-3-5": "azure-mistral-medium-3-5-v1",
}

// resolveRecordedAzureRequest resolves a recorded request to Azure as a client's request for the
// catalog deployment of its model.
func resolveRecordedAzureRequest(t *testing.T, recorded providerExchange) (*catalog.ResolvedRequest, error) {
	t.Helper()
	request := map[string]json.RawMessage{}
	var model string
	if err := json.Unmarshal(recorded.Request.Body, &request); err != nil || json.Unmarshal(request["model"], &model) != nil {
		t.Fatalf("decode request: %v", err)
	}
	deployment, ok := azureOtherFormatDeployments[model]
	if !ok {
		t.Fatalf("no catalog deployment for %q", model)
	}
	request["model"], _ = json.Marshal("deployment:" + deployment)
	body, _ := json.Marshal(request)
	return catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: "/v1/chat/completions", Body: body})
}

// TestMistralAnswersInParts replays what Mistral's models on Azure answer. Large 4 and Medium 3.5 stream their
// reasoning as parts of a list, and the event of the last piece can also hold the whole answer, the finish reason
// and the usage. Medium 3.5 writes a whole reply so too. Large 3 and Medium 3.5 refer to a tool or its result in
// parts of their own. The client gets every word of the answer on both interfaces, whole and streamed, and the
// reasoning apart from it.
func TestMistralAnswersInParts(t *testing.T) {
	catalogtest.UseFallback(t)
	replies := providerCapture(t, "azure/mistral-content-parts")
	const referred = "mistral-medium-3-5 after a call 1"
	replies[referred] = exchange(t, providerCapture(t, "azure/other-model-formats-tool-choice-none"), referred)
	const thought = "mistral-medium-3-5 reasoning_effort high"
	replies[thought] = exchange(t, providerCapture(t, "azure/other-model-formats-sampling"), thought)
	const streamed = "mistral-medium-3-5 high, streamed"
	replies[streamed] = exchange(t, providerCapture(t, "azure/mistral-reasoning-history"), streamed)
	inOneEvent := 0
	for name, recorded := range replies {
		var text, reasoning strings.Builder
		var usage gjson.Result
		read := func(content gjson.Result) {
			text.WriteString(content.Str)
			for _, part := range content.Array() {
				text.WriteString(part.Get("text").Str)
				for _, piece := range part.Get("thinking").Array() {
					reasoning.WriteString(piece.Get("text").Str)
				}
			}
		}
		streamed := ""
		if recorded.Response.Events == nil {
			read(gjson.GetBytes(recorded.Response.Body, "choices.0.message.content"))
			usage = gjson.GetBytes(recorded.Response.Body, "usage")
		}
		for _, event := range recorded.Response.Events {
			streamed = `,"stream":true`
			before := text.Len()
			read(gjson.GetBytes(event, "choices.0.delta.content"))
			if reported := gjson.GetBytes(event, "usage"); reported.IsObject() {
				usage = reported
				if before == 0 && text.Len() > 0 {
					inOneEvent++
				}
			}
		}
		request := gjson.ParseBytes(recorded.Request.Body)
		question := request.Get("messages.0.content").Raw
		start := `{"model":"deployment:` + azureOtherFormatDeployments[request.Get("model").Str] + `"` + streamed
		for path, end := range map[string]string{"/v1/chat/completions": "stop", "/v1/responses": "completed"} {
			t.Run(name+" "+path, func(t *testing.T) {
				body := start + `,"messages":[{"role":"user","content":` + question + `}]}`
				if path == "/v1/responses" {
					body = start + `,"input":` + question + `}`
				}
				call, err := runCall(t, resolveAzureState(t, path, body), answerAsGoogle(recorded))
				if err != nil {
					t.Fatal(err)
				}
				want := fmt.Sprintf("%s | %s | %d+%d", text.String(), end, usage.Get("prompt_tokens").Int(), usage.Get("completion_tokens").Int())
				if got := call.view(nil); got != want {
					t.Errorf("the client gets\n%s\nwant\n%s", got, want)
				}
				if got := call.reasoning(t); got != reasoning.String() {
					t.Errorf("the client gets the reasoning\n%s\nwant\n%s", got, reasoning.String())
				}
			})
		}
	}
	if len(replies) != 13 || inOneEvent == 0 {
		t.Fatalf("%d replies, of which %d hold the answer and the usage in one event", len(replies), inOneEvent)
	}
}

// TestMistralReadsItsEarlierReasoning continues conversations in which the client sends back what the model
// thought. A model that reasons gets it in the part from which it read it in the recording, before a text and
// beside a tool call. Mistral Large 3, which does not reason and refused such a part, goes on without it.
func TestMistralReadsItsEarlierReasoning(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		task     = `{"role":"user","content":"Think of an animal and tell me only that you are ready."}`
		question = `{"role":"user","content":"Which animal did you think of? Answer with one word."}`
		answered = `"The user asks: Which animal did you think of? Answer with one word."`
		thought  = `"reasoning_content":"I choose the okapi."`
		item     = `{"type":"reasoning","summary":[],"content":[{"type":"reasoning_text","text":"I choose the okapi."}]}`
		about    = `"name":"tell_ready","description":"Tells the user that you have thought of an animal.","parameters":{"type":"object","properties":{},"additionalProperties":false}`
	)
	turns := map[string]map[string]string{
		"before a text": {
			"/v1/chat/completions": `"messages":[` + task + `,{"role":"assistant","content":"I am ready.",` + thought + `},` + question + `]`,
			"/v1/responses":        `"input":[` + task + `,` + item + `,{"role":"assistant","content":"I am ready."},` + question + `]`,
		},
		"beside a tool call": {
			"/v1/chat/completions": `"tools":[{"type":"function","function":{` + about + `}}],"messages":[` + task + `,{"role":"assistant","content":null,` + thought + `,
				"tool_calls":[{"id":"call00001","type":"function","function":{"name":"tell_ready","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"call00001","content":` + answered + `}]`,
			"/v1/responses": `"tools":[{"type":"function",` + about + `}],"input":[` + task + `,` + item + `,
				{"type":"function_call","call_id":"call00001","name":"tell_ready","arguments":"{}"},
				{"type":"function_call_output","call_id":"call00001","output":` + answered + `}]`,
		},
	}
	recorded := providerCapture(t, "azure/mistral-reasoning-history")
	for _, model := range []string{"mistral-large-4", "mistral-medium-3-5", "mistral-large-3"} {
		for place, paths := range turns {
			sent := exchange(t, recorded, model+" "+place)
			want := gjson.GetBytes(sent.Request.Body, "messages").Raw
			if sent.Response.Status != http.StatusOK {
				text := gjson.Get(want, "1.content.1.text")
				if want, _ = sjson.Delete(want, "1.content"); text.Exists() {
					want, _ = sjson.Set(want, "1.content", text.Str)
				}
			}
			for path, turn := range paths {
				t.Run(model+" "+place+" "+path, func(t *testing.T) {
					body, _, _ := providerBody(t, path, `{"model":"deployment:`+azureOtherFormatDeployments[model]+`",`+turn+`}`)
					if got := body["messages"]; !sameChatJSON(t, got, []byte(want)) {
						t.Errorf("Azure gets\n%s\nwant\n%s", got, want)
					}
				})
			}
		}
	}
}

// reasoning joins the text of the reasoning in a client's reply, whole or streamed.
func (c geminiCall) reasoning(t *testing.T) string {
	t.Helper()
	var text strings.Builder
	switch {
	case c.reply != nil && c.reply.ChatResponse != nil:
		if assistant := c.reply.ChatResponse.Choices[0].Message.ChatAssistantMessage; assistant != nil {
			text.WriteString(stringValue(assistant.Reasoning))
		}
	case len(c.chunks) > 0 && c.chunks[0].BifrostChatResponse != nil:
		for _, chunk := range c.chunks {
			for _, choice := range chunk.BifrostChatResponse.Choices {
				text.WriteString(stringValue(choice.Delta.Reasoning))
			}
		}
	default:
		for _, item := range c.responses(t).Output {
			if *item.Type == schemas.ResponsesMessageTypeReasoning {
				for _, block := range item.Content.ContentBlocks {
					text.WriteString(*block.Text)
				}
			}
		}
	}
	return text.String()
}

// TestAzureOtherFormatsStateWhatAzureTook compares the sampling fields that the catalog states for
// each Azure deployment of another model format with what Azure took in the recording (capture
// azure/other-model-formats-sampling). The gateway sends a deployment only the sampling fields that
// the catalog states for it, and policies read the same statement.
func TestAzureOtherFormatsStateWhatAzureTook(t *testing.T) {
	catalogtest.UseFallback(t)
	var deployments map[string]struct {
		Routes map[string]struct {
			Sampling catalog.Sampling `json:"sampling"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatal(err)
	}
	stated := map[string]func(catalog.Sampling) bool{
		"presence_penalty":  func(s catalog.Sampling) bool { return s.PresencePenalty },
		"frequency_penalty": func(s catalog.Sampling) bool { return s.FrequencyPenalty },
		"logit_bias":        func(s catalog.Sampling) bool { return s.LogitBias },
		"seed":              func(s catalog.Sampling) bool { return s.Seed },
		"temperature":       func(s catalog.Sampling) bool { return s.Temperature },
		"top_p":             func(s catalog.Sampling) bool { return s.TopP },
	}
	for name, recorded := range providerCapture(t, "azure/other-model-formats-sampling") {
		t.Run(name, func(t *testing.T) {
			model, field, _ := strings.Cut(name, " ")
			took := recorded.Response.Status == http.StatusOK
			if strings.HasPrefix(field, "reasoning_effort ") {
				return // TestAzureOtherFormatsSendOnlyEffortsThatAzureTook reads the efforts.
			}
			route, ok := deployments[azureOtherFormatDeployments[model]].Routes["azure-chat-completions"]
			if !ok {
				t.Fatalf("the catalog has no Chat Completions route for %s", model)
			}
			if got := stated[field](route.Sampling); got != took {
				t.Fatalf("the catalog states %s as %t, and Azure took it: %t", field, got, took)
			}
		})
	}
}

// TestAzureOtherFormatsSendOnlyEffortsThatAzureTook sends each recorded request with
// reasoning_effort as a client's request for its deployment (captures
// azure/other-model-formats-efforts and azure/other-model-formats-sampling). The gateway sends every
// effort as one that Azure took, and none as the lowest effort of a model that Azure does not let
// answer without reasoning.
func TestAzureOtherFormatsSendOnlyEffortsThatAzureTook(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "azure/other-model-formats-efforts")
	for name, exchange := range providerCapture(t, "azure/other-model-formats-sampling") {
		if strings.Contains(name, " reasoning_effort ") {
			recorded[name] = exchange
		}
	}
	for name, exchange := range recorded {
		t.Run(name, func(t *testing.T) {
			model, _, _ := strings.Cut(name, " reasoning_effort ")
			if _, err := resolveRecordedAzureRequest(t, exchange); err != nil {
				t.Fatalf("resolve error = %v, Azure answered %d", err, exchange.Response.Status)
			}
			request := map[string]json.RawMessage{}
			if err := json.Unmarshal(exchange.Request.Body, &request); err != nil {
				t.Fatal(err)
			}
			request["model"], _ = json.Marshal("deployment:" + azureOtherFormatDeployments[model])
			body, _ := json.Marshal(request)
			var sent struct {
				ReasoningEffort string `json:"reasoning_effort"`
			}
			if err := json.Unmarshal(azureCustomerChatBody(t, string(body)), &sent); err != nil {
				t.Fatal(err)
			}
			if took := recorded[model+" reasoning_effort "+sent.ReasoningEffort]; took.Response.Status != http.StatusOK {
				t.Fatalf("sent reasoning_effort %q, which Azure answered with %d", sent.ReasoningEffort, took.Response.Status)
			}
		})
	}
}

// TestAzureOtherFormatsForceToolsOnlyWhereAzureDoes resolves each recorded request with tool_choice
// for its deployment (capture azure/other-model-formats-tool-choice). Only Grok called the tool
// that every forced choice asked for, so only Grok's deployment takes a forced choice.
func TestAzureOtherFormatsForceToolsOnlyWhereAzureDoes(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, recorded := range providerCapture(t, "azure/other-model-formats-tool-choice") {
		t.Run(name, func(t *testing.T) {
			_, err := resolveRecordedAzureRequest(t, recorded)
			refuse := !strings.HasSuffix(name, " auto") && !strings.HasPrefix(name, "grok-")
			if (err != nil) != refuse {
				t.Fatalf("resolve error = %v, want refused %t", err, refuse)
			}
		})
	}
}

// azureCustomerChatBody prepares a client's Chat Completions request with the customer's own
// credential and returns the body that the provider receives.
func azureCustomerChatBody(t *testing.T, body string) []byte {
	t.Helper()
	_, customer := customerOpenAICredential(t)
	state := resolveAzureState(t, "/v1/chat/completions", body)
	state.PreparedCredential = customer
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.RequestType)
	request, err := state.Resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	return preparedProviderBody(t, ctx)
}

// withoutModel returns a body as canonical JSON without its model field, which names a deployment.
func withoutModel(t *testing.T, body []byte) string {
	t.Helper()
	fields := map[string]any{}
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "model")
	canonical, _ := json.Marshal(fields)
	return string(canonical)
}

// refusedChatFields lists the parts of a Chat Completions body that Azure refused for Mistral's
// models.
func refusedChatFields(t *testing.T, body []byte) []string {
	t.Helper()
	var request struct {
		Fields   map[string]json.RawMessage
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &request.Fields); err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, field := range []string{"safety_identifier", "store", "user", "max_completion_tokens"} {
		if _, ok := request.Fields[field]; ok {
			found = append(found, field)
		}
	}
	for _, message := range request.Messages {
		var role string
		_ = json.Unmarshal(message["role"], &role)
		if role == "developer" {
			found = append(found, "developer message")
		}
		for _, field := range []string{"name", "reasoning_content", "reasoning"} {
			if _, ok := message[field]; ok && role != "tool" {
				found = append(found, role+" "+field)
			}
		}
	}
	return found
}

// MiniMax M3 on Azure only turns reasoning on and off. The OpenAI format carries reasoning only as
// reasoning_effort, so reasoning off is the effort "none". Nobody states whether the model reasons by
// default there, so reasoning on is the effort "high".
func TestAzureBinaryReasoningReachesTheOpenAIWire(t *testing.T) {
	for _, test := range []struct {
		reasoning string
		want      string
	}{
		{`"reasoning":{"enabled":false}`, "none"},
		{`"reasoning":{"effort":"none"}`, "none"},
		{`"reasoning_effort":"none"`, "none"},
		{`"reasoning":{"enabled":true}`, "high"},
		{`"reasoning":{"effort":"low"}`, "high"},
		{`"max_completion_tokens":64`, ""},
	} {
		t.Run(test.reasoning, func(t *testing.T) {
			state := resolveAzureState(t, "/v1/chat/completions",
				`{"model":"deployment:azure-minimax-m3-v1-fireworks-hosted-us","messages":[{"role":"user","content":"hi"}],`+test.reasoning+`}`)
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.RequestType)
			request, err := state.Resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			body := preparedProviderBody(t, ctx)
			var wire map[string]json.RawMessage
			if err := sonic.Unmarshal(body, &wire); err != nil {
				t.Fatalf("decode Azure wire request: %v", err)
			}
			effort, sent := wire["reasoning_effort"]
			if rawString(effort) != test.want || sent != (test.want != "") {
				t.Fatalf("Azure received reasoning_effort %s, want %q: %s", effort, test.want, body)
			}
			for _, field := range []string{"reasoning", "thinking", "chat_template_kwargs"} {
				if _, exists := wire[field]; exists {
					t.Fatalf("Azure received %s: %s", field, body)
				}
			}
		})
	}
}

func resolveAzureState(t *testing.T, path string, body string) *State {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Body: []byte(body), Method: "POST", Path: path})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	if resolution.Provider != schemas.Azure {
		t.Fatalf("provider = %q, want Azure", resolution.Provider)
	}
	state := NewState(resolution, "sk-test")
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	return state
}
