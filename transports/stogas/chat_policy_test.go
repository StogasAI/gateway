package stogas

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

func TestChatPolicyRejectsUnsupportedFields(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"audio", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"audio":{}}`, "audio is not supported"},
		{"responses instructions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"instructions":"be brief"}`, "instructions is a Responses field; use a system or developer message"},
		{"responses output limit", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_output_tokens":16}`, "max_output_tokens is a Responses field; use max_completion_tokens"},
		{"empty messages", `{"model":"provider:openai gpt-5.5","messages":[]}`, "Invalid 'messages': empty array. Expected an array with minimum length 1, but got an empty array instead."},
		{"null message", `{"model":"provider:openai gpt-5.5","messages":[null]}`, "messages[0] has an invalid type or value"},
		{"missing role", `{"model":"provider:openai gpt-5.5","messages":[{"content":"hi"}]}`, "Missing required parameter: 'messages[0].role'."},
		{"unknown role", `{"model":"provider:openai gpt-5.5","messages":[{"role":"owner","content":"hi"}]}`, "Invalid value: 'owner'."},
		{"unknown message field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi","future":true}]}`, "Unknown parameter: 'messages[0].future'."},
		{"unknown text block field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":[{"type":"text","text":"hi","future":true}]}]}`, "Unknown parameter: 'messages[0].content[0].future'."},
		{"tool call unknown field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","future":true,"function":{"name":"lookup","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"done"}]}`, "Unknown parameter: 'messages[1].tool_calls[0].future'."},
		{"tool call non-string arguments", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":{}}}]},{"role":"tool","tool_call_id":"call_1","content":"done"}]}`, "messages[1].tool_calls[0].function.arguments has an invalid type or value"},
		{"Anthropic reasoning detail unknown field", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"assistant","content":"answer","reasoning_details":[{"index":0,"type":"reasoning.encrypted","data":"opaque","future":true}]},{"role":"user","content":"continue"}]}`, "Unknown parameter: 'messages[0].reasoning_details[0].future'."},
		{"message image url", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi","image_url":"https://example.com/x.png"}]}`, "Unknown parameter: 'messages[0].image_url'."},
		{"input file content block", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":[{"type":"input_file","file_data":"data:text/plain;base64,aGk="}]}]}`, "Invalid value: 'input_file'."},
		{"text block input audio", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":[{"type":"text","text":"hi","input_audio":{"data":"abc","format":"mp3"}}]}]}`, "Unknown parameter: 'messages[0].content[0].input_audio'."},
		{"modalities", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"modalities":["text","audio"]}`, "modalities"},
		{"n", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"n":2}`, "n must be 1"},
		{"hosted tool", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}]}`, "Invalid value: 'web_search'. Supported values are: 'custom', 'function'."},
		{"local shell tool", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"local_shell"}]}`, "Invalid value: 'local_shell'. Supported values are: 'custom', 'function'."},
		{"apply patch tool", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"apply_patch"}]}`, "Invalid value: 'apply_patch'. Supported values are: 'custom', 'function'."},
		{"fallbacks", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"fallbacks":["openai-gpt-5.5-2026-04-23-flex"]}`, "Fallbacks are not supported"},
		{"custom tool in the Responses form", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom","name":"custom_tool"}]}`, "Unknown parameter: 'tools[0].name'."},
		{"custom tool without a definition", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom"}]}`, "Missing required parameter: 'tools[0].custom'."},
		{"custom tool unknown field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom","custom":{"name":"dial","parameters":{}}}]}`, "Unknown parameter: 'tools[0].custom.parameters'."},
		{"custom tool grammar in the Responses form", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom","custom":{"name":"dial","format":{"type":"grammar","syntax":"regex","definition":"^[0-9]+$"}}}]}`, "Unknown parameter: 'tools[0].custom.format.syntax'."},
		{"custom tool choice in the Responses form", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom","custom":{"name":"dial"}}],"tool_choice":{"type":"custom","name":"dial"}}`, "Unknown parameter: 'tool_choice.name'."},
		{"custom call with arguments", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"custom","custom":{"name":"dial","arguments":"555"}}]},{"role":"tool","tool_call_id":"call_1","content":"done"}]}`, "Unknown parameter: 'messages[1].tool_calls[0].custom.arguments'."},
		{"function tool missing name", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{}}]}`, "Missing required parameter: 'tools[0].function.name'."},
		{"function tool shorthand", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","name":"lookup"}]}`, "Unknown parameter: 'tools[0].name'."},
		{"function tool unknown field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","defer_loading":true}}]}`, "Unknown parameter: 'tools[0].function.defer_loading'."},
		{"function parameters array", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":[]}}]}`, "tools[0].function.parameters has an invalid type or value"},
		{"function strict string", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","strict":"true"}}]}`, "tools[0].function.strict has an invalid type or value"},
		{"tool choice shorthand", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}}],"tool_choice":{"type":"function","name":"lookup"}}`, "Unknown parameter: 'tool_choice.name'."},
		{"tool choice unknown field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}}],"tool_choice":{"type":"function","function":{"name":"lookup","future":true}}}`, "Unknown parameter: 'tool_choice.function.future'."},
		{"anthropic hosted tool", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}]}`, "Invalid value: 'web_search'. Supported values are: 'custom', 'function'."},
		{"anthropic custom tool", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom","custom":{"name":"custom_tool"}}]}`, "Deployment anthropic-claude-sonnet-4-6 does not take custom tools. Declare each one as a function, or choose another model."},
		{"metadata non-string", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"metadata":{"a":1}}`, "metadata.a must be a string"},
		{"metadata control character", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"metadata":{"team":"a\nb"}}`, "metadata.team must be a valid string up to 512 bytes without control characters"},
		{"metadata NUL key", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"metadata":{"a\u0000":"b"}}`, "metadata keys must be valid strings up to 64 bytes without control characters"},
		{"anthropic cache control bad ttl", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"cache_control":{"type":"ephemeral","ttl":"24h"}}`, "cache_control.ttl must be 5m or 1h"},
		{"anthropic cache control bad type", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"cache_control":{"type":"persisted","ttl":"1h"}}`, "cache_control.type must be ephemeral"},
		{"openai context management", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"context_management":{"edits":[{"type":"compact_20260112"}]}}`, "context_management is not supported on deployment openai-gpt-5.5-2026-04-23. Remove it or choose another deployment."},
		{"anthropic logit bias", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"logit_bias":{"123":1}}`, "logit_bias is not supported on deployment anthropic-claude-sonnet-4-6."},
		{"anthropic logprobs", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"logprobs":true}`, "logprobs is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		{"prompt cache isolation key", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"prompt_cache_isolation_key":"tenant-a"}`, "prompt_cache_isolation_key is not supported"},
		{"moderation", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"moderation":{"model":"omni-moderation-latest","policy":{"input":{"mode":"block"}}}}`, "moderation is not supported; no request or response is moderated"},
		{"speed", `{"model":"deployment:anthropic-claude-opus-4-8","messages":[{"role":"user","content":"hi"}],"speed":"fast"}`, `speed is not supported; use service_tier "fast"`},
		{"inference geo", `{"model":"deployment:anthropic-claude-opus-4-8","messages":[{"role":"user","content":"hi"}],"inference_geo":"us"}`, "inference_geo is not supported; use a regional deployment ID or a routing filter"},
		{"anthropic top logprobs", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"top_logprobs":1}`, "top_logprobs is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		{"anthropic web search options", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"web_search_options":{"search_context_size":"low"}}`, "web_search_options is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		{"prediction unknown field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"prediction":{"type":"content","content":"answer","future":true}}`, "Unknown parameter: 'prediction.future'."},
		{"response format unknown field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_object","future":true}}`, "Unknown parameter: 'response_format.future'."},
		{"openai reasoning display", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning_display":"brief"}`, "Invalid value: 'brief'. Supported values are: 'omitted', 'summarized', 'updates'."},
		{"anthropic json object response format", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_object"}}`, "response_format.type is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		{"anthropic stop conflicts with stop sequences", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"stop":["DONE"],"stop_sequences":["END"]}`, "stop conflicts with stop_sequences"},
		{"conflicting reasoning alias", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":{"effort":"minimal"},"reasoning_effort":"minimal"}`, "conflicts"},
		{"bad reasoning object", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":"low"}`, "reasoning has an invalid type or value"},
		{"bad reasoning max tokens", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning_max_tokens":0}`, "reasoning.max_tokens must be at least 1; turn reasoning off with the effort none"},
		{"bad nested reasoning max tokens", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":{"max_tokens":"many"}}`, "reasoning.max_tokens has an invalid type or value"},
		{"conflicting reasoning controls", `{"model":"deployment:anthropic-claude-opus-4-6","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":4096,"reasoning":{"effort":"high","max_tokens":1024}}`, "reasoning effort conflicts"},
		{"bad reasoning enabled type", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":{"enabled":"yes"}}`, "reasoning.enabled has an invalid type or value"},
		{"unknown reasoning effort", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"ultra"}`, "must be one of"},
		{"chat reasoning summary", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":{"summary":"auto"}}`, "Unknown parameter: 'reasoning.summary'."},
		{"unknown reasoning field", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":{"effort":"low","unknown":true}}`, "Unknown parameter: 'reasoning.unknown'."},
		{"store true", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"store":true}`, "store needs your own provider credential"},
		{"store string", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"store":"false"}`, "store has an invalid type or value"},
		{"stream options unknown key", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"unknown":true}}`, "Unknown parameter: 'stream_options.unknown'."},
		{"stream obfuscation string", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"include_obfuscation":"yes"}}`, "stream_options.include_obfuscation has an invalid type or value"},
		{"anthropic mcp toolset", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"mcp_toolset","mcp_server_name":"remote"}]}`, "Invalid value: 'mcp_toolset'. Supported values are: 'custom', 'function'."},
		{"openai mcp toolset", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"mcp_toolset","mcp_server_name":"remote"}]}`, "Invalid value: 'mcp_toolset'. Supported values are: 'custom', 'function'."},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateResolvedChat(t, tc.body)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q error, got %v", tc.want, err)
			}
		})
	}
}

// SDKs and agent frameworks send these defaults whether or not they apply.
// Some providers reject them, so the gateway drops them for every deployment.
func TestSDKDefaultsAreAcceptedAcrossProvidersAndInterfaces(t *testing.T) {
	const chatDefaults = `"store":false,"n":1,"modalities":["text"],"response_format":{"type":"text"},"tools":[],"tool_choice":"none","parallel_tool_calls":true`
	const responsesDefaults = `"store":false,"background":false,"truncation":"disabled","text":{"format":{"type":"text"}},"tools":[],"tool_choice":"auto","parallel_tool_calls":false`
	for _, tc := range []struct {
		name      string
		responses bool
		model     string
	}{
		{"OpenAI Chat", false, "provider:openai gpt-5.5"},
		{"Azure Chat", false, "deployment:azure-gpt-5.6-sol"},
		{"Anthropic Chat", false, "deployment:anthropic-claude-sonnet-4-6"},
		{"Chutes Chat", false, "deployment:chutes-glm-5.2"},
		{"OpenAI Responses", true, "provider:openai gpt-5.5"},
		{"Azure Responses", true, "deployment:azure-gpt-5.6-sol"},
		{"Anthropic Responses", true, "deployment:anthropic-claude-sonnet-4-6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Every stream is padded, so every deployment takes a client's word on it.
			for _, fields := range []string{"", `,"stream":true,"stream_options":{"include_obfuscation":true}`, `,"stream":true,"stream_options":{"include_obfuscation":false}`} {
				var err error
				if tc.responses {
					err = validateResolvedResponses(t, fmt.Sprintf(`{"model":%q,"input":"hi",%s%s}`, tc.model, responsesDefaults, fields))
				} else {
					err = validateResolvedChat(t, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}],%s%s}`, tc.model, chatDefaults, fields))
				}
				if err != nil {
					t.Fatalf("SDK defaults%s were rejected: %v", fields, err)
				}
			}
		})
	}
}

func TestAnthropicCarriesParallelToolCallsFalse(t *testing.T) {
	chatTools := `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]`
	responsesTools := `"input":"hi","tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]`
	for _, model := range []string{"deployment:anthropic-claude-sonnet-4-6", "deployment:azure-claude-opus-4-8-v1-anthropic-hosted"} {
		for _, tc := range []struct {
			path       string
			tools      string
			toolChoice string
			want       string
		}{
			{"/v1/chat/completions", chatTools, "", "auto"},
			{"/v1/chat/completions", chatTools, `,"tool_choice":"required"`, "any"},
			{"/v1/responses", responsesTools, "", "auto"},
			{"/v1/responses", responsesTools, `,"tool_choice":"required"`, "any"},
		} {
			t.Run(model+tc.path+"/"+tc.want, func(t *testing.T) {
				body := fmt.Sprintf(`{"model":%q,%s,"parallel_tool_calls":false%s}`, model, tc.tools, tc.toolChoice)
				resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: tc.path, Body: []byte(body)})
				if err != nil {
					t.Fatalf("ResolveRequest returned error: %v", err)
				}
				state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
				if err := ValidateRequest(state); err != nil {
					t.Fatalf("ValidateRequest returned error: %v", err)
				}
				if err := state.Adapter.SanitizeRequest(state); err != nil {
					t.Fatalf("SanitizeRequest returned error: %v", err)
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
				request, err := resolution.ToBifrost(ctx)
				if err != nil {
					t.Fatalf("ToBifrost returned error: %v", err)
				}
				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatalf("PrepareProviderRequest returned error: %v", err)
				}
				wireBody := preparedProviderBody(t, ctx)
				var wire struct {
					ToolChoice map[string]any `json:"tool_choice"`
				}
				if err := json.Unmarshal(wireBody, &wire); err != nil {
					t.Fatalf("decode prepared provider body: %v\n%s", err, wireBody)
				}
				if want := map[string]any{"type": tc.want, "disable_parallel_tool_use": true}; !reflect.DeepEqual(wire.ToolChoice, want) {
					t.Fatalf("tool_choice = %#v, want %#v\n%s", wire.ToolChoice, want, wireBody)
				}
			})
		}
	}
}

func TestOpenAIProviderOwnedScalarsReachTheWireUnchanged(t *testing.T) {
	body := `{"model":"provider:openai gpt-5.5","reasoning_effort":"none","messages":[{"role":"user","content":"hi"}],"temperature":2.01,"top_p":1.01,"frequency_penalty":-2.01,"presence_penalty":2.01,"logprobs":false,"top_logprobs":21,"logit_bias":{"future-token":100.1},"verbosity":"future-verbosity","stop":["a","b","c","d","e"]}`
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(body)})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("provider-owned OpenAI values were rejected: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	wireBytes, bifrostErr := prepareOpenAIChatBody(
		schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
		bifrostReq.ChatRequest,
		false,
	)
	if bifrostErr != nil {
		t.Fatalf("prepareOpenAIChatBody returned error: %v", bifrostErr)
	}
	var wire map[string]any
	if err := json.Unmarshal(wireBytes, &wire); err != nil {
		t.Fatalf("unmarshal provider request: %v", err)
	}
	if wire["temperature"] != 2.01 || wire["top_p"] != 1.01 ||
		wire["frequency_penalty"] != -2.01 || wire["presence_penalty"] != 2.01 ||
		wire["top_logprobs"] != float64(21) || wire["verbosity"] != "future-verbosity" {
		t.Fatalf("provider-owned values changed on the wire: %s", wireBytes)
	}
	if stops, ok := wire["stop"].([]any); !ok || len(stops) != 5 {
		t.Fatalf("provider-owned stop list changed on the wire: %s", wireBytes)
	}
}

func TestChatPolicyAllowsAnthropicSpecificFieldsForAnthropicDeployments(t *testing.T) {
	err := validateResolvedChat(t, `{
		"model":"deployment:anthropic-claude-sonnet-4-6",
		"messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"5m"}}]}],
		"cache_control":{"type":"ephemeral","ttl":"1h"},
		"top_p":0.9,
		"top_k":40,
		"stop_sequences":["END"],
		"context_management":{"edits":[
			{"type":"clear_thinking_20251015","keep":{"type":"thinking_turns","value":2}},
			{"type":"clear_tool_uses_20250919","clear_at_least":{"type":"input_tokens","value":5000},"clear_tool_inputs":["lookup"],"exclude_tools":[],"keep":{"type":"tool_uses","value":3},"trigger":{"type":"input_tokens","value":30000}}
		]},
		"tools":[{"type":"function","function":{"name":"lookup"},"cache_control":{"type":"ephemeral"}}],
		"tool_choice":"required"
	}`)
	if err != nil {
		t.Fatalf("expected Anthropic-specific chat request to pass, got %v", err)
	}
}

// A task budget reaches Claude as the client wrote it, whatever its values are. Only a name or a JSON type that
// none of its fields has is refused.
func TestAnthropicTaskBudgetValidation(t *testing.T) {
	const opus = "deployment:anthropic-claude-opus-4-7"
	for name, tc := range map[string]struct{ model, taskBudget, want string }{
		"a budget":                     {opus, `{"type":"tokens","total":20000}`, ""},
		"a small one on another model": {"deployment:anthropic-claude-sonnet-4-6", `{"type":"tokens","total":1000,"remaining":2000}`, ""},
		"nothing remaining":            {"deployment:anthropic-claude-opus-4-8", `{"type":"tokens","total":20000,"remaining":0}`, ""},
		"most of it remaining":         {"deployment:anthropic-claude-fable-5", `{"type":"tokens","total":20000,"remaining":19000}`, ""},
		"no type":                      {opus, `{"total":20000}`, ""},
		"another type":                 {opus, `{"type":"future","total":20000}`, ""},
		"no total":                     {opus, `{"type":"tokens"}`, ""},
		"an array":                     {opus, `[]`, "task_budget has an invalid type or value"},
		"an unknown field":             {opus, `{"type":"tokens","total":20000,"future":true}`, "Unknown parameter: 'task_budget.future'."},
		"a fractional total":           {opus, `{"type":"tokens","total":20000.5}`, "task_budget.total has an invalid type or value"},
		"a fractional rest":            {opus, `{"type":"tokens","total":20000,"remaining":1.5}`, "task_budget.remaining has an invalid type or value"},
	} {
		for path, prompt := range map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}]`, "/v1/responses": `"input":"hi"`,
		} {
			t.Run(path+"/"+name, func(t *testing.T) {
				fields := prompt + `,"task_budget":` + tc.taskBudget
				if err := requestCheckError(t, path, `{"model":"`+tc.model+`",`+fields+`}`); tc.want != "" {
					if err == nil || err.Error() != tc.want {
						t.Fatalf("got %v, want %q", err, tc.want)
					}
					return
				}
				sent := sentTo(t, tc.model, path, fields)
				if missing := lost("", parsedJSON(t, `{"output_config":{"task_budget":`+tc.taskBudget+`}}`), sent); len(missing) > 0 {
					t.Fatalf("Claude gets %v, which lacks %v", sent, missing)
				}
			})
		}
	}
}

// The edits of context management reach Claude as the client wrote them, whatever their values are, with the
// options that are null left out. Only a name or a JSON type that none of their fields has is refused, and
// compaction on Chat Completions, whose reply has no place for its summary.
func TestAnthropicContextManagementValidation(t *testing.T) {
	const (
		opus, sonnet = "deployment:anthropic-claude-opus-5", "deployment:anthropic-claude-sonnet-4-6"
		chat         = "/v1/chat/completions"
		tools        = `{"type":"clear_tool_uses_20250919"`
		thinking     = `{"type":"clear_thinking_20251015"`
		compact      = `{"type":"compact_20260112"`
	)
	prompts := map[string]string{chat: `"messages":[{"role":"user","content":"hi"}]`, "/v1/responses": `"input":"hi"`, "/v1/messages": `"max_tokens":16,"messages":[{"role":"user","content":"hi"}]`}
	for name, tc := range map[string]struct{ model, edits, sent string }{
		"tools by default": {"deployment:anthropic-claude-haiku-4-5", tools + `}`, ""},
		"tools with every option": {opus, tools + `,"clear_at_least":{"type":"input_tokens","value":0},"clear_tool_inputs":["lookup"],"exclude_tools":["preserve"],` +
			`"keep":{"type":"tool_uses","value":0},"trigger":{"type":"input_tokens","value":30000}}`, ""},
		"thinking kept by a word":      {sonnet, thinking + `,"keep":"all"}`, ""},
		"thinking kept by an object":   {sonnet, thinking + `,"keep":{"type":"all"}}`, ""},
		"both in order":                {opus, thinking + `,"keep":{"type":"thinking_turns","value":1}},` + tools + `,"clear_tool_inputs":false}`, ""},
		"null options":                 {opus, thinking + `,"keep":null},` + tools + `,"exclude_tools":null,"keep":null}`, thinking + `},` + tools + `}`},
		"an edit twice":                {opus, tools + `},` + tools + `}`, ""},
		"values that thinking lacks":   {opus, thinking + `,"keep":"recent"},` + thinking + `,"keep":{"type":"turns","value":0}},` + thinking + `,"keep":{"type":"all","value":1}}`, ""},
		"values that tools lack":       {opus, tools + `,"clear_at_least":{"type":"tool_uses","value":1},"clear_tool_inputs":[""],"exclude_tools":["look","look"]}`, ""},
		"an amount without its value":  {opus, tools + `,"clear_at_least":{"type":"input_tokens"}}`, ""},
		"compaction by default":        {opus, compact + `}`, ""},
		"compaction with every option": {sonnet, compact + `,"trigger":{"type":"input_tokens","value":50000},"pause_after_compaction":true,"instructions":"Preserve decisions"}`, ""},
		"compaction with null options": {"deployment:azure-claude-opus-4-8-v2", compact + `,"trigger":null,"instructions":null,"pause_after_compaction":null}`, compact + `}`},
		"compaction by tool uses":      {opus, compact + `,"trigger":{"type":"tool_uses","value":50000}}`, ""},
	} {
		for path, prompt := range prompts {
			t.Run(path+"/"+name, func(t *testing.T) {
				fields := prompt + `,"context_management":{"edits":[` + tc.edits + `]}`
				if path == chat && strings.Contains(tc.edits, compact) {
					err := requestCheckError(t, path, `{"model":"`+tc.model+`",`+fields+`}`)
					if want := "compact_20260112 requires the Responses or Messages API"; err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("got %v, want %q", err, want)
					}
					return
				}
				sent := sentTo(t, tc.model, path, fields).(map[string]any)["context_management"]
				if want := parsedJSON(t, `{"edits":[`+cmp.Or(tc.sent, tc.edits)+`]}`); !reflect.DeepEqual(sent, want) {
					t.Fatalf("Claude gets %v, want %v", sent, want)
				}
			})
		}
	}
	for _, none := range []string{`{}`, `{"edits":null}`, `{"edits":[]}`} {
		if sent := sentTo(t, opus, "/v1/responses", `"input":"hi","context_management":`+none).(map[string]any)["context_management"]; sent != nil {
			t.Errorf("%s became %v", none, sent)
		}
	}
	const kinds = "Supported values are: 'clear_thinking_20251015', 'clear_tool_uses_20250919', 'compact_20260112'."
	for payload, want := range map[string]string{
		`{"edits":[` + tools + `}],"future":true}`:                              "Unknown parameter: 'context_management.future'.",
		`{"edits":["compact_20260112"]}`:                                        "context_management.edits[0] has an invalid type or value",
		`{"edits":[{}]}`:                                                        "Missing required parameter: 'context_management.edits[0].type'.",
		`{"edits":[{"type":"future_edit"}]}`:                                    "Invalid value: 'future_edit'. " + kinds,
		`{"edits":[` + thinking + `,"future":true}]}`:                           "Unknown parameter: 'context_management.edits[0].future'.",
		`{"edits":[` + tools + `,"future":true}]}`:                              "Unknown parameter: 'context_management.edits[0].future'.",
		`{"edits":[` + compact + `,"future":true}]}`:                            "Unknown parameter: 'context_management.edits[0].future'.",
		`{"edits":[` + thinking + `,"keep":{"type":"turns","value":1.5}}]}`:     "context_management.edits[0].keep.value has an invalid type or value",
		`{"edits":[` + tools + `,"trigger":{"type":"tool_uses","value":1.5}}]}`: "context_management.edits[0].trigger.value has an invalid type or value",
		`{"edits":[` + tools + `,"clear_tool_inputs":{"lookup":true}}]}`:        "context_management.edits[0].clear_tool_inputs has an invalid type or value",
		`{"edits":[` + compact + `,"instructions":true}]}`:                      "context_management.edits[0].instructions has an invalid type or value",
	} {
		for _, path := range []string{chat, "/v1/responses"} {
			if err := requestCheckError(t, path, `{"model":"`+opus+`",`+prompts[path]+`,"context_management":`+payload+`}`); err == nil || err.Error() != want {
				t.Errorf("%s on %s: got %v, want %q", payload, path, err, want)
			}
		}
	}
}

func TestChatPolicyAllowsDeclaredFunctionToolChoice(t *testing.T) {
	for _, body := range []string{
		`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tool_choice":"auto"}`,
		`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tool_choice":"none"}`,
		`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}}],"tool_choice":"required"}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}}],"tool_choice":"required"}`,
		`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}}],"tool_choice":{"type":"function","function":{"name":"lookup"}}}`,
		`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}}],"parallel_tool_calls":false,"tool_choice":{"type":"function","function":{"name":"lookup"}}}`,
		`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"cache_control":{"type":"string"}}}}}],"tool_choice":{"type":"function","function":{"name":"lookup"}}}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"cache_control":{"type":"string"}}}}}],"tool_choice":{"type":"function","function":{"name":"lookup"}}}`,
	} {
		if err := validateResolvedChat(t, body); err != nil {
			t.Fatalf("expected declared tool choice to pass, got %v\nbody=%s", err, body)
		}
	}
}

func TestChatClientToolContinuationReachesEveryProviderWireLosslessly(t *testing.T) {
	tests := []struct {
		anthropicWire bool
		model         string
		name          string
	}{
		// The route keeps Chat Completions, which the deployment leaves for Responses when a request
		// declares tools.
		{name: "OpenAI", model: "route:openai-chat-completions gpt-5.5"},
		{name: "Azure OpenAI", model: "deployment:azure-gpt-5.6-sol route:azure-chat-completions"},
		{name: "Anthropic", model: "deployment:anthropic-claude-sonnet-4-6", anthropicWire: true},
		{name: "Azure Claude", model: "deployment:azure-claude-opus-4-8-v1-anthropic-hosted", anthropicWire: true},
		{name: "Chutes", model: "deployment:chutes-glm-5.2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The client sends back a reply's tool call with its index.
			body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"find the record"},{"role":"assistant","content":null,"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"key\":\"value\"}"}}]},{"role":"tool","tool_call_id":"call_1","content":"record-result"},{"role":"user","content":"continue"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`, tc.model)
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			wireBody := preparedProviderBody(t, ctx)
			var wire map[string]any
			if err := json.Unmarshal(wireBody, &wire); err != nil {
				t.Fatalf("decode prepared provider body: %v\n%s", err, wireBody)
			}
			messages, ok := wire["messages"].([]any)
			if !ok || len(messages) < 3 {
				t.Fatalf("provider messages were not built: %#v\n%s", wire["messages"], wireBody)
			}
			if !tc.anthropicWire {
				assistant, assistantOK := messages[1].(map[string]any)
				results, resultsOK := messages[2].(map[string]any)
				calls, callsOK := assistant["tool_calls"].([]any)
				if !assistantOK || !callsOK || len(calls) != 1 {
					t.Fatalf("assistant tool call was lost: %#v\n%s", assistant, wireBody)
				}
				call, callOK := calls[0].(map[string]any)
				function, functionOK := call["function"].(map[string]any)
				if !callOK || !functionOK || call["id"] != "call_1" || call["type"] != "function" || function["name"] != "lookup" || function["arguments"] != `{"key":"value"}` {
					t.Fatalf("tool call changed on OpenAI-format wire: %#v\n%s", call, wireBody)
				}
				if !resultsOK || results["role"] != "tool" || results["tool_call_id"] != "call_1" || results["content"] != "record-result" {
					t.Fatalf("tool result changed on OpenAI-format wire: %#v\n%s", results, wireBody)
				}
				return
			}

			var toolUse, toolResult map[string]any
			for _, rawMessage := range messages {
				message, ok := rawMessage.(map[string]any)
				if !ok {
					continue
				}
				blocks, ok := message["content"].([]any)
				if !ok {
					continue
				}
				for _, rawBlock := range blocks {
					block, ok := rawBlock.(map[string]any)
					if !ok {
						continue
					}
					switch block["type"] {
					case "tool_use":
						toolUse = block
					case "tool_result":
						toolResult = block
					}
				}
			}
			if toolUse == nil || toolUse["id"] != "call_1" || toolUse["name"] != "lookup" || !reflect.DeepEqual(toolUse["input"], map[string]any{"key": "value"}) {
				t.Fatalf("tool call changed on Anthropic-format wire: %#v\n%s", toolUse, wireBody)
			}
			if toolResult == nil || toolResult["tool_use_id"] != "call_1" || toolResult["content"] != "record-result" {
				t.Fatalf("tool result changed on Anthropic-format wire: %#v\n%s", toolResult, wireBody)
			}
		})
	}
}

func TestChatSignedReasoningHistoryReachesAnthropicFamilyWireLosslessly(t *testing.T) {
	for _, tc := range []struct {
		model string
		name  string
	}{
		{name: "Anthropic", model: "deployment:anthropic-claude-sonnet-4-6"},
		{name: "Azure Claude", model: "deployment:azure-claude-opus-4-8-v1-anthropic-hosted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"first"},{"role":"assistant","content":"answer","reasoning":"visible thought\n","reasoning_details":[{"index":0,"type":"reasoning.text","text":"visible thought","signature":"signed-thought"},{"index":1,"type":"reasoning.encrypted","data":"opaque-redacted"}]},{"role":"user","content":"continue"}],"reasoning":{"effort":"high"}}`, tc.model)
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			wireBody := preparedProviderBody(t, ctx)
			if !strings.Contains(string(wireBody), `"type":"thinking"`) || !strings.Contains(string(wireBody), `"thinking":"visible thought"`) || !strings.Contains(string(wireBody), `"signature":"signed-thought"`) || !strings.Contains(string(wireBody), `"type":"redacted_thinking"`) || !strings.Contains(string(wireBody), `"data":"opaque-redacted"`) {
				t.Fatalf("signed reasoning history changed on Anthropic-family wire: %s", wireBody)
			}
		})
	}
}

func TestChatStopStringShorthandNormalizesToBifrostStopArray(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stop":"END"}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	bifrostReq, err := resolution.ToBifrost(bifrostCtx)
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if got := bifrostReq.ChatRequest.Params.Stop; len(got) != 1 || got[0] != "END" {
		t.Fatalf("expected stop string shorthand to normalize to [END], got %#v", got)
	}
}

func TestChatResponseFormatReachesProviderWireRequest(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "openai json schema",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"answer","schema":{"type":"object","properties":{"ok":{"type":"boolean"}}},"strict":true}}}`,
		},
		{
			name: "anthropic json schema",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"answer","schema":{"type":"object","properties":{"ok":{"type":"boolean"}}}}}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/chat/completions",
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			bifrostReq, err := resolution.ToBifrost(bifrostCtx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			switch resolution.Provider {
			case schemas.OpenAI:
				wire := openaiprovider.ToOpenAIChatRequest(bifrostCtx, bifrostReq.ChatRequest)
				wireBytes, err := json.Marshal(wire)
				if err != nil {
					t.Fatalf("marshal OpenAI chat request: %v", err)
				}
				if !strings.Contains(string(wireBytes), `"response_format"`) || !strings.Contains(string(wireBytes), `"strict":true`) {
					t.Fatalf("expected OpenAI chat response_format to reach wire request, got %s", wireBytes)
				}
			case schemas.Anthropic:
				wire, err := anthropicprovider.ToAnthropicChatRequest(bifrostCtx, bifrostReq.ChatRequest)
				if err != nil {
					t.Fatalf("ToAnthropicChatRequest returned error: %v", err)
				}
				if len(wire.Tools) != 0 {
					t.Fatalf("expected direct Anthropic structured output to avoid tool emulation, got %#v", wire.Tools)
				}
				if wire.OutputConfig == nil || len(wire.OutputConfig.Format) == 0 {
					t.Fatalf("expected Anthropic output_config.format, got %#v", wire.OutputConfig)
				}
				var outputFormat map[string]any
				if err := json.Unmarshal(wire.OutputConfig.Format, &outputFormat); err != nil {
					t.Fatalf("decode Anthropic output_config.format: %v", err)
				}
				if outputFormat["type"] != "json_schema" || outputFormat["schema"] == nil {
					t.Fatalf("unexpected Anthropic output_config.format %#v", outputFormat)
				}
				if _, hasStrict := outputFormat["strict"]; hasStrict {
					t.Fatalf("Anthropic output_config.format must not contain unsupported strict flag: %#v", outputFormat)
				}
			}
		})
	}
}

// A cache mark on a message of Chat Completions stands on its content for Claude, which marks blocks alone.
func TestAMessagesCacheMarkReachesClaude(t *testing.T) {
	sent := sentTo(t, "deployment:anthropic-claude-sonnet-4-6", "/v1/chat/completions", `"messages":[{"role":"user","cache_control":{"type":"ephemeral"},"content":"hi"}]`)
	if missing := lost("", parsedJSON(t, `{"messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}]}`), sent); len(missing) > 0 {
		t.Fatalf("Claude gets %v, which lacks %v", sent, missing)
	}
}

func TestAnthropicCacheControlRejectsUnknownKeys(t *testing.T) {
	for path, prompt := range map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}]`, "/v1/responses": `"input":"hi"`,
	} {
		err := requestCheckError(t, path, `{"model":"deployment:anthropic-claude-sonnet-4-6",`+prompt+`,"cache_control":{"type":"ephemeral","ttl":"1h","scope":"future-provider-owned"}}`)
		if err == nil || err.Error() != "Unknown parameter: 'cache_control.scope'." {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// Anthropic accepts cache_control on image and document blocks, so the gateway
// passes it through and holds the requested write TTL.
func TestAnthropicResponsesCacheControlOnImageAndFileReachesTheWire(t *testing.T) {
	cacheControl := `"cache_control":{"type":"ephemeral","ttl":"1h"}`
	body := `{"model":"deployment:anthropic-claude-sonnet-4-6","max_output_tokens":16,"input":[{"role":"user","content":[` +
		`{"type":"input_image","image_url":"data:image/png;base64,aGVsbG8=",` + cacheControl + `},` +
		`{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,aGVsbG8=",` + cacheControl + `},` +
		`{"type":"input_text","text":"Say ok"}]}]}`
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	if findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens) == nil {
		t.Fatalf("hold does not cover one hour cache writes: %#v", state.Hold.Meters)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	var wire struct {
		Messages []struct {
			Content []struct {
				Type         string `json:"type"`
				CacheControl *struct {
					TTL string `json:"ttl"`
				} `json:"cache_control"`
			} `json:"content"`
		} `json:"messages"`
	}
	wireBody := preparedProviderBody(t, ctx)
	if err := json.Unmarshal(wireBody, &wire); err != nil {
		t.Fatalf("decode provider request: %v\n%s", err, wireBody)
	}
	cached := map[string]bool{}
	for _, message := range wire.Messages {
		for _, block := range message.Content {
			if block.CacheControl != nil && block.CacheControl.TTL == "1h" {
				cached[block.Type] = true
			}
		}
	}
	if !cached["image"] || !cached["document"] {
		t.Fatalf("cache_control did not reach image and document blocks: %s", wireBody)
	}
}

func TestAnthropicCachePrewarmAllowsZeroOutputTokens(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "chat top-level cache_control",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"cache_control":{"type":"ephemeral","ttl":"5m"},"max_completion_tokens":0}`,
		},
		{
			name: "chat content cache_control max_tokens alias",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}],"max_tokens":0}`,
		},
		{
			name: "responses top-level cache_control",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","cache_control":{"type":"ephemeral","ttl":"5m"},"max_output_tokens":0}`,
		},
		{
			name: "responses input cache_control",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}],"max_output_tokens":0}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   tc.path,
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			if resolution.OutputTokenLimit() != 0 {
				t.Fatalf("expected cache-prewarm output limit 0, got %d", resolution.OutputTokenLimit())
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			switch tc.path {
			case "/v1/chat/completions":
				if bifrostReq.ChatRequest == nil || bifrostReq.ChatRequest.Params == nil || bifrostReq.ChatRequest.Params.MaxCompletionTokens == nil || *bifrostReq.ChatRequest.Params.MaxCompletionTokens != 0 {
					t.Fatalf("expected Bifrost chat max_completion_tokens=0, got %#v", bifrostReq.ChatRequest)
				}
			case "/v1/responses":
				if bifrostReq.ResponsesRequest == nil || bifrostReq.ResponsesRequest.Params == nil || bifrostReq.ResponsesRequest.Params.MaxOutputTokens == nil || *bifrostReq.ResponsesRequest.Params.MaxOutputTokens != 0 {
					t.Fatalf("expected Bifrost responses max_output_tokens=0, got %#v", bifrostReq.ResponsesRequest)
				}
			}
		})
	}
}

func TestAnthropicFastDeploymentUsesModelSlugAndStandardTier(t *testing.T) {
	for _, body := range []string{
		`{"model":"provider:anthropic deployment:anthropic-claude-opus-5-fast","messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"provider:anthropic deployment:anthropic-claude-opus-5-fast","messages":[{"role":"user","content":"hi"}],"service_tier":"fast"}`,
	} {
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{
			Method: "POST",
			Path:   "/v1/chat/completions",
			Body:   []byte(body),
		})
		if err != nil {
			t.Fatalf("ResolveRequest returned error: %v", err)
		}
		if resolution.Deployment.ID != "anthropic-claude-opus-5-fast" || resolution.Model != "claude-opus-5" {
			t.Fatalf("unexpected fast deployment resolution: %#v", resolution)
		}
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		if err := ValidateRequest(state); err != nil {
			t.Fatalf("ValidateRequest returned error: %v", err)
		}
		if err := state.Adapter.SanitizeRequest(state); err != nil {
			t.Fatalf("SanitizeRequest returned error: %v", err)
		}
		bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
		if err != nil {
			t.Fatalf("ToBifrost returned error: %v", err)
		}
		if got := bifrostReq.ChatRequest.Params.Speed; got == nil || *got != "fast" {
			t.Fatalf("expected fast deployment to set typed speed, got %#v", got)
		}
		if bifrostReq.ChatRequest.Params.ServiceTier == nil || *bifrostReq.ChatRequest.Params.ServiceTier != schemas.BifrostServiceTierDefault {
			t.Fatalf("expected fast deployment to imply the standard service tier, got %#v", bifrostReq.ChatRequest.Params.ServiceTier)
		}
	}
}

func TestAnthropicUSDeploymentSetsInferenceGeoInternally(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"provider:anthropic deployment:anthropic-claude-opus-5-fast-us","messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	if resolution.Deployment.ID != "anthropic-claude-opus-5-fast-us" || resolution.Deployment.Upstream.InferenceGeo != "us" {
		t.Fatalf("unexpected US deployment resolution: %#v", resolution.Deployment)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if got := bifrostReq.ChatRequest.Params.Speed; got == nil || *got != "fast" {
		t.Fatalf("expected fast US deployment to set typed speed, got %#v", got)
	}
	if got := bifrostReq.ChatRequest.Params.ExtraParams["inference_geo"]; got != "us" {
		t.Fatalf("expected US deployment to set inference_geo internally, got %#v", bifrostReq.ChatRequest.Params.ExtraParams)
	}
	if bifrostReq.ChatRequest.Params.ServiceTier == nil || *bifrostReq.ChatRequest.Params.ServiceTier != schemas.BifrostServiceTierDefault {
		t.Fatalf("expected US standard deployment to imply Bifrost default tier, got %#v", bifrostReq.ChatRequest.Params.ServiceTier)
	}
}

func TestNoOpCompatibilityFieldsDoNotReachProvider(t *testing.T) {
	for _, item := range []struct {
		name       string
		path       string
		body       string
		deployment string
		outputCap  string
	}{
		{
			name:       "anthropic chat",
			deployment: "anthropic-claude-opus-4-8",
			outputCap:  "max_tokens",
			path:       "/v1/chat/completions",
			body:       `{"model":"deployment:anthropic-claude-opus-4-8","messages":[{"role":"user","content":"hi","audio":null,"image_url":null,"sdk_extension":null}],"max_completion_tokens":16,"sdk_trace":null,"user":"caller","safety_identifier":"caller","audio":null,"function_call":null,"functions":[],"fallbacks":[],"container":null,"modalities":["text"],"n":1,"response_format":{"type":"text"},"tools":[],"tool_choice":"none","parallel_tool_calls":false,"prompt_cache_isolation_key":"","store":null,"stream_options":null}`,
		},
		{
			name:       "anthropic responses",
			deployment: "anthropic-claude-opus-4-8",
			outputCap:  "max_tokens",
			path:       "/v1/responses",
			body:       `{"model":"deployment:anthropic-claude-opus-4-8","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi","image_url":null,"sdk_extension":null}],"sdk_extension":null}],"max_output_tokens":16,"sdk_trace":null,"user":"caller","safety_identifier":"caller","background":false,"conversation":null,"previous_response_id":"","fallbacks":[],"container":null,"store":null,"stream_options":null,"truncation":"disabled","text":{"format":{"type":"text"}},"tools":[],"tool_choice":"auto","parallel_tool_calls":true,"client_metadata":{"x-codex-turn":"1","trace":null},"request_country":"US"}`,
		},
		{
			name:       "openai chat SDK defaults",
			path:       "/v1/chat/completions",
			deployment: "openai-gpt-5.5-2026-04-23",
			outputCap:  "max_completion_tokens",
			body:       `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16,"n":1,"modalities":["text"],"response_format":{"type":"text"},"tools":[],"tool_choice":"none","parallel_tool_calls":true}`,
		},
		{
			name:       "openai responses SDK defaults",
			path:       "/v1/responses",
			deployment: "openai-gpt-5.5-2026-04-23",
			outputCap:  "max_output_tokens",
			body:       `{"model":"provider:openai gpt-5.5","input":"hi","max_output_tokens":16,"truncation":"disabled","text":{"format":{"type":"text"}},"tools":[],"tool_choice":"auto","parallel_tool_calls":false}`,
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: item.path, Body: []byte(item.body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			if resolution.Deployment.ID != item.deployment {
				t.Fatalf("ignored fields changed deployment: %s", resolution.Deployment.ID)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			var wire []byte
			if request.ChatRequest != nil {
				wire = preparedProviderBody(t, ctx)
			} else {
				wire = preparedProviderBody(t, ctx)
			}
			var payload map[string]any
			if err := json.Unmarshal(wire, &payload); err != nil {
				t.Fatalf("decode provider body: %v", err)
			}
			if payload[item.outputCap] != float64(16) {
				t.Fatalf("client extras changed the output cap: %s", wire)
			}
			for _, field := range []string{
				"sdk_trace", "client_metadata", "request_country",
				"user", "safety_identifier", "audio", "function_call", "functions", "fallbacks", "container",
				"background", "conversation", "previous_response_id", "tools",
				"n", "modalities", "response_format", "text", "truncation", "tool_choice", "parallel_tool_calls",
			} {
				if _, exists := payload[field]; exists {
					t.Fatalf("ignored field %s reached provider: %s", field, wire)
				}
			}
		})
	}
}

func TestUnknownTopLevelFieldsAreRefusedBeforeRouting(t *testing.T) {
	for _, item := range []struct {
		name  string
		path  string
		body  string
		param string
	}{
		{
			name:  "MCP servers with credentials",
			path:  "/v1/chat/completions",
			body:  `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"mcp_servers":[{"type":"url","name":"private-tools","url":"https://example.com","authorization_token":"mcp-secret-must-not-leave"}]}`,
			param: "mcp_servers",
		},
		{
			name:  "Bifrost extra params",
			path:  "/v1/chat/completions",
			body:  `{"model":"provider:chutes qwen3.6-27b","messages":[{"role":"user","content":"hi"}],"extra_params":{"model":"attacker-model","max_tokens":9999}}`,
			param: "extra_params",
		},
		{
			name:  "first unknown field in byte order",
			path:  "/v1/responses",
			body:  `{"model":"deployment:anthropic-claude-opus-4-8","input":"hi","zz_extension":1,"include_server_side_tool_invocations":true,"sdk_trace":{"id":"trace_1"}}`,
			param: "include_server_side_tool_invocations",
		},
		{
			name:  "seed on Responses, which OpenAI also refuses",
			path:  "/v1/responses",
			body:  `{"model":"provider:openai gpt-5.5","input":"hi","seed":1}`,
			param: "seed",
		},
		{
			name:  "Responses input on Chat",
			path:  "/v1/chat/completions",
			body:  `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"input":"hi"}`,
			param: "input",
		},
		{
			name:  "client metadata on Chat",
			path:  "/v1/chat/completions",
			body:  `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"client_metadata":{}}`,
			param: "client_metadata",
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			_, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: item.path, Body: []byte(item.body)})
			var apiErr catalog.APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected an API error, got %v", err)
			}
			if apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "invalid_request" || apiErr.Param != item.param || apiErr.Message != "Unknown parameter: '"+item.param+"'." {
				t.Fatalf("unexpected error for %s: %#v", item.param, apiErr)
			}
		})
	}
}

func TestClientMetadataMustBeAStringMap(t *testing.T) {
	for _, value := range []string{`"codex"`, `[]`, `{"turn":1}`, `{"turn":{"id":"1"}}`} {
		_, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"provider:openai gpt-5.5","input":"hi","client_metadata":` + value + `}`)})
		var apiErr catalog.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Param != "client_metadata" {
			t.Fatalf("client_metadata %s: expected 400 naming the field, got %v", value, err)
		}
	}
}

// A Standard request runs on a Priority Tier commitment of the account first, as Anthropic's own
// default does, unless a Messages request sends standard_only. Fast never does.
func TestAnthropicOutboundServiceTierMapping(t *testing.T) {
	cases := []struct {
		name string
		path string
		body string
		want string
	}{
		{
			name: "chat omitted",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:anthropic-claude-opus-4-8","messages":[{"role":"user","content":"hi"}]}`,
			want: "auto",
		},
		{
			name: "chat default",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:anthropic-claude-opus-4-8","messages":[{"role":"user","content":"hi"}],"service_tier":"default"}`,
			want: "auto",
		},
		{
			name: "responses omitted",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","max_output_tokens":16}`,
			want: "auto",
		},
		{
			name: "responses fast",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-opus-5-5-fast","input":"hi","max_output_tokens":16}`,
			want: "standard_only",
		},
		{
			name: "messages omitted",
			path: "/v1/messages",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`,
			want: "auto",
		},
		{
			name: "messages standard_only",
			path: "/v1/messages",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"service_tier":"standard_only"}`,
			want: "standard_only",
		},
		{
			name: "messages fast",
			path: "/v1/messages",
			body: `{"model":"deployment:anthropic-claude-opus-5-5-fast","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"speed":"fast","service_tier":"auto"}`,
			want: "standard_only",
		},
	}

	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   item.path,
				Body:   []byte(item.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			bifrostReq, err := resolution.ToBifrost(bifrostCtx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}

			switch item.path {
			case "/v1/chat/completions":
				anthropicReq, err := anthropicprovider.ToAnthropicChatRequest(bifrostCtx, bifrostReq.ChatRequest)
				if err != nil {
					t.Fatalf("ToAnthropicChatRequest returned error: %v", err)
				}
				if anthropicReq.ServiceTier == nil || *anthropicReq.ServiceTier != item.want {
					t.Fatalf("expected Anthropic chat service_tier %q, got %#v", item.want, anthropicReq.ServiceTier)
				}
			default:
				body, bifrostErr := anthropicprovider.BuildAnthropicResponsesRequestBody(bifrostCtx, bifrostReq.ResponsesRequest, anthropicprovider.AnthropicRequestBuildConfig{
					Provider:    schemas.Anthropic,
					IsStreaming: bifrostReq.RequestType == schemas.ResponsesStreamRequest,
				})
				if bifrostErr != nil {
					t.Fatalf("BuildAnthropicResponsesRequestBody returned error: %v", bifrostErr)
				}
				var payload struct {
					ServiceTier string `json:"service_tier"`
				}
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatalf("failed to decode Anthropic Responses request body: %v\n%s", err, body)
				}
				if payload.ServiceTier != item.want {
					t.Fatalf("expected Anthropic Responses service_tier %q, got %q in %s", item.want, payload.ServiceTier, body)
				}
			}
		})
	}
}

func TestMetadataReachesRequestRecordsButNotProviders(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"metadata":{"tenant":"test"}}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if !reflect.DeepEqual(state.Metadata, map[string]string{"tenant": "test"}) {
		t.Fatalf("request records lost the metadata: %#v", state.Metadata)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if bifrostReq.ChatRequest.Params.Metadata != nil {
		t.Fatalf("expected metadata to be sanitized before upstream, got %#v", bifrostReq.ChatRequest.Params.Metadata)
	}
}

func TestMetadataHeaderAddsKeysThatTheBodyCanReplace(t *testing.T) {
	sixteen := map[string]any{}
	for i := range billing.MaxMetadataEntries {
		sixteen[fmt.Sprintf("k%02d", i)] = "v"
	}
	full, err := json.Marshal(sixteen)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		body   string
		header []string
		want   map[string]string
		err    string
	}{
		{name: "neither"},
		{name: "header", header: []string{`{"team":"infra","app":"codex"}`}, want: map[string]string{"team": "infra", "app": "codex"}},
		{name: "body replaces a header key", body: `{"team":"search"}`, header: []string{`{"team":"infra","app":"codex"}`}, want: map[string]string{"team": "search", "app": "codex"}},
		{name: "null body", body: `null`, header: []string{`{"team":"infra"}`}, want: map[string]string{"team": "infra"}},
		{name: "empty header", header: []string{`{}`}, want: map[string]string{}},
		{name: "escaped text", header: []string{`{"team":"caf\u00e9"}`}, want: map[string]string{"team": "café"}},
		{name: "sixteen in all", body: string(full), header: []string{`{"k00":"header"}`}, want: func() map[string]string {
			want := map[string]string{}
			for key := range sixteen {
				want[key] = "v"
			}
			return want
		}()},
		{name: "seventeen in all", body: string(full), header: []string{`{"extra":"x"}`}, err: "at most 16 keys, counting those of Stogas-Request-Metadata"},
		{name: "repeated header", header: []string{`{}`, `{}`}, err: "Stogas-Request-Metadata must appear at most once"},
		{name: "not JSON", header: []string{`team=infra`}, err: "Stogas-Request-Metadata must be a JSON object"},
		{name: "null header", header: []string{`null`}, err: "Stogas-Request-Metadata must be a JSON object"},
		{name: "array header", header: []string{`["infra"]`}, err: "Stogas-Request-Metadata must be a JSON object"},
		{name: "trailing text", header: []string{`{"team":"infra"} x`}, err: "Stogas-Request-Metadata must be a JSON object"},
		{name: "number value", header: []string{`{"team":7}`}, err: "metadata.team must be a string"},
		{name: "control character", header: []string{`{"team":"a\nb"}`}, err: "without control characters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMetadata(json.RawMessage(tc.body), tc.header)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("parseMetadata() error = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseMetadata() = (%#v, %v), want %#v", got, err, tc.want)
			}
		})
	}
}

func TestRequestAppReadsTheAttributionHeaders(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", billing.MaxMetadataValueBytes)
	cases := []struct {
		name    string
		headers map[string][]string
		want    App
	}{
		{name: "none"},
		{name: "Cline", headers: map[string][]string{"Http-Referer": {"https://cline.bot"}, "X-Title": {"Cline"}}, want: App{Title: "Cline", URL: "https://cline.bot"}},
		{name: "OpenRouter's title wins", headers: map[string][]string{"X-Openrouter-Title": {"Roo Code"}, "X-Title": {"Old"}}, want: App{Title: "Roo Code"}},
		{name: "path kept, slash dropped", headers: map[string][]string{"Http-Referer": {"https://github.com/RooVetGit/Roo-Cline/"}}, want: App{URL: "https://github.com/RooVetGit/Roo-Cline"}},
		{name: "secrets dropped", headers: map[string][]string{"Http-Referer": {"HTTPS://user:pass@App.Example.com/chat?token=x#y"}}, want: App{URL: "https://app.example.com/chat"}},
		{name: "localhost with a title", headers: map[string][]string{"Http-Referer": {"http://localhost:3000/"}, "X-Title": {" My app "}}, want: App{Title: "My app", URL: "http://localhost:3000"}},
		{name: "not a URL", headers: map[string][]string{"Http-Referer": {"Cline"}}},
		{name: "other scheme", headers: map[string][]string{"Http-Referer": {"vscode://cline"}}},
		{name: "URL too long", headers: map[string][]string{"Http-Referer": {long}}},
		{name: "repeated", headers: map[string][]string{"Http-Referer": {"https://a.example", "https://b.example"}, "X-Title": {"A", "B"}}},
		{name: "control character", headers: map[string][]string{"X-Title": {"a\x01b"}}},
		{name: "blank OpenRouter title", headers: map[string][]string{"X-Openrouter-Title": {" "}, "X-Title": {"Cline"}}, want: App{Title: "Cline"}},
		{name: "Stogas headers win", headers: map[string][]string{"Stogas-App-Title": {"Support bot"}, "Stogas-App-Url": {"https://support.example.com/"}, "X-Title": {"Cline"}, "Http-Referer": {"https://cline.bot"}}, want: App{Title: "Support bot", URL: "https://support.example.com"}},
		{name: "each value from its own header", headers: map[string][]string{"Stogas-App-Title": {"Support bot"}, "Http-Referer": {"https://cline.bot"}}, want: App{Title: "Support bot", URL: "https://cline.bot"}},
		{name: "invalid Stogas URL names none", headers: map[string][]string{"Stogas-App-Url": {"support"}, "Http-Referer": {"https://cline.bot"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RequestApp(tc.headers); got != tc.want {
				t.Fatalf("RequestApp() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestRequestSessionIDPrefersTheBodyThenXSessionID(t *testing.T) {
	long := strings.Repeat("é", billing.MaxSessionIDBytes/2)
	cases := []struct {
		name    string
		body    string
		headers map[string][]string
		want    string
		err     string
	}{
		{name: "none", body: `{}`},
		{name: "body", body: `{"session_id":"conv-1"}`, headers: map[string][]string{"X-Session-Id": {"header"}, "Session-Id": {"codex"}}, want: "conv-1"},
		{name: "empty body", body: `{"session_id":""}`, headers: map[string][]string{"X-Session-Id": {"header"}}, want: "header"},
		{name: "header", body: `{}`, headers: map[string][]string{"X-Session-Id": {"header"}, "Session-Id": {"codex"}}, want: "header"},
		{name: "Codex", body: `{}`, headers: map[string][]string{"Session-Id": {"019a1b2c-codex"}}, want: "019a1b2c-codex"},
		{name: "longest", body: `{"session_id":"` + long + `"}`, want: long},
		{name: "body too long", body: `{"session_id":"` + long + `e"}`, err: "session_id must be a string up to 256 bytes"},
		{name: "body number", body: `{"session_id":7}`, err: "session_id must be a string"},
		{name: "body control character", body: `{"session_id":"a\nb"}`, err: "without control characters"},
		{name: "header twice", body: `{}`, headers: map[string][]string{"X-Session-Id": {"a", "b"}}, err: "X-Session-Id must appear at most once"},
		{name: "header too long", body: `{}`, headers: map[string][]string{"X-Session-Id": {long + "e"}}, err: "X-Session-Id must be up to 256 bytes"},
		{name: "invalid Codex header", body: `{}`, headers: map[string][]string{"Session-Id": {long + "e"}}},
		{name: "repeated Codex header", body: `{}`, headers: map[string][]string{"Session-Id": {"a", "b"}}},
		{name: "empty Codex header", body: `{}`, headers: map[string][]string{"Session-Id": {""}, "X-Claude-Code-Session-Id": {"cc-session"}}, want: "cc-session"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.body), &body); err != nil {
				t.Fatal(err)
			}
			got, err := RequestSessionID(body, tc.headers)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("RequestSessionID() error = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("RequestSessionID() = (%q, %v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestRequestAgentReadsStogasThenClientHeaders(t *testing.T) {
	long := strings.Repeat("é", billing.MaxSessionIDBytes/2)
	cases := []struct {
		name    string
		session string
		headers map[string][]string
		want    Agent
		err     string
	}{
		{name: "none", session: "s"},
		{name: "Stogas agent", session: "s", headers: map[string][]string{"Stogas-Agent-Id": {"a2"}, "Stogas-Parent-Agent-Id": {"a1"}, "Stogas-Agent-Name": {"researcher"}}, want: Agent{ID: "a2", ParentID: "a1", Name: "researcher"}},
		{name: "Stogas name alone", headers: map[string][]string{"Stogas-Agent-Name": {"planner"}}, want: Agent{Name: "planner"}},
		{name: "Stogas headers win", session: "s", headers: map[string][]string{"Stogas-Agent-Name": {"planner"}, "X-Claude-Code-Agent-Id": {"cc"}}, want: Agent{Name: "planner"}},
		{name: "the session's own ID is the main conversation", session: "s", headers: map[string][]string{"Stogas-Agent-Id": {"s"}, "Stogas-Agent-Name": {"lead"}}, want: Agent{Name: "lead"}},
		{name: "a parent that is the session", session: "s", headers: map[string][]string{"Stogas-Agent-Id": {"a"}, "Stogas-Parent-Agent-Id": {"s"}}, want: Agent{ID: "a"}},
		{name: "longest", headers: map[string][]string{"Stogas-Agent-Id": {long}}, want: Agent{ID: long}},
		{name: "Stogas header twice", headers: map[string][]string{"Stogas-Agent-Id": {"a", "b"}}, err: "Stogas-Agent-Id must appear at most once"},
		{name: "Stogas header too long", headers: map[string][]string{"Stogas-Agent-Name": {long + "e"}}, err: "Stogas-Agent-Name must be up to 256 bytes"},
		{name: "Stogas control character", headers: map[string][]string{"Stogas-Parent-Agent-Id": {"a\x01"}}, err: "without control characters"},
		{name: "parent without an agent", headers: map[string][]string{"Stogas-Parent-Agent-Id": {"a"}}, err: "Stogas-Parent-Agent-Id needs Stogas-Agent-Id"},
		{name: "own parent", headers: map[string][]string{"Stogas-Agent-Id": {"a"}, "Stogas-Parent-Agent-Id": {"a"}}, err: "must differ from Stogas-Agent-Id"},
		{name: "Claude Code main conversation", session: "cc-session", headers: map[string][]string{"X-Claude-Code-Session-Id": {"cc-session"}}},
		{name: "Claude Code subagent", session: "cc-session", headers: map[string][]string{"X-Claude-Code-Agent-Id": {"agent-1"}, "X-Claude-Code-Agent-Type": {"Explore"}}, want: Agent{ID: "agent-1", Name: "Explore"}},
		{name: "Claude Code nested subagent", session: "cc-session", headers: map[string][]string{"X-Claude-Code-Agent-Id": {"agent-2"}, "X-Claude-Code-Parent-Agent-Id": {"agent-1"}}, want: Agent{ID: "agent-2", ParentID: "agent-1"}},
		{name: "invalid Claude Code type names none", headers: map[string][]string{"X-Claude-Code-Agent-Id": {"agent-1"}, "X-Claude-Code-Agent-Type": {long + "e"}}, want: Agent{ID: "agent-1"}},
		{name: "Codex main conversation", session: "root", headers: map[string][]string{"Session-Id": {"root"}, "Thread-Id": {"root"}}},
		{name: "Codex subagent", session: "root", headers: map[string][]string{"Session-Id": {"root"}, "Thread-Id": {"t2"}, "X-Openai-Subagent": {"collab_spawn"}, "X-Codex-Parent-Thread-Id": {"root"}}, want: Agent{ID: "t2", Name: "collab_spawn"}},
		{name: "Codex nested subagent", session: "root", headers: map[string][]string{"Session-Id": {"root"}, "Thread-Id": {"t3"}, "X-Openai-Subagent": {"collab_spawn"}, "X-Codex-Parent-Thread-Id": {"t2"}}, want: Agent{ID: "t3", ParentID: "t2", Name: "collab_spawn"}},
		{name: "Codex subagent in a session that the client names", session: "mine", headers: map[string][]string{"Session-Id": {"root"}, "Thread-Id": {"t2"}, "X-Openai-Subagent": {"review"}, "X-Codex-Parent-Thread-Id": {"root"}}, want: Agent{ID: "t2", Name: "review"}},
		{name: "Codex request of the main thread", session: "root", headers: map[string][]string{"Session-Id": {"root"}, "Thread-Id": {"root"}, "X-Openai-Subagent": {"compact"}}, want: Agent{Name: "compact"}},
		{name: "OpenCode main session", session: "ses_1", headers: map[string][]string{"X-Session-Id": {"ses_1"}, "X-Opencode-Session-Id": {"ses_1"}}},
		{name: "OpenCode child session", session: "ses_1", headers: map[string][]string{"X-Session-Id": {"ses_1"}, "X-Opencode-Session-Id": {"ses_2"}, "X-Opencode-Parent-Session-Id": {"ses_1"}, "X-Parent-Session-Id": {"ses_1"}}, want: Agent{ID: "ses_2"}},
		{name: "OpenCode grandchild session", session: "ses_2", headers: map[string][]string{"X-Session-Id": {"ses_2"}, "X-Opencode-Session-Id": {"ses_3"}, "X-Parent-Session-Id": {"ses_2"}}, want: Agent{ID: "ses_3"}},
		{name: "repeated client header names none", session: "s", headers: map[string][]string{"X-Claude-Code-Agent-Id": {"a", "b"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RequestAgent(tc.headers, tc.session)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("RequestAgent() error = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("RequestAgent() = (%#v, %v), want %#v", got, err, tc.want)
			}
		})
	}
}

func TestRequestTraceFollowsW3CTraceContext(t *testing.T) {
	trace := "4bf92f3577b34da6a3ce929d0e0e4736"
	valid := "00-" + trace + "-00f067aa0ba902b7-01"
	for _, tc := range []struct {
		name   string
		values []string
		want   string
		flags  byte
	}{
		{name: "none"},
		{name: "version 00", values: []string{valid}, want: trace, flags: 0x01},
		// Version 00 defines sampled and random, and the gateway passes on no other flag.
		{name: "version 00 with every flag", values: []string{"00-" + trace + "-00f067aa0ba902b7-ff"}, want: trace, flags: 0x03},
		{name: "unsampled", values: []string{"00-" + trace + "-00f067aa0ba902b7-00"}, want: trace},
		// A later version can mean other things by its flags, so only sampled carries over.
		{name: "later version with more fields", values: []string{"cc-" + trace + "-00f067aa0ba902b7-03-what-the-future-holds"}, want: trace, flags: 0x01},
		{name: "later version", values: []string{"cc-" + trace + "-00f067aa0ba902b7-01"}, want: trace, flags: 0x01},
		{name: "version 00 with more fields", values: []string{valid + "-extra"}},
		{name: "version 00 with a trailing character", values: []string{valid + "."}},
		{name: "later version without a dash after the flags", values: []string{"cc-" + trace + "-00f067aa0ba902b7-01.extra"}},
		{name: "version ff", values: []string{"ff-" + trace + "-00f067aa0ba902b7-01"}},
		{name: "uppercase", values: []string{"00-" + strings.ToUpper(trace) + "-00f067aa0ba902b7-01"}},
		{name: "zero trace", values: []string{"00-" + strings.Repeat("0", 32) + "-00f067aa0ba902b7-01"}},
		{name: "zero parent", values: []string{"00-" + trace + "-0000000000000000-01"}},
		{name: "short", values: []string{valid[:54]}},
		{name: "wrong separator", values: []string{"00_" + trace + "-00f067aa0ba902b7-01"}},
		{name: "invalid flags", values: []string{"00-" + trace + "-00f067aa0ba902b7-0g"}},
		{name: "repeated", values: []string{valid, valid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{"Tracestate": {"dd=s:1"}}
			for _, value := range tc.values {
				header.Add("traceparent", value)
			}
			want := TraceContext{}
			if tc.want != "" {
				want = TraceContext{TraceID: tc.want, ParentSpanID: "00f067aa0ba902b7", Flags: tc.flags, State: "dd=s:1"}
			}
			// A tracestate without a valid traceparent is invalid.
			if got := RequestTrace(header); got != want {
				t.Fatalf("RequestTrace(%q) = %+v, want %+v", tc.values, got, want)
			}
		})
	}
}

func TestRequestTraceKeepsAValidTraceState(t *testing.T) {
	member := func(key string, size int) string { return key + "=" + strings.Repeat("v", size-len(key)-1) }
	var many []string
	for i := range 32 {
		many = append(many, "k"+strconv.Itoa(i)+"=1")
	}
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{name: "none"},
		{name: "one", values: []string{"ot=th:8;rv:ab"}, want: "ot=th:8;rv:ab"},
		// HTTP combines repeated headers into one list, whose empty members and the space and tabs
		// around members carry nothing.
		{name: "repeated headers", values: []string{" dd=s:1 ,, ", "\tot=th:8\t", ""}, want: "dd=s:1,ot=th:8"},
		{name: "multi-tenant key", values: []string{"tenant@vendor=1,0digit_-*/=x"}, want: "tenant@vendor=1,0digit_-*/=x"},
		{name: "value with inner and leading spaces", values: []string{"a= b c"}, want: "a= b c"},
		{name: "32 members", values: []string{strings.Join(many, ",")}, want: strings.Join(many, ",")},
		{name: "33 members", values: []string{strings.Join(many, ","), "x=1"}},
		{name: "repeated key", values: []string{"a=1", "a=2"}},
		{name: "uppercase key", values: []string{"Dd=1"}},
		{name: "key starting with a symbol", values: []string{"_a=1"}},
		{name: "key of 257 characters", values: []string{strings.Repeat("k", 257) + "=1"}},
		{name: "member without a value", values: []string{"a="}},
		{name: "member without an equals sign", values: []string{"a"}},
		{name: "value with an equals sign", values: []string{"a=b=c"}},
		{name: "value with a tab", values: []string{"a=b\tc"}},
		{name: "value of 257 characters", values: []string{"a=" + strings.Repeat("v", 257)}},
		{name: "value of 256 characters", values: []string{"a=" + strings.Repeat("v", 256)}, want: "a=" + strings.Repeat("v", 256)},
		{name: "non-ASCII value", values: []string{"a=é"}},
		// Past 512 characters, members longer than 128 characters go first, from the end, and then
		// members from the end.
		{name: "long members go first", values: []string{strings.Join([]string{member("l1", 129), member("a", 128), member("l2", 129), member("b", 128), member("l3", 129)}, ",")},
			want: strings.Join([]string{member("l1", 129), member("a", 128), member("b", 128)}, ",")},
		{name: "then members from the end", values: []string{strings.Join([]string{member("a", 128), member("b", 128), member("c", 128), member("d", 128), member("e", 128)}, ",")},
			want: strings.Join([]string{member("a", 128), member("b", 128), member("c", 128)}, ",")},
		{name: "exactly 512 characters", values: []string{strings.Join([]string{member("a", 128), member("b", 128), member("c", 128), member("d", 125)}, ",")},
			want: strings.Join([]string{member("a", 128), member("b", 128), member("c", 128), member("d", 125)}, ",")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{"Traceparent": {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}, "Tracestate": tc.values}
			got := RequestTrace(header)
			if got.TraceID == "" || got.State != tc.want {
				t.Fatalf("RequestTrace(%q) = %+v, want the trace state %q", tc.values, got, tc.want)
			}
			if len(got.State) > 512 {
				t.Fatalf("trace state has %d characters", len(got.State))
			}
		})
	}
}

// The session ID groups the requests of a conversation in the organization's log, so no provider gets
// it. Google has a session_id of its own, which a prompt cache key does not become.
func TestSessionIDNeverReachesProviders(t *testing.T) {
	const session = `"session_id":"conv-1","prompt_cache_key":"docs"`
	for _, tc := range []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],` + session + `}`},
		{"/v1/chat/completions", `{"model":"provider:chutes qwen3.6-27b","messages":[{"role":"user","content":"hi"}],` + session + `}`},
		{"/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hi",` + session + `}`},
		{"/v1/chat/completions", `{"model":"deployment:google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"hi"}],` + session + `}`},
		{"/v1/responses", `{"model":"deployment:google-cloud-gemini-3.8-flash","input":"hi",` + session + `}`},
	} {
		if sent, _, _ := providerBody(t, tc.path, tc.body); sent["session_id"] != nil {
			t.Errorf("the provider got session_id for %s: %v", tc.body, sent)
		}
	}
}

func TestSanitizeRequestForcesChatStreamUsage(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"include_usage":false}}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if bifrostReq.ChatRequest.Params.StreamOptions == nil ||
		bifrostReq.ChatRequest.Params.StreamOptions.IncludeUsage == nil ||
		!*bifrostReq.ChatRequest.Params.StreamOptions.IncludeUsage {
		t.Fatalf("expected chat stream include_usage to be forced before upstream, got %#v", bifrostReq.ChatRequest.Params.StreamOptions)
	}
}

func TestResponsesPolicyRejectsUnsupportedFieldsAndInvalidShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"missing input", `{"model":"provider:openai gpt-5.5"}`, "Missing required parameter: 'input'."},
		{"empty input array", `{"model":"provider:openai gpt-5.5","input":[]}`, "Invalid 'input': empty array. Expected an array with minimum length 1, but got an empty array instead."},
		{"null input item", `{"model":"provider:openai gpt-5.5","input":[null]}`, "input[0] has an invalid type or value"},
		{"null tool", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[null]}`, "tools[0] has an invalid type or value"},
		{"numeric message type", `{"model":"provider:openai gpt-5.5","input":[{"type":1,"role":"user","content":"hi"}]}`, "input[0].type has an invalid type or value"},
		{"top-level text block", `{"model":"provider:openai gpt-5.5","input":[{"type":"input_text","text":"silently dropped"}]}`, "Invalid value: 'input_text'."},
		{"message unknown field", `{"model":"provider:openai gpt-5.5","input":[{"type":"message","role":"user","content":"hi","future":true}]}`, "Unknown parameter: 'input[0].future'."},
		{"content block unknown field", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":[{"type":"input_text","text":"hi","future":true}]}]}`, "Unknown parameter: 'input[0].content[0].future'."},
		{"output annotation unknown field", `{"model":"provider:openai gpt-5.5","input":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer","annotations":[{"type":"url_citation","start_index":0,"end_index":6,"title":"source","url":"https://example.com","future":true}],"logprobs":[]}]},{"role":"user","content":"continue"}]}`, "Unknown parameter: 'input[0].content[0].annotations[0].future'."},
		{"a video in OpenAI's instructions", `{"model":"provider:openai gpt-5.5","input":[{"role":"developer","content":[{"type":"input_video","video_url":"https://example.com/a.mp4"}]},{"role":"user","content":"hi"}]}`, "input[0].content[0] video input is not supported by any deployment that this request can use"},
		{"a video as an input item", `{"model":"provider:openai gpt-5.5","input":[{"type":"input_video","video_url":"https://example.com/a.mp4"}]}`, "Invalid value: 'input_video'."},
		{"non-text function output", `{"model":"provider:openai gpt-5.5","input":[{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[{"type":"output_text","text":"done"}]}]}`, "Invalid value: 'output_text'."},
		{"reasoning item unknown field", `{"model":"provider:openai gpt-5.5","input":[{"type":"message","role":"user","content":"continue"},{"type":"reasoning","encrypted_content":"opaque","future":true}]}`, "Unknown parameter: 'input[1].future'."},
		{"background", `{"model":"provider:openai gpt-5.5","input":"hi","background":true}`, "background is not supported"},
		{"conversation", `{"model":"provider:openai gpt-5.5","input":"hi","conversation":"conv_123"}`, "conversation needs your own provider credential"},
		{"fallbacks", `{"model":"provider:openai gpt-5.5","input":"hi","fallbacks":["openai-gpt-5-nano-2025-08-07-flex"]}`, "Fallbacks are not supported"},
		{"previous response", `{"model":"provider:openai gpt-5.5","input":"hi","previous_response_id":"resp_123"}`, "previous_response_id needs your own provider credential"},
		{"stored prompt", `{"model":"provider:openai gpt-5.5","input":"hi","prompt":{"id":"pmpt_123"}}`, "prompt is not supported; send the prompt text in instructions and input"},
		{"chat output limit", `{"model":"provider:openai gpt-5.5","input":"hi","max_tokens":16}`, "max_tokens is a Chat Completions field; use max_output_tokens"},
		{"chat response format", `{"model":"provider:openai gpt-5.5","input":"hi","response_format":{"type":"json_object"}}`, "response_format is a Chat Completions field; use text.format"},
		{"speed", `{"model":"deployment:anthropic-claude-opus-4-8","input":"hi","speed":"fast"}`, `speed is not supported; use service_tier "fast"`},
		{"inference geo", `{"model":"deployment:anthropic-claude-opus-4-8","input":"hi","inference_geo":"us"}`, "inference_geo is not supported; use a regional deployment ID or a routing filter"},
		{"moderation", `{"model":"provider:openai gpt-5.5","input":"hi","moderation":{"model":"omni-moderation-latest","policy":{"output":{"mode":"block"}}}}`, "moderation is not supported; no request or response is moderated"},
		{"anthropic cache control bad ttl", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","cache_control":{"type":"ephemeral","ttl":"24h"}}`, "cache_control.ttl must be 5m or 1h"},
		{"anthropic message cache control unsupported", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"role":"user","cache_control":{"type":"ephemeral"},"content":"hi"}]}`, "Unknown parameter: 'input[0].cache_control'."},
		{"responses text unknown field", `{"model":"provider:openai gpt-5.5","input":"hi","text":{"future":true}}`, "Unknown parameter: 'text.future'."},
		{"responses text format unknown field", `{"model":"provider:openai gpt-5.5","input":"hi","text":{"format":{"type":"text","future":true}}}`, "Unknown parameter: 'text.format.future'."},
		{"anthropic responses json object format", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","text":{"format":{"type":"json_object"}}}`, "text.format.type is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		{"stream obfuscation string", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","stream":true,"stream_options":{"include_obfuscation":"yes"}}`, "stream_options.include_obfuscation has an invalid type or value"},
		{"responses stop unsupported before stop sequences conflict", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","stop":["DONE"],"stop_sequences":["END"]}`, "stop is a Chat Completions field, which the Responses API does not have"},
		{"openai context management", `{"model":"provider:openai gpt-5.5","input":"hi","context_management":{"edits":[{"type":"compact_20260112"}]}}`, "context_management is not supported on deployment openai-gpt-5.5-2026-04-23. Remove it or choose another deployment."},
		{"reasoning effort bad type", `{"model":"provider:openai gpt-5.5","input":"hi","reasoning.effort":3}`, "reasoning.effort has an invalid type or value"},
		{"responses bad reasoning object", `{"model":"provider:openai gpt-5.5","input":"hi","reasoning":"low"}`, "reasoning has an invalid type or value"},
		{"responses bad reasoning max tokens", `{"model":"provider:openai gpt-5.5","input":"hi","reasoning":{"max_tokens":0}}`, "reasoning.max_tokens must be at least 1; turn reasoning off with the effort none"},
		{"responses reasoning display", `{"model":"provider:openai gpt-5.5","input":"hi","reasoning":{"display":"summarized"}}`, "Unknown parameter: 'reasoning.display'."},
		{"responses unknown reasoning field", `{"model":"provider:openai gpt-5.5","input":"hi","reasoning":{"unknown":true}}`, "Unknown parameter: 'reasoning.unknown'."},
		{"reasoning effort conflict", `{"model":"provider:openai gpt-5.5","input":"hi","reasoning":{"effort":"low"},"reasoning.effort":"medium"}`, "reasoning.effort conflicts"},
		{"responses include usage stream option", `{"model":"provider:openai gpt-5.5","input":"hi","stream":true,"stream_options":{"include_usage":true}}`, "Unknown parameter: 'stream_options.include_usage'."},
		{"store true", `{"model":"provider:openai gpt-5.5","input":"hi","store":true}`, "store needs your own provider credential"},
		{"store string", `{"model":"provider:openai gpt-5.5","input":"hi","store":"false"}`, "store has an invalid type or value"},
		{"metadata non-string", `{"model":"provider:openai gpt-5.5","input":"hi","metadata":{"tenant":1}}`, "metadata.tenant must be a string"},
		{"metadata control character", `{"model":"provider:openai gpt-5.5","input":"hi","metadata":{"tenant":"\u001f"}}`, "without control characters"},
		{"openai file search on a managed credential", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]}`, "tools[0].vector_store_ids needs your own provider credential"},
		{"openai code interpreter on a managed credential", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`, "tools[0] needs your own provider credential"},
		{"openai hosted shell on a managed credential", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"container_auto"}}]}`, "tools[0] needs your own provider credential"},
		{"openai shell in a named container on a managed credential", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"container_reference","container_id":"cntr_1"}}]}`, "tools[0].environment.container_id needs your own provider credential"},
		{"openai hosted shell that tool_choice forbids on a managed credential", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"container_auto"}}],"tool_choice":"none"}`, "tools[0] needs your own provider credential"},
		{"openai shell environment without type", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{}}]}`, "Missing required parameter: 'tools[0].environment.type'."},
		{"openai shell network policy", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"local","network_policy":{"type":"disabled"}}}]}`, "Unknown parameter: 'tools[0].environment.network_policy'."},
		{"openai shell unknown field", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","name":"shell"}]}`, "Unknown parameter: 'tools[0].name'."},
		{"openai hosted shell skill", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"local","skills":[{"skill_id":"skill_1"}]}}]}`, "Unknown parameter: 'tools[0].environment.skills[0].skill_id'."},
		{"openai local shell", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"local_shell"}]}`, "Invalid value: 'local_shell'."},
		{"openai apply patch unknown fields name the first in order", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"apply_patch","zone":"a","name":"patch","strict":true}]}`, "Unknown parameter: 'tools[0].zone'."},
		{"anthropic shell", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"shell"}]}`, "The tool shell is supported only for OpenAI's models on OpenAI and Google Cloud"},
		{"anthropic apply patch", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"apply_patch"}]}`, "The tool apply_patch is supported only for OpenAI's models on OpenAI"},
		{"anthropic shell call", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"]}},{"type":"shell_call_output","call_id":"call_1","output":[]}]}`, "The tool shell is supported only for OpenAI's models on OpenAI and Google Cloud"},
		{"shell call commands as text", `{"model":"provider:openai gpt-5.5","input":[{"type":"shell_call","call_id":"call_1","action":{"commands":"ls"}},{"type":"shell_call_output","call_id":"call_1","output":[]}]}`, "input[0].action.commands has an invalid type or value"},
		{"shell call unknown action field", `{"model":"provider:openai gpt-5.5","input":[{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"],"user":"root"}},{"type":"shell_call_output","call_id":"call_1","output":[]}]}`, "Unknown parameter: 'input[0].action.user'."},
		{"openai computer", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"computer_use_preview"}]}`, "Invalid value: 'computer_use_preview'."},
		{"namespace without name", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"namespace","description":"CRM","tools":[{"type":"function","name":"find"}]}]}`, "Missing required parameter: 'tools[0].name'."},
		{"namespace unknown field", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"namespace","name":"crm","description":"CRM","defer_loading":true,"tools":[{"type":"function","name":"find"}]}]}`, "Unknown parameter: 'tools[0].defer_loading'."},
		{"namespace hosted tool", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"web_search"}]}]}`, "Invalid value: 'web_search'. Supported values are: 'custom', 'function'."},
		{"namespace tool cache control", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"find","cache_control":{"type":"ephemeral"}}]}]}`, "Unknown parameter: 'tools[0].tools[0].cache_control'."},
		{"anthropic namespace custom tool", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"custom","name":"note"}]}]}`, "Deployment anthropic-claude-sonnet-4-6 does not take custom tools. Declare each one as a function, or choose another model."},
		{"openai memory", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"memory"}]}`, "Invalid value: 'memory'."},
		{"openai programmatic tool calling", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"programmatic_tool_calling"}]}`, "Invalid value: 'programmatic_tool_calling'."},
		{"bedrock remote mcp", `{"model":"deployment:aws-claude-haiku-5-5","input":"hi","tools":[{"type":"mcp","server_label":"remote","server_url":"https://example.com/mcp","allowed_tools":["search"],"require_approval":"never"}]}`, "No deployment for this request runs mcp. Remove the tool or choose another model."},
		{"anthropic custom", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"custom","name":"shell"}]}`, "Deployment anthropic-claude-sonnet-4-6 does not take custom tools. Declare each one as a function, or choose another model."},
		{"anthropic local shell", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"local_shell"}]}`, "Invalid value: 'local_shell'."},
		{"anthropic unknown fetch caller", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_fetch_20250910","name":"web_fetch","allowed_callers":["code_execution_20250825"]}]}`, "tools[0].allowed_callers lets code call the tool, which needs web_fetch_20260209 or later"},
		{"anthropic max tool calls beside both web tools", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","max_tool_calls":2,"tools":[{"type":"web_search_20250305","name":"web_search"},{"type":"web_fetch_20250910","name":"web_fetch"}]}`, "max_tool_calls is not supported beside both web_search and web_fetch on Claude"},
		{"anthropic code execution", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"code_execution_20250825","name":"code_execution"}],"max_tool_calls":1}`, "Invalid value: 'code_execution_20250825'."},
		{"anthropic computer use", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"computer_20251124","name":"computer"}],"max_tool_calls":1}`, "Invalid value: 'computer_20251124'."},
		{"openai web fetch", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_fetch_20250910"}],"max_tool_calls":1}`, "No deployment for this request runs web_fetch_20250910."},
		{"openai code execution version", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"code_execution_20250825"}],"max_tool_calls":1}`, "Invalid value: 'code_execution_20250825'."},
		{"openai empty web search suffix", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_"}],"max_tool_calls":1}`, "Invalid value: 'web_search_'."},
		{"openai separator-only web search suffix", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search__"}],"max_tool_calls":1}`, "Invalid value: 'web_search__'."},
		{"openai empty preview web search suffix", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview_"}],"max_tool_calls":1}`, "Invalid value: 'web_search_preview_'."},
		{"openai separator-only preview web search suffix", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview__"}],"max_tool_calls":1}`, "Invalid value: 'web_search_preview__'."},
		{"openai malformed preview web search prefix", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_previewfoo"}],"max_tool_calls":1}`, "Invalid value: 'web_search_previewfoo'."},
		{"openai unknown dated web search", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_2026_01_01"}],"max_tool_calls":1}`, "Invalid value: 'web_search_2026_01_01'."},
		{"openai unknown web search alias", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_latest"}],"max_tool_calls":1}`, "Invalid value: 'web_search_latest'."},
		{"responses function unknown field", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"function","name":"lookup","eager_input_streaming":true}]}`, "Unknown parameter: 'tools[0].eager_input_streaming'."},
		{"responses function parameters array", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"function","name":"lookup","parameters":[]}]}`, "tools[0].parameters has an invalid type or value"},
		// An async call's output comes in a later request, and a program's call names its caller:
		// stateless input holds neither, so the tool flag and the item fields are refused by name.
		{"responses async function", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"function","name":"lookup","async":true}]}`, "Unknown parameter: 'tools[0].async'."},
		{"responses async custom tool", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"custom","name":"lookup","async":true}]}`, "Unknown parameter: 'tools[0].async'."},
		{"responses async function call", `{"model":"provider:openai gpt-5.5","tools":[{"type":"function","name":"lookup"}],"input":[{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}","async":true},{"type":"function_call_output","call_id":"call_1","output":"done"}]}`, "Unknown parameter: 'input[0].async'."},
		{"responses function call with a caller", `{"model":"provider:openai gpt-5.5","tools":[{"type":"function","name":"lookup"}],"input":[{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}","caller":{"type":"direct"}},{"type":"function_call_output","call_id":"call_1","output":"done"}]}`, "Unknown parameter: 'input[0].caller'."},
		{"responses function output with a caller", `{"model":"provider:openai gpt-5.5","tools":[{"type":"function","name":"lookup"}],"input":[{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"done","caller":{"type":"direct"}}]}`, "Unknown parameter: 'input[1].caller'."},
		{"responses function allowed callers", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"function","name":"lookup","allowed_callers":["programmatic_tool_calling"]}]}`, "Unknown parameter: 'tools[0].allowed_callers'."},
		{"responses programmatic tool calling", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"programmatic_tool_calling"}]}`, "Invalid value: 'programmatic_tool_calling'."},
		{"openai web search unknown field", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search","return_token_budget":"unlimited"}]}`, "Unknown parameter: 'tools[0].return_token_budget'."},
		{"openai preview filters", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview","filters":{"allowed_domains":["example.com"]}}]}`, "Unknown parameter: 'tools[0].filters'."},
		{"openai web search cached access not boolean", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search","external_web_access":"no"}]}`, "tools[0].external_web_access has an invalid type or value"},
		{"openai web search preview cached access", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview","external_web_access":false}]}`, "Unknown parameter: 'tools[0].external_web_access'."},
		{"top-level image input", `{"model":"provider:openai gpt-5.5","input":[{"type":"input_image","image_url":"https://example.com/a.png"}]}`, "Invalid value: 'input_image'."},
		{"file id input", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":[{"type":"input_file","file_id":"file_123"}]}]}`, "input[0].content[0] is a provider file ID, which only a BYOK credential can read"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateResolvedResponses(t, tc.body)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q error, got %v", tc.want, err)
			}
		})
	}
}

func TestResponsesReasoningEffortAliasIsAdmittedBeforeProviderConversion(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","input":"hi","reasoning.effort":"high"}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	reasoning := bifrostReq.ResponsesRequest.Params.Reasoning
	if reasoning == nil || reasoning.Effort == nil || *reasoning.Effort != "high" {
		t.Fatalf("expected canonical reasoning.effort=high before provider conversion, got %#v", reasoning)
	}
	if _, ok := bifrostReq.ResponsesRequest.Params.ExtraParams["reasoning.effort"]; ok {
		t.Fatalf("reasoning.effort must not be forwarded as ExtraParams: %#v", bifrostReq.ResponsesRequest.Params.ExtraParams)
	}
	wireReq := openaiprovider.ToOpenAIResponsesRequest(
		schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
		bifrostReq.ResponsesRequest,
	)
	wireBytes, err := json.Marshal(wireReq)
	if err != nil {
		t.Fatalf("marshal OpenAI wire request: %v", err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(wireBytes, &wire); err != nil {
		t.Fatalf("unmarshal wire request: %v", err)
	}
	var wireReasoning map[string]string
	if err := json.Unmarshal(wire["reasoning"], &wireReasoning); err != nil {
		t.Fatalf("wire reasoning not present: body=%s err=%v", wireBytes, err)
	}
	if wireReasoning["effort"] != "high" {
		t.Fatalf("expected wire reasoning.effort=high, got %#v body=%s", wireReasoning, wireBytes)
	}
}

func TestReasoningEffortAdmissionAcrossCatalogModels(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
		want string
	}{
		{
			name: "OpenAI maps minimal to nearest low effort",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"minimal"}`,
			want: "low",
		},
		{
			name: "OpenAI enabled maps to nearest medium effort",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":{"enabled":true}}`,
			want: "medium",
		},
		{
			name: "OpenAI disabled maps to none",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"reasoning":{"enabled":false}}`,
			want: "none",
		},
		{
			name: "Anthropic accepted max effort",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"reasoning":{"effort":"max"}}`,
			want: "max",
		},
		{
			name: "Anthropic Opus preserves xhigh",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-opus-4-8","input":"hi","reasoning":{"effort":"xhigh"}}`,
			want: "xhigh",
		},
		{
			name: "Azure maps minimal to nearest low effort",
			path: "/v1/responses",
			body: `{"model":"deployment:azure-gpt-5.6-sol","input":"hi","reasoning":{"effort":"minimal"}}`,
			want: "low",
		},
		{
			name: "Claude 4.6 runs xhigh as high, as Claude Code does",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","reasoning":{"effort":"xhigh"}}`,
			want: "high",
		},
		{
			name: "Kimi maps xhigh upward to max on a tie",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:chutes-kimi-k3","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"xhigh"}`,
			want: "max",
		},
		{
			name: "GLM-5.2 stops reasoning at minimal, as at Z.ai",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:chutes-glm-5.2","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"minimal"}`,
			want: "none",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   tc.path,
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			request, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			var effort *string
			if request.ChatRequest != nil && request.ChatRequest.Params.Reasoning != nil {
				effort = request.ChatRequest.Params.Reasoning.Effort
			}
			if request.ResponsesRequest != nil && request.ResponsesRequest.Params.Reasoning != nil {
				effort = request.ResponsesRequest.Params.Reasoning.Effort
			}
			if effort == nil || *effort != tc.want {
				t.Fatalf("expected normalized effort %q, got %#v", tc.want, effort)
			}
		})
	}
}

func TestEveryAdvertisedReasoningEffortReachesProviderWireFormat(t *testing.T) {
	catalogtest.UseFallback(t)
	type matrixDeployment struct {
		Hosting        string                     `json:"hosting"`
		ModelID        string                     `json:"modelId"`
		RetirementDate *string                    `json:"retirementDate"`
		Routes         map[string]json.RawMessage `json:"routes"`
		Upstream       struct {
			InferenceGeo  string `json:"inferenceGeo"`
			Model         string `json:"model"`
			ModelFormat   string `json:"modelFormat"`
			ReasoningMode string `json:"reasoningMode"`
			ServiceTier   string `json:"serviceTier"`
		} `json:"upstream"`
	}
	type matrixRoute struct {
		Interfaces []string `json:"acceptedInterfaces"`
		ProviderID string   `json:"providerId"`
	}
	type wirePayload struct {
		AnthropicVersion    string `json:"anthropic_version"`
		InferenceGeo        string `json:"inference_geo"`
		MaxCompletionTokens int    `json:"max_completion_tokens"`
		MaxTokens           int    `json:"max_tokens"`
		Model               string `json:"model"`
		ReasoningEffort     string `json:"reasoning_effort"`
		ServiceTier         string `json:"service_tier"`
		Speed               string `json:"speed"`
		Reasoning           struct {
			Effort string `json:"effort"`
			Mode   string `json:"mode"`
		} `json:"reasoning"`
		OutputConfig struct {
			Effort string `json:"effort"`
		} `json:"output_config"`
		Thinking struct {
			Type string `json:"type"`
		} `json:"thinking"`
		ChatTemplateKwargs struct {
			EnableThinking bool `json:"enable_thinking"`
			Thinking       bool `json:"thinking"`
		} `json:"chat_template_kwargs"`
		GenerationConfig struct {
			ThinkingConfig struct {
				ThinkingLevel string `json:"thinkingLevel"`
			} `json:"thinkingConfig"`
		} `json:"generationConfig"`
	}

	deployments := map[string]matrixDeployment{}
	routes := map[string]matrixRoute{}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatalf("decode catalog deployments: %v", err)
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil {
		t.Fatalf("decode catalog routes: %v", err)
	}

	deploymentIDs := make([]string, 0, len(deployments))
	for id := range deployments {
		deploymentIDs = append(deploymentIDs, id)
	}
	slices.Sort(deploymentIDs)

	for _, deploymentID := range deploymentIDs {
		source := deployments[deploymentID]
		for _, routeID := range slices.Sorted(maps.Keys(source.Routes)) {
			route := routes[routeID]
			provider := schemas.ModelProvider(route.ProviderID)
			cloudClaude := (provider == catalog.ProviderAWS || provider == catalog.ProviderGoogleCloud) && catalog.Deployment{RouteID: routeID}.UsesClaudeWire(provider)
			usesAnthropicWire := provider == schemas.Anthropic || routeID == "azure-anthropic-messages" || cloudClaude
			openModel := routeID == string(catalog.CoreProviderGoogleCloudChatCompletions)
			meta := routeID == string(catalog.CoreProviderGoogleCloudMetaResponses)
			gpt := routeID == string(catalog.CoreProviderGoogleCloudOpenAIResponses)
			cloudGemini := provider == catalog.ProviderGoogleCloud && !cloudClaude && !openModel && !meta && !gpt
			gemini := cloudGemini || provider == catalog.ProviderGoogleAIStudio
			bedrockGPT := provider == catalog.ProviderAWS && strings.HasSuffix(routeID, "-openai-responses")
			bedrockResponses := provider == catalog.ProviderAWS && strings.HasSuffix(routeID, "-responses")
			// Bedrock's Chat Completions API and its Responses APIs for OpenAI's models and for
			// others, and Google Cloud's APIs for Gemini, open models, Meta's models and OpenAI's,
			// which serve the models of other authors, have core providers of their own.
			coreProvider := provider
			switch {
			case bedrockGPT:
				coreProvider = catalog.CoreProviderAWSOpenAIResponses
			case bedrockResponses:
				coreProvider = catalog.CoreProviderAWSResponses
			case provider == catalog.ProviderAWS && !cloudClaude:
				coreProvider = catalog.CoreProviderAWSChatCompletions
			case cloudGemini:
				coreProvider = catalog.CoreProviderGoogleCloudGenerateContent
			case openModel:
				coreProvider = catalog.CoreProviderGoogleCloudChatCompletions
			case meta:
				coreProvider = catalog.CoreProviderGoogleCloudMetaResponses
			case gpt:
				coreProvider = catalog.CoreProviderGoogleCloudOpenAIResponses
			}
			for _, interfaceName := range route.Interfaces {
				var (
					path  string
					route catalog.Route
				)
				switch interfaceName {
				case "chat_completions":
					path = "/v1/chat/completions"
					route = catalog.RouteChat
				case "responses":
					path = "/v1/responses"
					route = catalog.RouteResponses
				case "messages":
					path = "/v1/messages"
					route = catalog.RouteMessages
				default:
					t.Fatalf("%s: unsupported catalog interface %q", routeID, interfaceName)
				}

				resolved, active := testDeploymentForRoute(provider, deploymentID, route)
				if !active {
					retirementDate := source.RetirementDate
					if retirementDate == nil {
						t.Fatalf("%s is unavailable without a retirement date", deploymentID)
					}
					retiredAt, err := time.Parse(time.DateOnly, *retirementDate)
					if err != nil || retiredAt.After(time.Now().UTC()) {
						t.Fatalf("%s is unavailable before its retirement date %q", deploymentID, *retirementDate)
					}
					continue
				}

				// The deployment takes this interface itself on another route, which tests it.
				if resolved.RouteID != routeID {
					continue
				}

				efforts := resolved.ReasoningEfforts
				if len(efforts) == 0 {
					efforts = []string{""}
				}
				for _, effort := range efforts {
					name := deploymentID + "/" + interfaceName
					if effort != "" {
						name += "/" + effort
					}
					t.Run(name, func(t *testing.T) {
						requestBody := map[string]any{"model": "deployment:" + deploymentID}
						switch interfaceName {
						case "chat_completions":
							requestBody["messages"] = []map[string]any{{"content": "hi", "role": "user"}}
							requestBody["max_completion_tokens"] = 2048
						case "messages":
							requestBody["messages"] = []map[string]any{{"content": "hi", "role": "user"}}
							requestBody["max_tokens"] = 2048
						default:
							requestBody["input"] = "hi"
							requestBody["max_output_tokens"] = 2048
						}
						switch {
						case effort == "":
						case interfaceName != "messages":
							requestBody["reasoning"] = map[string]any{"effort": effort}
						// Claude's own API turns thinking off and names the other efforts in output_config.
						case effort == "none":
							requestBody["thinking"] = map[string]any{"type": "disabled"}
						default:
							requestBody["output_config"] = map[string]any{"effort": effort}
						}
						body, err := json.Marshal(requestBody)
						if err != nil {
							t.Fatal(err)
						}
						resolution, err := catalog.ResolveRequest(catalog.RequestInput{
							Method: "POST",
							Path:   path,
							Body:   body,
						})
						if err != nil {
							t.Fatalf("resolve catalog deployment: %v", err)
						}
						if resolution.Deployment.ID != deploymentID {
							t.Fatalf("resolved %q, want %q", resolution.Deployment.ID, deploymentID)
						}
						state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
						validationErr := ValidateRequest(state)
						if validationErr != nil {
							t.Fatalf("validate catalog deployment: %v", validationErr)
						}
						if err := state.Adapter.SanitizeRequest(state); err != nil {
							t.Fatalf("sanitize catalog deployment: %v", err)
						}
						ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
						// The gateway calls the provider on the other interface for a request that it translates.
						wireInterface := resolution.WireRoute().Interface()
						request, err := resolution.ToBifrost(ctx)
						if err != nil {
							t.Fatalf("build Bifrost request: %v", err)
						}
						if wireInterface == "chat_completions" && request.ChatRequest.Provider != coreProvider {
							t.Fatalf("Bifrost chat provider = %q, want %q", request.ChatRequest.Provider, coreProvider)
						}
						if wireInterface != "chat_completions" && request.ResponsesRequest.Provider != coreProvider {
							t.Fatalf("Bifrost Responses provider = %q, want %q", request.ResponsesRequest.Provider, coreProvider)
						}

						var wireBytes []byte
						switch {
						case cloudClaude && wireInterface == "chat_completions":
							var bifrostErr *schemas.BifrostError
							if wireBytes, bifrostErr = prepareChatProviderBody(ctx, resolution, request.ChatRequest, false); bifrostErr != nil {
								t.Fatalf("prepare cloud Claude chat body: %v", bifrostErr)
							}
						case cloudClaude && wireInterface != "chat_completions":
							var bifrostErr *schemas.BifrostError
							if wireBytes, bifrostErr = prepareResponsesProviderBody(ctx, resolution, request.ResponsesRequest, false); bifrostErr != nil {
								t.Fatalf("prepare cloud Claude Responses body: %v", bifrostErr)
							}
						case usesAnthropicWire && wireInterface == "chat_completions":
							var bifrostErr *schemas.BifrostError
							wireBytes, bifrostErr = anthropicprovider.BuildAnthropicChatRequestBody(
								ctx,
								request.ChatRequest,
								anthropicprovider.AnthropicRequestBuildConfig{Provider: provider, Model: source.Upstream.Model},
							)
							if bifrostErr != nil {
								t.Fatalf("build Anthropic-family chat wire request: %v", bifrostErr)
							}
						case usesAnthropicWire && wireInterface != "chat_completions":
							var bifrostErr *schemas.BifrostError
							wireBytes, bifrostErr = anthropicprovider.BuildAnthropicResponsesRequestBody(
								ctx,
								request.ResponsesRequest,
								anthropicprovider.AnthropicRequestBuildConfig{Provider: provider, Model: source.Upstream.Model},
							)
							if bifrostErr != nil {
								t.Fatalf("build Anthropic-family Responses wire request: %v", bifrostErr)
							}
						case provider == schemas.OpenAI || provider == schemas.Azure || provider == catalog.ProviderAWS || gemini || openModel || meta || gpt:
							// The gateway writes these bodies itself, which can change what core
							// converts, such as the effort of a model that Azure hosts for another author.
							ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
							if err := PrepareProviderRequest(ctx, state, request); err != nil {
								t.Fatalf("prepare provider body: %v", err)
							}
							if wireInterface == "chat_completions" {
								wireBytes = preparedProviderBody(t, ctx)
							} else {
								wireBytes = preparedProviderBody(t, ctx)
							}
						case provider == catalog.ProviderChutes && wireInterface == "chat_completions":
							var bifrostErr *schemas.BifrostError
							wireBytes, bifrostErr = prepareChutesChatBody(ctx, request.ChatRequest, false)
							if bifrostErr != nil {
								t.Fatalf("prepare Chutes provider body: %v", bifrostErr)
							}
						default:
							t.Fatalf("unsupported provider/interface %s/%s", provider, wireInterface)
						}
						if err != nil {
							t.Fatalf("build provider wire request: %v", err)
						}
						wire := wirePayload{}
						if err := json.Unmarshal(wireBytes, &wire); err != nil {
							t.Fatalf("decode provider wire request: %v\n%s", err, wireBytes)
						}
						wantModel := source.Upstream.Model
						if cloudClaude && source.Hosting == hostingGoogle {
							// Vertex AI names the model in the URL.
							wantModel = ""
						}
						if wire.Model != wantModel {
							t.Fatalf("wire model = %q, want %q", wire.Model, wantModel)
						}
						if wire.Reasoning.Mode != source.Upstream.ReasoningMode {
							t.Fatalf("wire reasoning mode = %q, want %q\n%s", wire.Reasoning.Mode, source.Upstream.ReasoningMode, wireBytes)
						}
						switch provider {
						case schemas.OpenAI:
							wantTier := map[string]string{"standard": "default", "flex": "flex", "fast": "fast", "ultrafast": "ultrafast"}[source.Upstream.ServiceTier]
							if wire.ServiceTier != wantTier {
								t.Fatalf("wire service_tier = %q, want %q", wire.ServiceTier, wantTier)
							}
						case schemas.Azure:
							wantTier := ""
							if source.Upstream.ModelFormat == "OpenAI" {
								wantTier = map[string]string{"standard": "default", "flex": "flex", "fast": "priority"}[source.Upstream.ServiceTier]
							}
							if wire.ServiceTier != wantTier || wire.InferenceGeo != "" || wire.Speed != "" {
								t.Fatalf("wire Azure axes = tier:%q geo:%q speed:%q, want tier:%q", wire.ServiceTier, wire.InferenceGeo, wire.Speed, wantTier)
							}
						case schemas.Anthropic:
							wantTier := map[string]string{"standard": "auto", "fast": "standard_only"}[source.Upstream.ServiceTier]
							wantInferenceGeo := source.Upstream.InferenceGeo
							if wire.ServiceTier != wantTier || wire.InferenceGeo != wantInferenceGeo {
								t.Fatalf("wire Anthropic axes = tier:%q geo:%q, want tier:%q geo:%q",
									wire.ServiceTier, wire.InferenceGeo, wantTier, wantInferenceGeo)
							}
							wantSpeed := ""
							if source.Upstream.ServiceTier == "fast" {
								wantSpeed = "fast"
							}
							if wire.Speed != wantSpeed {
								t.Fatalf("wire speed = %q, want %q", wire.Speed, wantSpeed)
							}
						case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
							wantInferenceGeo, wantVersion, wantSpeed, wantTier := "", "", "", ""
							switch {
							case source.Hosting == hostingAnthropic:
								wantInferenceGeo = source.Upstream.InferenceGeo
							case source.Hosting == hostingGoogle && cloudClaude:
								wantVersion = "vertex-2023-10-16"
							}
							// Gemini takes its tier in a header (TestGeminiSendsTheTierThatGoogleRan), and
							// Bedrock names one only for OpenAI's Ultrafast.
							if source.Upstream.ServiceTier == "fast" && cloudClaude {
								wantSpeed = "fast"
							}
							if source.Upstream.ServiceTier == "ultrafast" && bedrockGPT {
								wantTier = "ultrafast"
							}
							if wire.ServiceTier != wantTier || wire.Speed != wantSpeed || wire.InferenceGeo != wantInferenceGeo || wire.AnthropicVersion != wantVersion {
								t.Fatalf("wire cloud axes = tier:%q speed:%q geo:%q version:%q, want tier:%q speed:%q geo:%q version:%q",
									wire.ServiceTier, wire.Speed, wire.InferenceGeo, wire.AnthropicVersion, wantTier, wantSpeed, wantInferenceGeo, wantVersion)
							}
						case catalog.ProviderChutes:
							if wire.MaxCompletionTokens != 2048 || wire.MaxTokens != 0 || wire.ServiceTier != "" || wire.InferenceGeo != "" || wire.Speed != "" {
								t.Fatalf("wire Chutes controls are invalid: %#v", wire)
							}
						}
						if effort == "" {
							return
						}
						if usesAnthropicWire && effort == "none" {
							if wire.Thinking.Type != "disabled" || wire.OutputConfig.Effort != "" {
								t.Fatalf("wire reasoning was not disabled\n%s", wireBytes)
							}
							return
						}
						var wireEffort string
						switch {
						case usesAnthropicWire:
							wireEffort = wire.OutputConfig.Effort
						case (provider == schemas.OpenAI || provider == schemas.Azure || provider == catalog.ProviderAWS || openModel) && wireInterface == "chat_completions":
							wireEffort = wire.ReasoningEffort
						case provider == schemas.OpenAI || provider == schemas.Azure || bedrockResponses || meta || gpt:
							wireEffort = wire.Reasoning.Effort
						case gemini:
							wireEffort = wire.GenerationConfig.ThinkingConfig.ThinkingLevel
						case provider == catalog.ProviderChutes:
							wireEffort = wire.ReasoningEffort
							if !wire.ChatTemplateKwargs.Thinking || !wire.ChatTemplateKwargs.EnableThinking {
								t.Fatalf("the effort goes out without the template switch on\n%s", wireBytes)
							}
						default:
							wireEffort = wire.OutputConfig.Effort
						}
						if wireEffort != effort {
							t.Fatalf("wire reasoning effort = %q, want %q\n%s", wireEffort, effort, wireBytes)
						}
					})
				}
			}
		}
	}
}

func TestEveryAdvertisedManualReasoningBudgetReachesAnthropicWireFormat(t *testing.T) {
	catalogtest.UseFallback(t)
	type matrixDeployment struct {
		Routes map[string]json.RawMessage `json:"routes"`
	}
	type matrixRoute struct {
		Interfaces []string `json:"acceptedInterfaces"`
		ProviderID string   `json:"providerId"`
	}

	deployments := map[string]matrixDeployment{}
	routes := map[string]matrixRoute{}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatalf("decode catalog deployments: %v", err)
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil {
		t.Fatalf("decode catalog routes: %v", err)
	}

	covered := 0
	for deploymentID, deployment := range deployments {
		for routeID := range deployment.Routes {
			route := routes[routeID]
			provider := schemas.ModelProvider(route.ProviderID)
			if provider != schemas.Anthropic && routeID != "azure-anthropic-messages" {
				continue
			}
			for _, interfaceName := range route.Interfaces {
				interfaceName := interfaceName
				catalogRoute := catalog.RouteResponses
				switch interfaceName {
				case "chat_completions":
					catalogRoute = catalog.RouteChat
				case "messages":
					catalogRoute = catalog.RouteMessages
				}
				resolved, active := testDeploymentForRoute(provider, deploymentID, catalogRoute)
				if !active || resolved.ReasoningMaxTokens == nil {
					continue
				}
				t.Run(deploymentID+"/"+interfaceName, func(t *testing.T) {
					minimum := resolved.ReasoningMaxTokens.Minimum
					requestBody := map[string]any{
						"model":     "deployment:" + deploymentID,
						"reasoning": map[string]any{"max_tokens": minimum},
					}
					path := "/v1/responses"
					switch interfaceName {
					case "chat_completions":
						path = "/v1/chat/completions"
						requestBody["messages"] = []map[string]any{{"content": "hi", "role": "user"}}
						requestBody["max_completion_tokens"] = minimum + 1
					case "responses":
						requestBody["input"] = "hi"
						requestBody["max_output_tokens"] = minimum + 1
					case "messages":
						path = "/v1/messages"
						delete(requestBody, "reasoning")
						requestBody["thinking"] = map[string]any{"type": "enabled", "budget_tokens": minimum}
						requestBody["messages"] = []map[string]any{{"content": "hi", "role": "user"}}
						requestBody["max_tokens"] = minimum + 1
					default:
						t.Fatalf("unsupported catalog interface %q", interfaceName)
					}
					body, err := json.Marshal(requestBody)
					if err != nil {
						t.Fatal(err)
					}
					resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: body})
					if err != nil {
						t.Fatalf("resolve manual reasoning budget: %v", err)
					}
					state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
					if err := ValidateRequest(state); err != nil {
						t.Fatalf("validate manual reasoning budget: %v", err)
					}
					ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
					request, err := resolution.ToBifrost(ctx)
					if err != nil {
						t.Fatalf("build Bifrost request: %v", err)
					}
					var wireBytes []byte
					if interfaceName == "chat_completions" {
						var bifrostErr *schemas.BifrostError
						wireBytes, bifrostErr = anthropicprovider.BuildAnthropicChatRequestBody(
							ctx,
							request.ChatRequest,
							anthropicprovider.AnthropicRequestBuildConfig{Provider: provider, Model: resolved.Upstream.Model},
						)
						if bifrostErr != nil {
							t.Fatalf("build Anthropic-family chat wire request: %v", bifrostErr)
						}
					} else {
						var bifrostErr *schemas.BifrostError
						wireBytes, bifrostErr = anthropicprovider.BuildAnthropicResponsesRequestBody(
							ctx,
							request.ResponsesRequest,
							anthropicprovider.AnthropicRequestBuildConfig{Provider: provider, Model: resolved.Upstream.Model},
						)
						if bifrostErr != nil {
							t.Fatalf("build Anthropic-family Responses wire request: %v", bifrostErr)
						}
					}
					var wire struct {
						Thinking struct {
							BudgetTokens *int   `json:"budget_tokens"`
							Type         string `json:"type"`
						} `json:"thinking"`
					}
					if err := json.Unmarshal(wireBytes, &wire); err != nil {
						t.Fatalf("decode Anthropic wire request: %v\n%s", err, wireBytes)
					}
					if wire.Thinking.Type != "enabled" || wire.Thinking.BudgetTokens == nil || *wire.Thinking.BudgetTokens != minimum {
						t.Fatalf("manual reasoning budget did not reach Anthropic wire: %#v\n%s", wire.Thinking, wireBytes)
					}
				})
				covered++
			}
		}
	}
	if covered == 0 {
		t.Fatal("catalog advertises no manual reasoning budget deployments")
	}
}

func TestChatReasoningMaxTokensAliasUsesTheSameManualBudgetContract(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"deployment:anthropic-claude-opus-4-6","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":2048,"reasoning_max_tokens":1024}`),
	})
	if err != nil {
		t.Fatalf("resolve reasoning_max_tokens alias: %v", err)
	}
	request, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("build Bifrost request: %v", err)
	}
	if request.ChatRequest.Params.Reasoning == nil || request.ChatRequest.Params.Reasoning.MaxTokens == nil ||
		*request.ChatRequest.Params.Reasoning.MaxTokens != 1024 {
		t.Fatalf("reasoning_max_tokens alias was not normalized: %#v", request.ChatRequest.Params.Reasoning)
	}
}

func TestResponsesInputRejectsUnknownAndMisplacedParts(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "Chat's image_url part",
			body: `[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]`,
			want: "Invalid value: 'image_url'. Supported values are: 'compaction', 'input_audio', 'input_file', 'input_image', 'input_text', 'input_video', 'output_text', 'refusal'.",
		},
		{
			name: "audio in an assistant message",
			body: `[{"role":"assistant","content":[{"type":"input_audio","audio_url":"data:audio/mpeg;base64,aGk="}]}]`,
			want: "input[0].content[0] audio input is not supported by any deployment that this request can use",
		},
		{
			name: "typeless file ID",
			body: `[{"role":"user","content":[{"file_id":"file_123"}]}]`,
			want: "Missing required parameter: 'input[0].content[0].type'.",
		},
		{
			name: "top-level file",
			body: `[{"type":"input_file","file_data":"data:text/plain;base64,aGk="}]`,
			want: "Invalid value: 'input_file'.",
		},
		{
			name: "top-level audio",
			body: `[{"type":"input_audio","audio_url":"data:audio/mpeg;base64,aGk="}]`,
			want: "Invalid value: 'input_audio'.",
		},
		{
			name: "text-typed file object",
			body: `[{"role":"user","content":[{"type":"input_text","text":"hi","file":{"file_data":"data:text/plain;base64,aGk="}}]}]`,
			want: "Unknown parameter: 'input[0].content[0].file'.",
		},
		{
			name: "text-typed input image",
			body: `[{"role":"user","content":[{"type":"input_text","text":"hi","input_image":{"image_url":"https://example.com/a.png"}}]}]`,
			want: "Unknown parameter: 'input[0].content[0].input_image'.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := requestCheckError(t, "/v1/responses", `{"model":"provider:openai gpt-5.5","input":`+tc.body+`}`)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q error, got %v", tc.want, err)
			}
		})
	}
}

func TestResponsesPolicyAllowsTextFunctionAndPricedWebSearch(t *testing.T) {
	for _, body := range []string{
		`{"model":"provider:openai gpt-5.5","input":"hi","stream":false,"instructions":"be brief","temperature":2.01,"top_p":1.01,"text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object"},"strict":true},"verbosity":"future-verbosity"},"truncation":"future","prompt_cache_key":"tenant-cache"}`,
		`{"model":"provider:openai gpt-5.5","input":[{"type":"message","id":"msg_1","status":"completed","role":"assistant","content":[{"type":"output_text","text":"answer https://example.com","annotations":[{"type":"url_citation","start_index":7,"end_index":26,"title":"source","url":"https://example.com"}],"logprobs":[]}]},{"role":"user","content":"continue"}]}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"answer https://example.com","annotations":[{"type":"url_citation","start_index":7,"end_index":26,"title":"source","url":"https://example.com","text":"source","encrypted_index":"opaque"}],"logprobs":[]}]},{"role":"user","content":"continue"}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","reasoning":{"summary":"future-summary"}}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","reasoning":{"generate_summary":"future-summary"}}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","include":["web_search_call.action.sources","web_search_call.results","message.output_text.logprobs","reasoning.encrypted_content"],"top_logprobs":3}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","stream":true,"stream_options":{"include_obfuscation":false}}`,
		`{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":[{"type":"input_text","text":"hi"}]}],"tools":[{"type":"function","name":"lookup"}],"tool_choice":{"type":"function","name":"lookup"},"parallel_tool_calls":false}`,
		`{"model":"provider:openai gpt-5.5","input":[{"type":"function_call","id":"fc_1","status":"completed","call_id":"call_1","name":"lookup","arguments":"{\"key\":\"value\"}"},{"type":"function_call_output","id":"fco_1","status":"completed","call_id":"call_1","output":"done"}],"tools":[{"type":"function","name":"lookup"}]}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{\"key\":\"value\"}"},{"type":"function_call_output","call_id":"call_1","output":"done"}],"tools":[{"type":"function","name":"lookup"}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"custom","name":"lookup"}],"tool_choice":{"type":"custom","name":"lookup"}}`,
		`{"model":"provider:openai gpt-5.5","input":[{"type":"custom_tool_call","call_id":"call_1","name":"lookup","input":"query"},{"type":"custom_tool_call_output","call_id":"call_1","output":"done"}],"tools":[{"type":"custom","name":"lookup"}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell"},{"type":"apply_patch"}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":null}],"tool_choice":{"type":"shell"}}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"shell","environment":{"type":"local","skills":[{"name":"lint","description":"Lint the repository","path":"/skills/lint"}]}},{"type":"apply_patch"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"shell"},{"type":"apply_patch"}]}}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"apply_patch"}],"tool_choice":{"type":"apply_patch"}}`,
		// A call as OpenAI returns it, nulls included, with the result that the client adds.
		`{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"list"},{"id":"sh_1","type":"shell_call","status":"completed","action":{"commands":["ls","pwd"],"max_output_length":null,"timeout_ms":null},"call_id":"call_1","environment":null},{"type":"shell_call_output","call_id":"call_1","max_output_length":4096,"status":"completed","output":[{"stdout":"a.txt\n","stderr":"","outcome":{"type":"exit","exit_code":0}},{"stdout":"","stderr":"","outcome":{"type":"timeout"}}]}],"tools":[{"type":"shell"}]}`,
		`{"model":"provider:openai gpt-5.5","input":[{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"],"timeout_ms":1000,"max_output_length":100},"environment":{"type":"local"}},{"type":"shell_call_output","call_id":"call_1","output":[]}]}`,
		`{"model":"provider:openai gpt-5.5","input":[{"id":"apc_1","type":"apply_patch_call","status":"completed","call_id":"call_1","operation":{"type":"update_file","diff":"@@\n-x\n+z\n","path":"a.txt"}},{"type":"apply_patch_call_output","call_id":"call_1","status":"failed","output":"a.txt does not exist"},{"type":"apply_patch_call","status":"completed","call_id":"call_2","operation":{"type":"delete_file","path":"b.txt"}},{"type":"apply_patch_call_output","call_id":"call_2","status":"completed"}],"tools":[{"type":"apply_patch"}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"auto","max_tool_calls":2}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"auto"}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_2025_08_26","filters":{"allowed_domains":["example.com"]},"search_context_size":"high","user_location":{"type":"approximate","city":"Paris","country":"FR","region":"Ile-de-France","timezone":"Europe/Paris"}}],"tool_choice":"auto","max_tool_calls":2}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search","filters":{"blocked_domains":["example.com"]}}],"tool_choice":"auto"}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search","filters":{"allowed_domains":["wikipedia.org"],"blocked_domains":["en.wikipedia.org"]}}],"tool_choice":"auto"}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview_2025_03_11","search_context_size":"low","user_location":{"type":"approximate","country":"US"}}],"tool_choice":"auto","max_tool_calls":2}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview_2025_03_11"}],"tool_choice":{"type":"web_search_preview_2025_03_11"},"max_tool_calls":2}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":{"type":"web_search_preview"},"max_tool_calls":2}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview_2025_03_11"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"web_search_preview_2025_03_11"}]},"max_tool_calls":2}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search_preview"}]},"max_tool_calls":2}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"auto","max_tool_calls":128}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"auto","max_tool_calls":2}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"auto"}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search","filters":{"allowed_domains":["example.com"],"blocked_domains":["blocked.example.com"]},"user_location":{"type":"approximate","country":"US","timezone":"America/New_York"}}],"tool_choice":"required","max_tool_calls":2}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search","name":"web_search"}],"tool_choice":"auto","max_tool_calls":2}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_fetch_20250910","name":"web_fetch","max_content_tokens":1000}],"tool_choice":"required"}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral","ttl":"5m"}}]}],"cache_control":{"type":"ephemeral","ttl":"1h"},"tools":[{"type":"function","name":"lookup","cache_control":{"type":"ephemeral"}}]}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"cache_control":{"type":"string"}}}}]}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","top_p":0.9,"top_k":40,"stop_sequences":["END"]}`,
		`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000},"pause_after_compaction":false,"instructions":null}]}}`,
		`{"model":"deployment:anthropic-claude-opus-4-7","input":"hi","max_output_tokens":16,"task_budget":{"type":"tokens","total":20000,"remaining":19000}}`,
	} {
		if err := validateResolvedResponses(t, body); err != nil {
			t.Fatalf("expected Responses request to pass: %v\nbody=%s", err, body)
		}
	}
}

func TestResponsesClientToolContinuationReachesProviderWireLosslessly(t *testing.T) {
	tests := []struct {
		model         string
		name          string
		anthropicWire bool
	}{
		{name: "OpenAI", model: "provider:openai gpt-5.5"},
		{name: "Azure OpenAI", model: "deployment:azure-gpt-5.6-sol"},
		{name: "Anthropic", model: "deployment:anthropic-claude-sonnet-4-6", anthropicWire: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"model":%q,"input":[{"type":"message","role":"user","content":"find the record"},{"type":"function_call","id":"fc_1","status":"completed","call_id":"call_1","name":"lookup","arguments":"{\"key\":\"value\"}"},{"type":"function_call_output","id":"fco_1","status":"completed","call_id":"call_1","output":"record-result"},{"type":"message","role":"user","content":"continue"}],"tools":[{"type":"function","name":"lookup"}]}`, tc.model)
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			wireBody := preparedProviderBody(t, ctx)
			var wire map[string]any
			if err := json.Unmarshal(wireBody, &wire); err != nil {
				t.Fatalf("decode prepared provider body: %v\n%s", err, wireBody)
			}

			if !tc.anthropicWire {
				items, ok := wire["input"].([]any)
				if !ok || len(items) != 4 {
					t.Fatalf("OpenAI-format input was not preserved: %#v\n%s", wire["input"], wireBody)
				}
				call, callOK := items[1].(map[string]any)
				output, outputOK := items[2].(map[string]any)
				if !callOK || call["type"] != "function_call" || call["id"] != "fc_1" || call["call_id"] != "call_1" || call["name"] != "lookup" || call["arguments"] != `{"key":"value"}` {
					t.Fatalf("function call changed on OpenAI-format wire: %#v\n%s", call, wireBody)
				}
				if !outputOK || output["type"] != "function_call_output" || output["call_id"] != "call_1" || output["output"] != "record-result" {
					t.Fatalf("function output changed on OpenAI-format wire: %#v\n%s", output, wireBody)
				}
				return
			}

			messages, ok := wire["messages"].([]any)
			if !ok || len(messages) < 3 {
				t.Fatalf("Anthropic messages were not built: %#v\n%s", wire["messages"], wireBody)
			}
			var toolUse, toolResult map[string]any
			for _, rawMessage := range messages {
				message, ok := rawMessage.(map[string]any)
				if !ok {
					continue
				}
				blocks, ok := message["content"].([]any)
				if !ok {
					continue
				}
				for _, rawBlock := range blocks {
					block, ok := rawBlock.(map[string]any)
					if !ok {
						continue
					}
					switch block["type"] {
					case "tool_use":
						toolUse = block
					case "tool_result":
						toolResult = block
					}
				}
			}
			if toolUse == nil || toolUse["id"] != "call_1" || toolUse["name"] != "lookup" || !reflect.DeepEqual(toolUse["input"], map[string]any{"key": "value"}) {
				t.Fatalf("function call changed on Anthropic wire: %#v\n%s", toolUse, wireBody)
			}
			if toolResult == nil || toolResult["tool_use_id"] != "call_1" || toolResult["content"] != "record-result" {
				t.Fatalf("function output changed on Anthropic wire: %#v\n%s", toolResult, wireBody)
			}
		})
	}
}

func TestResponsesAssistantOutputHistoryReachesProviderWireLosslessly(t *testing.T) {
	tests := []struct {
		body            string
		name            string
		wantAnnotations bool
		wantWire        []string
	}{
		{
			name:            "OpenAI output item",
			wantAnnotations: true,
			body:            `{"model":"provider:openai gpt-5.5","input":[{"type":"message","id":"msg_1","status":"completed","role":"assistant","content":[{"type":"output_text","text":"answer https://example.com","annotations":[{"type":"url_citation","start_index":7,"end_index":26,"title":"source","url":"https://example.com"}],"logprobs":[]}]},{"role":"user","content":"continue"}]}`,
		},
		{
			// A reply sent back keeps the message's phase, and OpenAI takes a cache breakpoint on it.
			name:     "OpenAI reply with phase and cache breakpoint",
			body:     `{"model":"provider:openai gpt-5.6-sol","input":[{"type":"message","id":"msg_1","status":"completed","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":"answer https://example.com","annotations":[],"logprobs":[],"prompt_cache_breakpoint":{"mode":"explicit"}}]},{"role":"user","content":"continue"}]}`,
			wantWire: []string{`"phase":"final_answer"`, `"prompt_cache_breakpoint":{"mode":"explicit"}`},
		},
		{
			name:     "Anthropic citation",
			body:     `{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"answer https://example.com","annotations":[{"type":"url_citation","start_index":7,"end_index":26,"title":"source","url":"https://example.com","text":"source","encrypted_index":"opaque"}],"logprobs":[]}]},{"role":"user","content":"continue"}]}`,
			wantWire: []string{`"encrypted_index":"opaque"`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(tc.body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			wireBody := string(preparedProviderBody(t, ctx))
			if !strings.Contains(wireBody, "answer https://example.com") {
				t.Fatalf("assistant output text changed on provider wire: %s", wireBody)
			}
			if tc.wantAnnotations {
				var wire struct {
					Input []json.RawMessage `json:"input"`
				}
				if err := json.Unmarshal([]byte(wireBody), &wire); err != nil || len(wire.Input) == 0 {
					t.Fatalf("decode OpenAI provider wire: %v\n%s", err, wireBody)
				}
				var output struct {
					Content []struct {
						Annotations []struct {
							Type string `json:"type"`
							URL  string `json:"url"`
						} `json:"annotations"`
					} `json:"content"`
				}
				if err := json.Unmarshal(wire.Input[0], &output); err != nil || len(output.Content) != 1 ||
					len(output.Content[0].Annotations) != 1 ||
					output.Content[0].Annotations[0].Type != "url_citation" ||
					output.Content[0].Annotations[0].URL != "https://example.com" {
					t.Fatalf("OpenAI output annotation changed on provider wire: %s", wireBody)
				}
			}
			for _, want := range tc.wantWire {
				if !strings.Contains(wireBody, want) {
					t.Fatalf("provider wire lost %s: %s", want, wireBody)
				}
			}
		})
	}
}

func TestResponsesCustomToolContinuationReachesOpenAIWireLosslessly(t *testing.T) {
	body := `{"model":"provider:openai gpt-5.5","input":[{"type":"custom_tool_call","id":"ctc_1","status":"completed","call_id":"call_1","name":"shell","input":"printf safe"},{"type":"custom_tool_call_output","id":"ctco_1","status":"completed","call_id":"call_1","output":"safe"}],"tools":[{"type":"custom","name":"shell"}]}`
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	var wire struct {
		Input []map[string]any `json:"input"`
	}
	wireBody := preparedProviderBody(t, ctx)
	if err := json.Unmarshal(wireBody, &wire); err != nil {
		t.Fatalf("decode prepared provider body: %v\n%s", err, wireBody)
	}
	if len(wire.Input) != 2 || wire.Input[0]["type"] != "custom_tool_call" || wire.Input[0]["call_id"] != "call_1" || wire.Input[0]["name"] != "shell" || wire.Input[0]["input"] != "printf safe" || wire.Input[1]["type"] != "custom_tool_call_output" || wire.Input[1]["call_id"] != "call_1" || wire.Input[1]["output"] != "safe" {
		t.Fatalf("custom tool continuation changed on OpenAI wire: %#v\n%s", wire.Input, wireBody)
	}
}

// sameJSON reports whether two JSON documents hold the same value.
func sameJSON(t *testing.T, left, right []byte) bool {
	t.Helper()
	var leftValue, rightValue any
	if err := json.Unmarshal(left, &leftValue); err != nil {
		t.Fatalf("decode %s: %v", left, err)
	}
	if err := json.Unmarshal(right, &rightValue); err != nil {
		t.Fatalf("decode %s: %v", right, err)
	}
	return reflect.DeepEqual(leftValue, rightValue)
}

// sameChatJSON is sameJSON for Chat Completions bodies and messages, apart from what core writes:
// the index that a stream gives a call into each call of the history, an empty function beside a
// custom call, and max_completion_tokens for the limit that many requests were recorded with as
// max_tokens. The providers take the calls (captures openai/chat-tool-call-forms,
// azure/open-model-reasoning-history, chutes/reasoning-history and
// google-cloud/chat-completions-reasoning) and apply both names alike
// (google-cloud/chat-completions-output-limit-names, aws/chat-completions-output-limits and
// azure/other-model-formats-output-limits).
func sameChatJSON(t *testing.T, left, right []byte) bool {
	t.Helper()
	var withoutCallFields func(value any) any
	withoutCallFields = func(value any) any {
		switch value := value.(type) {
		case []any:
			for index := range value {
				value[index] = withoutCallFields(value[index])
			}
		case map[string]any:
			for name := range value {
				value[name] = withoutCallFields(value[name])
			}
			_, isCustom := value["custom"].(map[string]any)
			function, _ := value["function"].(map[string]any)
			if value["id"] != nil && (isCustom || function != nil) {
				delete(value, "index")
				if isCustom && function["name"] == nil && function["arguments"] == "" {
					delete(value, "function")
				}
			}
		}
		return value
	}
	plain := func(document []byte) []byte {
		var value any
		if err := json.Unmarshal(document, &value); err != nil {
			t.Fatalf("decode %s: %v", document, err)
		}
		if body, isBody := value.(map[string]any); isBody && body["max_tokens"] != nil {
			body["max_completion_tokens"] = body["max_tokens"]
			delete(body, "max_tokens")
		}
		encoded, err := json.Marshal(withoutCallFields(value))
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	return sameJSON(t, plain(left), plain(right))
}

// OpenAI's shell and apply_patch tools run on the client and replay without stored state, so the
// tools, each call and each result must reach OpenAI as the client sent them. The calls are
// those of two live replies (gpt-5.6-luna, November 12, 2026).
func TestResponsesShellAndPatchContinuationReachesOpenAIWireLosslessly(t *testing.T) {
	body := `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"fix it"},` +
		`{"id":"sh_1","type":"shell_call","status":"completed","action":{"commands":["echo a\necho b"],"max_output_length":4096,"timeout_ms":1000},"call_id":"call_1","environment":null},` +
		`{"type":"shell_call_output","call_id":"call_1","max_output_length":4096,"output":[{"stdout":"a\nb\n","stderr":"","outcome":{"type":"exit","exit_code":0}},{"stdout":"","stderr":"late","outcome":{"type":"timeout"}}]},` +
		`{"id":"apc_1","type":"apply_patch_call","status":"completed","call_id":"call_2","operation":{"type":"update_file","diff":"@@\n-x\n+z\n","path":"a.txt"}},` +
		`{"type":"apply_patch_call_output","call_id":"call_2","status":"failed","output":"a.txt does not exist"},` +
		`{"type":"apply_patch_call","status":"completed","call_id":"call_3","operation":{"type":"delete_file","path":"b.txt"}},` +
		`{"type":"apply_patch_call_output","call_id":"call_3","status":"completed"}],` +
		`"tools":[{"type":"shell","environment":{"type":"local","skills":[{"name":"lint","description":"Lint the repository","path":"/skills/lint"}]}},{"type":"apply_patch"}],` +
		`"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"shell"},{"type":"apply_patch"}]}}`
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	wireBody := preparedProviderBody(t, ctx)
	var wire struct {
		Input      []json.RawMessage `json:"input"`
		Tools      json.RawMessage   `json:"tools"`
		ToolChoice json.RawMessage   `json:"tool_choice"`
	}
	if err := json.Unmarshal(wireBody, &wire); err != nil {
		t.Fatalf("decode prepared provider body: %v\n%s", err, wireBody)
	}
	want := []string{
		`{"role":"user","content":"fix it"}`,
		// Core sends a shell call without its status and null environment, which OpenAI takes (live).
		`{"id":"sh_1","type":"shell_call","action":{"commands":["echo a\necho b"],"max_output_length":4096,"timeout_ms":1000},"call_id":"call_1"}`,
		`{"type":"shell_call_output","call_id":"call_1","max_output_length":4096,"output":[{"stdout":"a\nb\n","stderr":"","outcome":{"type":"exit","exit_code":0}},{"stdout":"","stderr":"late","outcome":{"type":"timeout"}}]}`,
		`{"id":"apc_1","type":"apply_patch_call","status":"completed","call_id":"call_2","operation":{"type":"update_file","diff":"@@\n-x\n+z\n","path":"a.txt"}}`,
		`{"type":"apply_patch_call_output","call_id":"call_2","status":"failed","output":"a.txt does not exist"}`,
		`{"type":"apply_patch_call","status":"completed","call_id":"call_3","operation":{"type":"delete_file","path":"b.txt"}}`,
		`{"type":"apply_patch_call_output","call_id":"call_3","status":"completed"}`,
	}
	if len(wire.Input) != len(want) {
		t.Fatalf("OpenAI got %d input items, want %d\n%s", len(wire.Input), len(want), wireBody)
	}
	for index, item := range wire.Input {
		if !sameJSON(t, item, []byte(want[index])) {
			t.Errorf("input[%d] changed on OpenAI wire:\n got %s\nwant %s", index, item, want[index])
		}
	}
	if !sameJSON(t, wire.Tools, []byte(`[{"type":"shell","environment":{"type":"local","skills":[{"name":"lint","description":"Lint the repository","path":"/skills/lint"}]}},{"type":"apply_patch"}]`)) {
		t.Errorf("tools changed on OpenAI wire: %s", wire.Tools)
	}
	if !sameJSON(t, wire.ToolChoice, []byte(`{"type":"allowed_tools","mode":"auto","tools":[{"type":"shell"},{"type":"apply_patch"}]}`)) {
		t.Errorf("tool_choice changed on OpenAI wire: %s", wire.ToolChoice)
	}
}

func TestOpenAIAllowedToolsChoiceReachesProviderWireExactly(t *testing.T) {
	body := `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"function","name":"lookup"},{"type":"web_search_preview_2025_03_11"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"lookup"},{"type":"web_search_preview_2025_03_11"}]},"max_tool_calls":2}`
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	wireBody := preparedProviderBody(t, ctx)
	var wire struct {
		ToolChoice struct {
			Mode  string           `json:"mode"`
			Tools []map[string]any `json:"tools"`
			Type  string           `json:"type"`
		} `json:"tool_choice"`
	}
	if err := json.Unmarshal(wireBody, &wire); err != nil {
		t.Fatalf("decode prepared provider body: %v\n%s", err, wireBody)
	}
	if wire.ToolChoice.Type != "allowed_tools" || wire.ToolChoice.Mode != "required" || len(wire.ToolChoice.Tools) != 2 ||
		wire.ToolChoice.Tools[0]["type"] != "function" || wire.ToolChoice.Tools[0]["name"] != "lookup" ||
		wire.ToolChoice.Tools[1]["type"] != "web_search_preview_2025_03_11" {
		t.Fatalf("allowed tool choice changed on OpenAI wire: %#v\n%s", wire.ToolChoice, wireBody)
	}
}

func TestResponsesPolicyPreservesStreamObfuscationOption(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","input":"hi","stream":true,"stream_options":{"include_obfuscation":false}}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if bifrostReq.ResponsesRequest.Params.StreamOptions == nil ||
		bifrostReq.ResponsesRequest.Params.StreamOptions.IncludeObfuscation == nil ||
		*bifrostReq.ResponsesRequest.Params.StreamOptions.IncludeObfuscation {
		t.Fatalf("expected Responses include_obfuscation=false to survive conversion, got %#v", bifrostReq.ResponsesRequest.Params.StreamOptions)
	}
}

func TestOpenAIChatWebSearchOptionsReachProviderWireRequest(t *testing.T) {
	body := `{
		"model":"gpt-5-search-api",
		"messages":[{"role":"user","content":"hi"}],
		"web_search_options":{
			"search_context_size":"low",
			"user_location":{
				"type":"approximate",
				"approximate":{
					"city":"San Francisco",
					"country":"US",
					"region":"California",
					"timezone":"America/Los_Angeles"
				}
			}
		},
		"max_completion_tokens":100
	}`
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(body),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if bifrostReq.ChatRequest == nil || bifrostReq.ChatRequest.Params == nil || bifrostReq.ChatRequest.Params.WebSearchOptions == nil {
		t.Fatalf("expected Bifrost chat web_search_options, got %#v", bifrostReq.ChatRequest)
	}
	wireRequest := openaiprovider.ToOpenAIChatRequest(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), bifrostReq.ChatRequest)
	wireBytes, err := json.Marshal(wireRequest)
	if err != nil {
		t.Fatalf("marshal OpenAI Chat request: %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(wireBytes, &wire); err != nil {
		t.Fatalf("unmarshal OpenAI Chat wire request: %v\nbody=%s", err, string(wireBytes))
	}
	options, _ := wire["web_search_options"].(map[string]any)
	location, _ := options["user_location"].(map[string]any)
	approximate, _ := location["approximate"].(map[string]any)
	if options["search_context_size"] != "low" ||
		location["type"] != "approximate" ||
		approximate["city"] != "San Francisco" ||
		approximate["country"] != "US" ||
		approximate["region"] != "California" ||
		approximate["timezone"] != "America/Los_Angeles" {
		t.Fatalf("unexpected OpenAI Chat web_search_options wire body: %s", string(wireBytes))
	}
}

// TestIncludeTakesWhatOpenAIDocuments sends each value of include that OpenAI documents, some of which SDKs add
// by themselves, to a deployment of every kind. A provider that reads include gets the list as OpenAI, Azure
// and Agent Platform took it, without the tools that the values name and with a value twice. A deployment
// refuses only a value whose addition its reply would lack, and all refuse one that OpenAI does not document.
func TestIncludeTakesWhatOpenAIDocuments(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/include-values")
	const logprobs, results = `"message.output_text.logprobs"`, `"web_search_call.results"`
	for _, test := range []struct {
		deployment, api, fields string
		// logprobs and results say how the deployment refuses these values, the second beside a web search.
		logprobs, results string
	}{
		{"openai-gpt-6-luna", "gpt-6-luna", `"reasoning":{"effort":"none"},`, "", ""},
		{"azure-gpt-5.6-sol", "gpt-5.6-sol on Azure", `"reasoning":{"effort":"none"},`, "", "runs web_search"},
		{"google-cloud-muse-ember-1.1", "muse on Agent Platform", "", "", "runs web_search"},
		{"google-cloud-gemini-3.1-flash-lite", "", "", "", "include[1] is not supported on deployment google-cloud-gemini-3.1-flash-lite."},
		{"aws-kimi-k3", "", "", "", "runs web_search"},
		{"anthropic-claude-sonnet-5-5", "", "", "include[1] is not supported on deployment anthropic-claude-sonnet-5-5.", "include[1] is not supported on deployment anthropic-claude-sonnet-5-5."},
	} {
		ask := func(include, rest string) string {
			return `{"model":"deployment:` + test.deployment + `","input":"hi",` + test.fields + `"include":[` + include + `]` + rest + `}`
		}
		every := `"web_search_call.action.sources",` + results + `,"file_search_call.results","code_interpreter_call.outputs",` +
			`"computer_call_output.output.image_url","message.input_image.image_url","reasoning.encrypted_content"`
		for _, include := range []string{every, `"web_search_call.action.sources","web_search_call.action.sources"`, `"reasoning.encrypted_content","reasoning.encrypted_content"`} {
			sent, _, _ := providerBody(t, "/v1/responses", ask(include, ""))
			if test.api == "" {
				if sent["include"] != nil {
					t.Errorf("%s got the include %s", test.deployment, sent["include"])
				}
				continue
			}
			want := `[` + include + `]`
			if !strings.Contains(include, "reasoning.encrypted_content") {
				want = `[` + include + `,"reasoning.encrypted_content"]`
			}
			if string(sent["include"]) != want {
				t.Errorf("%s got the include %s, want %s", test.deployment, sent["include"], want)
			}
		}
		if test.api != "" {
			var took struct{ Include []string }
			if err := json.Unmarshal(answered(t, recorded, test.api+": every value", http.StatusOK).Request.Body, &took); err != nil {
				t.Fatal(err)
			}
			if listed := strings.TrimSuffix(strings.Join(took.Include, ","), ",message.output_text.logprobs"); listed != strings.ReplaceAll(every, `"`, "") {
				t.Errorf("%s took the include %q, want %s", test.api, listed, every)
			}
			answered(t, recorded, test.api+": a value twice", http.StatusOK)
			answered(t, recorded, test.api+": an unknown value", http.StatusBadRequest)
		}
		for _, refused := range []struct{ include, rest, want string }{
			{`"reasoning.encrypted_content",` + logprobs, "", test.logprobs},
			{`"reasoning.encrypted_content",` + results, `,"tools":[{"type":"web_search"}]`, test.results},
			{`"reasoning.encrypted_content","no.such_value"`, "", "Invalid value: 'no.such_value'. Supported values are: 'code_interpreter_call.outputs',"},
		} {
			err := requestCheckError(t, "/v1/responses", ask(refused.include, refused.rest))
			if (err == nil) != (refused.want == "") || err != nil && !strings.Contains(err.Error(), refused.want) {
				t.Errorf("%s with the include %s: %v, want %q", test.deployment, refused.include, err, refused.want)
			}
		}
	}
	sent, _, _ := providerBody(t, "/v1/responses", `{"model":"deployment:openai-gpt-6-luna","input":"hi","reasoning":{"effort":"none"},"include":[`+logprobs+`],"top_logprobs":21}`)
	if string(sent["include"]) != `[`+logprobs+`,"reasoning.encrypted_content"]` || string(sent["top_logprobs"]) != "21" {
		t.Errorf("OpenAI got the include %s and top_logprobs %s", sent["include"], sent["top_logprobs"])
	}
	// A Chat Completions deployment gets Chat's own switch for them.
	if sent, _, _ := providerBody(t, "/v1/responses", `{"model":"deployment:aws-kimi-k3","input":"hi","include":[`+logprobs+`],"top_logprobs":2}`); string(sent["logprobs"]) != "true" || string(sent["top_logprobs"]) != "2" {
		t.Errorf("Kimi got logprobs %s and top_logprobs %s", sent["logprobs"], sent["top_logprobs"])
	}
}

func TestOpenAIResponsesEncryptedReasoningSharesInputEstimate(t *testing.T) {
	cases := []struct {
		name          string
		body          string
		wantContext   int
		wantSearchCap bool
	}{
		{
			name:        "standard reasoning model",
			body:        `{"model":"provider:openai gpt-5.5","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"continue"}]},{"type":"reasoning","id":"rs_123","summary":[],"encrypted_content":"openai:acct-test:opaque-ciphertext"}],"max_output_tokens":16}`,
			wantContext: 1050000,
		},
		{
			name:        "Fast deployment context cap",
			body:        `{"model":"deployment:openai-gpt-5.5-2026-04-23-fast","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"continue"}]},{"type":"reasoning","encrypted_content":"openai:acct-test:opaque-ciphertext"}],"max_output_tokens":16}`,
			wantContext: 272000,
		},
		{
			name:          "hosted tool content is reserved per call",
			body:          `{"model":"provider:openai gpt-5.5","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"search and continue"}]},{"type":"reasoning","encrypted_content":"openai:acct-test:opaque-ciphertext"}],"tools":[{"type":"web_search"}],"max_tool_calls":3,"max_output_tokens":16}`,
			wantContext:   1050000,
			wantSearchCap: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/responses",
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			if resolution.Deployment.ContextWindowTokens != tc.wantContext {
				t.Fatalf("expected deployment context cap %d, got %d for %#v", tc.wantContext, resolution.Deployment.ContextWindowTokens, resolution.Deployment)
			}
			wantInput, known := resolution.EstimatedInputTokens()
			if !known || resolution.InputTokenLimit() != wantInput || wantInput >= tc.wantContext/2 {
				t.Fatalf("encrypted reasoning must use the shared local estimate, got %d", resolution.InputTokenLimit())
			}

			state := testPair(resolution)
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			wantHoldInput := wantInput
			if tc.wantSearchCap {
				// Each of the three calls adds one call's content, apart from the
				// submitted reasoning envelope.
				wantHoldInput += 3 * hostedCallContentTokens
			}
			if findMeterEstimateQuantity(state.Hold.Meters, billing.MeterInputTokens, strconv.Itoa(wantHoldInput)) == nil {
				t.Fatalf("expected input hold quantity %d, got %#v", wantHoldInput, state.Hold.Meters)
			}
			if got := countMeterEstimates(state.Hold.Meters, billing.MeterInputTokens); got != 1 {
				t.Fatalf("encrypted reasoning hold must not add a second input-token meter, got %d in %#v", got, state.Hold.Meters)
			}
			if tc.wantSearchCap {
				searchMeter := findMeterEstimate(state.Hold.Meters, MeterOpenAIResponsesWebSearchCalls)
				if searchMeter == nil || searchMeter.Quantity != "3" {
					t.Fatalf("expected web_search call hold quantity 3, got %#v in %#v", searchMeter, state.Hold.Meters)
				}
			}

			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			wireRequest := openaiprovider.ToOpenAIResponsesRequest(
				schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
				bifrostReq.ResponsesRequest,
			)
			wireBytes, err := json.Marshal(wireRequest)
			if err != nil {
				t.Fatalf("marshal OpenAI Responses request: %v", err)
			}
			if !strings.Contains(string(wireBytes), `"encrypted_content":"opaque-ciphertext"`) {
				t.Fatalf("encrypted reasoning input must reach OpenAI wire request, got %s", string(wireBytes))
			}

			state.Signals = &StandardSignals{Prompt: 100, Completion: 16}
			if tc.wantSearchCap {
				state.Signals = &StandardSignals{Prompt: 100, Completion: 16, WebSearch: 2}
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold must cover actual provider usage after encrypted reasoning replay: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
			}
		})
	}
}

func TestResponsesTextFormatReachesProviderWireRequest(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "openai json schema",
			body: `{"model":"provider:openai gpt-5.5","input":"hi","text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object","properties":{"ok":{"type":"boolean"}}},"strict":true}}}`,
		},
		{
			name: "anthropic json schema",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object","properties":{"ok":{"type":"boolean"}}}}}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/responses",
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			bifrostReq, err := resolution.ToBifrost(bifrostCtx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			switch resolution.Provider {
			case schemas.OpenAI:
				wire := openaiprovider.ToOpenAIResponsesRequest(
					schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
					bifrostReq.ResponsesRequest,
				)
				wireBytes, err := json.Marshal(wire)
				if err != nil {
					t.Fatalf("marshal OpenAI responses request: %v", err)
				}
				if !strings.Contains(string(wireBytes), `"text"`) || !strings.Contains(string(wireBytes), `"strict":true`) {
					t.Fatalf("expected OpenAI Responses text.format to reach wire request, got %s", wireBytes)
				}
			case schemas.Anthropic:
				body, bifrostErr := anthropicprovider.BuildAnthropicResponsesRequestBody(
					bifrostCtx,
					bifrostReq.ResponsesRequest,
					anthropicprovider.AnthropicRequestBuildConfig{Provider: schemas.Anthropic},
				)
				if bifrostErr != nil {
					t.Fatalf("BuildAnthropicResponsesRequestBody returned error: %v", bifrostErr)
				}
				if strings.Contains(string(body), `"tools"`) {
					t.Fatalf("expected direct Anthropic structured output to avoid tool emulation, got %s", body)
				}
				if !strings.Contains(string(body), `"output_config"`) || !strings.Contains(string(body), `"format"`) || !strings.Contains(string(body), `"json_schema"`) {
					t.Fatalf("expected Anthropic Responses output_config.format, got %s", body)
				}
				if strings.Contains(string(body), `"strict"`) {
					t.Fatalf("Anthropic output_config.format must not contain unsupported strict flag: %s", body)
				}
			}
		})
	}
}

func TestOpenAIPromptCacheOptionsAndBreakpointsReachWireRequest(t *testing.T) {
	// Upstream accepted each shape on Oct 10, 2026, including more than four
	// breakpoints and breakpoints on image and file blocks.
	breakpoint := `"prompt_cache_breakpoint":{"mode":"explicit"}`
	textBlocks := strings.Repeat(`{"type":"input_text","text":"hi",`+breakpoint+`},`, 5)
	options := `"prompt_cache_options":{"mode":"explicit","ttl":"30m"}`
	tests := []struct {
		name      string
		path      string
		body      string
		retention string
	}{
		{
			name:      "chat",
			path:      "/v1/chat/completions",
			body:      `{"model":"provider:openai gpt-5.6-luna","messages":[{"role":"user","content":[{"type":"text","text":"hi",` + breakpoint + `},{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="},` + breakpoint + `}]}],` + options + `,"prompt_cache_retention":"24h"}`,
			retention: "24h",
		},
		{
			name:      "responses",
			path:      "/v1/responses",
			body:      `{"model":"provider:openai gpt-5.6-luna","input":[{"role":"user","content":[` + textBlocks + `{"type":"input_image","image_url":"data:image/png;base64,aGVsbG8=",` + breakpoint + `},{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,aGVsbG8=",` + breakpoint + `}]}],` + options + `,"prompt_cache_retention":"24h"}`,
			retention: "24h",
		},
		{
			name:      "azure chat",
			path:      "/v1/chat/completions",
			body:      `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","messages":[{"role":"user","content":[{"type":"text","text":"hi",` + breakpoint + `}]}],` + options + `,"prompt_cache_retention":"in_memory"}`,
			retention: "in_memory",
		},
		{
			name:      "azure responses",
			path:      "/v1/responses",
			body:      `{"model":"deployment:azure-gpt-5.6-sol","provider":"azure","input":[{"role":"user","content":[` + strings.TrimSuffix(textBlocks, ",") + `]}],` + options + `,"prompt_cache_retention":"in_memory"}`,
			retention: "in_memory",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   tc.path,
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			var wire any
			switch tc.path {
			case "/v1/chat/completions":
				options := bifrostReq.ChatRequest.Params.PromptCacheOptions
				if options == nil || options.Mode == nil || *options.Mode != "explicit" ||
					options.TTL == nil || *options.TTL != "30m" {
					t.Fatalf("expected typed chat prompt_cache_options, got %#v", options)
				}
				if retention := bifrostReq.ChatRequest.Params.PromptCacheRetention; retention == nil || *retention != tc.retention {
					t.Fatalf("expected typed chat prompt_cache_retention, got %#v", retention)
				}
				wire = openaiprovider.ToOpenAIChatRequest(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), bifrostReq.ChatRequest)
			case "/v1/responses":
				options := bifrostReq.ResponsesRequest.Params.PromptCacheOptions
				if options == nil || options.Mode == nil || *options.Mode != "explicit" ||
					options.TTL == nil || *options.TTL != "30m" {
					t.Fatalf("expected typed Responses prompt_cache_options, got %#v", options)
				}
				if retention := bifrostReq.ResponsesRequest.Params.PromptCacheRetention; retention == nil || *retention != tc.retention {
					t.Fatalf("expected typed Responses prompt_cache_retention, got %#v", retention)
				}
				wire = openaiprovider.ToOpenAIResponsesRequest(
					schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
					bifrostReq.ResponsesRequest,
				)
			}
			wireBytes, err := json.Marshal(wire)
			if err != nil {
				t.Fatalf("marshal OpenAI wire request: %v", err)
			}
			if !strings.Contains(string(wireBytes), options) ||
				strings.Count(string(wireBytes), breakpoint) != strings.Count(tc.body, breakpoint) ||
				!strings.Contains(string(wireBytes), `"prompt_cache_retention":"`+tc.retention+`"`) {
				t.Fatalf("wire prompt cache fields were not preserved: %s", wireBytes)
			}
		})
	}
}

func TestOpenAIPromptCacheFieldsReachTheWire(t *testing.T) {
	for _, tc := range []struct {
		body   string
		fields []string
	}{
		{
			body:   `{"model":"provider:openai gpt-5.6-luna","input":"hi","prompt_cache_options":{"mode":"implicit","ttl":"30m"}}`,
			fields: []string{`"mode":"implicit"`, `"ttl":"30m"`},
		},
		{
			body:   `{"model":"provider:openai gpt-5.6-luna","input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit","ttl":"30m"}}]}]}`,
			fields: []string{`"prompt_cache_breakpoint":{"mode":"explicit","ttl":"30m"}`},
		},
	} {
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{
			Method: "POST",
			Path:   "/v1/responses",
			Body:   []byte(tc.body),
		})
		if err != nil {
			t.Fatalf("ResolveRequest returned error: %v", err)
		}
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		if err := ValidateRequest(state); err != nil {
			t.Fatalf("documented cache fields were rejected: %v", err)
		}
		bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
		if err != nil {
			t.Fatalf("ToBifrost returned error: %v", err)
		}
		wireBytes, err := json.Marshal(openaiprovider.ToOpenAIResponsesRequest(
			schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
			bifrostReq.ResponsesRequest,
		))
		if err != nil {
			t.Fatalf("marshal OpenAI Responses request: %v", err)
		}
		for _, field := range tc.fields {
			if !strings.Contains(string(wireBytes), field) {
				t.Fatalf("documented cache field %s was not preserved: %s", field, wireBytes)
			}
		}
	}
}

// Every deployment checks the modes and lifetimes of a prompt cache, also one that takes no such setting, because
// a write's price follows its lifetime.
func TestOpenAIPromptCachingRejectsUnrepresentableShapes(t *testing.T) {
	const chat, responses = "/v1/chat/completions", "/v1/responses"
	const luna, claude = "provider:openai gpt-5.6-luna", "deployment:anthropic-claude-sonnet-5"
	for _, tc := range []struct{ path, model, fields, want string }{
		{responses, luna, `"input":"hi","prompt_cache_options":{"mode":1}`, "prompt_cache_options.mode has an invalid type or value"},
		{chat, luna, `"messages":[{"role":"user","content":"hi"}],"prompt_cache_options":{"ttl":30}`, "prompt_cache_options.ttl has an invalid type or value"},
		{responses, luna, `"input":"hi","prompt_cache_options":{"mode":"explicit","future":true}`, "Unknown parameter: 'prompt_cache_options.future'."},
		{responses, luna, `"input":"hi","prompt_cache_options":{"mode":"future"}`, "mode must be implicit or explicit"},
		{chat, luna, `"messages":[{"role":"user","content":"hi"}],"prompt_cache_options":{"ttl":"2h"}`, "prompt_cache_options.ttl must be 30m or 12h"},
		{chat, luna, `"messages":[{"role":"user","prompt_cache_breakpoint":{"mode":"explicit"},"content":"hi"}]`, "Unknown parameter: 'messages[0].prompt_cache_breakpoint'."},
		{responses, luna, `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"future"}}]}]`, "breakpoint.mode must be explicit"},
		{responses, luna, `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit","ttl":"1h"}}]}]`, "prompt_cache_breakpoint.ttl must be 30m or 12h"},
		{responses, luna, `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":1}}]}]`, "prompt_cache_breakpoint"},
		{chat, claude, `"messages":[{"role":"user","content":[{"type":"text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit","ttl":"1h"}}]}]`, "prompt_cache_breakpoint.ttl must be 30m or 12h"},
	} {
		if err := requestCheckError(t, tc.path, `{"model":"`+tc.model+`",`+tc.fields+`}`); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s on %s: got %v, want %q", tc.fields, tc.model, err, tc.want)
		}
	}
}

// Codex sends a prompt cache key and parallel_tool_calls: true with every request. Every
// deployment takes both, and the key reaches only the deployments whose provider keeps a cache for
// each key: OpenAI's models, and DeepSeek's on Azure (azure/prompt-cache-key-other-models).
func TestCodexCacheKeyAndParallelCallsWorkOnEveryDeployment(t *testing.T) {
	tool := `{"type":"function","name":"lookup","parameters":{"type":"object"}}`
	chatTool := `{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}`
	for _, tc := range []struct {
		model string
		keyed bool
	}{
		{"provider:openai gpt-5.5", true},
		{"deployment:azure-gpt-5.6-sol", true},
		{"deployment:azure-deepseek-v4-pro", true},
		{"deployment:azure-minimax-m3-v1-fireworks-hosted-us", false},
		{"deployment:azure-gpt-oss-120b-v1", false},
		{"deployment:anthropic-claude-sonnet-4-6", false},
		{"deployment:azure-claude-opus-4-8-v1-anthropic-hosted", false},
		{"deployment:chutes-glm-5.2", false},
	} {
		for _, request := range []struct{ path, body string }{
			{"/v1/responses", `{"model":"` + tc.model + `","input":"hi","tools":[` + tool + `],"parallel_tool_calls":true,"prompt_cache_key":"tenant-a","max_output_tokens":64}`},
			{"/v1/chat/completions", `{"model":"` + tc.model + `","messages":[{"role":"user","content":"hi"}],"tools":[` + chatTool + `],"parallel_tool_calls":true,"prompt_cache_key":"tenant-a","max_completion_tokens":64}`},
		} {
			t.Run(tc.model+request.path, func(t *testing.T) {
				fields, _, _ := providerBody(t, request.path, request.body)
				if _, sent := fields["prompt_cache_key"]; sent != tc.keyed {
					t.Fatalf("prompt_cache_key sent: %t", sent)
				}
				// true is every provider's default.
				if _, sent := fields["parallel_tool_calls"]; sent {
					t.Fatal("parallel_tool_calls: true reached the provider")
				}
			})
		}
	}
}

// Codex's web search asks for cached pages unless live search is on. Claude searches only the live
// web, so it takes the tool only with live access.
func TestClaudeWebSearchTakesOnlyLiveAccess(t *testing.T) {
	body := func(access string) string {
		return `{"model":"deployment:anthropic-claude-sonnet-5","input":"hi","tools":[{"type":"web_search","external_web_access":` + access + `}],"max_output_tokens":64}`
	}
	fields, _, _ := providerBody(t, "/v1/responses", body("true"))
	var tools []map[string]json.RawMessage
	if err := json.Unmarshal(fields["tools"], &tools); err != nil || len(tools) != 1 {
		t.Fatalf("tools: %s", fields["tools"])
	}
	if _, sent := tools[0]["external_web_access"]; sent || string(tools[0]["type"]) != `"web_search_20250305"` {
		t.Fatalf("web search tool: %v", tools[0])
	}
	if err := requestCheckError(t, "/v1/responses", body("false")); err == nil || !strings.Contains(err.Error(), "tools[0].external_web_access is not supported on deployment anthropic-claude-sonnet-5.") {
		t.Fatalf("cached-only web search on Claude: %v", err)
	}
}

// Fields that only Claude has reach it through both interfaces, with values that Claude itself checks.
func TestClaudesOwnParametersReachTheProviderRequest(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
	}{
		{
			name: "chat",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"temperature":1.1,"top_k":0,"stop_sequences":["END"],"context_management":{"edits":[{"type":"clear_tool_uses_20250919","exclude_tools":["preserve"]}]}}`,
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","temperature":1.1,"top_k":0,"stop_sequences":["END"],"context_management":{"edits":[{"type":"compact_20260112","instructions":"keep a compact summary"}]}}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   tc.path,
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			switch tc.path {
			case "/v1/chat/completions":
				if bifrostReq.ChatRequest.Params.TopK == nil || *bifrostReq.ChatRequest.Params.TopK != 0 {
					t.Fatalf("expected Bifrost chat top_k=0, got %#v", bifrostReq.ChatRequest.Params.TopK)
				}
				if !slices.Equal(bifrostReq.ChatRequest.Params.Stop, []string{"END"}) {
					t.Fatalf("expected Bifrost chat stop_sequences alias to set stop, got %#v", bifrostReq.ChatRequest.Params.Stop)
				}
				if len(bifrostReq.ChatRequest.Params.ContextManagement) == 0 {
					t.Fatalf("expected Bifrost chat context_management to be retained")
				}
				wireReq, err := anthropicprovider.ToAnthropicChatRequest(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), bifrostReq.ChatRequest)
				if err != nil {
					t.Fatalf("ToAnthropicChatRequest returned error: %v", err)
				}
				if wireReq.TopK == nil || *wireReq.TopK != 0 {
					t.Fatalf("expected Anthropic chat top_k=0, got %#v", wireReq.TopK)
				}
				if wireReq.Temperature == nil || *wireReq.Temperature != 1.1 {
					t.Fatalf("expected the temperature on the wire, got %#v", wireReq.Temperature)
				}
				if !slices.Equal(wireReq.StopSequences, []string{"END"}) {
					t.Fatalf("expected Anthropic chat stop_sequences, got %#v", wireReq.StopSequences)
				}
				if wireReq.ContextManagement == nil || len(wireReq.ContextManagement.Edits) != 1 {
					t.Fatalf("expected Anthropic chat context_management, got %#v", wireReq.ContextManagement)
				}
			case "/v1/responses":
				if bifrostReq.ResponsesRequest.Params.ExtraParams["top_k"] != 0 {
					t.Fatalf("expected Responses top_k=0 provider extra, got %#v", bifrostReq.ResponsesRequest.Params.ExtraParams)
				}
				if got, _ := bifrostReq.ResponsesRequest.Params.ExtraParams["stop"].([]string); !slices.Equal(got, []string{"END"}) {
					t.Fatalf("expected Responses stop provider extra, got %#v", bifrostReq.ResponsesRequest.Params.ExtraParams)
				}
				if _, ok := bifrostReq.ResponsesRequest.Params.ExtraParams["context_management"]; !ok {
					t.Fatalf("expected Responses context_management provider extra, got %#v", bifrostReq.ResponsesRequest.Params.ExtraParams)
				}
				wire, bifrostErr := anthropicprovider.BuildAnthropicResponsesRequestBody(
					schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
					bifrostReq.ResponsesRequest,
					anthropicprovider.AnthropicRequestBuildConfig{Provider: schemas.Anthropic},
				)
				if bifrostErr != nil {
					t.Fatalf("BuildAnthropicResponsesRequestBody returned error: %v", bifrostErr)
				}
				var wireBody map[string]any
				if err := json.Unmarshal(wire, &wireBody); err != nil {
					t.Fatalf("failed to unmarshal Anthropic responses wire body: %v\nbody=%s", err, string(wire))
				}
				if wireBody["top_k"] != float64(0) {
					t.Fatalf("expected Anthropic responses top_k=0, got %#v", wireBody["top_k"])
				}
				if wireBody["temperature"] != 1.1 {
					t.Fatalf("expected the temperature on the wire, got %#v", wireBody["temperature"])
				}
				if stops, ok := wireBody["stop_sequences"].([]any); !ok || len(stops) != 1 || stops[0] != "END" {
					t.Fatalf("expected Anthropic responses stop_sequences, got %#v", wireBody["stop_sequences"])
				}
				contextManagement, _ := wireBody["context_management"].(map[string]any)
				edits, _ := contextManagement["edits"].([]any)
				if len(edits) != 1 {
					t.Fatalf("expected Anthropic responses context_management edit, got %#v", contextManagement)
				}
			}
		})
	}
}

func TestAnthropicTaskBudgetReachesProviderRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "chat",
			path: "/v1/chat/completions",
			body: `{"model":"deployment:anthropic-claude-opus-4-7","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16,"task_budget":{"type":"tokens","total":20000,"remaining":19000}}`,
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: `{"model":"deployment:anthropic-claude-opus-4-7","input":"hi","max_output_tokens":16,"task_budget":{"type":"tokens","total":20000,"remaining":19000}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   tc.path,
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			switch tc.path {
			case "/v1/chat/completions":
				if bifrostReq.ChatRequest.Params.TaskBudget == nil ||
					bifrostReq.ChatRequest.Params.TaskBudget.Type != "tokens" ||
					bifrostReq.ChatRequest.Params.TaskBudget.Total != 20000 ||
					bifrostReq.ChatRequest.Params.TaskBudget.Remaining == nil ||
					*bifrostReq.ChatRequest.Params.TaskBudget.Remaining != 19000 {
					t.Fatalf("unexpected Bifrost chat task_budget: %#v", bifrostReq.ChatRequest.Params.TaskBudget)
				}
				wireReq, err := anthropicprovider.ToAnthropicChatRequest(
					schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
					bifrostReq.ChatRequest,
				)
				if err != nil {
					t.Fatalf("ToAnthropicChatRequest returned error: %v", err)
				}
				if wireReq.OutputConfig == nil || wireReq.OutputConfig.TaskBudget == nil ||
					wireReq.OutputConfig.TaskBudget.Total != 20000 || wireReq.OutputConfig.TaskBudget.Remaining == nil ||
					*wireReq.OutputConfig.TaskBudget.Remaining != 19000 {
					t.Fatalf("unexpected Anthropic chat output_config.task_budget: %#v", wireReq.OutputConfig)
				}
			case "/v1/responses":
				if _, ok := bifrostReq.ResponsesRequest.Params.ExtraParams["task_budget"]; !ok {
					t.Fatalf("task_budget was lost from Responses provider extras: %#v", bifrostReq.ResponsesRequest.Params.ExtraParams)
				}
				wire, bifrostErr := anthropicprovider.BuildAnthropicResponsesRequestBody(
					schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
					bifrostReq.ResponsesRequest,
					anthropicprovider.AnthropicRequestBuildConfig{Provider: schemas.Anthropic},
				)
				if bifrostErr != nil {
					t.Fatalf("BuildAnthropicResponsesRequestBody returned error: %v", bifrostErr)
				}
				var wireBody map[string]any
				if err := json.Unmarshal(wire, &wireBody); err != nil {
					t.Fatalf("failed to unmarshal Anthropic Responses wire body: %v", err)
				}
				outputConfig, _ := wireBody["output_config"].(map[string]any)
				taskBudget, _ := outputConfig["task_budget"].(map[string]any)
				if taskBudget["type"] != "tokens" || taskBudget["total"] != float64(20000) || taskBudget["remaining"] != float64(19000) {
					t.Fatalf("unexpected Anthropic Responses output_config.task_budget: %#v", outputConfig)
				}
			}
		})
	}
}

// A request without max_tool_calls sends twice the calls that its hold covers,
// so the hold is never less than half of what the calls can cost.
func TestResponsesHostedToolsWithoutACapSendNone(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		provider schemas.ModelProvider
		meterKey string
	}{
		{
			name:     "openai top-level max_tool_calls",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"auto"}`,
			provider: schemas.OpenAI,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "openai required hosted tool",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"required"}`,
			provider: schemas.OpenAI,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "openai versioned allowed tool_choice",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview_2025_03_11"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search_preview_2025_03_11"}]}}`,
			provider: schemas.OpenAI,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "openai stable version",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview_2025_03_11"}],"tool_choice":"auto"}`,
			provider: schemas.OpenAI,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "anthropic per-tool max_uses",
			body:     `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"auto"}`,
			provider: schemas.Anthropic,
			meterKey: meterAnthropicWebSearchCalls,
		},
		{
			name:     "anthropic required hosted tool",
			body:     `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"required"}`,
			provider: schemas.Anthropic,
			meterKey: meterAnthropicWebSearchCalls,
		},
		{
			name:     "azure claude hosted tool",
			body:     `{"model":"deployment:azure-claude-opus-4-8-v1-anthropic-hosted","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"auto"}`,
			provider: schemas.Azure,
			meterKey: meterAnthropicWebSearchCalls,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/responses",
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			if bifrostReq.ResponsesRequest == nil {
				t.Fatalf("expected responses request, got %#v", bifrostReq)
			}
			// The provider receives no cap that the client did not send.
			if cap := bifrostReq.ResponsesRequest.Params.MaxToolCalls; cap != nil {
				t.Fatalf("max_tool_calls = %d, want none", *cap)
			}
			if tc.provider != schemas.OpenAI {
				if len(bifrostReq.ResponsesRequest.Params.Tools) != 1 ||
					bifrostReq.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch == nil ||
					bifrostReq.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch.MaxUses != nil {
					t.Fatalf("Claude search tools = %#v, want no max_uses", bifrostReq.ResponsesRequest.Params.Tools)
				}
				wire, bifrostErr := anthropicprovider.BuildAnthropicResponsesRequestBody(
					schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
					bifrostReq.ResponsesRequest,
					anthropicprovider.AnthropicRequestBuildConfig{Provider: schemas.Anthropic},
				)
				if bifrostErr != nil {
					t.Fatalf("BuildAnthropicResponsesRequestBody returned error: %v", bifrostErr)
				}
				if strings.Contains(string(wire), `"max_uses"`) {
					t.Fatalf("Claude wire has a max_uses that the client did not send: %s", string(wire))
				}
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			meter := findMeterEstimate(state.Hold.Meters, tc.meterKey)
			if meter == nil || meter.Quantity != "10" || !meter.HoldRequired {
				t.Fatalf("expected hold meter %s quantity 10, got %#v in %#v", tc.meterKey, meter, state.Hold.Meters)
			}
		})
	}
}

func TestAnthropicResponsesExplicitMaxToolCallsBecomesMaxUses(t *testing.T) {
	for _, model := range []string{"deployment:anthropic-claude-sonnet-4-6", "deployment:azure-claude-opus-4-8-v1-anthropic-hosted"} {
		t.Run(model, func(t *testing.T) { testExplicitMaxToolCallsBecomesMaxUses(t, model) })
	}
}

func testExplicitMaxToolCallsBecomesMaxUses(t *testing.T, model string) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"` + model + `","input":"hi","max_tool_calls":3,"tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"auto"}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if len(bifrostReq.ResponsesRequest.Params.Tools) != 1 ||
		bifrostReq.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch == nil ||
		bifrostReq.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch.MaxUses == nil ||
		*bifrostReq.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch.MaxUses != 3 {
		t.Fatalf("expected max_tool_calls=3 to become Anthropic max_uses=3, got %#v", bifrostReq.ResponsesRequest.Params.Tools)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	meter := findMeterEstimate(state.Hold.Meters, meterAnthropicWebSearchCalls)
	if meter == nil || meter.Quantity != "3" || !meter.HoldRequired {
		t.Fatalf("expected Anthropic hold meter quantity 3, got %#v in %#v", meter, state.Hold.Meters)
	}
}

func TestAnthropicResponsesWebFetchOmittedCapSendsNoCap(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"Fetch https://example.com and summarize it.","cache_control":{"type":"ephemeral","ttl":"1h"},"tools":[{"type":"web_fetch_20250910","name":"web_fetch","max_content_tokens":1000}],"max_output_tokens":64}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if len(bifrostReq.ResponsesRequest.Params.Tools) != 1 ||
		bifrostReq.ResponsesRequest.Params.Tools[0].ResponsesToolWebFetch == nil ||
		bifrostReq.ResponsesRequest.Params.Tools[0].ResponsesToolWebFetch.MaxUses != nil {
		t.Fatalf("Claude fetch tools = %#v, want no max_uses", bifrostReq.ResponsesRequest.Params.Tools)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	if findMeterEstimate(state.Hold.Meters, meterAnthropicWebSearchCalls) != nil {
		t.Fatalf("web_fetch must not reserve Anthropic web-search call meters, got %#v", state.Hold.Meters)
	}
	req := anthropicAdapterContextForState(state)
	if got := anthropicHostedContentHoldTokens(req); got != 1000 {
		t.Fatalf("expected one fetch's max_content_tokens, got %d", got)
	}
	if iterations := anthropicSamplingIterationLimit(req); iterations != 10 {
		t.Fatalf("sampling passes = %d, want 10", iterations)
	}
	// The tenth pass reads the input and nine fetches, which the cache writes once. The nine
	// passes before it read their own input from the cache: nine inputs and 36 fetches.
	first := req.InputTokenLimit
	cacheWriteMeter := findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens)
	if cacheWriteMeter == nil || cacheWriteMeter.Quantity != strconv.Itoa(first+9*1000) {
		t.Fatalf("expected distinct web_fetch material once at the write rate, got %#v", state.Hold.Meters)
	}
	assertMeterQuantity(t, state.Hold.Meters, billing.MeterCachedInputTokens, strconv.Itoa(9*first+36*1000))
	if findMeterEstimate(state.Hold.Meters, billing.MeterInputTokens) != nil {
		t.Fatalf("ordinary input must not duplicate the higher cache-write hold, got %#v", state.Hold.Meters)
	}
	assertMeterQuantity(t, state.Hold.Meters, billing.MeterOutputTokens, strconv.Itoa(req.OutputTokenLimit))
	state.Signals = &StandardSignals{
		Prompt:       resolution.InputTokenLimit() + 1000*defaultResponsesHostedToolCalls,
		Completion:   resolution.OutputTokenLimit(),
		CacheWrite1h: resolution.InputTokenLimit() + 1000*defaultResponsesHostedToolCalls,
		WebSearch:    defaultResponsesHostedToolCalls,
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if findMeterEstimate(state.FinalMeters, meterAnthropicWebSearchCalls) != nil {
		t.Fatalf("web_fetch final price must not include Anthropic web-search call meters, got %#v", state.FinalMeters)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover token-priced Anthropic web_fetch final cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
}

func TestResponsesHostedToolsDoNotInjectCapWhenToolChoicePrecludesHostedCalls(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		provider schemas.ModelProvider
		meterKey string
	}{
		{
			name:     "openai",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"none"}`,
			provider: schemas.OpenAI,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "anthropic",
			body:     `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"none"}`,
			provider: schemas.Anthropic,
			meterKey: meterAnthropicWebSearchCalls,
		},
		{
			name:     "openai selected function",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"},{"type":"function","name":"lookup"}],"tool_choice":{"type":"function","name":"lookup"}}`,
			provider: schemas.OpenAI,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "anthropic selected function",
			body:     `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"},{"type":"function","name":"lookup"}],"tool_choice":{"type":"function","name":"lookup"}}`,
			provider: schemas.Anthropic,
			meterKey: meterAnthropicWebSearchCalls,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/responses",
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			switch tc.provider {
			case schemas.OpenAI:
				if bifrostReq.ResponsesRequest.Params.MaxToolCalls != nil {
					t.Fatalf("expected OpenAI max_tool_calls to remain omitted, got %#v", bifrostReq.ResponsesRequest.Params.MaxToolCalls)
				}
			case schemas.Anthropic:
				webSearchTool := (*schemas.ResponsesTool)(nil)
				for i := range bifrostReq.ResponsesRequest.Params.Tools {
					if bifrostReq.ResponsesRequest.Params.Tools[i].ResponsesToolWebSearch != nil {
						webSearchTool = &bifrostReq.ResponsesRequest.Params.Tools[i]
					}
				}
				if webSearchTool == nil || webSearchTool.ResponsesToolWebSearch.MaxUses != nil {
					t.Fatalf("expected Anthropic max_uses to remain omitted, got %#v", bifrostReq.ResponsesRequest.Params.Tools)
				}
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			if meter := findMeterEstimate(state.Hold.Meters, tc.meterKey); meter != nil {
				t.Fatalf("expected no hosted-tool hold meter for tool_choice none, got %#v in %#v", meter, state.Hold.Meters)
			}
			state.Signals = &StandardSignals{Prompt: 1, WebSearch: 1}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if meter := findMeterEstimate(state.FinalMeters, tc.meterKey); meter != nil {
				t.Fatalf("expected no hosted-tool final meter when tool_choice precludes hosted calls, got %#v in %#v", meter, state.FinalMeters)
			}
		})
	}
}

func TestAnthropicResponsesWebFetchToolChoiceNoneDoesNotReserveContentHeadroom(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body: []byte(`{
			"model":"deployment:anthropic-claude-sonnet-4-6",
			"input":"Summarize https://example.com/article.",
			"tools":[{"type":"web_fetch_20250910","name":"web_fetch","max_content_tokens":1000}],
			"tool_choice":"none",
			"max_tool_calls":2,
			"max_output_tokens":64
		}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	if meter := findMeterEstimateQuantity(state.Hold.Meters, billing.MeterInputTokens, "2000"); meter != nil {
		t.Fatalf("tool_choice none must not reserve web_fetch content headroom, got %#v in %#v", meter, state.Hold.Meters)
	}
}

// A choice names the function or the custom tool that it forces. OpenAI refuses one that does not, and other
// providers would let the model choose.
func TestToolChoicesNameTheirTool(t *testing.T) {
	const chat, responses = "/v1/chat/completions", "/v1/responses"
	prompts := map[string]string{
		chat:      `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look"}}]`,
		responses: `"input":"hi","tools":[{"type":"web_search"},{"type":"function","name":"look"}]`,
	}
	for _, tc := range []struct{ path, choice, missing string }{
		{chat, `{"type":"function"}`, "tool_choice.function"},
		{chat, `{"type":"function","function":{"name":""}}`, "tool_choice.function.name"},
		{chat, `{"type":"custom","custom":{}}`, "tool_choice.custom.name"},
		{chat, `{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{}}]}}`, "tool_choice.allowed_tools.tools[0].function.name"},
		{responses, `{"type":"function"}`, "tool_choice.name"},
		{responses, `{"type":"custom","name":null}`, "tool_choice.name"},
		{responses, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"},{"type":"function"}]}`, "tool_choice.tools[1].name"},
		{responses, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"custom"}]}`, "tool_choice.tools[0].name"},
	} {
		for _, model := range []string{"provider:openai gpt-5.5", "deployment:anthropic-claude-sonnet-4-6", "deployment:aws-kimi-k3"} {
			err := requestCheckError(t, tc.path, `{"model":"`+model+`",`+prompts[tc.path]+`,"tool_choice":`+tc.choice+`}`)
			if want := "Missing required parameter: '" + tc.missing + "'."; err == nil || err.Error() != want {
				t.Errorf("%s on %s: %v, want %q", tc.choice, model, err, want)
			}
		}
	}
}

func TestResponsesWithoutAHostedToolCapHoldTenCallsAndSettleAll(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		meterKey string
	}{
		{
			name:     "openai",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"auto"}`,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "openai required",
			body:     `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"tool_choice":"required"}`,
			meterKey: MeterOpenAIResponsesWebSearchPreviewCalls,
		},
		{
			name:     "anthropic",
			body:     `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"auto"}`,
			meterKey: meterAnthropicWebSearchCalls,
		},
		{
			name:     "anthropic required",
			body:     `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"tool_choice":"required"}`,
			meterKey: meterAnthropicWebSearchCalls,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/responses",
				Body:   []byte(tc.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			holdMeter := findMeterEstimate(state.Hold.Meters, tc.meterKey)
			if holdMeter == nil || holdMeter.Quantity != "10" || !holdMeter.HoldRequired {
				t.Fatalf("expected omitted cap to reserve ten hosted calls, got %#v in %#v", holdMeter, state.Hold.Meters)
			}

			state.Signals = &StandardSignals{Prompt: 1, WebSearch: defaultResponsesHostedToolCalls}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			finalMeter := findMeterEstimate(state.FinalMeters, tc.meterKey)
			if finalMeter == nil || finalMeter.Quantity != "10" || finalMeter.HoldRequired {
				t.Fatalf("expected ten final hosted calls, got %#v in %#v", finalMeter, state.FinalMeters)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold must cover omitted-cap final hosted-tool charge: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
			}

			// The provider received no cap, so the model can call more, and every call settles.
			state.Signals = &StandardSignals{Prompt: 1, WebSearch: 4 * defaultResponsesHostedToolCalls}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			finalMeter = findMeterEstimate(state.FinalMeters, tc.meterKey)
			if finalMeter == nil || finalMeter.Quantity != "40" || state.BifrostError != nil {
				t.Fatalf("expected forty hosted calls to settle, got %#v in %#v", finalMeter, state.FinalMeters)
			}
			if compareMoneyStrings(holdMeter.AmountUSD, finalMeter.AmountUSD) >= 0 {
				t.Fatalf("forty calls must cost more than the ten that the hold reserved: hold=%s final=%s", holdMeter.AmountUSD, finalMeter.AmountUSD)
			}
		})
	}
}

func TestResponsesPolicyForwardsAnthropicCacheControl(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body: []byte(`{
			"model":"deployment:anthropic-claude-sonnet-4-6",
			"input":[{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral","ttl":"5m"}}]}],
			"cache_control":{"type":"ephemeral","ttl":"1h"},
			"tools":[{"type":"function","name":"lookup","cache_control":{"type":"ephemeral"}}]
		}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if bifrostReq.ResponsesRequest.Params.ExtraParams == nil || bifrostReq.ResponsesRequest.Params.ExtraParams["cache_control"] == nil {
		t.Fatalf("expected top-level cache_control to be forwarded through ExtraParams, got %#v", bifrostReq.ResponsesRequest.Params.ExtraParams)
	}
	if len(bifrostReq.ResponsesRequest.Input) != 1 ||
		bifrostReq.ResponsesRequest.Input[0].Content == nil ||
		len(bifrostReq.ResponsesRequest.Input[0].Content.ContentBlocks) != 1 ||
		bifrostReq.ResponsesRequest.Input[0].Content.ContentBlocks[0].CacheControl == nil {
		t.Fatalf("expected input content block cache_control to survive conversion, got %#v", bifrostReq.ResponsesRequest.Input)
	}
	if len(bifrostReq.ResponsesRequest.Params.Tools) != 1 || bifrostReq.ResponsesRequest.Params.Tools[0].CacheControl == nil {
		t.Fatalf("expected tool cache_control to survive conversion, got %#v", bifrostReq.ResponsesRequest.Params.Tools)
	}
}

func TestResponsesPolicySanitizesMetadataBeforeUpstream(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","input":"hi","metadata":{"tenant":"test"}}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	bifrostReq, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if bifrostReq.ResponsesRequest.Params.Metadata != nil {
		t.Fatalf("expected metadata to be sanitized before upstream, got %#v", bifrostReq.ResponsesRequest.Params.Metadata)
	}
}

func TestResponsesPolicyMaxToolCallsScalesWebSearchHold(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"max_tool_calls":3}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	found := false
	for _, meter := range state.Hold.Meters {
		if meter.MeterKey == MeterOpenAIResponsesWebSearchPreviewCalls {
			found = true
			if meter.Quantity != "3" || !meter.HoldRequired {
				t.Fatalf("expected web search hold quantity 3, got %#v", meter)
			}
		}
	}
	if !found {
		t.Fatalf("expected web search preview hold meter in %#v", state.Hold.Meters)
	}
}

func TestOpenAIResponsesPricesActualHostedToolUsageAboveHold(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"web_search_preview"}],"max_tool_calls":1}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	state.Signals = &StandardSignals{Prompt: 1, WebSearch: 3}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if calls := actualWebSearchCalls(state); calls != 3 {
		t.Fatalf("expected telemetry to retain three observed calls, got %d", calls)
	}
	searchMeter := findMeterEstimate(state.FinalMeters, MeterOpenAIResponsesWebSearchPreviewCalls)
	if searchMeter == nil {
		t.Fatalf("expected final web search preview meter in %#v", state.FinalMeters)
	}
	if searchMeter.Quantity != "3" || searchMeter.HoldRequired {
		t.Fatalf("expected final pricing to include all observed web search calls, got %#v", searchMeter)
	}
	if state.BifrostError != nil || state.UpstreamCostUSD == billing.ZeroChargeUSD {
		t.Fatalf("actual hosted-tool usage did not settle normally: %#v", state)
	}
}

func TestResponsesIngestionTracksActualWebSearchCalls(t *testing.T) {
	adapter := OpenAIAdapter{}
	numSearchQueries := 2
	state := &State{}
	resp := &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Usage: &schemas.ResponsesResponseUsage{
			OutputTokensDetails: &schemas.ResponsesResponseOutputTokens{NumSearchQueries: &numSearchQueries},
		},
	}}
	if err := adapter.IngestResponse(state, resp, nil); err != nil {
		t.Fatalf("IngestResponse returned error: %v", err)
	}
	signals, ok := state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 2 {
		t.Fatalf("expected two web search calls from usage, got %#v", state.Signals)
	}

	webSearchType := schemas.ResponsesMessageTypeWebSearchCall
	state = &State{}
	resp = &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Output: []schemas.ResponsesMessage{
			{Type: &webSearchType},
			{Type: &webSearchType},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage)},
		},
	}}
	if err := adapter.IngestResponse(state, resp, nil); err != nil {
		t.Fatalf("IngestResponse returned error: %v", err)
	}
	signals, ok = state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 2 {
		t.Fatalf("expected two web search calls from output items, got %#v", state.Signals)
	}

	numSearchQueries = 2
	state = &State{}
	resp = &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Usage: &schemas.ResponsesResponseUsage{
			OutputTokensDetails: &schemas.ResponsesResponseOutputTokens{NumSearchQueries: &numSearchQueries},
		},
		Output: []schemas.ResponsesMessage{
			{Type: &webSearchType},
			{Type: &webSearchType},
		},
	}}
	if err := adapter.IngestResponse(state, resp, nil); err != nil {
		t.Fatalf("IngestResponse usage plus anonymous output returned error: %v", err)
	}
	signals, ok = state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 2 {
		t.Fatalf("expected usage count to avoid anonymous output double-counting, got %#v", state.Signals)
	}

	numSearchQueries = 1
	firstItemID := "ws_1"
	secondItemID := "ws_2"
	state = &State{}
	resp = &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Usage: &schemas.ResponsesResponseUsage{
			OutputTokensDetails: &schemas.ResponsesResponseOutputTokens{NumSearchQueries: &numSearchQueries},
		},
		Output: []schemas.ResponsesMessage{
			{ID: &firstItemID, Type: &webSearchType},
			{ID: &secondItemID, Type: &webSearchType},
		},
	}}
	if err := adapter.IngestResponse(state, resp, nil); err != nil {
		t.Fatalf("IngestResponse usage plus identified output returned error: %v", err)
	}
	signals, ok = state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 2 {
		t.Fatalf("expected identified output calls to preserve conservative count when usage is lower, got %#v", state.Signals)
	}

	itemID := "ws_1"
	state = &State{}
	for _, eventType := range []schemas.ResponsesStreamResponseType{
		schemas.ResponsesStreamResponseTypeWebSearchCallInProgress,
		schemas.ResponsesStreamResponseTypeWebSearchCallSearching,
	} {
		if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
			BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:   eventType,
				ItemID: &itemID,
			},
		}); err != nil {
			t.Fatalf("IngestChunk non-billable search event returned error: %v", err)
		}
	}
	if calls := actualWebSearchCalls(state); calls != 0 {
		t.Fatalf("expected in-progress/searching events not to count as billable search calls, got %d", calls)
	}

	completedStatus := "completed"
	webFetchType := schemas.ResponsesMessageTypeWebFetchCall
	state = &State{}
	if err := adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Output: []schemas.ResponsesMessage{{ID: &itemID, Type: &webFetchType, Status: &completedStatus}},
	}}, nil); err != nil {
		t.Fatalf("IngestResponse completed web fetch returned error: %v", err)
	}
	if calls := actualWebSearchCalls(state); calls != 0 {
		t.Fatalf("expected completed web fetch not to count as billable search call, got %d", calls)
	}

	state = &State{}
	if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
		BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:   schemas.ResponsesStreamResponseTypeWebFetchCallCompleted,
			ItemID: &itemID,
			Item:   &schemas.ResponsesMessage{ID: &itemID, Type: &webFetchType, Status: &completedStatus},
		},
	}); err != nil {
		t.Fatalf("IngestChunk completed web fetch returned error: %v", err)
	}
	if calls := actualWebSearchCalls(state); calls != 0 {
		t.Fatalf("expected completed web fetch stream event not to count as billable search call, got %d", calls)
	}

	failedStatus := "failed"
	state = &State{}
	if err := adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Output: []schemas.ResponsesMessage{{ID: &itemID, Type: &webSearchType, Status: &failedStatus}},
	}}, nil); err != nil {
		t.Fatalf("IngestResponse failed web search returned error: %v", err)
	}
	if calls := actualWebSearchCalls(state); calls != 0 {
		t.Fatalf("expected failed output web search not to count as billable search call, got %d", calls)
	}

	inProgressStatus := "in_progress"
	state = &State{}
	if err := adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Output: []schemas.ResponsesMessage{{ID: &itemID, Type: &webSearchType, Status: &inProgressStatus}},
	}}, nil); err != nil {
		t.Fatalf("IngestResponse in-progress web search returned error: %v", err)
	}
	if calls := actualWebSearchCalls(state); calls != 0 {
		t.Fatalf("expected in-progress output web search not to count as billable search call, got %d", calls)
	}

	state = &State{}
	if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
		BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:   schemas.ResponsesStreamResponseTypeOutputItemDone,
			ItemID: &itemID,
			Item:   &schemas.ResponsesMessage{ID: &itemID, Type: &webSearchType, Status: &completedStatus},
		},
	}); err != nil {
		t.Fatalf("IngestChunk output item done returned error: %v", err)
	}
	if calls := actualWebSearchCalls(state); calls != 1 {
		t.Fatalf("expected completed output_item.done to count as one billable search call, got %d", calls)
	}

	state = &State{}
	if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
		BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
		},
	}); err != nil {
		t.Fatalf("IngestChunk returned error: %v", err)
	}
	signals, ok = state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 1 {
		t.Fatalf("expected one web search call from stream event, got %#v", state.Signals)
	}

	state = &State{}
	if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
		BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:   schemas.ResponsesStreamResponseTypeOutputItemAdded,
			ItemID: &itemID,
			Item:   &schemas.ResponsesMessage{ID: &itemID, Type: &webSearchType},
		},
	}); err != nil {
		t.Fatalf("IngestChunk output item returned error: %v", err)
	}
	if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
		BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:   schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
			ItemID: &itemID,
		},
	}); err != nil {
		t.Fatalf("IngestChunk completed returned error: %v", err)
	}
	numSearchQueries = 1
	if err := adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Usage: &schemas.ResponsesResponseUsage{
			OutputTokensDetails: &schemas.ResponsesResponseOutputTokens{NumSearchQueries: &numSearchQueries},
		},
		Output: []schemas.ResponsesMessage{{ID: &itemID, Type: &webSearchType}},
	}}, nil); err != nil {
		t.Fatalf("IngestResponse after stream returned error: %v", err)
	}
	signals, ok = state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 1 {
		t.Fatalf("expected stream/output/usage web search id to count once, got %#v", state.Signals)
	}

	state = &State{}
	for i := 0; i < 2; i++ {
		if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
			BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:   schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID: &itemID,
			},
		}); err != nil {
			t.Fatalf("IngestChunk duplicate returned error: %v", err)
		}
	}
	resp = &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Output: []schemas.ResponsesMessage{{ID: &itemID, Type: &webSearchType}},
	}}
	if err := adapter.IngestResponse(state, resp, nil); err != nil {
		t.Fatalf("IngestResponse duplicate returned error: %v", err)
	}
	signals, ok = state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 1 {
		t.Fatalf("expected duplicate stream/output web search id to count once, got %#v", state.Signals)
	}

	state = &State{}
	for i := 0; i < 2; i++ {
		if err := adapter.IngestChunk(state, &schemas.BifrostStreamChunk{
			BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:           schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				SequenceNumber: 7,
			},
		}); err != nil {
			t.Fatalf("IngestChunk duplicate sequence returned error: %v", err)
		}
	}
	signals, ok = state.Signals.(SearchUsageSignals)
	if !ok || signals.WebSearchCalls() != 1 {
		t.Fatalf("expected duplicate stream sequence to count once, got %#v", state.Signals)
	}
}

func TestAnthropicResponsesWebSearchPricingUsesObservedCalls(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","cache_control":{"type":"ephemeral","ttl":"1h"},"tools":[{"type":"web_search_20250305","name":"web_search"}],"max_tool_calls":3}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	if !containsString(resolution.ToolTypes(), string(schemas.ResponsesToolTypeWebSearch)) {
		t.Fatalf("expected normalized web_search tool type, got %#v", resolution.ToolTypes())
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	foundHold := false
	for _, meter := range state.Hold.Meters {
		if meter.MeterKey == meterAnthropicWebSearchCalls {
			foundHold = true
			if meter.Quantity != "3" || !meter.HoldRequired {
				t.Fatalf("expected Anthropic web search hold quantity 3, got %#v", meter)
			}
		}
	}
	if !foundHold {
		t.Fatalf("expected Anthropic web search hold meter in %#v", state.Hold.Meters)
	}
	req := anthropicAdapterContextForState(state)
	// Three searches add three passes. The last reads the input and three searches' content,
	// which the cache writes once, and the three passes before it read their own input from
	// the cache: three inputs and three searches' content.
	first := req.InputTokenLimit
	if iterations := anthropicSamplingIterationLimit(req); iterations != 4 {
		t.Fatalf("sampling passes = %d, want 4", iterations)
	}
	cacheWriteMeter := findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens)
	if cacheWriteMeter == nil || cacheWriteMeter.Quantity != strconv.Itoa(first+3*hostedCallContentTokens) {
		t.Fatalf("expected the distinct input once at the write rate, got %#v", state.Hold.Meters)
	}
	assertMeterQuantity(t, state.Hold.Meters, billing.MeterCachedInputTokens, strconv.Itoa(3*first+3*hostedCallContentTokens))
	if findMeterEstimate(state.Hold.Meters, billing.MeterInputTokens) != nil {
		t.Fatalf("ordinary input must not duplicate the higher cache-write hold, got %#v", state.Hold.Meters)
	}
	assertMeterQuantity(t, state.Hold.Meters, billing.MeterOutputTokens, strconv.Itoa(req.OutputTokenLimit))

	numSearchQueries := 2
	providerResponse := validUnaryResponsesProviderResponse("resp_search")
	providerResponse.Usage = &schemas.ResponsesResponseUsage{
		InputTokens:         1,
		TotalTokens:         1,
		OutputTokensDetails: &schemas.ResponsesResponseOutputTokens{NumSearchQueries: &numSearchQueries},
	}
	if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: providerResponse}, nil); err != nil {
		t.Fatalf("IngestResponse returned error: %v", err)
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	searchMeter := findMeterEstimate(state.FinalMeters, meterAnthropicWebSearchCalls)
	if searchMeter == nil || searchMeter.Quantity != "2" || searchMeter.AmountUSD != "0.02" {
		t.Fatalf("expected Anthropic web search settlement for 2 calls, got %#v", state.FinalMeters)
	}
}

func TestAnthropicResponsesWebFetchIsCappedAndTokenPriced(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body: []byte(`{
			"model":"deployment:anthropic-claude-sonnet-4-6",
			"input":"Summarize https://example.com/article in one sentence.",
			"tools":[{
				"type":"web_fetch_20250910",
				"name":"web_fetch",
				"max_content_tokens":1000,
				"filters":{"allowed_domains":["example.com"]}
			}],
			"max_tool_calls":4,
			"max_output_tokens":64
		}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	if !containsString(resolution.ToolTypes(), string(schemas.ResponsesToolTypeWebFetch)) {
		t.Fatalf("expected normalized web_fetch tool type, got %#v", resolution.ToolTypes())
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	if findMeterEstimate(state.Hold.Meters, meterAnthropicWebSearchCalls) != nil {
		t.Fatalf("web_fetch must not reserve Anthropic web-search call meters, got %#v", state.Hold.Meters)
	}

	bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	bifrostReq, err := resolution.ToBifrost(bifrostCtx)
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	wire, bifrostErr := anthropicprovider.BuildAnthropicResponsesRequestBody(
		bifrostCtx,
		bifrostReq.ResponsesRequest,
		anthropicprovider.AnthropicRequestBuildConfig{Provider: schemas.Anthropic},
	)
	if bifrostErr != nil {
		t.Fatalf("BuildAnthropicResponsesRequestBody returned error: %v", bifrostErr)
	}
	var wireBody struct {
		Tools []map[string]any `json:"tools"`
	}
	if err := json.Unmarshal(wire, &wireBody); err != nil {
		t.Fatalf("failed to unmarshal Anthropic Responses request body: %v\n%s", err, wire)
	}
	if len(wireBody.Tools) != 1 {
		t.Fatalf("expected one Anthropic web_fetch tool, got %s", wire)
	}
	tool := wireBody.Tools[0]
	allowedDomains, _ := tool["allowed_domains"].([]any)
	if tool["type"] != "web_fetch_20250910" ||
		tool["name"] != "web_fetch" ||
		tool["max_uses"] != float64(4) ||
		tool["max_content_tokens"] != float64(1000) ||
		len(allowedDomains) != 1 ||
		allowedDomains[0] != "example.com" {
		t.Fatalf("unexpected Anthropic web_fetch wire tool: %s", wire)
	}

	state.Signals = &StandardSignals{Prompt: 1200, Completion: 64, WebSearch: 99}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if findMeterEstimate(state.FinalMeters, meterAnthropicWebSearchCalls) != nil {
		t.Fatalf("web_fetch final price must not include Anthropic web-search call meters, got %#v", state.FinalMeters)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover token-priced Anthropic web_fetch final cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
}

// Compaction starts when a pass reads its trigger. A hold adds it only when the input and the
// content of the calls it covers can reach the trigger.
func TestAnthropicCompactionHoldOnlyWhenTheTriggerIsReachable(t *testing.T) {
	tests := []struct {
		name            string
		body            string
		wantIterations  int
		wantCompaction  bool
		wantHostedCalls string
	}{
		{
			name:           "clear-only context editing does not add sampling",
			body:           `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","max_output_tokens":64,"context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]}}`,
			wantIterations: 1,
		},
		{
			name:           "a short input stays below the default trigger",
			body:           `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","max_output_tokens":64,"context_management":{"edits":[{"type":"compact_20260112"}]}}`,
			wantIterations: 1,
		},
		{
			name:            "two searches stay below the lowest trigger",
			body:            `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","max_output_tokens":64,"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000}}]},"tools":[{"type":"web_search_20250305","name":"web_search"}],"max_tool_calls":2}`,
			wantIterations:  3,
			wantHostedCalls: "2",
		},
		{
			name:            "ten searches can reach the lowest trigger",
			body:            `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","max_output_tokens":64,"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000}}]},"tools":[{"type":"web_search_20250305","name":"web_search"}]}`,
			wantIterations:  10,
			wantCompaction:  true,
			wantHostedCalls: "10",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(tc.body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			req := anthropicAdapterContextForState(state)
			if got := anthropicSamplingIterationLimit(req); got != tc.wantIterations {
				t.Fatalf("sampling iteration limit = %d, want %d", got, tc.wantIterations)
			}
			// Each pass reads the input and the content of every search before it.
			first := req.InputTokenLimit
			content := 0
			if tc.wantHostedCalls != "" {
				content = hostedCallContentTokens
			}
			input, last := 0, 0
			for searches := range tc.wantIterations {
				last = first + searches*content
				input += last
			}
			output := req.OutputTokenLimit
			if tc.wantCompaction {
				// Compaction reads the last pass's input once more and writes one summary.
				input += last
				output += req.Deployment.MaxOutputTokens
			}
			assertMeterQuantity(t, state.Hold.Meters, billing.MeterInputTokens, strconv.Itoa(input))
			assertMeterQuantity(t, state.Hold.Meters, billing.MeterOutputTokens, strconv.Itoa(output))
			searchMeter := findMeterEstimate(state.Hold.Meters, meterAnthropicWebSearchCalls)
			if tc.wantHostedCalls == "" {
				if searchMeter != nil {
					t.Fatalf("unexpected hosted-tool call hold: %#v", searchMeter)
				}
			} else if searchMeter == nil || searchMeter.Quantity != tc.wantHostedCalls {
				t.Fatalf("hosted-tool calls must not be multiplied by sampling iterations: %#v", state.Hold.Meters)
			}
		})
	}
}

func TestAnthropicResponsesPricesActualHostedToolUsageAboveHold(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search"}],"max_tool_calls":1}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	state.Signals = &StandardSignals{Prompt: 1, WebSearch: 3}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if calls := actualWebSearchCalls(state); calls != 3 {
		t.Fatalf("expected telemetry to retain three observed calls, got %d", calls)
	}
	searchMeter := findMeterEstimate(state.FinalMeters, meterAnthropicWebSearchCalls)
	if searchMeter == nil {
		t.Fatalf("expected final Anthropic web search meter in %#v", state.FinalMeters)
	}
	if searchMeter.Quantity != "3" || searchMeter.HoldRequired {
		t.Fatalf("expected final pricing to include all observed Anthropic web search calls, got %#v", searchMeter)
	}
	if state.BifrostError != nil || state.UpstreamCostUSD == billing.ZeroChargeUSD {
		t.Fatalf("actual Anthropic hosted-tool usage did not settle normally: %#v", state)
	}
}

func TestAnthropicStackedPricingModifiersHoldCoversUpstreamCost(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body: []byte(`{
			"model":"provider:anthropic deployment:anthropic-claude-opus-5-fast-us",
			"input":[{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}],
			"cache_control":{"type":"ephemeral","ttl":"1h"},
			"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":2}],
			"max_output_tokens":64,
			"service_tier":"fast"
		}`),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	if resolution.Deployment.ID != "anthropic-claude-opus-5-fast-us" {
		t.Fatalf("expected fast US deployment, got %s", resolution.Deployment.ID)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	holdCache := findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite1hInputTokens)
	if holdCache == nil {
		t.Fatalf("expected 1h cache-write hold meter, got %#v", state.Hold.Meters)
	}
	holdSearch := findMeterEstimate(state.Hold.Meters, meterAnthropicWebSearchCalls)
	if holdSearch == nil || holdSearch.Quantity != "2" || !holdSearch.HoldRequired {
		t.Fatalf("expected capped Anthropic web-search hold meter for two calls, got %#v in %#v", holdSearch, state.Hold.Meters)
	}

	state.ActualTier = catalog.TierFast
	state.Signals = &StandardSignals{
		Prompt:       resolution.InputTokenLimit(),
		Completion:   resolution.OutputTokenLimit(),
		CacheWrite1h: resolution.InputTokenLimit() / 2,
		WebSearch:    2,
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
		t.Fatalf("hold must cover stacked Anthropic final cost: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
	}
	finalCache := findMeterEstimate(state.FinalMeters, billing.MeterCacheWrite1hInputTokens)
	if finalCache == nil {
		t.Fatalf("expected 1h cache-write final meter, got %#v", state.FinalMeters)
	}
	finalSearch := findMeterEstimate(state.FinalMeters, meterAnthropicWebSearchCalls)
	if finalSearch == nil || finalSearch.Quantity != "2" || finalSearch.HoldRequired {
		t.Fatalf("expected final Anthropic web-search meter for two authorized calls, got %#v in %#v", finalSearch, state.FinalMeters)
	}
	pricing := metersForState(state)
	assertPricingBagEntry(t, pricing, billing.MeterCacheWrite1hInputTokens, billing.RatePerMillionTokens, finalCache.Quantity, finalCache.AmountUSD)
	assertPricingBagEntry(t, pricing, meterAnthropicWebSearchCalls, billing.RatePerThousandCalls, "2", finalSearch.AmountUSD)
	if actualWebSearchCalls(state) != 2 {
		t.Fatalf("expected telemetry to retain the two authorized observed calls, got %#v", state.Signals)
	}
}

func TestAnthropicCalculateUpstreamCostUsesCacheWriteMeters(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1000000"},
					billing.MeterCachedInputTokens:       {billing.RatePerMillionTokens: "100000"},
					billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1250000"},
					billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "2000000"},
					billing.MeterOutputTokens:            {billing.RatePerMillionTokens: "3000000"},
				}},
			},
		},
		Signals: &StandardSignals{
			Prompt:       1000,
			Completion:   500,
			Cached:       100,
			CacheWrite5m: 200,
			CacheWrite1h: 300,
		},
	}
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "2760" {
		t.Fatalf("expected cache-aware final price 2760, got %s", state.UpstreamCostUSD)
	}
	assertMeterQuantity(t, state.FinalMeters, billing.MeterInputTokens, "400")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterCachedInputTokens, "100")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterCacheWrite5mInputTokens, "200")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterCacheWrite1hInputTokens, "300")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterOutputTokens, "500")
}

func TestResponsesIngestionPreservesCacheWriteMeters(t *testing.T) {
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Deployment: catalog.Deployment{Pricing: catalog.Pricing{
					billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1000000"},
					billing.MeterCachedInputTokens:       {billing.RatePerMillionTokens: "100000"},
					billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1250000"},
					billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "2000000"},
					billing.MeterOutputTokens:            {billing.RatePerMillionTokens: "3000000"},
				}},
			},
		},
	}
	resp := &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		Usage: &schemas.ResponsesResponseUsage{
			InputTokens:  1000,
			OutputTokens: 500,
			TotalTokens:  1500,
			InputTokensDetails: &schemas.ResponsesResponseInputTokens{
				CachedReadTokens:  100,
				CachedWriteTokens: 500,
				CachedWriteTokenDetails: &schemas.ChatCachedWriteTokenDetails{
					CachedWriteTokens5m: 200,
					CachedWriteTokens1h: 300,
				},
			},
		},
	}}
	if err := (DefaultAdapter{}).IngestResponse(state, resp, nil); err != nil {
		t.Fatalf("IngestResponse returned error: %v", err)
	}
	if err := (DefaultAdapter{}).CalculateUpstreamCost(state); err != nil {
		t.Fatalf("CalculateUpstreamCost returned error: %v", err)
	}
	if state.UpstreamCostUSD != "2760" {
		t.Fatalf("expected cache-aware final price 2760, got %s", state.UpstreamCostUSD)
	}
	assertMeterQuantity(t, state.FinalMeters, billing.MeterInputTokens, "400")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterCachedInputTokens, "100")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterCacheWrite5mInputTokens, "200")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterCacheWrite1hInputTokens, "300")
	assertMeterQuantity(t, state.FinalMeters, billing.MeterOutputTokens, "500")
}

func findMeterEstimate(meters []catalog.MeterEstimate, key string) *catalog.MeterEstimate {
	for i := range meters {
		if meters[i].MeterKey == key {
			return &meters[i]
		}
	}
	return nil
}

func findMeterEstimateQuantity(meters []catalog.MeterEstimate, key string, quantity string) *catalog.MeterEstimate {
	for i := range meters {
		if meters[i].MeterKey == key && meters[i].Quantity == quantity {
			return &meters[i]
		}
	}
	return nil
}

func countMeterEstimates(meters []catalog.MeterEstimate, key string) int {
	count := 0
	for _, meter := range meters {
		if meter.MeterKey == key {
			count++
		}
	}
	return count
}

func assertMeterQuantity(t *testing.T, meters []catalog.MeterEstimate, key string, quantity string) {
	t.Helper()
	meter := findMeterEstimate(meters, key)
	if meter == nil {
		t.Fatalf("expected meter %s in %#v", key, meters)
	}
	if meter.Quantity != quantity {
		t.Fatalf("expected meter %s quantity %s, got %#v", key, quantity, meter)
	}
}

func copyPricing(pricing catalog.Pricing) catalog.Pricing {
	copied := make(catalog.Pricing, len(pricing))
	for meterKey, rates := range pricing {
		rateCopy := make(map[string]string, len(rates))
		for rateKey, rate := range rates {
			rateCopy[rateKey] = rate
		}
		copied[meterKey] = rateCopy
	}
	return copied
}

func validateResolvedChat(t *testing.T, body string) error {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(body),
	})
	if err != nil {
		return err
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	return ValidateRequest(state)
}

func validateResolvedResponses(t *testing.T, body string) error {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(body),
	})
	if err != nil {
		return err
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	return ValidateRequest(state)
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func TestSavedSelectionReachesProviderValidationWithoutRequestModel(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		t.Run(path, func(t *testing.T) {
			body := []byte(`{"messages":[{"role":"user","content":"hi"}]}`)
			if path == "/v1/responses" {
				body = []byte(`{"input":"hi"}`)
			}
			explicit, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: path, Body: []byte(`{"model":"provider:openai gpt-5.5",` + string(body[1:])),
			})
			if err != nil {
				t.Fatal(err)
			}
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: path, Body: body,
				Policy: organizationPolicy(t, `{"routing":{"deployments":{"allow":["deployment:`+explicit.Deployment.ID+`"]}}}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			if resolution.Deployment.ModelID != explicit.Deployment.ModelID {
				t.Fatalf("wrong model %s", resolution.Deployment.ModelID)
			}
		})
	}
}
