package stogas

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// The provider decides how long the name of a tool or an output schema may be. The gateway sends
// each recorded name whole, the longer one that the provider refused too, and passes the reply that
// calls the tool by it (capture openai/tool-name-length). Until December 15, 2026 it refused a
// top-level tool over 64 characters, OpenAI's earlier limit.
func TestNamesReachEveryProviderWhole(t *testing.T) {
	catalogtest.UseFallback(t)
	recordedName := regexp.MustCompile(`"mcp__[a-z_]+"`)
	for name, recorded := range providerCapture(t, "openai/tool-name-length") {
		if recorded.Provider == "chutes" || strings.HasPrefix(name, "google-cloud xai/") {
			// They take OpenAI's format, as Google's other open models do.
			continue
		}
		t.Run(name, func(t *testing.T) {
			var sent []byte
			var state *State
			var reply func() (*schemas.BifrostResponse, error)
			ingest := func(response *schemas.BifrostResponse) (*schemas.BifrostResponse, error) {
				return response, state.Adapter.IngestResponse(state, response, nil)
			}
			onGoogle := func(path, client string) {
				var err error
				if state, err = resolveGoogleState(t, path, client); err != nil {
					t.Fatal(err)
				}
			}
			switch {
			case recorded.Provider == "anthropic":
				hosting, _, ctx, claude := claudeMessagesProviderCall(t, claudeCodeRequest{Name: name, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
				sent, _ = json.Marshal(hosting)
				reply = func() (*schemas.BifrostResponse, error) {
					output, err := claudeMCPReply(t, ctx, claude, recorded)
					return &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{Output: output}}, err
				}
			case strings.Contains(recorded.Request.Path, "/models/gemini-"):
				var request struct {
					Tools []struct {
						FunctionDeclarations []struct {
							Name                 string          `json:"name"`
							ParametersJSONSchema json.RawMessage `json:"parametersJsonSchema"`
						} `json:"functionDeclarations"`
					} `json:"tools"`
				}
				if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
					t.Fatal(err)
				}
				function := request.Tools[0].FunctionDeclarations[0]
				onGoogle(geminiChatPath, `{"model":"google-cloud-gemini-3.5-flash-lite","messages":[{"role":"user","content":"hi"}],`+
					`"tools":[{"type":"function","function":{"name":"`+function.Name+`","parameters":`+string(function.ParametersJSONSchema)+`}}]}`)
				sent, _ = sentToGoogle(t, state)
				reply = func() (*schemas.BifrostResponse, error) {
					return ingest(&schemas.BifrostResponse{ChatResponse: geminiChatReply(t, recorded)})
				}
			case strings.Contains(name, "muse-"):
				client := museClientRequest(t, recorded)
				onGoogle("/v1/responses", client)
				sent, _ = museSent(t, "/v1/responses", client)
				reply = func() (*schemas.BifrostResponse, error) {
					return ingest(&schemas.BifrostResponse{ResponsesResponse: recorded.responsesReply(t)})
				}
			case recorded.Provider == "google-cloud":
				onGoogle("/v1/chat/completions", googleChatRequest(t, recorded))
				sent, _ = sentToGoogle(t, state)
				reply = func() (*schemas.BifrostResponse, error) {
					return ingest(&schemas.BifrostResponse{ChatResponse: googleChatReply(t, recorded)})
				}
			default:
				path, chat := "/v1/responses", strings.HasSuffix(recorded.Request.Path, "/chat/completions")
				if chat {
					path = "/v1/chat/completions"
				}
				var fields map[string]json.RawMessage
				fields, _, state = providerBody(t, path, cutToolCallRequest(t, recorded))
				sent, _ = json.Marshal(fields)
				// The recorded OpenAI model is not the deployment's, so only the form of the reply counts.
				reply = func() (*schemas.BifrostResponse, error) {
					if !chat {
						response := recorded.responsesReply(t)
						return &schemas.BifrostResponse{ResponsesResponse: response}, validateProviderResponsesResponse(state, response)
					}
					response := googleChatReply(t, recorded)
					return &schemas.BifrostResponse{ChatResponse: response}, validateProviderChatResponse(state, response, false)
				}
			}
			want := recordedName.Find(recorded.Request.Body)
			if want == nil || !bytes.Contains(sent, want) {
				t.Fatalf("sent %s, without %s", sent, want)
			}
			if recorded.Response.Status != http.StatusOK {
				return
			}
			response, err := reply()
			if err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			// A reply in the form of an output schema names no tool.
			if encoded, _ := json.Marshal(response); strings.Contains(name, ": tool name of ") && !bytes.Contains(encoded, want) {
				t.Fatalf("the client gets %s, without %s", encoded, want)
			}
		})
	}
}

// Each field that names a client tool takes a name of any length that its provider may take: the
// tool, an earlier call to it and the choice of it.
func TestEveryFieldTakesALongToolName(t *testing.T) {
	const parameters = `{"type":"object","properties":{"city":{"type":"string"}}}`
	long := strings.Repeat("a", 200)
	for _, test := range []struct {
		name, path, body string
		// sent is how often the provider gets the name.
		sent int
	}{
		{"Chat Completions", "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"},` +
			`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"NAME","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"ok"}],` +
			`"tools":[{"type":"function","function":{"name":"NAME","parameters":` + parameters + `}}],"tool_choice":{"type":"function","function":{"name":"NAME"}}}`, 3},
		{"Responses", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` +
			`{"type":"function_call","call_id":"call_1","name":"NAME","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"ok"}],` +
			`"tools":[{"type":"function","name":"NAME","parameters":` + parameters + `}],"tool_choice":{"type":"function","name":"NAME"}}`, 3},
		{"Responses custom tool and allowed tools", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` +
			`{"type":"custom_tool_call","call_id":"call_1","name":"NAME","input":"x"},{"type":"custom_tool_call_output","call_id":"call_1","output":"ok"}],` +
			`"tools":[{"type":"custom","name":"NAME"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"custom","name":"NAME"}]}}`, 3},
		{"Responses namespace", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` +
			`{"type":"function_call","call_id":"call_1","namespace":"crm","name":"NAME","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"ok"}],` +
			`"tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"NAME","parameters":` + parameters + `}]}]}`, 2},
		// Claude Code names the tool of an MCP server mcp__<server>__<tool>.
		{"Messages", "/v1/messages", `{"model":"anthropic-claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"NAME","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"ok"}]}],` +
			`"tools":[{"name":"NAME","input_schema":` + parameters + `}],"tool_choice":{"type":"tool","name":"NAME"}}`, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields, _, _ := providerBody(t, test.path, strings.ReplaceAll(test.body, "NAME", long))
			sent, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.Count(sent, []byte(`"`+long+`"`)); got != test.sent {
				t.Fatalf("the provider gets the name %d times, want %d: %s", got, test.sent, sent)
			}
		})
	}
}
