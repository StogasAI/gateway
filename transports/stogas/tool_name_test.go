package stogas

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// A name that a provider takes reaches it whole, and one that is a character too long goes out under an alias that the
// provider takes (capture openai/tool-name-length). An output schema's name is no tool's, so the provider judges it, and
// a Messages client gets Claude's own answer about every name.
func TestToolNamesReachEveryProviderAtItsLimit(t *testing.T) {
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
				onGoogle(geminiChatPath, `{"model":"deployment:google-cloud-gemini-3.5-flash-lite","messages":[{"role":"user","content":"hi"}],`+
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
						return &schemas.BifrostResponse{ResponsesResponse: response}, state.reply.readResponses(response)
					}
					response := googleChatReply(t, recorded)
					return &schemas.BifrostResponse{ChatResponse: response}, state.reply.readChat(response, false)
				}
			}
			want := recordedName.Find(recorded.Request.Body)
			if recorded.Response.Status != http.StatusOK {
				whole := recorded.Provider == "anthropic" || strings.Contains(name, "output schema name")
				if bytes.Contains(sent, want) != whole {
					t.Fatalf("sent %s for %s", sent, want)
				}
				limit := len(want) - len(`""`) - 1
				if names := toolNames(sent); !whole && (len(names) != 1 || len(names[0]) > limit) {
					t.Fatalf("sent the names %q, of at most %d characters", names, limit)
				}
				return
			}
			if want == nil || !bytes.Contains(sent, want) {
				t.Fatalf("sent %s, without %s", sent, want)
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

// toolNames are the names of the functions and custom tools in a provider's body, each once: declared, called or chosen.
func toolNames(body []byte) []string {
	var names []string
	var read func(value gjson.Result)
	read = func(value gjson.Result) {
		value.ForEach(func(key, value gjson.Result) bool {
			if name := value.Str; name != "" && (key.Str == "name" || key.Str == "allowedFunctionNames") && !slices.Contains(names, name) {
				names = append(names, name)
			}
			if value.IsObject() || value.IsArray() {
				read(value)
			}
			return true
		})
	}
	read(gjson.ParseBytes(body))
	return names
}

// refusedNames are names that a client may give a tool, such as an MCP server's, and that some interface refuses.
var refusedNames = map[string]string{
	"with a dot": "crm.find", "with a space": "find it", "with an accent": "b\u00fasqueda", "of 200 characters": strings.Repeat("a", 200),
}

// TestAToolKeepsItsNameForTheClient gives models a function whose name their interface refuses. Its declaration, the
// earlier call and that call's result reach the provider under one alias that the interface takes, which is no other
// tool's name, and the model's call of the alias reaches the client, whole or streamed, under the client's own name.
func TestAToolKeepsItsNameForTheClient(t *testing.T) {
	takes := regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	fields := map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"Dial."},{"role":"assistant","tool_calls":[{"id":"call00001","type":"function","function":{"name":NAME,"arguments":"{\"input\":\"555-1234\"}"}}]},` +
			`{"role":"tool","tool_call_id":"call00001","content":"Busy."},{"role":"user","content":"Again."}],` +
			`"tools":[{"type":"function","function":{"name":NAME,"parameters":{"type":"object","properties":{"input":{"type":"string"}}}}},{"type":"function","function":{"name":"OTHER"}}]`,
		"/v1/responses": `"input":[{"role":"user","content":"Dial."},{"type":"function_call","call_id":"call00001","name":NAME,"arguments":"{\"input\":\"555-1234\"}"},` +
			`{"type":"function_call_output","call_id":"call00001","output":"Busy."},{"role":"user","content":"Again."}],` +
			`"tools":[{"type":"function","name":NAME,"parameters":{"type":"object","properties":{"input":{"type":"string"}}}},{"type":"function","name":"OTHER"}]`,
	}
	eachCustomToolReply(t, func(t *testing.T, path, model string, answer providerExchange) {
		for kind, name := range refusedNames {
			// The other tool has the name that the first one's would become.
			other := regexp.MustCompile(`[^A-Za-z0-9_-]+`).ReplaceAllString(name, "_")
			if len(other) > 128 {
				other = "look"
			}
			request := clientRequest(model, strings.NewReplacer("NAME", strconv.Quote(name), "OTHER", other).Replace(fields[path]), answer)
			body, _, _ := providerBody(t, path, request)
			sent := []byte(encodeJSON(t, body))
			names := toolNames(sent)
			if len(names) != 2 || names[0] == other || names[1] != other && names[0] != other {
				t.Fatalf("%s: sent the names %q", kind, names)
			}
			alias := names[0]
			if alias == other {
				alias = names[1]
			}
			gemini := strings.Contains(model, "gemini")
			if !takes.MatchString(alias) && !(gemini && alias == "crm.find") || strings.Contains(model, "muse") && len(alias) > 64 {
				t.Fatalf("%s: sent the name %q", kind, alias)
			}
			for called, want := range map[string]string{alias: name, other: other} {
				call := answeredCall(t, path, request, withCallOf(answer, called))
				if got := call.calls(t); !slices.Equal(got, []string{want + `{"input":"555-9876"}`}) {
					t.Errorf("%s: a call of %q reaches the client as %q", kind, called, got)
				}
				if logged := call.state.reply.loggedToolCalls(); len(logged) != 1 || logged[0].Name != want {
					t.Errorf("%s: a call of %q is logged as %+v", kind, called, logged)
				}
			}
		}
	})
}

// withCallOf is a recorded reply that calls another function.
func withCallOf(answer providerExchange, name string) providerExchange {
	renamed := func(body json.RawMessage) json.RawMessage {
		return bytes.ReplaceAll(body, []byte(`"dial"`), []byte(strconv.Quote(name)))
	}
	answer.Response.Body = renamed(answer.Response.Body)
	answer.Response.Events = slices.Clone(answer.Response.Events)
	for index, event := range answer.Response.Events {
		answer.Response.Events[index] = renamed(event)
	}
	return answer
}

// Every field that names a client's tool gets the same alias, so the model reads one name for one tool.
func TestEveryFieldTakesAnyToolName(t *testing.T) {
	const parameters = `{"type":"object","properties":{"city":{"type":"string"}}}`
	for _, test := range []struct {
		name, path, body string
		// sent is how often the provider gets the name.
		sent int
	}{
		{"Chat Completions", "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"},` +
			`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"NAME","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"ok"}],` +
			`"tools":[{"type":"function","function":{"name":"NAME","parameters":` + parameters + `}}],"tool_choice":{"type":"function","function":{"name":"NAME"}}}`, 3},
		{"Chat Completions custom tool and allowed tools", "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"},` +
			`{"role":"assistant","tool_calls":[{"id":"call_1","type":"custom","custom":{"name":"NAME","input":"x"}}]},{"role":"tool","tool_call_id":"call_1","content":"ok"}],` +
			`"tools":[{"type":"custom","custom":{"name":"NAME"}}],"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"custom","custom":{"name":"NAME"}}]}}}`, 3},
		{"Responses", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` +
			`{"type":"function_call","call_id":"call_1","name":"NAME","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"ok"}],` +
			`"tools":[{"type":"function","name":"NAME","parameters":` + parameters + `}],"tool_choice":{"type":"function","name":"NAME"}}`, 3},
		{"Responses custom tool and allowed tools", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` +
			`{"type":"custom_tool_call","call_id":"call_1","name":"NAME","input":"x"},{"type":"custom_tool_call_output","call_id":"call_1","output":"ok"}],` +
			`"tools":[{"type":"custom","name":"NAME"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"custom","name":"NAME"}]}}`, 3},
		{"Responses namespace", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` +
			`{"type":"function_call","call_id":"call_1","namespace":"crm","name":"NAME","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"ok"}],` +
			`"tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"NAME","parameters":` + parameters + `}]}]}`, 2},
		{"a tool that a search loaded", "/v1/responses", `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` +
			`{"type":"tool_search_call","call_id":"call_1","execution":"client","arguments":{}},{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":[{"type":"function","name":"NAME","parameters":` + parameters + `}]},` +
			`{"type":"function_call","call_id":"call_2","name":"NAME","arguments":"{}"},{"type":"function_call_output","call_id":"call_2","output":"ok"}],` +
			`"tools":[{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object","properties":{}}}]}`, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			for kind, name := range refusedNames {
				fields, _, _ := providerBody(t, test.path, strings.ReplaceAll(test.body, "NAME", name))
				sent := []byte(encodeJSON(t, fields))
				names := slices.DeleteFunc(toolNames(sent), func(name string) bool { return name == "crm" })
				if len(names) != 1 || names[0] == name || bytes.Count(sent, []byte(strconv.Quote(names[0]))) != test.sent {
					t.Errorf("%s: the provider gets the names %q, want one, %d times: %s", kind, names, test.sent, sent)
				}
			}
		})
	}
	// Claude Code names the tool of an MCP server mcp__<server>__<tool>, and Claude answers for every name.
	long := strings.Repeat("a", 200)
	fields, _, _ := providerBody(t, "/v1/messages", strings.ReplaceAll(`{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"},`+
		`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"NAME","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"ok"}]}],`+
		`"tools":[{"name":"NAME","input_schema":`+parameters+`}],"tool_choice":{"type":"tool","name":"NAME"}}`, "NAME", long))
	if sent := encodeJSON(t, fields); strings.Count(sent, strconv.Quote(long)) != 3 {
		t.Errorf("Claude gets %s", sent)
	}
}
