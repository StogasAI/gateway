package stogas

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// claudeCalls lists the tools that a recorded Claude reply calls, whole or streamed.
func claudeCalls(t *testing.T, recorded providerExchange) []string {
	t.Helper()
	content := anthropicStreamedContent(t, recorded.Response.Events)
	if len(recorded.Response.Events) == 0 {
		content, _ = decodedJSON(t, recorded.Response.Body)["content"].([]any)
	}
	var names []string
	for _, block := range content {
		if block := block.(map[string]any); block["type"] == "tool_use" || block["type"] == "server_tool_use" {
			names = append(names, block["name"].(string))
		}
	}
	return names
}

// itemCalls lists the tools that a reply's output items call, as Claude names them.
func itemCalls(output []schemas.ResponsesMessage) []string {
	var names []string
	for _, item := range output {
		switch {
		case item.Type == nil:
		case *item.Type == schemas.ResponsesMessageTypeFunctionCall:
			names = append(names, *item.Name)
		case *item.Type == schemas.ResponsesMessageTypeWebFetchCall:
			names = append(names, "web_fetch")
		case *item.Type == schemas.ResponsesMessageTypeWebSearchCall:
			names = append(names, "web_search")
		}
	}
	return names
}

// Each tool_choice that Anthropic took reaches Claude from the Messages route as the client sent
// it, and the client gets every call of Claude's reply, whole and streamed: other calls beside the
// tool that the choice names, and those after the result of a named web tool (capture
// anthropic/tool-choice).
func TestMessagesToolChoiceReachesClaude(t *testing.T) {
	catalogtest.UseFallback(t)
	replayed := 0
	for name, recorded := range providerCapture(t, "anthropic/tool-choice") {
		if recorded.Response.Status != 200 {
			continue
		}
		replayed++
		t.Run(name, func(t *testing.T) {
			var request struct {
				Tools      []any          `json:"tools"`
				ToolChoice map[string]any `json:"tool_choice"`
			}
			if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
				t.Fatal(err)
			}
			// A choice among no tools says nothing, and a choice allows several calls by default.
			want := request.ToolChoice
			if len(request.Tools) == 0 {
				want = nil
			} else if want["disable_parallel_tool_use"] == false {
				delete(want, "disable_parallel_tool_use")
			}
			hosting, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: name, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
			sent, _ := hosting["tool_choice"].(map[string]any)
			if sent["disable_parallel_tool_use"] == false {
				delete(sent, "disable_parallel_tool_use")
			}
			var differences []string
			if jsonDifferences("tool_choice", want, sent, &differences); len(differences) > 0 {
				t.Errorf("Claude gets another choice:\n%s", strings.Join(differences, "\n"))
			}
			output, err := claudeMCPReply(t, ctx, state, recorded)
			if err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			if got, want := itemCalls(output), claudeCalls(t, recorded); !slices.Equal(got, want) {
				t.Errorf("the client gets the calls %v, want %v", got, want)
			}
		})
	}
	if replayed < 15 {
		t.Errorf("replayed %d replies", replayed)
	}
}

// A forced tool is a requirement, so the gateway never turns it into a choice of the model's. Where
// Claude takes none, the request is refused before a call, on Messages in the words with which
// Anthropic refused it (capture anthropic/tool-choice).
func TestForcedToolNeedsAModelThatTakesOne(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := exchange(t, providerCapture(t, "anthropic/tool-choice"), "any on a model that takes no forced tool")
	const deployment = "anthropic-claude-opus-5-5"
	const parameters = `{"type":"object","properties":{"city":{"type":"string"}}}`
	for _, test := range []struct{ name, path, body, want string }{
		{"messages", "/v1/messages", `"max_tokens":300,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"look","input_schema":` + parameters + `}],"tool_choice":{"type":"any"}`,
			gjson.GetBytes(recorded.Response.Body, "error.message").Str},
		{"chat completions", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look","parameters":` + parameters + `}}],"tool_choice":"required"`,
			"Deployment " + deployment + " cannot be forced to call a tool. Set `tool_choice` to `auto` and ask for the tool in the prompt, or choose another model."},
		{"a named tool on responses", "/v1/responses", `"input":"hi","tools":[{"type":"function","name":"look","parameters":` + parameters + `}],"tool_choice":{"type":"function","name":"look"}`,
			"Deployment " + deployment + " cannot be forced to call a tool. Set `tool_choice` to `auto` and ask for the tool in the prompt, or choose another model."},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := catalog.ResolveRequest(catalog.RequestInput{Body: []byte(`{"model":"` + deployment + `",` + test.body + `}`), Method: "POST", Path: test.path})
			if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != 400 || refusal.Param != "tool_choice" || refusal.Message != test.want {
				t.Errorf("%+v, want %q", refusal, test.want)
			}
		})
	}
}

// OpenAI's models call a function that tool_choice names once and nothing else, whatever the prompt
// asks for (capture openai/named-tool-choice). Claude and Meta's models can call more, so the
// gateway asks them for one call, on both of OpenAI's interfaces, also for a client that allows
// several calls in a turn.
func TestNamedFunctionIsCalledAlone(t *testing.T) {
	catalogtest.UseFallback(t)
	const parameters = `"parameters":{"type":"object","properties":{"city":{"type":"string"}}}`
	requests := map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look",` + parameters + `}},{"type":"function","function":{"name":"list",` + parameters + `}}]`,
		"/v1/responses":        `"input":"hi","tools":[{"type":"function","name":"look",` + parameters + `},{"type":"function","name":"list",` + parameters + `}]`,
	}
	named := map[string]string{
		"/v1/chat/completions": `{"type":"function","function":{"name":"look"}}`,
		"/v1/responses":        `{"type":"function","name":"look"}`,
	}
	routes := map[string]string{
		"/v1/chat/completions": "route:openai-chat-completions gpt-5.5",
		"/v1/responses":        "route:openai-responses gpt-5.5",
	}
	for path, request := range requests {
		for _, test := range []struct {
			name, model, choice, want string
		}{
			{"Claude", "anthropic-claude-haiku-5-5", named[path], `{"type":"tool","name":"look","disable_parallel_tool_use":true}`},
			{"Claude, several calls allowed", "anthropic-claude-haiku-5-5", named[path] + `,"parallel_tool_calls":true`, `{"type":"tool","name":"look","disable_parallel_tool_use":true}`},
			{"Claude, any tool", "anthropic-claude-haiku-5-5", `"required"`, `{"type":"any"}`},
			{"Claude on Azure", "azure-claude-haiku-5-5-v2", named[path], `{"type":"tool","name":"look","disable_parallel_tool_use":true}`},
			// A Chat request to OpenAI's models goes out in the Responses form, except where the
			// client names the other route.
			{"OpenAI", "provider:openai gpt-5.5", named[path], named["/v1/responses"]},
			{"OpenAI's route of the client", routes[path], named[path], named[path]},
			{"Azure", "azure-gpt-5.6-sol", named[path], named["/v1/responses"]},
		} {
			t.Run(test.name+" "+path, func(t *testing.T) {
				fields, _, _ := providerBody(t, path, `{"model":"`+test.model+`",`+request+`,"tool_choice":`+test.choice+`}`)
				if !sameJSON(t, fields["tool_choice"], []byte(test.want)) || fields["parallel_tool_calls"] != nil {
					t.Errorf("the provider gets tool_choice %s and parallel_tool_calls %s, want %s alone", fields["tool_choice"], fields["parallel_tool_calls"], test.want)
				}
			})
		}
	}

	// Google took one call of Muse Ember with the field that the gateway adds.
	capture := providerCapture(t, "openai/named-tool-choice")
	client := museClientRequest(t, exchange(t, capture, "google-cloud muse"))
	alone := exchange(t, capture, "google-cloud muse, one call")
	if sent, _ := museSent(t, "/v1/responses", client); !sameJSON(t, sent, alone.Request.Body) {
		t.Errorf("sent %s, Google took %s", sent, alone.Request.Body)
	}
	if got := museCalls(alone.responsesReply(t)); !slices.Equal(got, []string{"get_weather"}) {
		t.Errorf("Muse Ember called %v", got)
	}
}

// Claude's web tools are forced by their type on the Responses route, as OpenAI's are, and Claude
// gets the name of the tool. The model can go on to the client's functions after the result
// (capture anthropic/tool-choice).
func TestResponsesForcesClaudesWebTools(t *testing.T) {
	catalogtest.UseFallback(t)
	const weather = `{"type":"function","name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}`
	for tool, want := range map[string]string{
		"web_search_20250305": `{"type":"tool","name":"web_search"}`,
		"web_search":          `{"type":"tool","name":"web_search"}`,
		"web_fetch_20250910":  `{"type":"tool","name":"web_fetch"}`,
	} {
		fields, _, _ := providerBody(t, "/v1/responses", `{"model":"anthropic-claude-haiku-5-5","input":"hi","tools":[{"type":"`+tool+`"},`+weather+`],"tool_choice":{"type":"`+tool+`"}}`)
		if !sameJSON(t, fields["tool_choice"], []byte(want)) {
			t.Errorf("%s: Claude gets tool_choice %s, want %s", tool, fields["tool_choice"], want)
		}
	}
	for _, name := range []string{"web fetch before a client tool", "web fetch before a client tool, streamed"} {
		_, ctx, state := providerBody(t, "/v1/responses", `{"model":"anthropic-claude-haiku-5-5","input":"hi","tools":[{"type":"web_fetch_20250910"},`+weather+`],"tool_choice":{"type":"web_fetch_20250910"}}`)
		output, err := claudeMCPReply(t, ctx, state, exchange(t, providerCapture(t, "anthropic/tool-choice"), name))
		if err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
		if got := itemCalls(output); !slices.Equal(got, []string{"web_fetch", "get_weather"}) {
			t.Errorf("%s: the client gets the calls %v", name, got)
		}
	}
}

// A choice of an MCP server binds OpenAI's model to its first call alone. The reply of a model that
// goes on to a function passes, whole and streamed (capture openai/named-tool-choice), and a reply
// to a named function that calls another one still fails.
func TestForcedServerLeavesTheFunctionsCallable(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "openai/named-tool-choice")
	state := func(recorded providerExchange) *State {
		t.Helper()
		_, _, state := providerBody(t, "/v1/responses", cutToolCallRequest(t, recorded))
		return state
	}
	whole := exchange(t, capture, "openai MCP server before a function")
	if err := validateProviderResponsesResponse(state(whole), whole.responsesReply(t)); err != nil {
		t.Errorf("the reply is refused: %v", err)
	}
	streamed := exchange(t, capture, "openai MCP server before a function, streamed")
	checked := state(streamed)
	for _, event := range streamed.responsesStream(t) {
		if err := validateProviderResponsesStream(checked, event); err != nil {
			t.Fatalf("%s is refused: %v", event.Type, err)
		}
	}
	if checked.responsesHostedCalls != 1 || checked.responsesClientCalls != 1 {
		t.Errorf("counted %d hosted and %d client calls", checked.responsesHostedCalls, checked.responsesClientCalls)
	}

	named := exchange(t, capture, "openai responses")
	if err := validateProviderResponsesResponse(state(named), named.responsesReply(t)); err != nil {
		t.Errorf("the named call is refused: %v", err)
	}
	other := named.responsesReply(t)
	for index := range other.Output {
		if call := other.Output[index].ResponsesToolMessage; call != nil && call.Name != nil {
			call.Name = schemas.Ptr("get_time")
		}
	}
	if err := validateProviderResponsesResponse(state(named), other); !errors.Is(err, ErrProviderResponseMalformed) {
		t.Errorf("a call of another function than the named one: %v", err)
	}
}

// A forced tool that the provider runs leaves every other tool callable after its first call, so
// the hold takes the calls of all of them, as without the choice.
func TestForcedHostedToolHoldsEveryTool(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, request := range map[string]string{
		"Claude": `{"model":"anthropic-claude-haiku-5-5","max_output_tokens":64,"input":"hi","tools":[{"type":"web_fetch_20250910"},{"type":"web_search_20250305"}]`,
		"OpenAI": `{"model":"provider:openai gpt-5.5","max_output_tokens":64,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"},{"type":"web_search"}]`,
	} {
		forced := `{"type":"web_fetch_20250910"}`
		if name == "OpenAI" {
			forced = `{"type":"mcp","server_label":"wiki"}`
		}
		free, held := heldMeters(t, request+`}`), heldMeters(t, request+`,"tool_choice":`+forced+`}`)
		if held["web_search_calls"] == "" || !maps.Equal(held, free) {
			t.Errorf("%s: a forced tool holds %v, and no choice %v", name, held, free)
		}
	}
}

// heldMeters gives the quantity of each meter that the hold of a Responses request reserves, the
// web searches of every provider as web_search_calls.
func heldMeters(t *testing.T, body string) map[string]string {
	t.Helper()
	_, state := heldInputTokens(t, body)
	held := map[string]string{}
	for _, meter := range state.Hold.Meters {
		key := meter.MeterKey
		if strings.HasSuffix(key, "web_search_calls") {
			key = "web_search_calls"
		}
		held[key] = meter.Quantity
	}
	return held
}

// A model server can repeat the call of a named function, and vLLM ends a reply to one with
// finish_reason stop. The client gets one whole call and tool_calls, whole and streamed, as OpenAI
// answers (capture chutes/tool-choice).
func TestNamedFunctionReachesTheChatClientOnce(t *testing.T) {
	catalogtest.UseFallbackOf(t, "chutes")
	capture := providerCapture(t, "chutes/tool-choice")
	models := map[string]string{"Ergo": "ergo", "Gemma 4": "gemma-4-26b-a4b"}
	// state is that of a client's request for a recorded exchange, with another choice when one is given.
	state := func(model string, recorded providerExchange, choice string) *State {
		t.Helper()
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(recorded.Request.Body, &fields); err != nil {
			t.Fatal(err)
		}
		fields["model"], _ = json.Marshal(models[model])
		if choice != "" {
			fields["tool_choice"] = json.RawMessage(choice)
		}
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return resolveChutesState(t, string(body))
	}
	check := func(t *testing.T, reason string, calls map[uint16]string) {
		t.Helper()
		var arguments struct{ City string }
		if reason != "tool_calls" || len(calls) != 1 || json.Unmarshal([]byte(calls[0]), &arguments) != nil || arguments.City != "Paris" {
			t.Errorf("the client gets %q after the calls %v", reason, calls)
		}
	}
	for model := range models {
		t.Run(model, func(t *testing.T) {
			recorded := exchange(t, capture, model)
			reply, state := googleChatReply(t, recorded), state(model, recorded, "")
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
				t.Fatal(err)
			}
			calls := map[uint16]string{}
			for index, call := range reply.Choices[0].Message.ChatAssistantMessage.ToolCalls {
				calls[uint16(index)] = call.Function.Arguments
			}
			check(t, *reply.Choices[0].FinishReason, calls)
		})
		t.Run(model+" streamed", func(t *testing.T) {
			recorded := exchange(t, capture, model+", streamed")
			state := state(model, recorded, "")
			reason, calls := "", map[uint16]string{}
			for _, chunk := range chatStreamThroughCore(t, model, recorded.Response.Events) {
				if err := state.Adapter.IngestChunk(state, chunk); err != nil {
					t.Fatal(err)
				}
				for _, choice := range chunk.BifrostChatResponse.Choices {
					if choice.FinishReason != nil {
						reason = *choice.FinishReason
					}
					if choice.ChatStreamResponseChoice != nil && choice.Delta != nil {
						for _, call := range choice.Delta.ToolCalls {
							calls[call.Index] += call.Function.Arguments
						}
					}
				}
			}
			check(t, reason, calls)
		})
	}

	// The output limit can cut a call that the client does not get. Its reply then ends after the
	// whole first call, while a client that takes every call reads that the limit cut the last.
	for _, test := range []struct {
		choice, want string
		calls        int
	}{
		{"", "tool_calls", 1},
		{`"required"`, "length", 3},
	} {
		recorded := exchange(t, capture, "Gemma 4")
		reply, state := googleChatReply(t, recorded), state("Gemma 4", recorded, test.choice)
		reply.Choices[0].FinishReason = schemas.Ptr("length")
		calls := reply.Choices[0].Message.ChatAssistantMessage.ToolCalls
		calls[len(calls)-1].Function.Arguments = `{"city":"Par`
		if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
			t.Errorf("a cut reply to tool_choice %q: %v", test.choice, err)
			continue
		}
		if reason, got := *reply.Choices[0].FinishReason, len(reply.Choices[0].Message.ChatAssistantMessage.ToolCalls); reason != test.want || got != test.calls {
			t.Errorf("a cut reply to tool_choice %q: the client gets %s after %d calls, want %s after %d", test.choice, reason, got, test.want, test.calls)
		}
	}
}
