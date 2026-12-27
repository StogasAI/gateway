package stogas

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// Claude can start several calls of its own tools before the first result, and leaves a call
// without one beside a call of a client's tool, where its turn pauses and where the output limit cuts
// the reply. Each recorded reply passes the gateway's checks, whole and streamed, and a call counts
// once, in the reply that made it. A Messages client that sends the replies back gives Claude each
// block as Claude wrote it, in its place, without the calls that Claude refuses because they no
// longer run.
func TestClaudesWaitingCallsPassForMessagesClients(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "anthropic/server-tool-results")
	uncovered := maps.Clone(capture)
	for name, want := range map[string]struct {
		hostedCalls, clientCalls int
		leftOut                  string
	}{
		"two web fetches at once":                     {hostedCalls: 2},
		"two web fetches before thinking":             {hostedCalls: 2},
		"two web fetches before thinking sent back":   {},
		"web fetch outside the tool domains":          {hostedCalls: 1},
		"web fetch beside a client tool":              {hostedCalls: 1, clientCalls: 1},
		"web fetch run":                               {},
		"web fetch result sent back":                  {},
		"web fetch result sent back without the tool": {},
		"web fetch run under tool_choice none":        {},
		"web fetch that ends the request":             {},
		"two web fetches beside a client tool":        {hostedCalls: 2, clientCalls: 1},
		"two web fetches run":                         {},
		"code beside a client tool":                   {hostedCalls: 1, clientCalls: 1},
		// The code's own call of the web tool comes with its result.
		"code run":                           {hostedCalls: 1},
		"code result sent back":              {},
		"web search beside a client tool":    {hostedCalls: 1, clientCalls: 1},
		"web fetch cut at the output limit":  {hostedCalls: 1},
		"web search cut at the output limit": {hostedCalls: 1},
		"cut web search sent back":           {},
		"MCP cut at the output limit":        {hostedCalls: 1},
		// The gateway takes no code execution tool, only a web tool that code can call.
		"code execution cut at the output limit": {hostedCalls: 1},

		"web fetch that the request does not declare": {leftOut: "web_fetch"},
		"web fetch in an earlier turn":                {leftOut: "web_fetch"},
		"web fetch before a user text":                {leftOut: "web_fetch"},
		// The gateway keeps the client's order, so Claude refuses this one.
		"each result moved to its call": {},
	} {
		recordings := []string{name}
		if _, streamed := capture[name+", streamed"]; streamed {
			recordings = append(recordings, name+", streamed")
		}
		for _, name := range recordings {
			t.Run(name, func(t *testing.T) {
				recorded := exchange(t, capture, name)
				delete(uncovered, name)
				asked := recorded
				if strings.HasPrefix(name, "code execution cut") {
					asked = exchange(t, capture, "code beside a client tool")
				}
				body := decodedJSON(t, asked.Request.Body)
				// Two recordings have Claude refuse a conversation that changed before its thinking
				// (block_binding), which the route does not take.
				delete(body, "thinking")
				request := json.RawMessage(encodeJSON(t, body))
				hosting, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: name, Body: request}, "anthropic-claude-haiku-5-5")
				sent := claudeMCPAsTheGatewaySendsIt(t, request)
				if want.leftOut != "" {
					for _, message := range sent["messages"].([]any) {
						message := message.(map[string]any)
						message["content"] = slices.DeleteFunc(message["content"].([]any), func(block any) bool {
							return block.(map[string]any)["name"] == want.leftOut
						})
					}
				}
				if differences := claudeMCPDifferences(withoutNulls(sent).(map[string]any), hosting); len(differences) > 0 {
					t.Errorf("Claude gets another request:\n%s", strings.Join(differences, "\n"))
				}
				if recorded.Response.Status != 200 {
					return
				}
				if _, err := claudeMCPReply(t, ctx, state, recorded); err != nil {
					t.Fatalf("recorded reply refused: %v", err)
				}
				if hosted := state.responsesToolCalls - state.responsesClientCalls; hosted != want.hostedCalls || state.responsesClientCalls != want.clientCalls {
					t.Errorf("hosted calls %d, client calls %d, want %d and %d", hosted, state.responsesClientCalls, want.hostedCalls, want.clientCalls)
				}
				// Anthropic bills a search once it has run, and none ran here.
				if searches := actualWebSearchCalls(state); searches != 0 {
					t.Errorf("%d web searches billed", searches)
				}
			})
		}
	}
	if len(uncovered) > 0 {
		t.Errorf("exchanges that no case covers: %q", slices.Sorted(maps.Keys(uncovered)))
	}
}

// A Responses client gets each call without its result as an item in progress, and the result of a
// call that the request sent back as an item of its own. It sends both back as they came, and Claude
// gets the conversation that it had with a Messages client.
func TestClaudesWaitingCallsRoundTripThroughResponses(t *testing.T) {
	capture := providerCapture(t, "anthropic/server-tool-results")
	for _, conversation := range []struct {
		turns []string
		items []string
	}{
		{[]string{"two web fetches at once"}, []string{"web_fetch_call completed, web_fetch_call completed, message completed"}},
		{[]string{"two web fetches at once, streamed"}, []string{"web_fetch_call completed, web_fetch_call completed, message completed"}},
		{[]string{"web fetch outside the tool domains"}, []string{"web_fetch_call failed, message completed"}},
		{[]string{"web fetch outside the tool domains, streamed"}, []string{"web_fetch_call failed, message completed"}},
		{[]string{"web fetch beside a client tool", "web fetch run", "web fetch result sent back"}, []string{
			"function_call completed, web_fetch_call in_progress", "web_fetch_call completed, message completed", "message completed"}},
		{[]string{"web fetch beside a client tool, streamed"}, []string{"function_call completed, web_fetch_call in_progress"}},
		{[]string{"two web fetches beside a client tool", "two web fetches run"}, []string{
			"function_call completed, web_fetch_call in_progress, web_fetch_call in_progress", "web_fetch_call completed, web_fetch_call completed, message completed"}},
		{[]string{"two web fetches beside a client tool", "two web fetches run, streamed"}, []string{
			"function_call completed, web_fetch_call in_progress, web_fetch_call in_progress", "web_fetch_call completed, web_fetch_call completed, message completed"}},
		{[]string{"web search beside a client tool"}, []string{"function_call completed, web_search_call in_progress"}},
		{[]string{"web search beside a client tool, streamed"}, []string{"function_call completed, web_search_call in_progress"}},
		{[]string{"code beside a client tool", "code run", "code result sent back"}, []string{
			"function_call completed, code_interpreter_call in_progress", "web_fetch_call completed, code_interpreter_call completed, message completed", "message completed"}},
		{[]string{"code beside a client tool", "code run, streamed"}, []string{
			"function_call completed, code_interpreter_call in_progress", "web_fetch_call completed, code_interpreter_call completed, message completed"}},
		{[]string{"code beside a client tool, streamed"}, []string{"function_call completed, code_interpreter_call in_progress"}},
	} {
		t.Run(strings.Join(conversation.turns, ", then "), func(t *testing.T) {
			for turn, output := range claudeResponsesConversation(t, capture, conversation.turns) {
				if got := itemStates(output); got != conversation.items[turn] {
					t.Errorf("%s: the client gets %s, want %s", conversation.turns[turn], got, conversation.items[turn])
				}
			}
		})
	}
}

// claudeReplyEndedAt gives a recorded reply of Claude, whole or streamed, that ends after its first
// blocks and for another reason.
func claudeReplyEndedAt(t *testing.T, recorded providerExchange, blocks int, stopReason string) providerExchange {
	t.Helper()
	if len(recorded.Response.Events) == 0 {
		reply := decodedJSON(t, recorded.Response.Body)
		reply["content"] = reply["content"].([]any)[:blocks]
		reply["stop_reason"] = stopReason
		recorded.Response.Body = json.RawMessage(encodeJSON(t, reply))
		return recorded
	}
	var events []json.RawMessage
	for _, data := range recorded.Response.Events {
		event := decodedJSON(t, data)
		if index, ok := event["index"].(float64); ok && int(index) >= blocks {
			continue
		}
		if event["type"] == "message_delta" {
			event["delta"].(map[string]any)["stop_reason"] = stopReason
		}
		events = append(events, json.RawMessage(encodeJSON(t, event)))
	}
	recorded.Response.Events = events
	return recorded
}

// itemStates lists the items of a reply with their status, without reasoning, because Claude thinks
// or not from one recording to the next.
func itemStates(output []schemas.ResponsesMessage) string {
	var items []string
	for _, item := range output {
		if *item.Type == schemas.ResponsesMessageTypeReasoning {
			continue
		}
		status := "without a status"
		if item.Status != nil {
			status = *item.Status
		}
		items = append(items, string(*item.Type)+" "+status)
	}
	return strings.Join(items, ", ")
}

// Claude gives a call without its result beside a call of a client's tool, in a paused turn (pause_turn, which
// Anthropic documents for a turn of many calls) and where the output limit cut it, and a result without its call
// answers one that the request sent back. The client gets what Claude wrote also where none of these is the reason,
// because Anthropic bills the reply.
func TestClaudesCallsReachTheClientWithoutTheirOtherHalf(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "anthropic/server-tool-results")
	const atOnce, run = "two web fetches at once", "web fetch run"
	otherTool := exchange(t, capture, run)
	reply := decodedJSON(t, otherTool.Response.Body)
	late := reply["content"].([]any)[0].(map[string]any)
	reply["content"] = []any{map[string]any{"type": "web_search_tool_result", "tool_use_id": late["tool_use_id"], "content": []any{}}}
	otherTool.Response.Body = json.RawMessage(encodeJSON(t, reply))
	for _, test := range []struct {
		name, request string
		reply         providerExchange
		want          string // the items that the client gets
	}{
		{"an ended turn", atOnce, claudeReplyEndedAt(t, exchange(t, capture, atOnce), 3, "end_turn"), "web_fetch_call completed, web_fetch_call in_progress"},
		{"an ended turn, streamed", atOnce, claudeReplyEndedAt(t, exchange(t, capture, atOnce+", streamed"), 3, "end_turn"), "web_fetch_call completed, web_fetch_call in_progress"},
		{"a turn that ends for a tool that nothing called", atOnce, claudeReplyEndedAt(t, exchange(t, capture, atOnce), 3, "tool_use"), "web_fetch_call completed, web_fetch_call in_progress"},
		{"a paused turn", atOnce, claudeReplyEndedAt(t, exchange(t, capture, atOnce), 3, "pause_turn"), "web_fetch_call completed, web_fetch_call in_progress"},
		{"a paused turn, streamed", atOnce, claudeReplyEndedAt(t, exchange(t, capture, atOnce+", streamed"), 3, "pause_turn"), "web_fetch_call completed, web_fetch_call in_progress"},
		{"a reply cut after a result", atOnce, claudeReplyEndedAt(t, exchange(t, capture, atOnce), 4, "max_tokens"), "web_fetch_call completed, web_fetch_call completed"},
		{"a reply cut after a result, streamed", atOnce, claudeReplyEndedAt(t, exchange(t, capture, atOnce+", streamed"), 4, "max_tokens"), "web_fetch_call completed, web_fetch_call completed"},
		{"a reply cut after a late result", run, claudeReplyEndedAt(t, exchange(t, capture, run), 1, "max_tokens"), "web_fetch_call completed"},
		{"a result of a call that the request does not hold", "web fetch beside a client tool", exchange(t, capture, run), "web_fetch_call completed, message completed"},
		{"a result of another tool", run, otherTool, "web_search_call completed"},
		{"a page outside the tool's domains", "web fetch outside the tool domains", exchange(t, capture, atOnce), "web_fetch_call completed, web_fetch_call completed, message completed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: test.name, Body: exchange(t, capture, test.request).Request.Body}, "anthropic-claude-haiku-5-5")
			output, err := claudeMCPReply(t, ctx, state, test.reply)
			if got := itemStates(output); err != nil || got != test.want {
				t.Errorf("the client gets %s and %v, want %s", got, err, test.want)
			}
		})
	}
}

// A search that Claude left unrun runs in the next request, which holds and settles its price, and
// its result comes back to Claude as Claude wrote it: pages, none, or the error of a search that
// Anthropic does not bill.
func TestWaitingSearchSettlesInTheReplyThatRunsIt(t *testing.T) {
	catalogtest.UseFallback(t)
	const id = "srvtoolu_01waiting"
	const turn = `{"role":"user","content":"hi"},{"type":"function_call","call_id":"toolu_1","name":"look","arguments":"{}"},` +
		`{"type":"web_search_call","id":"` + id + `","status":"in_progress","action":{"type":"search","query":"Paris"}},` +
		`{"type":"function_call_output","call_id":"toolu_1","output":"18 C"}`
	request := func(input string) string {
		return `{"model":"deployment:anthropic-claude-haiku-5-5","max_output_tokens":64,"tool_choice":"none","tools":[{"type":"web_search_20250305"},` +
			`{"type":"function","name":"look","parameters":{"type":"object"}}],"input":[` + input + `]}`
	}
	for _, test := range []struct {
		name, content, item string
		searches            int
	}{
		{"pages", `[{"type":"web_search_result","title":"A","url":"https://example.com/a","encrypted_content":"EqQB","page_age":"2 days ago"}]`,
			`{"type":"web_search_call","id":"` + id + `","status":"completed","action":{"type":"search","sources":[` +
				`{"type":"url","url":"https://example.com/a","title":"A","encrypted_content":"EqQB","page_age":"2 days ago"}]}}`, 1},
		{"no page", `[]`, `{"type":"web_search_call","id":"` + id + `","status":"completed","action":{"type":"search","sources":[]}}`, 1},
		{"an error", `{"type":"web_search_tool_result_error","error_code":"max_uses_exceeded"}`,
			`{"type":"web_search_call","id":"` + id + `","status":"failed","action":{"type":"search"},"error":{"type":"web_search_tool_result_error","code":"max_uses_exceeded"}}`, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, ctx, state := providerBody(t, "/v1/responses", request(turn))
			var recorded providerExchange
			result := `{"type":"web_search_tool_result","tool_use_id":"` + id + `","content":` + test.content + `}`
			recorded.Response.Body = json.RawMessage(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[` + result +
				`,{"type":"text","text":"Done"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":5,"server_tool_use":{"web_search_requests":` + strconv.Itoa(test.searches) + `}}}`)
			output, err := claudeMCPReply(t, ctx, state, recorded)
			if err != nil {
				t.Fatal(err)
			}
			if item := encodeJSON(t, output[0]); !sameJSON(t, []byte(item), []byte(test.item)) {
				t.Errorf("the client gets %s, want %s", item, test.item)
			}
			if searches := actualWebSearchCalls(state); searches != test.searches {
				t.Errorf("%d searches settle, want %d", searches, test.searches)
			}
			fields, _, _ := providerBody(t, "/v1/responses", request(turn+`,`+encodeJSON(t, output[0])+`,`+encodeJSON(t, output[1])+`,{"role":"user","content":"Thanks"}`))
			var messages []struct{ Content []json.RawMessage }
			if err := json.Unmarshal(fields["messages"], &messages); err != nil {
				t.Fatal(err)
			}
			if sent := messages[3].Content[0]; !sameJSON(t, sent, []byte(result)) {
				t.Errorf("Claude gets back %s, want %s", sent, result)
			}
		})
	}
}

// The hold takes each call that the input leaves for Claude to run, whatever tool_choice says: the
// price of a search, and the content that the model then reads.
func TestHoldTakesClaudesWaitingCalls(t *testing.T) {
	catalogtest.UseFallback(t)
	call := func(kind, id, status string) string {
		return `{"type":"` + kind + `_call","id":"srvtoolu_` + id + `","status":"` + status + `","action":` +
			map[string]string{"web_search": `{"type":"search","query":"Paris"}`, "web_fetch": `{"type":"fetch","url":"https://example.com"}`}[kind] + `}`
	}
	code := `{"type":"code_interpreter_call","id":"srvtoolu_c","call_id":"srvtoolu_c","status":"in_progress","code":"1","code_execution_tool_name":"code_execution"}`
	held := func(tools string, calls ...string) (searches string, input int64) {
		t.Helper()
		tokens, state := heldInputTokens(t, `{"model":"deployment:anthropic-claude-haiku-5-5","max_output_tokens":64,"tool_choice":"none","tools":[`+tools+`,`+
			`{"type":"function","name":"look","parameters":{"type":"object"}}],"input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"toolu_1","name":"look","arguments":"{}"},`+
			strings.Join(append(calls, `{"type":"function_call_output","call_id":"toolu_1","output":"18 C"}`), ",")+`]}`)
		for _, meter := range state.Hold.Meters {
			if meter.MeterKey == meterAnthropicWebSearchCalls {
				searches = meter.Quantity
			}
		}
		return searches, tokens
	}
	const search = `{"type":"web_search_20250305"}`
	fetch := func(limit int) string {
		return `{"type":"web_fetch_20250910","max_content_tokens":` + strconv.Itoa(limit) + `}`
	}
	for _, test := range []struct {
		name     string
		calls    []string
		searches string
	}{
		{"no call", nil, ""},
		{"a call that the output limit cut", []string{call("web_search", "a", "incomplete")}, ""},
		{"a search", []string{call("web_search", "a", "in_progress")}, "1"},
		{"two searches", []string{call("web_search", "a", "in_progress"), call("web_search", "b", "in_progress")}, "2"},
	} {
		if searches, _ := held(search, test.calls...); searches != test.searches {
			t.Errorf("%s holds %q searches, want %q", test.name, searches, test.searches)
		}
	}
	_, cut := held(search, call("web_search", "a", "incomplete"))
	if _, waits := held(search, call("web_search", "a", "in_progress")); waits-cut < hostedCallContentTokens {
		t.Errorf("a waiting search holds %d input tokens, and a lost one %d", waits, cut)
	}
	for fetches := range 3 {
		calls := []string{call("web_fetch", "a", "in_progress"), call("web_fetch", "b", "in_progress")}[:fetches]
		_, small := held(fetch(500), calls...)
		_, large := held(fetch(700), calls...)
		if large-small != int64(200*fetches) {
			t.Errorf("%d waiting fetches hold %d tokens more for 200 more tokens each", fetches, large-small)
		}
	}
	// A run of code can search as often as the tool allows.
	const codeSearch = `{"type":"web_search_20260209","max_uses":4}`
	if searches, _ := held(codeSearch, code); searches != "4" {
		t.Errorf("a waiting run of code holds %q searches", searches)
	}
	if searches, _ := held(codeSearch); searches != "" {
		t.Errorf("no waiting run holds %q searches", searches)
	}
}

// Claude runs a waiting call only when it gets the call's tool (capture
// anthropic/server-tool-results), and a list of allowed tools gives it only those that the list
// names. A call of another tool is left out, as for a tool that the request does not declare, and
// the hold does not count it.
func TestAllowedToolsLeaveOutTheWaitingCallsOfOtherTools(t *testing.T) {
	catalogtest.UseFallback(t)
	const look = `{"type":"function","name":"look"}`
	const search = `{"type":"web_search_call","id":"srvtoolu_1","status":"in_progress","action":{"type":"search","query":"Paris"}}`
	const code = `{"type":"code_interpreter_call","id":"srvtoolu_1","call_id":"srvtoolu_1","status":"in_progress","code":"1","code_execution_tool_name":"code_execution"}`
	const fetch = `{"type":"web_fetch_call","id":"srvtoolu_1","status":"in_progress","action":{"type":"fetch","url":"https://example.com"}}`
	const both = `{"type":"web_search_20260209"},{"type":"web_fetch_20250910"}`
	for _, test := range []struct {
		name, tool, call, allowed string
		runs                      bool
	}{
		{"a search that the list names", `{"type":"web_search_20250305"}`, search, `{"type":"web_search_20250305"}`, true},
		{"a search that it leaves out", `{"type":"web_search_20250305"}`, search, look, false},
		{"a search beside a fetch that the list names", both, search, `{"type":"web_fetch_20250910"}`, false},
		{"a fetch that the list names", both, fetch, `{"type":"web_fetch_20250910"}`, true},
		{"a fetch beside a search that the list names", both, fetch, `{"type":"web_search_20260209"}`, false},
		{"code of a web tool that the list names", `{"type":"web_search_20260209"}`, code, `{"type":"web_search_20260209"}`, true},
		{"code of one that it leaves out", `{"type":"web_search_20260209"}`, code, look, false},
		{"a call of an MCP server", `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"}`,
			`{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"read","arguments":"{}","status":"in_progress"}`, look, false},
	} {
		body := `{"model":"deployment:anthropic-claude-haiku-5-5","max_output_tokens":64,"tools":[` + test.tool + `,{"type":"function","name":"look","parameters":{"type":"object","properties":{}}}],` +
			`"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[` + test.allowed + `]},"input":[{"role":"user","content":"hi"},` +
			`{"type":"function_call","call_id":"toolu_1","name":"look","arguments":"{}"},` + test.call + `,{"type":"function_call_output","call_id":"toolu_1","output":"18 C"}]}`
		fields, _, state := providerBody(t, "/v1/responses", body)
		var messages []struct{ Content []struct{ Type string } }
		if err := json.Unmarshal(fields["messages"], &messages); err != nil {
			t.Fatal(err)
		}
		if sent := messages[1].Content; len(sent) != 1+len(state.Resolution.WaitingCalls()) || sent[0].Type != "tool_use" || test.runs != (len(sent) == 2) {
			t.Errorf("%s: Claude gets the blocks %v for %v", test.name, sent, state.Resolution.WaitingCalls())
		}
		// The model can also search by itself where the list names the search.
		searches := heldMeters(t, body)["web_search_calls"]
		if want := strings.Contains(test.allowed, "web_search"); want != (searches != "") {
			t.Errorf("%s holds %q searches", test.name, searches)
		}
	}
}

// TestClaudeRunsNoCallOfAnotherProvider sends calls that another provider left unfinished, as a cut stream does,
// where a call of Claude's own waits for the client's results. Claude refuses the ID of each but an MCP server's,
// so it gets only the server's, and the gateway expects no result of the others.
func TestClaudeRunsNoCallOfAnotherProvider(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "anthropic/call-ids-of-other-providers")
	for name, fields := range map[string]string{
		"a search with OpenAI's ID":                         `"type":"web_search_call","status":"in_progress","action":{"type":"search","query":"Paris"}`,
		"a fetch with the ID that a gateway gives Gemini's": `"type":"web_fetch_call","status":"in_progress","action":{"type":"fetch","url":"https://example.com"}`,
		"a run of code with OpenAI's ID":                    `"type":"code_interpreter_call","status":"in_progress","code":"print(1)","container_id":"cntr_1","outputs":null`,
		"a call of an MCP server with OpenAI's ID":          `"type":"mcp_call","status":"completed","server_label":"wiki","name":"read_wiki_structure","arguments":"{}","output":"1 Overview"`,
	} {
		took := exchange(t, recorded, name)
		id := gjson.GetBytes(took.Request.Body, "messages.1.content.0.id").String()
		body := `{"model":"deployment:anthropic-claude-haiku-5-5","max_output_tokens":64,"tool_choice":"none","tools":[{"type":"web_search_20260209"},{"type":"web_fetch_20250910"},` +
			`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"},{"type":"function","name":"look","parameters":{"type":"object","properties":{}}}],` +
			`"input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"toolu_1","name":"look","arguments":"{}"},{"id":"` + id + `",` + fields + `},` +
			`{"type":"function_call_output","call_id":"toolu_1","output":"18 C"}]}`
		sent, _, state := providerBody(t, "/v1/responses", body)
		if got := strings.Contains(string(sent["messages"]), id); got != (took.Response.Status == 200) || !strings.Contains(string(sent["messages"]), "18 C") {
			t.Errorf("%s: Claude answered %d and gets %s", name, took.Response.Status, sent["messages"])
		}
		if waiting := state.Resolution.WaitingCalls(); len(waiting) > 0 {
			t.Errorf("%s: the gateway waits for %v", name, waiting)
		}
		if held := heldMeters(t, body)["web_search_calls"]; held != "" {
			t.Errorf("%s holds %q searches", name, held)
		}
	}
}
