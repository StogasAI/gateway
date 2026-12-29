package stogas

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/tidwall/gjson"
)

// openAISearchCall is a web search as OpenAI returns it, which Codex sends back as it is.
const openAISearchCall = `{"type":"web_search_call","id":"ws_68f0c2a1b3d4e5f6","status":"completed",` +
	`"action":{"type":"search","query":"bifrost gateway","queries":["bifrost gateway"],"sources":[{"type":"url","url":"https://example.com/a"}]}}`

// claudeSearchCall is a web search as Claude returns it through the gateway, with the encrypted
// content of its result.
const claudeSearchCall = `{"type":"web_search_call","id":"srvtoolu_01ws","call_id":"srvtoolu_01ws","status":"completed",` +
	`"action":{"type":"search","query":"bifrost gateway","queries":["bifrost gateway"],` +
	`"sources":[{"type":"url","url":"https://example.com/a","title":"A","encrypted_content":"EqQBresult","page_age":"2 days ago"}]}}`

// claudeFetchCall is a web fetch as Claude returns it through the gateway, with the page it got.
const claudeFetchCall = `{"type":"web_fetch_call","id":"srvtoolu_01wf","call_id":"srvtoolu_01wf","status":"completed",` +
	`"action":{"type":"fetch","url":"https://example.com/a"},"web_fetch_result_type":"web_fetch_result",` +
	`"web_fetch_result_url":"https://example.com/a","web_fetch_retrieved_at":"2026-11-16T01:00:00Z",` +
	`"web_fetch_document":{"type":"document","title":"A","source":{"type":"text","media_type":"text/plain","data":"Page text."}}}`

func hostedCallConversation(model string, calls ...string) string {
	return `{"model":"` + model + `","input":[{"role":"user","content":"Search for the gateway."},` + strings.Join(calls, ",") +
		`,{"type":"message","role":"assistant","content":[{"type":"output_text","text":"It routes requests.","annotations":[]}]},` +
		`{"role":"user","content":"Tell me more."}]}`
}

// A conversation can move between providers after a web search: each deployment gets only the
// calls that its own provider made and reads, on a route that runs the tool, and the rest of the
// history stays.
func TestHostedCallsGoOnlyToTheProviderThatReadsThem(t *testing.T) {
	request := hostedCallConversation("provider:openai gpt-5.5", claudeSearchCall, openAISearchCall, claudeFetchCall)
	body, _, _ := providerBody(t, "/v1/responses", request)
	if input := string(body["input"]); !strings.Contains(input, `"id":"ws_68f0c2a1b3d4e5f6"`) ||
		!strings.Contains(input, `"status":"completed"`) || strings.Contains(input, "srvtoolu_") {
		t.Fatalf("OpenAI input = %s", input)
	}

	body, _, _ = providerBody(t, "/v1/responses", strings.Replace(request, "provider:openai gpt-5.5", "deployment:anthropic-claude-sonnet-4-6", 1))
	got := blockFields(assistantBlocks(t, body)[0], "type", "id", "name", "input", "tool_use_id", "content", "text")
	want := strings.Join([]string{
		`type="server_tool_use" id="srvtoolu_01ws" name="web_search" input={"query":"bifrost gateway"}`,
		`type="web_search_tool_result" tool_use_id="srvtoolu_01ws" content=[{"type":"web_search_result","title":"A","url":"https://example.com/a","encrypted_content":"EqQBresult","page_age":"2 days ago"}]`,
		`type="server_tool_use" id="srvtoolu_01wf" name="web_fetch" input={"url":"https://example.com/a"}`,
		`type="web_fetch_tool_result" tool_use_id="srvtoolu_01wf" content={"type":"web_fetch_result","content":{"type":"document","source":{"type":"text","media_type":"text/plain","data":"Page text."},"title":"A"},"url":"https://example.com/a","retrieved_at":"2026-11-16T01:00:00Z"}`,
		`type="text" text="It routes requests."`,
	}, "\n")
	if got != want {
		t.Fatalf("Claude assistant blocks =\n%s\nwant\n%s", got, want)
	}

	// Codex keeps only the query of a search, which Claude cannot read back.
	codexSearch := `{"type":"web_search_call","id":"srvtoolu_01ws","status":"completed","action":{"type":"search","query":"bifrost gateway"}}`
	body, _, _ = providerBody(t, "/v1/responses", hostedCallConversation("deployment:anthropic-claude-sonnet-4-6", codexSearch))
	if got := blockFields(assistantBlocks(t, body)[0], "type"); got != `type="text"` {
		t.Fatalf("Claude assistant blocks for a search without results = %s", got)
	}

	// This route of Azure's runs no search, and neither reads the calls of one.
	body, _, _ = providerBody(t, "/v1/responses", strings.Replace(request, "provider:openai gpt-5.5", "deployment:azure-gpt-5.5-2026-04-23", 1))
	if input := string(body["input"]); strings.Contains(input, "web_search_call") || strings.Contains(input, "web_fetch_call") {
		t.Fatalf("Azure input = %s", input)
	}
}

// TestEveryModelGoesOnFromEarlierHostedCalls sends a conversation with the searches, fetches, runs of code,
// file searches, shell commands and calls of MCP servers of several providers to each kind of model, with the tools
// and without them. Each model gets the calls that it reads and none of the others, also where the gateway translates the
// request to Chat Completions, which has no place for them. A run of code, a command of a hosted shell or a call of an MCP
// server that the model does not read goes as a note, unless the client kept nothing of it. The record names the kinds that
// a model got none of or not all.
func TestEveryModelGoesOnFromEarlierHostedCalls(t *testing.T) {
	catalogtest.UseFallback(t)
	call := func(kind, id, fields string) string {
		return `{"type":"` + kind + `","id":"` + id + `","status":"completed",` + fields + `}`
	}
	calls := map[string]string{
		"openai-search": call("web_search_call", "ws_68f0c2a1b3d4e5f6", `"action":{"type":"search","query":"openai-search","queries":["openai-search"]}`),
		"gemini-search": call("web_search_call", "ws_Ab1c_0", `"action":{"type":"search","query":"gemini-search","queries":["gemini-search"],"sources":[{"type":"url","url":"https://example.com/a","title":"A"}]}`),
		"claude-search": strings.ReplaceAll(claudeSearchCall, "bifrost gateway", "claude-search"),
		"gemini-fetch":  call("web_fetch_call", "wf_Ab1c_1", `"action":{"type":"fetch","url":"https://example.com/gemini-fetch"}`),
		"failed-fetch": call("web_fetch_call", "wf_Ab1c_2", `"action":{"type":"fetch","url":"https://example.com/failed-fetch"},`+
			`"web_fetch_result_type":"web_fetch_tool_result_error","web_fetch_error_code":"URL_RETRIEVAL_STATUS_ERROR"`),
		"claude-fetch": strings.ReplaceAll(claudeFetchCall, "https://example.com/a", "https://example.com/claude-fetch"),
		"openai-run":   call("code_interpreter_call", "ci_68f0c2a1b3d4e5f7", `"container_id":"cntr_1","code":"print('openai-run')","outputs":[{"type":"logs","logs":"openai-output"}]`),
		"gemini-run":   call("code_interpreter_call", "ci_Ab1c_3", `"container_id":"","code":"print('gemini-run')","outputs":[{"type":"logs","logs":"gemini-output"},{"type":"image","url":"data:image/png;base64,iVBORw0KGgo="}]`),
		"bare-run":     call("code_interpreter_call", "ci_Ab1c_4", `"container_id":"","code":null,"outputs":null`),
		"files":        call("file_search_call", "fs_68f0c2a1b3d4e5f8", `"queries":["files"],"results":[{"file_id":"file-1","filename":"a.txt","score":0.9,"text":"found"}]`),
		"shell": call("shell_call", "sh_68f0c2a1b3d4e5f9", `"call_id":"call_sh","action":{"commands":["echo shell"]},"environment":{"type":"container_reference","container_id":"cntr_1"}`) +
			`,{"type":"shell_call_output","id":"sho_1","call_id":"call_sh","status":"completed","output":[{"stdout":"echoed","stderr":"","outcome":{"type":"exit","exit_code":0}}]}`,
		"mcp-ran": `{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki","tools":[{"name":"mcp-listed","input_schema":{"type":"object"}}]},` +
			`{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"ask","arguments":"{\"q\":\"mcp-ran\"}"},` +
			`{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true},` +
			`{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{\"q\":\"mcp-ran\"}","output":"mcp-output","approval_request_id":"mcpr_1"}`,
		"mcp-refused": `{"type":"mcp_approval_request","id":"mcpr_2","server_label":"wiki","name":"ask","arguments":"{\"q\":\"mcp-refused\"}"},` +
			`{"type":"mcp_approval_response","approval_request_id":"mcpr_2","approve":false}`,
	}
	names := slices.Sorted(maps.Keys(calls))
	var input []string
	for _, name := range names {
		input = append(input, calls[name])
	}
	const search, everyCall = `{"type":"web_search"},{"type":"web_fetch"}`, "code_interpreter file_search mcp web_fetch web_search"
	runs := []string{"gemini-run", "mcp-ran", "openai-run", "shell"}
	for deployment, test := range map[string]struct {
		// tools are those of the request, which change nothing about the calls that the model gets.
		tools   string
		want    []string
		dropped string
	}{
		"deployment:openai-gpt-6-luna": {`{"type":"web_search"}`, []string{"files", "gemini-run", "gemini-search", "mcp-ran", "mcp-refused", "openai-run", "openai-search", "shell"},
			"code_interpreter web_fetch web_search"},
		"deployment:azure-gpt-5.6-sol": {geminiResponsesFunction, []string{"files", "gemini-run", "gemini-search", "mcp-ran", "mcp-refused", "openai-run", "openai-search", "shell"},
			"code_interpreter web_fetch web_search"},
		"deployment:anthropic-claude-sonnet-5-5":            {search, []string{"claude-fetch", "claude-search", "gemini-run", "mcp-ran", "openai-run", "shell"}, everyCall},
		"deployment:google-cloud-gemini-3.1-flash-lite":     {search + "," + geminiCodeInterpreter, runs, everyCall},
		"deployment:google-ai-studio-gemini-3.1-flash-lite": {search + "," + geminiCodeInterpreter, runs, everyCall},
		"deployment:google-cloud-muse-ember-1.1":            {geminiResponsesFunction, runs, everyCall},
		"deployment:aws-kimi-k3":                            {geminiResponsesFunction, runs, everyCall},
	} {
		t.Run(deployment, func(t *testing.T) {
			conversation := hostedCallConversation(deployment, input...)
			for _, request := range []string{conversation, strings.TrimSuffix(conversation, "}") + `,"tools":[` + test.tools + `]}`} {
				body, _, state := providerBody(t, "/v1/responses", request)
				if dropped := strings.Join(droppedHistory(state), " "); dropped != test.dropped {
					t.Errorf("the record names %q, want %q", dropped, test.dropped)
				}
				delete(body, "tools")
				sent := encodeJSON(t, body)
				var got []string
				for _, name := range names {
					if strings.Contains(sent, name) {
						got = append(got, name)
					}
				}
				if !slices.Equal(got, test.want) || !strings.Contains(sent, "It routes requests.") || !strings.Contains(sent, "Tell me more.") {
					t.Errorf("the model gets %v, want %v and the rest of the conversation: %s", got, test.want, sent)
				}
				if strings.Contains(sent, "openai-output") != slices.Contains(got, "openai-run") || strings.Contains(sent, "gemini-output") != slices.Contains(got, "gemini-run") ||
					strings.Contains(sent, "mcp-output") != slices.Contains(got, "mcp-ran") || strings.Contains(sent, "echoed") != slices.Contains(got, "shell") ||
					strings.Contains(sent, "iVBOR") {
					t.Errorf("the model gets other outputs of the runs: %s", sent)
				}
				if strings.Contains(sent, "mcp-listed") != slices.Contains(got, "mcp-refused") {
					t.Errorf("a model that takes no approvals gets the server's tool list: %s", sent)
				}
			}
		})
	}
}

// An earlier model's call reaches the next one as a note from the user's side, in the words from which Claude went on
// as it should (capture anthropic/calls-of-an-earlier-model). The note says that the model cannot call the tool, unless
// the request gives it one. Gemini gets its own run in its own turn.
func TestAnEarlierCallSaysWhoMadeIt(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		lookup    = `{"type":"mcp_call","id":"mcp_1","server_label":"crm","name":"find_customer","arguments":"{\"name\":\"Ana Silva\"}","output":"{\"id\":4412,\"status\":\"gold\"}","status":"completed"}`
		openAIRun = `{"type":"code_interpreter_call","id":"ci_68f0c2a1b3d4e5f7","container_id":"cntr_1","code":"print(1)","outputs":[{"type":"logs","logs":"1"}],"status":"completed"}`
		geminiRun = `{"type":"code_interpreter_call","id":"ci_Ab1c_3","container_id":"","code":"print(1)","outputs":[{"type":"logs","logs":"1"}],"status":"completed"}`
		ran       = "An earlier model ran this with code_interpreter"
		program   = "An earlier model ran this with programmatic_tool_calling"
		without   = ", which you cannot call:\n\n"
		with      = ":\n\n"
		code      = "```python\nprint(1)\n```\n\nOutput:\n\n```\n1\n```"
	)
	took := exchange(t, providerCapture(t, "anthropic/calls-of-an-earlier-model"), "as a note").Request.Body
	for _, test := range []struct{ name, deployment, tools, call, role, text string }{
		{"Claude without the server", "aws-claude-haiku-5-5", "", lookup, "user", gjson.GetBytes(took, "messages.1.content").Str},
		{"Gemini without the tool", "google-cloud-gemini-3.8-flash", "", openAIRun, "user", ran + without + code},
		{"Gemini with the tool", "google-cloud-gemini-3.8-flash", geminiCodeInterpreter, openAIRun, "user", ran + with + code},
		{"Gemini after its own run", "google-ai-studio-gemini-3.1-flash-lite", geminiCodeInterpreter, geminiRun, "model", "```python\nprint(1)\n```\n\n```output\n1\n```"},
		{"GPT without the tool", "openai-gpt-6-luna", "", geminiRun, "user", ran + without + code},
		{"an open model", "aws-kimi-k3", "", openAIRun, "user", ran + without + code},
		{"a program of another account", "openai-gpt-6-luna", programTool, `{"type":"program","id":"cm_1","call_id":"call_1","code":"text(1);","fingerprint":"openai:acct-other:1:2"}`, "user", program + with + "```javascript\ntext(1);\n```"},
		{"a program for Gemini", "google-cloud-gemini-3.8-flash", "", `{"type":"program","id":"cm_1","call_id":"call_1","code":"text(1);","fingerprint":"openai:acct-other:1:2"}`, "user", program + without + "```javascript\ntext(1);\n```"},
		{"a program for a model without them", "openai-gpt-5.4-mini-2026-03-17", "", `{"type":"program","id":"cm_1","call_id":"call_1","code":"text(1);","fingerprint":"openai:acct-other:1:2"}`, "user", program + without + "```javascript\ntext(1);\n```"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, state := providerBody(t, "/v1/responses", `{"model":"deployment:`+test.deployment+`","tools":[`+test.tools+`],"input":[{"role":"user","content":"Do it."},`+
				test.call+`,{"role":"assistant","content":"Done."},{"role":"user","content":"Go on."}]}`)
			body := sentBody(t, state)
			var turns []gjson.Result
			for _, field := range []string{"messages", "contents", "input"} {
				turns = append(turns, body.Get(field).Array()...)
			}
			for _, turn := range turns {
				for _, text := range append(turn.Get("content.#.text").Array(), append(turn.Get("parts.#.text").Array(), turn.Get("content"))...) {
					if text.Str == test.text && turn.Get("role").Str == test.role {
						return
					}
				}
			}
			t.Errorf("no turn of the %s says %q: %s", test.role, test.text, body.Raw)
		})
	}
}

// OpenAI gets each recorded search that it took back as it took it, and none that it refused.
func TestRecordedSearchReplaysReachOpenAIAsTheyWereTaken(t *testing.T) {
	capture := providerCapture(t, "openai/web-search-call-replay")
	for _, name := range []string{"search as Codex sends it back", "search with sources", "search with results", "search with Claude's ID"} {
		recorded := exchange(t, capture, name)
		var fields struct {
			Input []map[string]any `json:"input"`
		}
		if err := json.Unmarshal(recorded.Request.Body, &fields); err != nil {
			t.Fatal(err)
		}
		input, _ := json.Marshal(fields.Input)
		body, _, _ := providerBody(t, "/v1/responses", `{"model":"provider:openai gpt-5.5","store":false,"input":`+string(input)+`}`)
		var sent []map[string]any
		if err := json.Unmarshal(body["input"], &sent); err != nil {
			t.Fatal(err)
		}
		searches := slices.DeleteFunc(slices.Clone(sent), func(item map[string]any) bool { return item["type"] != "web_search_call" })
		switch {
		case recorded.Response.Status == 200 && (len(searches) != 1 || !reflect.DeepEqual(searches[0], fields.Input[1])):
			t.Fatalf("%s: OpenAI took %v, the gateway sends %v", name, fields.Input[1], searches)
		case recorded.Response.Status != 200 && len(searches) != 0:
			t.Fatalf("%s: OpenAI refused the search, the gateway sends %v", name, searches)
		}
	}
}

// TestAConversationGoesOnBetweenOpenAIAndAzure sends the file searches and runs of code of one to the other, which reads
// both. Each refuses the ID of a file of the other's in a citation, so the answer goes without it, in the request that
// the provider took (capture azure/calls-of-openai).
func TestAConversationGoesOnBetweenOpenAIAndAzure(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "azure/calls-of-openai")
	for name, taken := range map[string]string{
		"a file search of openai, sent to azure":                   "a file search of openai, sent to azure",
		"a file search with its citation of openai, sent to azure": "a file search of openai, sent to azure",
		"a run of code of openai, sent to azure":                   "a run of code of openai, sent to azure",
		"a file search of azure, sent to openai":                   "a file search of azure, sent to openai",
		"a file search with its citation of azure, sent to openai": "a file search of azure, sent to openai",
		"a run of code of azure, sent to openai":                   "a run of code of azure, sent to openai",
	} {
		sent, want := exchange(t, capture, name), exchange(t, capture, taken)
		if want.Response.Status != 200 {
			t.Fatalf("%s answered %s with %d", want.Provider, taken, want.Response.Status)
		}
		var request map[string]json.RawMessage
		decodeExactly(t, sent.Request.Body, &request)
		deployment := map[string]string{"azure": "azure-gpt-5.6-luna", "openai": "openai-gpt-6-luna"}[sent.Provider]
		request["model"] = json.RawMessage(`"deployment:` + deployment + `"`)
		body, _, state := providerBody(t, "/v1/responses", encodeJSON(t, request))
		if got, took := gjson.ParseBytes(body["input"]), gjson.GetBytes(want.Request.Body, "input"); !sameJSON(t, []byte(got.Raw), []byte(took.Raw)) {
			t.Errorf("%s: the gateway sends %s, and the provider took %s", name, got.Raw, took.Raw)
		}
		if dropped := droppedHistory(state); len(dropped) > 0 {
			t.Errorf("%s: the record names %v", name, dropped)
		}
	}
}

func TestHostedCallInputChecks(t *testing.T) {
	call := func(item string) string {
		return `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"hi"},` + item + `]}`
	}
	for _, tc := range []struct{ name, item, want string }{
		{"results not an array", `{"type":"web_search_call","id":"ws_a1","status":"completed","results":{"type":"image_result"}}`, "input[1].results has an invalid type or value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateResolvedResponses(t, call(tc.item)); err == nil || err.Error() != tc.want {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// A hosted call is the provider's own step, so it can sit between client calls and their outputs,
// and a system message can follow a server tool result that ends Claude's turn.
func TestHostedCallsTakeTheirPlaceInTurns(t *testing.T) {
	interleaved := `{"model":"provider:openai gpt-5.5",` + weatherTool + `,"input":[{"role":"user","content":"Weather in Paris?"},` +
		`{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"Paris\"}"},` + openAISearchCall +
		`,{"type":"function_call_output","call_id":"call_1","output":"18 C"}]}`
	if err := validateResolvedResponses(t, interleaved); err != nil {
		t.Fatalf("search between a call and its output: %v", err)
	}
	afterSearch := `{"model":"deployment:anthropic-claude-opus-4-8","input":[{"role":"user","content":"Search."},` + claudeSearchCall +
		`,{"role":"developer","content":"Cite every source."}]}`
	if err := validateResolvedResponses(t, afterSearch); err != nil {
		t.Fatalf("system message after a server tool result: %v", err)
	}
}

// Redaction leaves Claude's encrypted search results as Claude returned them, since Claude refuses
// changed ones, and redacts the text that the provider reads plainly.
func TestRedactionKeepsClaudeSearchResults(t *testing.T) {
	policy, err := redaction.CompilePolicy(redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}})
	if err != nil {
		t.Fatal(err)
	}
	search := strings.NewReplacer(`"title":"A"`, `"title":"Mail owner@corp.io"`, `"EqQBresult"`, `"cipher@corp.io"`).Replace(claudeSearchCall)
	body, _, _ := providerBodyOf(t, catalog.RequestInput{Method: "POST", Path: "/v1/responses", RedactionPolicy: policy,
		Body: []byte(hostedCallConversation("deployment:anthropic-claude-sonnet-4-6", search))})
	messages := string(body["messages"])
	if !strings.Contains(messages, `"encrypted_content":"cipher@corp.io"`) || strings.Contains(messages, "owner@corp.io") {
		t.Fatalf("Claude messages = %s", messages)
	}
}

// A Claude turn that searches, streamed as Anthropic's example of a streamed search streams it,
// with the query in the search's first event. Recorded streams send the query after that event.
func claudeSearchTurnStream() []string {
	return []string{
		`{"type":"message_start","message":{"id":"msg_01search","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","id":"srvtoolu_01ws","name":"web_search","input":{"query":"bifrost gateway"}}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01ws","content":[{"type":"web_search_result","url":"https://example.com/a","title":"A","encrypted_content":"EqQBresult","page_age":"2 days ago"}]}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"It routes requests."}}`,
		`{"type":"content_block_stop","index":2}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":20,"server_tool_use":{"web_search_requests":1}}}`,
		`{"type":"message_stop"}`,
	}
}

// A Responses client gets Claude's search, streamed with its query in the first event, as a
// web_search_call item that passes the gateway's checks of the reply, and the next request sends
// it back to Anthropic as Claude returned it.
func TestClaudeSearchRoundTripsThroughResponses(t *testing.T) {
	var recorded providerExchange
	for _, event := range claudeSearchTurnStream() {
		recorded.Response.Events = append(recorded.Response.Events, json.RawMessage(event))
	}
	next := claudeWebToolConversation(t, recorded, "anthropic-claude-sonnet-4-6", "web_search", "Search for the gateway.", "Tell me more.")
	body, _, _ := providerBody(t, "/v1/responses", encodeJSON(t, next))
	got := blockFields(assistantBlocks(t, body)[0], "type", "id", "name", "input", "tool_use_id", "content", "text")
	want := strings.Join([]string{
		`type="server_tool_use" id="srvtoolu_01ws" name="web_search" input={"query":"bifrost gateway"}`,
		`type="web_search_tool_result" tool_use_id="srvtoolu_01ws" content=[{"type":"web_search_result","title":"A","url":"https://example.com/a","encrypted_content":"EqQBresult","page_age":"2 days ago"}]`,
		`type="text" text="It routes requests."`,
	}, "\n")
	if got != want {
		t.Fatalf("the search came back as\n%s\nwant\n%s", got, want)
	}
}

// Claude's recorded searches and fetches, whole and streamed, come back to Anthropic in a
// Responses client's next request as the requests that Anthropic took (captures
// anthropic/web-search-call-replay and anthropic/web-fetch-call-replay), also when that request
// leaves the tool out. The gateway sends only the thinking that starts a turn, and Claude thought
// after each search and fetch, so none comes back.
func TestRecordedClaudeWebToolCallsComeBackAsAnthropicTookThem(t *testing.T) {
	for _, item := range []struct{ capture, reply, sentBack string }{
		{"anthropic/web-search-call-replay", "search", "search sent back"},
		{"anthropic/web-search-call-replay", "search streamed", "streamed search sent back"},
		{"anthropic/web-search-call-replay", "search", "search sent back without the tool"},
		{"anthropic/web-fetch-call-replay", "fetch", "fetch sent back"},
		{"anthropic/web-fetch-call-replay", "fetch streamed", "streamed fetch sent back"},
		{"anthropic/web-fetch-call-replay", "fetch", "fetch sent back without the tool"},
	} {
		t.Run(item.sentBack, func(t *testing.T) {
			capture := providerCapture(t, item.capture)
			recorded, took := exchange(t, capture, item.reply), exchange(t, capture, item.sentBack)
			if took.Response.Status != 200 {
				t.Fatalf("Anthropic answered %d", took.Response.Status)
			}
			var first, sentBack struct {
				Tools    []struct{ Name string } `json:"tools"`
				Messages []struct{ Content any } `json:"messages"`
			}
			if err := json.Unmarshal(recorded.Request.Body, &first); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(took.Request.Body, &sentBack); err != nil {
				t.Fatal(err)
			}
			next := claudeWebToolConversation(t, recorded, "anthropic-claude-haiku-5-5", first.Tools[0].Name,
				first.Messages[0].Content.(string), sentBack.Messages[2].Content.(string))
			if len(sentBack.Tools) == 0 {
				delete(next, "tools")
			}
			body, _, _ := providerBody(t, "/v1/responses", encodeJSON(t, next))
			var got []any
			if err := json.Unmarshal(body["messages"], &got); err != nil {
				t.Fatal(err)
			}
			want := withoutNulls(claudeMCPAsTheGatewaySendsIt(t, took.Request.Body)).(map[string]any)["messages"].([]any)
			var differences []string
			jsonDifferences("turns", claudeTurns(want), claudeTurns(withoutNulls(got).([]any)), &differences)
			if len(differences) > 0 {
				t.Fatalf("the gateway sends what Anthropic did not take:\n%s", strings.Join(differences, "\n"))
			}
		})
	}
}

// Codex sends Claude's search back with only its query, which Claude cannot read, so the gateway
// leaves the search out together with the thinking that followed it, as Claude took the recorded
// reply (capture anthropic/search-left-out). Claude refused that thinking at the start of the reply.
func TestClaudeReplyWhoseSearchIsLeftOutGoesAsClaudeTookIt(t *testing.T) {
	capture := providerCapture(t, "anthropic/search-left-out")
	if moved := exchange(t, capture, "later thinking moved to the start"); moved.Response.Status != 400 {
		t.Fatalf("Anthropic answered %d", moved.Response.Status)
	}
	recorded, took := exchange(t, capture, "search after thinking"), exchange(t, capture, "sent back without the search")
	var sentBack struct {
		Messages []struct{ Content any } `json:"messages"`
	}
	if err := json.Unmarshal(took.Request.Body, &sentBack); err != nil {
		t.Fatal(err)
	}
	next := claudeWebToolConversation(t, recorded, "anthropic-claude-haiku-5-5", "web_search",
		sentBack.Messages[0].Content.(string), sentBack.Messages[2].Content.(string))
	searches := 0
	for _, item := range next["input"].([]any) {
		if item, ok := item.(schemas.ResponsesMessage); ok && item.Type != nil && *item.Type == schemas.ResponsesMessageTypeWebSearchCall {
			item.Action.ResponsesWebSearchToolCallAction.Sources = nil
			searches++
		}
	}
	if searches != 1 {
		t.Fatalf("the reply holds %d searches", searches)
	}
	body, _, _ := providerBody(t, "/v1/responses", encodeJSON(t, next))
	var got []any
	if err := json.Unmarshal(body["messages"], &got); err != nil {
		t.Fatal(err)
	}
	want := withoutNulls(claudeMCPAsTheGatewaySendsIt(t, took.Request.Body)).(map[string]any)["messages"].([]any)
	var differences []string
	jsonDifferences("turns", claudeTurns(want), claudeTurns(withoutNulls(got).([]any)), &differences)
	if len(differences) > 0 {
		t.Fatalf("the gateway sends what Anthropic did not take:\n%s", strings.Join(differences, "\n"))
	}
}

// Anthropic refused a recorded search whose results lacked their encrypted content (capture
// anthropic/web-search-call-replay) and a search call without its results (capture
// anthropic/search-call-without-results), so the gateway leaves out such a search that a client
// sends back, the call included, as it leaves out one that holds only its query.
func TestClaudeSearchWithoutEncryptedResultsStaysOut(t *testing.T) {
	capture := providerCapture(t, "anthropic/web-search-call-replay")
	if refused := exchange(t, capture, "results without their encrypted content"); refused.Response.Status != 400 {
		t.Fatalf("Anthropic answered %d", refused.Response.Status)
	}
	unanswered := exchange(t, providerCapture(t, "anthropic/search-call-without-results"), "call without its results")
	if unanswered.Response.Status != 400 {
		t.Fatalf("Anthropic answered %d to a call without its results", unanswered.Response.Status)
	}
	next := claudeWebToolConversation(t, exchange(t, capture, "search"), "anthropic-claude-haiku-5-5", "web_search",
		"Search the web once.", "Thanks.")
	var request map[string]any
	if err := json.Unmarshal([]byte(encodeJSON(t, next)), &request); err != nil {
		t.Fatal(err)
	}
	searches := 0
	for _, item := range request["input"].([]any) {
		if item := item.(map[string]any); item["type"] == "web_search_call" {
			searches++
			for _, source := range item["action"].(map[string]any)["sources"].([]any) {
				delete(source.(map[string]any), "encrypted_content")
			}
		}
	}
	body, _, _ := providerBody(t, "/v1/responses", encodeJSON(t, request))
	if messages := string(body["messages"]); searches != 1 || strings.Contains(messages, "web_search_tool_result") ||
		strings.Contains(messages, "server_tool_use") {
		t.Fatalf("%d searches, and Claude gets %s", searches, messages)
	}
}

// claudeTurns joins consecutive messages of one role, as Anthropic reads them. The gateway sends
// each text block of a Claude reply as a message of its own, since a Responses reply returns each
// as a message item.
func claudeTurns(messages []any) []any {
	var turns []any
	for _, message := range messages {
		message := message.(map[string]any)
		if last := len(turns) - 1; last >= 0 && turns[last].(map[string]any)["role"] == message["role"] {
			turn := turns[last].(map[string]any)
			turn["content"] = append(turn["content"].([]any), message["content"].([]any)...)
			continue
		}
		turns = append(turns, message)
	}
	return turns
}

// claudeWebToolConversation passes a recorded reply, whole or streamed, to a Responses request for
// the deployment that lists the tool, and returns the client's next request: the question, the
// reply's output items and the follow-up.
func claudeWebToolConversation(t *testing.T, recorded providerExchange, deploymentID, tool, question, followUp string) map[string]any {
	t.Helper()
	request := map[string]any{
		"model": "deployment:" + deploymentID, "max_output_tokens": 1500, "stream": len(recorded.Response.Events) > 0,
		"tools": []any{map[string]any{"type": tool}}, "input": []any{map[string]any{"role": "user", "content": question}},
	}
	_, ctx, state := providerBody(t, "/v1/responses", encodeJSON(t, request))
	output, err := claudeMCPReply(t, ctx, state, recorded)
	if err != nil {
		t.Fatalf("recorded reply refused: %v", err)
	}
	input := request["input"].([]any)
	for _, item := range output {
		input = append(input, item)
	}
	delete(request, "stream")
	request["input"] = append(input, map[string]any{"role": "user", "content": followUp})
	return request
}

// A whole reply of Claude's records the search that it ran in the data handling of its call, for a
// Responses client and a Messages client alike, and a reply that only writes records none. Only a
// whole reply narrows the record: a stream that broke off, a reply that failed the gateway's checks
// and every earlier call record each tool that the request's content could reach, since the
// provider may have run one whose item never arrived.
func TestClaudeRepliesRecordTheirSearches(t *testing.T) {
	plain := []string{
		`{"type":"message_start","message":{"id":"msg_01plain","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"It routes requests."}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":20}}`,
		`{"type":"message_stop"}`,
	}
	missingUsage := 502
	for _, client := range []struct{ path, body string }{
		{"/v1/responses", `{"model":"deployment:anthropic-claude-sonnet-4-6","max_output_tokens":2048,"stream":true,"tools":[{"type":"web_search"}],` +
			`"input":[{"role":"user","content":"Search for the gateway."}]}`},
		{"/v1/messages", `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":2048,"stream":true,` +
			`"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"Search for the gateway."}]}`},
	} {
		for name, stream := range map[string][]string{"search": claudeSearchTurnStream(), "text": plain} {
			for _, outcome := range []string{"whole", "broken off", "failed"} {
				t.Run(client.path+" "+name+" "+outcome, func(t *testing.T) {
					_, ctx, state := providerBody(t, client.path, client.body)
					state.RequestType = string(state.Resolution.RequestType)
					// A call that failed before this one, as a retry follows it.
					state.beginProviderAttempt(time.Time{})
					state.beginProviderAttempt(time.Time{})
					events := stream
					if outcome == "broken off" {
						events = stream[:len(stream)-2]
					}
					streamState := anthropic.AcquireAnthropicResponsesStreamState()
					defer anthropic.ReleaseAnthropicResponsesStreamState(streamState)
					sequence := 0
					for _, line := range events {
						var event anthropic.AnthropicStreamEvent
						if err := json.Unmarshal([]byte(line), &event); err != nil {
							t.Fatal(err)
						}
						chunks, bifrostErr, _ := event.ToBifrostResponsesStream(ctx, sequence, streamState)
						if bifrostErr != nil {
							t.Fatalf("convert %s: %v", event.Type, bifrostErr.Error)
						}
						for _, chunk := range chunks {
							if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk}); err != nil {
								t.Fatalf("ingest %s: %v", chunk.Type, err)
							}
						}
						sequence += len(chunks)
					}
					if outcome == "failed" {
						state.BifrostError = &schemas.BifrostError{StatusCode: &missingUsage, Error: &schemas.ErrorField{Message: "missing usage"}}
					}
					reachable := state.Resolution.EffectiveDataHandling()
					none := state.Resolution.CalledDataHandling(func(catalog.HostedTool) bool { return false })
					if reflect.DeepEqual(reachable, none) {
						t.Fatal("the search changes no data handling, so the test shows nothing")
					}
					want := reachable
					if outcome == "whole" && name == "text" {
						want = none
					}
					attempts := state.providerAttemptInputs()
					if len(attempts) != 2 || string(attempts[0].DataHandling) != string(loggedDataHandling(&reachable)) {
						t.Fatalf("the earlier call records %s, want %s", attempts[0].DataHandling, loggedDataHandling(&reachable))
					}
					if got := attempts[1].DataHandling; string(got) != string(loggedDataHandling(&want)) {
						t.Fatalf("the call records %s, want %s", got, loggedDataHandling(&want))
					}
				})
			}
		}
	}
}
