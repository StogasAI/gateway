package stogas

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// The deployments that stand for each form in which another author's model reads a Messages request.
var messagesReaders = []string{"openai-gpt-5.6-sol", "azure-gpt-5.6-sol", "aws-gpt-6-luna", "google-cloud-gemini-3.8-flash", "azure-kimi-k3.1-pro", "google-cloud-grok-4.7"}

// Each request that Claude Code sends runs on the models of other authors too. They get every text of the conversation
// and every function, OpenAI's models without their strict mode, and testdata/claude-code/other-models.golden lists what
// each goes without. go test -update rewrites the file after a change that the review of its diff accepts.
func TestClaudeCodeRunsOnOtherModels(t *testing.T) {
	catalogtest.UseFallback(t)
	file, err := os.Open(filepath.Join("testdata", "claude-code", "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var report strings.Builder
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var record claudeCodeRequest
		var client map[string]any
		if err := json.Unmarshal(lines.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		decodeExactly(t, record.Body, &client)
		for _, deployment := range messagesReaders {
			fmt.Fprintf(&report, "== %s on %s\n", record.Name, deployment)
			state, err := stateOf(t, "/v1/messages", deployment, client)
			if err != nil {
				fmt.Fprintf(&report, "refused: %v\n", err)
				continue
			}
			sent, body, err := sentFields(t, state)
			if err != nil {
				t.Fatalf("%s on %s: %v", record.Name, deployment, err)
			}
			if lost := append(state.Resolution.DroppedParams(), state.Resolution.DroppedFields()...); len(lost) > 0 {
				fmt.Fprintf(&report, "without %s\n", strings.Join(lost, ", "))
			}
			for _, text := range conversationTexts(client) {
				if attributes := strings.HasPrefix(text, "x-anthropic-billing-header:"); holds(sent, text) == attributes {
					t.Errorf("%s on %s: the body holds %.80q: %v", record.Name, deployment, text, attributes)
				}
			}
			// Only OpenAI's own models take an ID of the end user, and none as long as Claude Code's.
			if user := gjson.Get(string(record.Body), "metadata.user_id").Str; strings.Contains(deployment, "-gpt-5") &&
				gjson.Get(body, "safety_identifier").Str != catalog.EndUserHash(user) || gjson.Get(body, "user").Exists() || holds(sent, user) {
				t.Errorf("%s on %s: safety_identifier %s, user %s", record.Name, deployment, gjson.Get(body, "safety_identifier"), gjson.Get(body, "user"))
			}
			gjson.Get(string(record.Body), "tools").ForEach(func(_, tool gjson.Result) bool {
				// OpenAI and Azure have a search of their own for the one that Claude Code runs.
				name := tool.Get("name").Str
				if name == "ToolSearch" && gjson.Get(body, `tools.#(type=="tool_search")`).Exists() {
					name = "tool_search"
				}
				if schema := tool.Get("input_schema"); schema.Exists() && (!holds(sent, name) || !holds(sent, exactJSON(schema.Raw))) {
					t.Errorf("%s on %s: no %s", record.Name, deployment, tool.Get("name").Str)
				}
				return true
			})
			gjson.Get(body, "tools").ForEach(func(_, tool gjson.Result) bool {
				if onResponses := tool.Get("parameters").Exists(); onResponses && tool.Get("type").Str == "function" && tool.Get("strict").Raw != "false" {
					t.Errorf("%s on %s: %s has strict %s", record.Name, deployment, tool.Get("name").Str, tool.Get("strict").Raw)
				}
				return true
			})
		}
	}
	path := filepath.Join("testdata", "claude-code", "other-models.golden")
	if *updateGolden {
		if err := os.WriteFile(path, []byte(report.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile(path); err != nil || string(want) != report.String() {
		t.Errorf("other models get other fields than %s lists (%v):\n%s", path, err, report.String())
	}
}

// conversationTexts are the texts of a Messages request that a model reads: its prompts, the inputs of its calls and
// what its tools returned.
func conversationTexts(request map[string]any) []string {
	var texts []string
	var read func(value any, anyText bool)
	read = func(value any, anyText bool) {
		switch value := value.(type) {
		case string:
			if strings.TrimSpace(value) != "" {
				texts = append(texts, value)
			}
		case []any:
			for _, part := range value {
				read(part, anyText)
			}
		case map[string]any:
			for name, part := range value {
				if anyText || name == "text" || name == "content" {
					read(part, anyText)
				} else if name == "input" {
					read(part, true)
				}
			}
		}
	}
	read(request["system"], false)
	read(request["messages"], false)
	return texts
}

// TestWhatOnlyClaudeReadsInAConversation sends other models what Claude's API alone knows inside a conversation.
func TestWhatOnlyClaudeReadsInAConversation(t *testing.T) {
	catalogtest.UseFallback(t)
	const user, answer = `{"role":"user","content":"%s"}`, `{"role":"assistant","content":"%s"}`
	once := `{"role":"system","clear_at":"next_user_message","content":"Answer in French."}`
	call := `{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"look","input":{}}]}`
	result := `{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"Seen."}]}`
	look := `,"tools":[{"name":"look","input_schema":{"type":"object","properties":{}}}]`
	const compacts = `,"context_management":{"edits":[{"type":"compact_20260112"}]}`
	for name, test := range map[string]struct {
		messages, more string
		has, lacks     []string
	}{
		"a system message for one turn that a user message follows": {
			messages: fmt.Sprintf(user, "One") + "," + once + "," + fmt.Sprintf(answer, "Un") + "," + fmt.Sprintf(user, "Two"),
			has:      []string{"One", "Un", "Two"}, lacks: []string{"French", "clear_at"},
		},
		"a system message for one turn that a result follows": {
			messages: fmt.Sprintf(user, "One") + "," + once + "," + call + "," + result, more: look,
			has: []string{"One", "Seen."}, lacks: []string{"French", "clear_at"},
		},
		"a system message for this turn": {
			messages: fmt.Sprintf(user, "One") + "," + fmt.Sprintf(answer, "Un") + "," + fmt.Sprintf(user, "Two") + "," + once,
			has:      []string{"One", "Un", "Two", "Answer in French."}, lacks: []string{"clear_at"},
		},
		"a system message that stays": {
			messages: fmt.Sprintf(user, "One") + "," + strings.Replace(once, "next_user_message", "never", 1) + "," + fmt.Sprintf(answer, "Un") + "," + fmt.Sprintf(user, "Two"),
			has:      []string{"Answer in French."}, lacks: []string{"clear_at"},
		},
		"a summary of what was before": {
			messages: fmt.Sprintf(user, "One") + `,{"role":"assistant","content":[{"type":"text","text":"Un"},{"type":"compaction","content":"They counted."},{"type":"text","text":"Next?"}]},` + fmt.Sprintf(user, "Two"),
			more:     `,"system":"Be brief."` + compacts, has: []string{"Be brief.", "They counted.", "Next?", "Two"}, lacks: []string{"One", "Un\"", "compaction"},
		},
		"the last of two summaries": {
			messages: `{"role":"assistant","content":[{"type":"compaction","content":"The first."}]},` + fmt.Sprintf(user, "One") + `,{"role":"assistant","content":[{"type":"compaction","content":"The second."}]},` + fmt.Sprintf(user, "Two"),
			more:     compacts, has: []string{"The second.", "Two"}, lacks: []string{"The first.", "One"},
		},
		"the line with which Claude Code names itself": {
			messages: fmt.Sprintf(user, "One"), more: `,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.358.f3d; cc_entrypoint=cli;"},{"type":"text","text":"Be brief."}]`,
			has: []string{"One", "Be brief."}, lacks: []string{"cc_version"},
		},
		"a call of a computer's toolset": {
			messages: fmt.Sprintf(user, "Open the menu.") + `,{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"left_click","toolset_name":"computer","input":{"coordinate":[81,92]}}]},` +
				`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","toolset_name":"computer","content":"Clicked."}]}`,
			has: []string{"left_click", "coordinate", "Clicked."}, lacks: []string{"toolset_name", `"computer"`},
		},
		"the state of a browser": {
			messages: fmt.Sprintf(user, "Open the report.") + `,{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"new_tab","toolset_name":"browser","input":{}}]},` +
				`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","toolset_name":"browser","content":[{"type":"text","text":"Opened."},{"type":"browser_state","tabs":[{"tab_id":"tab_1","title":"The report","url":"https://example.com/report","active":true}]}]}]}`,
			has: []string{"new_tab", "Opened.", "The report", "https://example.com/report"}, lacks: []string{"toolset_name", "as_written"},
		},
		// OpenAI shows its models no earlier MCP call, and refuses one that returned more than a text.
		"what an MCP server returned to Claude": {
			messages: fmt.Sprintf(user, "Plot it.") + `,{"role":"assistant","content":[{"type":"mcp_tool_use","id":"mcptoolu_1","name":"plot","server_name":"wiki","input":{"year":2026}},` +
				`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","is_error":false,"content":[{"type":"text","text":"It rises."},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}]}]},` + fmt.Sprintf(user, "Why?"),
			has: []string{"called plot of the MCP server wiki, which you cannot call", "2026", "It rises.", "[image 1 follows this note]", "iVBORw0KGgo="}, lacks: []string{"mcptoolu_1", "mcp_call"},
		},
	} {
		request := `{"model":"deployment:%s","max_tokens":2048,"messages":[` + test.messages + `]` + test.more + `}`
		for _, deployment := range messagesReaders {
			sent, _, err := servedRequest(t, "/v1/messages", fmt.Sprintf(request, deployment))
			if err != nil {
				t.Errorf("%s on %s: %v", name, deployment, err)
				continue
			}
			for _, text := range test.has {
				if !strings.Contains(sent, text) {
					t.Errorf("%s on %s: no %q in %s", name, deployment, text, sent)
				}
			}
			for _, text := range test.lacks {
				if strings.Contains(sent, text) {
					t.Errorf("%s on %s: %q in %s", name, deployment, text, sent)
				}
			}
		}
	}
}

// TestMessagesAskForWhatHostedToolsReturn has OpenAI and Azure return the pages of a search and the output of a run of
// code. Claude's API always returns both, and OpenAI's only on request.
func TestMessagesAskForWhatHostedToolsReturn(t *testing.T) {
	catalogtest.UseFallback(t)
	const search, code = `{"type":"web_search_20250305","name":"web_search"}`, `{"type":"code_execution_20250825","name":"code_execution"}`
	const pages, output = "web_search_call.action.sources", "code_interpreter_call.outputs"
	for _, test := range []struct {
		deployment, tools string
		want              []string
	}{
		{"openai-gpt-5.6-sol", search, []string{pages}},
		{"openai-gpt-5.6-sol", code, []string{output}},
		{"azure-gpt-5.6-sol", search + "," + code, []string{pages, output}},
		{"openai-gpt-5.6-sol", `{"name":"look","input_schema":{"type":"object","properties":{}}}`, nil},
		{"aws-gpt-6-luna", search, nil}, // It has no search.
		{"google-cloud-gemini-3.8-flash", search + "," + code, nil},
		{"anthropic-claude-opus-4-8", search + "," + code, nil},
	} {
		sent, _, err := servedRequest(t, "/v1/messages", `{"model":"deployment:`+test.deployment+`","max_tokens":2048,"messages":[{"role":"user","content":"Hi"}],"tools":[`+test.tools+`]}`)
		if err != nil {
			t.Fatalf("%s with %s: %v", test.deployment, test.tools, err)
		}
		var asked []string
		for _, value := range gjson.Get(sent, "include").Array() {
			if value.Str != "reasoning.encrypted_content" {
				asked = append(asked, value.Str)
			}
		}
		if !slices.Equal(asked, test.want) {
			t.Errorf("%s with %s is asked for %v, not %v", test.deployment, test.tools, asked, test.want)
		}
	}
	sent, _, err := servedRequest(t, "/v1/responses", `{"model":"deployment:openai-gpt-5.6-sol","input":"Hi","tools":[{"type":"web_search"}]}`)
	if err != nil || strings.Contains(sent, pages) {
		t.Errorf("a client of OpenAI's own interface did not ask for the pages: %s, %v", sent, err)
	}
}

// TestSearchesOfAMessagesConversationReachTheNextModel sends back the searches that a reply of GPT's or Gemini's showed.
// OpenAI gets each in a form that it took (capture openai/searches-from-messages). Other models get the answer without
// the search, and only OpenAI's interface has a place for its citation.
func TestSearchesOfAMessagesConversationReachTheNextModel(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "openai/searches-from-messages")
	const id = "ws_0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	call := func(input string) string {
		return `{"type":"server_tool_use","id":"` + id + `","name":"web_search","input":` + input + `}`
	}
	result := func(content string) string {
		return `{"type":"web_search_tool_result","tool_use_id":"` + id + `","content":` + content + `}`
	}
	const query, address = `{"query":"latest Go release"}`, `{"query":"https://go.dev/dl/"}`
	const pages = `[{"type":"web_search_result","url":"https://go.dev/dl/","title":"Downloads","encrypted_content":""}]`
	const failed = `{"type":"web_search_tool_result_error","error_code":"unavailable"}`
	const answer = `{"type":"text","text":"Go 1.27 is the latest release.","citations":[{"type":"web_search_result_location","url":"https://go.dev/dl/","title":"Downloads","cited_text":"","encrypted_index":""}]}`
	for name, test := range map[string]struct {
		blocks []string
		// took names the recorded request whose search OpenAI gets.
		took string
	}{
		"with its pages":                           {[]string{call(query), result(pages), answer}, "a search with its pages"},
		"with its pages behind the text":           {[]string{call(query), answer, result(pages)}, "a search with its pages"},
		"without pages":                            {[]string{call(query), result(`[]`), answer}, "a search that names no page"},
		"of a page that the model opened":          {[]string{call(address), result(pages), answer}, "a page's address as the query"},
		"that failed":                              {[]string{call(query), result(failed), answer}, "a search that failed"},
		"of a page that the model opened unnamed":  {[]string{call(`{}`), result(`[]`), answer}, "no search"},
		"of an unnamed page, with the result last": {[]string{call(`{}`), answer, result(`[]`)}, "no search"},
	} {
		request := `{"model":"deployment:%s","max_tokens":2048,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"What is the latest Go release?"},` +
			`{"role":"assistant","content":[` + strings.Join(test.blocks, ",") + `]},{"role":"user","content":"Are you sure?"}]}`
		took := exchange(t, capture, test.took)
		if took.Response.Status != 200 {
			t.Fatalf("OpenAI refused %s", test.took)
		}
		for _, deployment := range append([]string{"anthropic-claude-opus-4-8"}, messagesReaders...) {
			sent, _, err := servedRequest(t, "/v1/messages", fmt.Sprintf(request, deployment))
			if err != nil {
				t.Errorf("a search %s on %s: %v", name, deployment, err)
				continue
			}
			if !strings.Contains(sent, "Go 1.27 is the latest release.") || !strings.Contains(sent, "Are you sure?") {
				t.Errorf("a search %s on %s: a turn is missing in %s", name, deployment, sent)
			}
			if deployment == "openai-gpt-5.6-sol" || deployment == "azure-gpt-5.6-sol" {
				const searches = `input.#(type=="web_search_call")#`
				if got, want := gjson.Get(sent, searches).Raw, gjson.GetBytes(took.Request.Body, searches).Raw; !sameJSON(t, []byte(got), []byte(want)) {
					t.Errorf("a search %s: %s gets %s, and OpenAI took %s", name, deployment, got, want)
				}
			} else if strings.Contains(sent, id) || strings.Contains(sent, "go.dev") && deployment != "aws-gpt-6-luna" {
				t.Errorf("a search %s on %s: another provider's search in %s", name, deployment, sent)
			}
		}
	}
}

// A document of a Messages request states its type, and its title is no filename. OpenAI wants a name, and Bedrock reads the
// type from the name's extension alone (capture aws/chat-completions-files).
func TestADocumentGetsTheNameThatItsTypeGives(t *testing.T) {
	catalogtest.UseFallback(t)
	const pdf, text = `{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQK"}`, `{"type":"text","media_type":"text/plain","data":"One"}`
	for _, test := range []struct{ deployment, title, source, want string }{
		{"openai-gpt-6-luna", "", pdf, "document.pdf"},
		{"aws-gpt-6-luna", "", pdf, "document.pdf"},
		{"aws-kimi-k3", "", pdf, "document.pdf"},
		{"aws-kimi-k3", "", text, "document.txt"},
		{"aws-kimi-k3", `"title":"Quarterly report",`, pdf, "Quarterly report.pdf"},
		{"aws-kimi-k3", `"title":"report.pdf",`, pdf, "report.pdf"},
	} {
		sent, _, _ := providerBody(t, "/v1/messages", `{"model":"deployment:`+test.deployment+`","max_tokens":100,"messages":[{"role":"user","content":[{"type":"document",`+test.title+`"source":`+test.source+`}]}]}`)
		if got := gjson.GetBytes(append(append([]byte(nil), sent["messages"]...), sent["input"]...), "0.content.0"); got.Get("file.filename").Str+got.Get("filename").Str != test.want {
			t.Errorf("%s gets %s, want the name %s", test.deployment, got.Raw, test.want)
		}
	}
	const unnamed = "messages.0.content.0 needs a filename whose extension any deployment that this request can use reads"
	for _, title := range []string{"notes", "notes.log"} {
		if err := requestCheckError(t, "/v1/messages", `{"model":"deployment:aws-kimi-k3","max_tokens":100,"messages":[{"role":"user","content":[{"type":"document","title":"`+title+`","source":`+text+`}]}]}`); err == nil || !strings.HasPrefix(err.Error(), unnamed) {
			t.Errorf("a text named %s: %v, want %q", title, err, unnamed)
		}
	}
}

// TestToolsThatChangeInAConversation gives other models the tools that a conversation leaves them with. The last case is LLM
// Gateway's, with the messages that Claude Code sends when a server connects after the first turn.
func TestToolsThatChangeInAConversation(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		clock        = `{"name":"get_time","input_schema":{"type":"object","properties":{}}}`
		waiting      = `{"name":"lookup","defer_loading":true,"input_schema":{"type":"object","properties":{}}}`
		search       = `{"type":"web_search_20250305","name":"web_search"}`
		crm          = `{"type":"mcp_toolset","mcp_server_name":"crm"}`
		server       = `,"mcp_servers":[{"type":"url","name":"crm","url":"https://crm.example.com/mcp"}]`
		withdrawsOne = `{"type":"tool_removal","tool":{"type":"mcp_tool_reference","server_name":"crm","name":"delete"}}`
		offers       = `{"type":"tool_addition","tool":{"type":"tool_reference","name":"lookup"}}`
		defines      = `{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"count_orders","description":"Counts them.","input_schema":{"type":"object","properties":{}}}}}`
		searcher     = `{"name":"ToolSearch","description":"Finds tools.","input_schema":{"type":"object","properties":{}}}`
	)
	withdraws := func(name string) string {
		return `{"type":"tool_removal","tool":{"type":"tool_reference","name":"` + name + `"}}`
	}
	for name, test := range map[string]struct {
		tools, changes, more string
		names, has, lacks    []string
		lost                 string
	}{
		"a tool that waits for an offer": {tools: clock + "," + waiting, names: []string{"get_time"}, lacks: []string{"lookup"}},
		"an offered tool":                {tools: clock + "," + waiting, changes: offers, names: []string{"get_time", "lookup"}, has: []string{"Tool now available: lookup"}},
		"a withdrawn tool": {tools: clock + "," + waiting, changes: offers + "," + withdraws("get_time"), more: `,"tool_choice":{"type":"auto"}`,
			names: []string{"lookup"}, has: []string{"Tool now available: lookup", "Tool no longer available: get_time"}},
		"a defined tool": {changes: defines, names: []string{"count_orders"}, has: []string{"Tool now available: count_orders", "Counts them."}},
		"no tool left": {tools: clock, changes: withdraws("get_time"), more: `,"tool_choice":{"type":"auto","disable_parallel_tool_use":true}`,
			has: []string{"Tool no longer available: get_time"}, lacks: []string{"tool_choice", "parallel_tool_calls", "tools"}},
		"a tool that a search finds":    {tools: searcher + "," + waiting, names: []string{"ToolSearch", "lookup"}},
		"a withdrawn search of the web": {tools: clock + "," + search, changes: withdraws("web_search"), names: []string{"get_time"}, lacks: []string{"web_search", "googleSearch"}, lost: "tools.web_search_20250305"},
		// Only Claude's interface can take one tool of a server away, so the server goes whole.
		"a withdrawn tool of a server": {tools: clock + "," + crm, more: server, changes: withdrawsOne, names: []string{"get_time"}, lacks: []string{"crm", "delete"}, lost: "tools.mcp"},
		"what Claude Code sends for a new server": {tools: `{"name":"mcp__late__lookup","input_schema":{"type":"object","properties":{}}}`,
			changes: `{"type":"text","text":"An MCP server connected."},{"type":"tool_addition","tool":{"type":"tool_reference","name":"mcp__late__lookup"}},` +
				`{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"mcp__late__inline","description":"Defined inline","input_schema":{"type":"object","properties":{}}}}},` + withdraws("mcp__gone__tool"),
			names: []string{"mcp__late__lookup", "mcp__late__inline"},
			has:   []string{"An MCP server connected.", "Tool now available: mcp__late__lookup", "Tool now available: mcp__late__inline", "Tool no longer available: mcp__gone__tool"}},
	} {
		request := `{"model":"deployment:%s","max_tokens":2048,"messages":[{"role":"user","content":"Go on."}`
		if test.changes != "" {
			request += `,{"role":"system","content":[` + test.changes + `]}`
		}
		request += `]`
		if test.tools != "" {
			request += `,"tools":[` + test.tools + `]`
		}
		for _, deployment := range messagesReaders {
			sent, lost, err := servedRequest(t, "/v1/messages", fmt.Sprintf(request, deployment)+test.more+`}`)
			if err != nil {
				t.Errorf("%s on %s: %v", name, deployment, err)
				continue
			}
			if strings.Join(lost, ",") != test.lost {
				t.Errorf("%s on %s goes without %v, want %q", name, deployment, lost, test.lost)
			}
			names := test.names
			if name == "a tool that a search finds" && (deployment == "openai-gpt-5.6-sol" || deployment == "azure-gpt-5.6-sol") {
				names = []string{"lookup"} // The search is one of their own kind.
			}
			if got := toolNames([]byte(sent)); !slices.Equal(got, names) {
				t.Errorf("%s on %s offers %v, want %v", name, deployment, got, names)
			}
			for _, text := range test.has {
				if !strings.Contains(sent, text) {
					t.Errorf("%s on %s: no %q in %s", name, deployment, text, sent)
				}
			}
			for _, text := range append(test.lacks, "tool_addition", "tool_removal", `"content":[]`, `"parts":[]`) {
				if strings.Contains(sent, text) {
					t.Errorf("%s on %s: %q in %s", name, deployment, text, sent)
				}
			}
		}
	}
}

// TestLoadedToolsKeepTheirNames sends the result with which Claude Code loads a deferred tool. OpenAI and Azure search tools
// themselves, and every other model reads the name of the tool that it can call now.
func TestLoadedToolsKeepTheirNames(t *testing.T) {
	catalogtest.UseFallback(t)
	const schema = `"input_schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}`
	const conversation = `"max_tokens":2048,"messages":[{"role":"user","content":"Find Ana."},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_81","name":"ToolSearch","input":{"query":"customers"}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_81","content":[{"type":"tool_reference","tool_name":"find_customer"}]}]}]`
	request := func(deployment, search, customer, more string) string {
		return `{"model":"deployment:` + deployment + `",` + conversation + `,"tools":[{"name":"ToolSearch",` + search + `},{"name":"find_customer",` + customer + schema + `}]` + more + `}`
	}
	for _, deployment := range messagesReaders {
		searches := deployment == "openai-gpt-5.6-sol" || deployment == "azure-gpt-5.6-sol"
		for name, test := range map[string]struct {
			body   string
			search bool
		}{
			"a deferred tool": {request(deployment, `"description":"Finds tools.",`+schema, `"defer_loading":true,`, ""), searches},
			// OpenAI refuses a search without a description or parameters, which can both be empty.
			"a search without a description": {request(deployment, `"input_schema":{"type":"object"}`, `"defer_loading":true,`, ""), searches},
			"no deferred tool":               {request(deployment, schema, "", ""), false},
			"a choice of the search":         {request(deployment, schema, `"defer_loading":true,`, `,"tool_choice":{"type":"tool","name":"ToolSearch"}`), false},
		} {
			// Kimi can be forced to call no function.
			if name == "a choice of the search" && deployment == "azure-kimi-k3.1-pro" {
				continue
			}
			sent, _, err := servedRequest(t, "/v1/messages", test.body)
			if err != nil {
				t.Errorf("%s on %s: %v", name, deployment, err)
				continue
			}
			if !test.search {
				if !strings.Contains(sent, "Loaded tool: find_customer") || !strings.Contains(sent, `"ToolSearch"`) || strings.Contains(sent, "tool_reference") {
					t.Errorf("%s on %s: sent %s", name, deployment, sent)
				}
				continue
			}
			tool, output := gjson.Get(sent, `tools.#(type=="tool_search")`), gjson.Get(sent, `input.#(type=="tool_search_output")`)
			if !tool.Get("description").Exists() || tool.Get("parameters.type").Str != "object" || output.Get("tools.0.name").Str != "find_customer" ||
				gjson.Get(sent, `input.#(type=="tool_search_call").call_id`).Str != "toolu_81" || output.Get("call_id").Str != "toolu_81" {
				t.Errorf("%s on %s: sent %s", name, deployment, sent)
			}
		}
	}
}
