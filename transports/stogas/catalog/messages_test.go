package catalog

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A client can send anthropic-beta once or several times, with one or several values in each.
func TestBetas(t *testing.T) {
	values := Betas([]string{"claude-code-20250219,context-1m-2025-08-07", " effort-2025-11-24 , claude-code-20250219,,", ""})
	if want := []string{"claude-code-20250219", "context-1m-2025-08-07", "effort-2025-11-24"}; !slices.Equal(values, want) {
		t.Fatalf("values = %v, want %v", values, want)
	}
}

func messagesFields(t *testing.T, body string) map[string]json.RawMessage {
	t.Helper()
	fields, err := DecodeRequestBody([]byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	return fields
}

// recordedMessages reads the exchanges of a capture of Anthropic's Messages API.
func recordedMessages(t *testing.T, id string) []recordedMessage {
	t.Helper()
	data, err := os.ReadFile("../testdata/provider/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Exchanges []recordedMessage `json:"exchanges"`
	}
	if err := json.Unmarshal(data, &capture); err != nil || len(capture.Exchanges) == 0 {
		t.Fatalf("%s: %d exchanges, err = %v", id, len(capture.Exchanges), err)
	}
	return capture.Exchanges
}

type recordedMessage struct {
	Name    string `json:"name"`
	Request struct {
		Body json.RawMessage `json:"body"`
	} `json:"request"`
	Response struct {
		Status int `json:"status"`
		Body   struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		} `json:"body"`
	} `json:"response"`
}

// A Messages body that Anthropic's API refuses gets Anthropic's words, which name the field, so
// that Claude Code can tell which capability to leave out. The list of the types that a field
// takes is the route's own, which is shorter than Anthropic's. A request goes on without a field that the gateway does
// not know.
func TestMessagesRefusalsUseAnthropicsWords(t *testing.T) {
	// The route sends these on: routing refuses a tool that no deployment runs, a message's effort can become
	// the request's, system messages before the conversation become its system prompt, and thinking without a
	// signature is that of another model. Anthropic itself answers for the others.
	later := []string{
		"any with a thinking budget", "any on a model that takes no forced tool", "web fetch that only code may call",
		"on an older model", "an effort on an older model", "before the conversation",
		"before a user message", "after the assistant's turn", "two toolsets of one server",
		"any without tools", "any with empty tools", "any with an MCP server alone",
		"an MCP server's tool", "a tool without tools", "an undeclared tool",
		"thinking without its signature", "enabled thinking without a budget",
	}
	checked, without := 0, 0
	for _, id := range []string{"anthropic/messages-refusals", "anthropic/system-message-placement", "anthropic/tool-choice"} {
		for _, recorded := range recordedMessages(t, id) {
			taken, err := refusedMessages(t, string(recorded.Request.Body))
			if recorded.Response.Status == http.StatusOK || slices.Contains(later, recorded.Name) {
				if err != nil {
					t.Errorf("%s: %v", recorded.Name, err)
				}
				continue
			}
			checked++
			want, _, listed := strings.Cut(recorded.Response.Body.Error.Message, "any of the expected tags: ")
			if place, extra := strings.CutSuffix(want, ": Extra inputs are not permitted"); extra && err == nil {
				names := taken.lost(true)
				if len(names) != 1 || !strings.HasSuffix("."+place, "."+names[0][strings.LastIndexByte(names[0], '.')+1:]) {
					t.Errorf("%s: the request goes on without %v, want %s", recorded.Name, names, place)
				}
				without++
				continue
			}
			if recorded.Name == "an empty name" {
				want = "tool_choice.tool.name: Field required" // Anthropic looks for a tool of that name.
			}
			// Anthropic's refusal of a role goes on with a link to its guide for tools.
			want, _, _ = strings.Cut(want, " For instructions on how to use tools")
			var refusal APIError
			if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusBadRequest ||
				!strings.HasPrefix(refusal.Message, want) || !listed && refusal.Message != want {
				t.Errorf("%s: %v, want %q", recorded.Name, err, want)
			}
		}
	}
	if checked < 70 || without < 10 {
		t.Errorf("checked %d refusals, %d of which named a field that the gateway leaves out", checked, without)
	}
}

// refusedMessages returns what the route finds in a Messages body beside its shapes, and its refusal. That of a tool or a
// block that only a customer's own provider account gets is the one of a request that no such account can serve.
func refusedMessages(t *testing.T, body string) (unvetted, error) {
	t.Helper()
	_, values, err := messagesToResponses(messagesFields(t, body))
	taken, _ := values[unvettedKey{}].(unvetted)
	if err == nil {
		err = taken.native
	}
	return taken, err
}

// The route refuses in Anthropic's form what Anthropic takes and the gateway does not.
func TestMessagesRefusesWhatTheGatewayDoesNotTake(t *testing.T) {
	const message = `"messages":[{"role":"user","content":"hi"}]`
	for _, test := range []struct {
		name, body, want string
	}{
		{"a block that it does not read",
			`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"container_upload","file_id":"f"}]}]}`,
			"messages.0.content.0: Input tag 'container_upload' found using 'type' does not match any of the expected tags: "},
		// Claude Code sends the request again without the tool when an error names its tag so.
		{"a tool that it does not offer", `{"model":"m","max_tokens":1,` + message + `,"tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-opus-5-5"}]}`,
			"tools.0: Input tag 'advisor_20260301' found using 'type' does not match any of the expected tags: "},
		{"no output token limit", `{"model":"m",` + message + `}`, "max_tokens: Field required"},
		{"no message", `{"model":"m","max_tokens":1,"messages":[]}`, "messages: at least one message is required"},
		// Core's conversion would leave these out.
		{"an image without a source", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"image"}]}]}`,
			"messages.0.content.1.image.source: Field required"},
		{"an image without its data", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":""}}]}]}`,
			"messages.0.content.0.image.source.base64.data: Field required"},
		{"an image without a media type", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","data":"iVBORw0KGgo="}}]}]}`,
			"messages.0.content.0.image.source.base64.media_type: Field required"},
		{"a document without its URL", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url"}}]}]}`,
			"messages.0.content.0.document.source.url.url: Field required"},
		{"a document without its ID", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":null}}]}]}`,
			"messages.0.content.0.document.source.file.file_id: Field required"},
		{"a document without a source in a tool's result", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":[{"type":"document","title":"a"}]}]}]}`,
			"messages.0.content.0.tool_result.content.0.document.source: Field required"},
		{"a fetched document without a source", `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"web_fetch_result","url":"https://example.com","content":{"type":"document"}}}]}]}`,
			"messages.0.content.0.web_fetch_tool_result.content.web_fetch_result.content.source: Field required"},
		{"a call without an ID", `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","name":"a","input":{}}]}]}`,
			"messages.0.content.0.tool_use.id: Field required"},
		{"a call without a name", `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"a","input":{}}]}]}`,
			"messages.0.content.0.tool_use.name: Field required"},
		{"a result without its call", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_result","content":"a"}]}]}`,
			"messages.0.content.0.tool_result.tool_use_id: Field required"},
		{"a tool without a name", `{"model":"m","max_tokens":1,` + message + `,"tools":[{"description":"a","input_schema":{"type":"object"}}]}`,
			"tools.0.custom.name: Field required"},
		// These are the gateway's own to read: it prices each lifetime, and gives a deployment the nearest effort
		// and budget that it has.
		{"a cache lifetime without a price", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"text","text":"a","cache_control":{"type":"ephemeral","ttl":"24h"}}]}]}`,
			"messages.0.content.0.text.cache_control.ephemeral.ttl: Input should be '5m' or '1h'"},
		{"an MCP server at an address that no policy can name", `{"model":"m","max_tokens":1,` + message + `,"mcp_servers":[{"type":"url","name":"a","url":"http://mcp.example.com"}],"tools":[{"type":"mcp_toolset","mcp_server_name":"a"}]}`,
			"mcp_servers.0.url: Input should be an https URL with a plain host and path, "},
		{"an effort off the scale", `{"model":"m","max_tokens":1,` + message + `,"output_config":{"effort":"huge"}}`,
			"output_config.effort: Input should be 'none', 'minimal', 'low', 'medium', 'high', 'xhigh' or 'max'"},
		{"a thinking budget of nothing", `{"model":"m","max_tokens":1,` + message + `,"thinking":{"type":"enabled","budget_tokens":0}}`,
			"thinking.enabled.budget_tokens: Input should be greater than or equal to 1024"},
		// Claude writes an MCP call and its result in its own message, and Anthropic refuses them in
		// the client's (capture anthropic/mcp-connector).
		{"an MCP result from the client",
			`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","content":[{"type":"text","text":"x"}]}]}]}`,
			"messages.0.content.0: Input tag 'mcp_tool_result' found using 'type' does not match any of the expected tags: "},
	} {
		_, err := refusedMessages(t, test.body)
		var refusal APIError
		if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusBadRequest || !strings.HasPrefix(refusal.Message, test.want) {
			t.Errorf("%s: %v, want %q", test.name, err, test.want)
		}
	}
}

// A tool_choice reads as on the Responses route, so that policies, holds, routing and the checks of
// the reply apply to it: any requires a tool, a name selects the tool that the request lists under
// it, a web tool by its type, and disable_parallel_tool_use asks for one call.
func TestMessagesToolChoice(t *testing.T) {
	const tools = `"tools":[{"name":"lookup","input_schema":{"type":"object"}},{"type":"bash_20250124","name":"bash"},` +
		`{"type":"web_search_20250305","name":"web_search"},{"type":"web_fetch_20260209","name":"web_fetch"}]`
	for _, test := range []struct{ choice, want, parallel string }{
		{`{"type":"auto"}`, `"auto"`, ``},
		{`{"type":"none"}`, `"none"`, ``},
		{`{"type":"any"}`, `"required"`, ``},
		{`{"type":"any","disable_parallel_tool_use":true}`, `"required"`, `false`},
		{`{"type":"auto","disable_parallel_tool_use":false}`, `"auto"`, `true`},
		{`{"type":"auto","disable_parallel_tool_use":null}`, `"auto"`, ``},
		{`{"type":"tool","name":"lookup"}`, `{"type":"function","name":"lookup"}`, ``},
		{`{"type":"tool","name":"bash","disable_parallel_tool_use":true}`, `{"type":"function","name":"bash"}`, `false`},
		{`{"type":"tool","name":"web_search"}`, `{"type":"web_search_20250305"}`, ``},
		{`{"type":"tool","name":"web_fetch"}`, `{"type":"web_fetch_20260209"}`, ``},
		{`null`, ``, ``},
	} {
		body := `{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],` + tools + `,"tool_choice":` + test.choice + `}`
		responses, _, err := messagesToResponses(messagesFields(t, body))
		if err != nil {
			t.Errorf("%s: %v", test.choice, err)
			continue
		}
		if got := string(responses["tool_choice"]); got != test.want || string(responses["parallel_tool_calls"]) != test.parallel {
			t.Errorf("%s: tool_choice %s and parallel_tool_calls %s, want %s and %s", test.choice, got, responses["parallel_tool_calls"], test.want, test.parallel)
		}
	}
	// A function of the client's own that is named as a web tool stays a function.
	body := `{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"web_search","input_schema":{"type":"object"}}],"tool_choice":{"type":"tool","name":"web_search"}}`
	if responses, _, err := messagesToResponses(messagesFields(t, body)); err != nil || string(responses["tool_choice"]) != `{"type":"function","name":"web_search"}` {
		t.Errorf("a function named web_search: tool_choice = %s, err = %v", responses["tool_choice"], err)
	}
}

// Claude Code sends Claude Opus 4.5 a thinking budget with an effort, Claude Sonnet 4.5 and Haiku
// 4.5 a budget alone, and newer models adaptive thinking with an effort (Claude Code 2.1.330). The
// checks read each as sent, with no effort that the client did not send.
func TestMessagesReasoningKeepsClaudeCodesControls(t *testing.T) {
	omitted := new("none")
	for _, test := range []struct {
		name, fields string
		want         schemas.ResponsesParametersReasoning
	}{
		{"a budget", `"thinking":{"type":"enabled","budget_tokens":31999,"display":"omitted"}`,
			schemas.ResponsesParametersReasoning{MaxTokens: new(31999), Summary: omitted}},
		{"a budget with an effort", `"thinking":{"type":"enabled","budget_tokens":31999,"display":"omitted"},"output_config":{"effort":"high"}`,
			schemas.ResponsesParametersReasoning{Effort: new("high"), MaxTokens: new(31999), Summary: omitted}},
		{"adaptive thinking with an effort", `"thinking":{"type":"adaptive","display":"omitted"},"output_config":{"effort":"high"}`,
			schemas.ResponsesParametersReasoning{Effort: new("high"), Summary: omitted}},
		// As clients of DeepSeek's and Moonshot's Messages APIs send it.
		{"thinking without a budget", `"thinking":{"type":"enabled","display":"omitted"}`, schemas.ResponsesParametersReasoning{Summary: omitted}},
		{"thinking whose budget is null, with an effort", `"thinking":{"type":"enabled","budget_tokens":null,"display":"omitted"},"output_config":{"effort":"high"}`,
			schemas.ResponsesParametersReasoning{Effort: new("high"), Summary: omitted}},
	} {
		body := `{"model":"m","max_tokens":32000,"messages":[{"role":"user","content":"hi"}],` + test.fields + `}`
		responses, _, err := messagesToResponses(messagesFields(t, body))
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		var got schemas.ResponsesParametersReasoning
		if err := json.Unmarshal(responses["reasoning"], &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: reasoning = %s, want %+v", test.name, responses["reasoning"], test.want)
		}
	}
}

// An output format works under the name of its beta as under today's, beside the other members of output_config, and no
// request holds two formats.
func TestMessagesOutputFormat(t *testing.T) {
	const format, other = `{"type":"json_schema","schema":{"type":"object","properties":{"city":{"type":"string"}}}}`, `{"type":"json_schema","schema":{"type":"object"}}`
	read := func(fields string) (map[string]json.RawMessage, error) {
		responses, _, err := messagesToResponses(messagesFields(t, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"hi"}]`+fields+`}`))
		return responses, err
	}
	for former, want := range map[string]string{
		`,"output_format":` + format:                                                `,"output_config":{"format":` + format + `}`,
		`,"output_format":` + format + `,"output_config":{"effort":"low"}`:          `,"output_config":{"effort":"low","format":` + format + `}`,
		`,"output_format":` + format + `,"output_config":null`:                      `,"output_config":{"format":` + format + `}`,
		`,"output_format":` + format + `,"output_config":{"format":null}`:           `,"output_config":{"format":` + format + `}`,
		`,"output_format":` + format + `,"output_config":{"format":` + format + `}`: `,"output_config":{"format":` + format + `}`,
		`,"output_format":null,"output_config":{"format":` + format + `}`:           `,"output_config":{"format":` + format + `}`,
		`,"output_format":null`:                                                     ``,
	} {
		got, err := read(former)
		if err != nil {
			t.Errorf("%s: %v", former, err)
			continue
		}
		if same, err := read(want); err != nil || !reflect.DeepEqual(got, same) {
			t.Errorf("%s is %s, want %s (%v)", former, got, same, err)
		}
	}
	const two = "'output_format' and 'output_config.format' have different values. Send only one of them."
	if _, err := read(`,"output_format":` + format + `,"output_config":{"format":` + other + `}`); err == nil || err.Error() != two {
		t.Errorf("two formats: %v, want %q", err, two)
	}
}

// speed chooses the tier as service_tier does on the other routes, and Anthropic's own
// service_tier values leave the tier to the model and speed.
func TestMessagesSpeedChoosesTheTier(t *testing.T) {
	for _, test := range []struct{ fields, want string }{
		{``, ``},
		{`,"speed":"fast"`, `"fast"`},
		{`,"speed":"standard"`, `"standard"`},
		{`,"speed":"standard","service_tier":"standard_only"`, `"standard"`},
		{`,"service_tier":"auto"`, ``},
	} {
		body := `{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}]` + test.fields + `}`
		responses, _, err := messagesToResponses(messagesFields(t, body))
		if err != nil || string(responses["service_tier"]) != test.want {
			t.Errorf("%s: service_tier = %s, err = %v, want %s", test.fields, responses["service_tier"], err, test.want)
		}
	}
	for _, fields := range []string{`"speed":"turbo"`, `"service_tier":"priority"`} {
		body := `{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],` + fields + `}`
		if _, _, err := messagesToResponses(messagesFields(t, body)); err == nil {
			t.Errorf("%s was taken", fields)
		}
	}
}

// A deployment with both of Claude's controls keeps an effort beside a budget, and a deployment
// with one keeps the one that it has.
func TestNormalizeMessagesReasoning(t *testing.T) {
	budgets := &ReasoningMaxTokens{Minimum: 1024, Maximum: 64000}
	efforts := []string{"low", "medium", "high"}
	for _, test := range []struct {
		name       string
		deployment Deployment
		want       schemas.ResponsesParametersReasoning
	}{
		{"both controls", Deployment{Reasoning: "optional", ReasoningMaxTokens: budgets, ReasoningEfforts: efforts},
			schemas.ResponsesParametersReasoning{Effort: new("high"), MaxTokens: new(31999)}},
		{"budgets alone", Deployment{Reasoning: "optional", ReasoningMaxTokens: budgets},
			schemas.ResponsesParametersReasoning{MaxTokens: new(31999)}},
		{"efforts alone", Deployment{Reasoning: "optional", ReasoningEfforts: efforts},
			schemas.ResponsesParametersReasoning{Effort: new("high")}},
	} {
		reasoning := schemas.ResponsesParametersReasoning{Effort: new("high"), MaxTokens: new(31999)}
		if err := normalizeResponsesReasoning(&reasoning, true, test.deployment, 32000); err != nil || !reflect.DeepEqual(reasoning, test.want) {
			t.Errorf("%s: %+v, err = %v, want %+v", test.name, reasoning, err, test.want)
		}
	}
}

// An mcp_toolset and its server become one remote MCP tool of the Responses form, which Claude runs
// without asking. A toolset that turns off the tools that it does not name lists the ones that it
// turns on in allowed_tools, which policies read, and keeps its own settings, from which core
// writes it back as sent.
func TestMessagesMCPToolsetsBecomeRemoteMCPTools(t *testing.T) {
	for _, test := range []struct{ name, toolset, want string }{
		{"every tool", `{"type":"mcp_toolset","mcp_server_name":"wiki"}`,
			`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","authorization":"server-token","require_approval":"never"}`},
		{"the tools that it turns on",
			`{"type":"mcp_toolset","mcp_server_name":"wiki","default_config":{"enabled":false},"configs":{"search":{"enabled":true},"delete":{"enabled":false},"ask":{"enabled":true}},"cache_control":{"type":"ephemeral"}}`,
			`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","authorization":"server-token","require_approval":"never","allowed_tools":["ask","search"],` +
				`"default_config":{"enabled":false},"tool_configs":{"search":{"enabled":true},"delete":{"enabled":false},"ask":{"enabled":true}},"cache_control":{"type":"ephemeral"}}`},
		{"every tool but one", `{"type":"mcp_toolset","mcp_server_name":"wiki","configs":{"delete":{"enabled":false}}}`,
			`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","authorization":"server-token","require_approval":"never","tool_configs":{"delete":{"enabled":false}}}`},
		{"no tool", `{"type":"mcp_toolset","mcp_server_name":"wiki","default_config":{"enabled":false}}`,
			`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","authorization":"server-token","require_approval":"never","allowed_tools":[],"default_config":{"enabled":false}}`},
	} {
		body := `{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],` +
			`"mcp_servers":[{"type":"url","url":"https://mcp.example.com/mcp","name":"wiki","authorization_token":"server-token"}],` +
			`"tools":[{"name":"lookup","input_schema":{"type":"object"}},` + test.toolset + `]}`
		responses, _, err := messagesToResponses(messagesFields(t, body))
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if _, ok := responses["mcp_servers"]; ok {
			t.Fatalf("%s: the Responses form keeps mcp_servers", test.name)
		}
		var tools []json.RawMessage
		if err := json.Unmarshal(responses["tools"], &tools); err != nil || len(tools) != 2 {
			t.Fatalf("%s: tools = %s", test.name, responses["tools"])
		}
		var got, want any
		if err := json.Unmarshal(tools[1], &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(test.want), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: tool = %s\nwant %s", test.name, tools[1], test.want)
		}
	}
}

// Core carries the text of a plain text document in file_data, where file processing reads base64.
// A text document of a message or a tool result reaches the Responses form as a text/plain data URL
// instead: a text file that the request's checks read, and whose text the hold counts once, as it
// counts the same text in a text block.
func TestMessagesTextDocumentsBecomeTextFiles(t *testing.T) {
	loadTestCatalog(t)
	text := strings.Repeat("Quarterly revenue rose 4% ✓ ", 400)
	body := func(content string) string {
		return `{"model":"deployment:azure-claude-haiku-5-5-v2","max_tokens":16,"messages":[{"role":"user","content":[` + content + `]},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"read","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[` + content + `]}]}]}`
	}
	documents := body(`{"type":"document","title":"q3.txt","source":{"type":"text","media_type":"text/plain","data":"` + text + `"}}`)
	responses, _, err := messagesToResponses(messagesFields(t, documents))
	if err != nil {
		t.Fatal(err)
	}
	var input any
	if err := json.Unmarshal(responses["input"], &input); err != nil {
		t.Fatal(err)
	}
	var files []string
	var visit func(any)
	visit = func(value any) {
		switch value := value.(type) {
		case []any:
			for _, item := range value {
				visit(item)
			}
		case map[string]any:
			if value["type"] == "input_file" {
				data, _ := value["file_data"].(string)
				files = append(files, data)
			}
			for _, item := range value {
				visit(item)
			}
		}
	}
	visit(input)
	want := "data:text/plain;base64," + base64.StdEncoding.EncodeToString([]byte(text))
	if len(files) != 2 || files[0] != want || files[1] != want {
		t.Fatalf("the documents became %d files: %.120q", len(files), files)
	}
	hold := func(body string) int {
		t.Helper()
		resolved, err := ResolveRequest(RequestInput{Body: []byte(body), Path: "/v1/messages",
			AvailableCredentials: map[string][]int{"azure": {0}}})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.EstimatedInputTokens()
	}
	// Blocks of the two kinds differ in framing alone, by far less than 1%, where a count of the
	// base64 form beside the text would add more than half again.
	documentHold, textHold := hold(documents), hold(body(`{"type":"text","text":"`+text+`"}`))
	if difference := documentHold - textHold; difference*100 > textHold || -difference*100 > textHold {
		t.Fatalf("the documents hold %d tokens, and the same text in text blocks %d", documentHold, textHold)
	}
}

// What a client says about a document of a message or a tool result stands before it as a text, which every model and
// each check of the request reads.
func TestMessagesDocumentContextsBecomeTexts(t *testing.T) {
	document := func(context string) string {
		return `{"type":"document",` + context + `"source":{"type":"text","media_type":"text/plain","data":"It is safe."}}`
	}
	content := `[` + document(`"context":"From 2024.",`) + `,` + document(``) + `,` + document(`"context":"",`) + `,` + document(`"context":null,`) + `,` +
		document(`"title":"b.txt","context":"From 2025.",`) + `,{"type":"text","text":"Which holds?"}]`
	responses, _, err := messagesToResponses(messagesFields(t, `{"model":"claude","max_tokens":16,"messages":[{"role":"user","content":`+content+`},`+
		`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"read","input":{}}]},`+
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":`+content+`}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	type part struct{ Type, Text, Filename string }
	var input []struct {
		Type            string
		Content, Output []part
	}
	if err := json.Unmarshal(responses["input"], &input); err != nil {
		t.Fatal(err)
	}
	want := []part{{Type: "input_text", Text: "From 2024."}, {Type: "input_file"}, {Type: "input_file"}, {Type: "input_file"}, {Type: "input_file"},
		{Type: "input_text", Text: "From 2025."}, {Type: "input_file", Filename: "b.txt"}, {Type: "input_text", Text: "Which holds?"}}
	if len(input) != 3 || !reflect.DeepEqual(input[0].Content, want) || !reflect.DeepEqual(input[2].Output, want) {
		t.Fatalf("the message and the result became %+v", input)
	}
}

// A Messages request that the policies leave no Standard deployment names speed, which selects the tier on Messages.
func TestMessagesNamesWhatWouldServe(t *testing.T) {
	loadTestCatalog(t)
	for _, test := range []struct{ model, routing, want string }{
		{"provider:anthropic", `,"nodes":{"allow":["deployment:anthropic-claude-opus-5-5-fast"]}`, "This API key can use the model only with speed fast."},
		{"provider:anthropic", `,"nodes":{"allow":["author:openai"]}`,
			"The routing settings of the organization policy allow no deployment for this request. Change the request or the policy."},
	} {
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"` + test.model + `","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`),
			Path: "/v1/messages", Policy: composedPolicy(t, `{"routing":{"sort":[{"by":"deployment.id"}]`+test.routing+`}}`)})
		if public := PublicError(err); public.Message != test.want {
			t.Errorf("%s with %q: %+v, want %q", test.model, test.routing, public, test.want)
		}
	}
}
