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

// Claude Code sends its whole set of anthropic-beta values on every request, and Anthropic's SDKs
// send the value of each field that needs one, such as fast-mode-2026-02-01 with speed. The route
// carries the values that change what a hosting does, once each, and refuses any other value with
// the token that Claude Code's recovery reads before it sends the request again without the value.
func TestMessagesBetas(t *testing.T) {
	carried, err := MessagesBetas([]string{
		"claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,advanced-tool-use-2025-11-20",
		" effort-2025-11-24 , claude-code-20250219,thinking-token-count-2026-05-13",
		"fast-mode-2026-02-01,compact-2026-01-12",
		"",
	})
	want := []string{"claude-code-20250219", "interleaved-thinking-2025-05-14", "thinking-token-count-2026-05-13"}
	if err != nil || !reflect.DeepEqual(carried, want) {
		t.Fatalf("carried = %v, err = %v, want %v", carried, err, want)
	}

	_, err = MessagesBetas([]string{"claude-code-20250219,context-1m-2025-08-07"})
	var refusal APIError
	if !errors.As(err, &refusal) || refusal.StatusCode != 400 || refusal.Code != "unsupported_request" ||
		refusal.Message != "capability_rejected: beta_header:context-1m-2025-08-07" {
		t.Fatalf("refusal = %#v", err)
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
// takes is the route's own, which is shorter than Anthropic's.
func TestMessagesRefusalsUseAnthropicsWords(t *testing.T) {
	// The route sends these on: the checks of every route refuse the first in their own words, and
	// the others depend on the model, which Anthropic or routing refuses, or which gets the effort of
	// a message as the request's. System messages before the conversation become its system prompt.
	later := []string{
		"an output format of another type", "any with a thinking budget",
		"any on a model that takes no forced tool", "web fetch that only code may call",
		"on an older model", "an effort on an older model", "before the conversation",
	}
	checked := 0
	for _, id := range []string{"anthropic/messages-refusals", "anthropic/system-message-placement", "anthropic/tool-choice"} {
		for _, recorded := range recordedMessages(t, id) {
			_, _, err := messagesToResponses(messagesFields(t, string(recorded.Request.Body)))
			if recorded.Response.Status == http.StatusOK || slices.Contains(later, recorded.Name) {
				if err != nil {
					t.Errorf("%s: %v", recorded.Name, err)
				}
				continue
			}
			checked++
			want, _, listed := strings.Cut(recorded.Response.Body.Error.Message, "any of the expected tags: ")
			// Anthropic's refusal of a role goes on with a link to its guide for tools.
			want, _, _ = strings.Cut(want, " For instructions on how to use tools")
			var refusal APIError
			if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusBadRequest ||
				!strings.HasPrefix(refusal.Message, want) || !listed && refusal.Message != want {
				t.Errorf("%s: %v, want %q", recorded.Name, err, want)
			}
		}
	}
	if checked < 80 {
		t.Errorf("checked %d refusals", checked)
	}
}

// The route refuses in Anthropic's form what Anthropic takes and the gateway does not.
func TestMessagesRefusesWhatTheGatewayDoesNotTake(t *testing.T) {
	const message = `"messages":[{"role":"user","content":"hi"}]`
	const mcpServer = `{"type":"url","url":"https://mcp.example.com","name":"wiki"}`
	for _, test := range []struct {
		name, body, want string
	}{
		{"a block that it does not read",
			`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"container_upload","file_id":"f"}]}]}`,
			"messages.0.content.0: Input tag 'container_upload' found using 'type' does not match any of the expected tags: "},
		{"a tool that it does not offer", `{"model":"m","max_tokens":1,` + message + `,"tools":[{"type":"memory_20250818","name":"memory"}]}`,
			"tools.0: Input tag 'memory_20250818' found using 'type' does not match any of the expected tags: "},
		{"no output token limit", `{"model":"m",` + message + `}`, "max_tokens: Field required"},
		// A tool search that loads an MCP server's tools is unreviewed.
		{"deferred loading of every tool", `{"model":"m","max_tokens":1,` + message + `,"mcp_servers":[` + mcpServer + `],"tools":[{"type":"mcp_toolset","mcp_server_name":"wiki","default_config":{"defer_loading":true}}]}`,
			"tools.0.mcp_toolset.default_config.defer_loading: Deferred loading of MCP tools is not supported"},
		{"deferred loading of one tool", `{"model":"m","max_tokens":1,` + message + `,"mcp_servers":[` + mcpServer + `],"tools":[{"type":"mcp_toolset","mcp_server_name":"wiki","configs":{"ask":{"defer_loading":true}}}]}`,
			"tools.0.mcp_toolset.configs.ask.defer_loading: Deferred loading of MCP tools is not supported"},
		// Claude writes an MCP call and its result in its own message, and Anthropic refuses them in
		// the client's (capture anthropic/mcp-connector).
		{"an MCP result from the client",
			`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","content":[{"type":"text","text":"x"}]}]}]}`,
			"messages.0.content.0: Input tag 'mcp_tool_result' found using 'type' does not match any of the expected tags: "},
		{"an MCP result with an image",
			`{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}}]}]}]}`,
			"messages.0.content.0.mcp_tool_result.content.0: Input tag 'image' found using 'type' does not match any of the expected tags: "},
	} {
		_, _, err := messagesToResponses(messagesFields(t, test.body))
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
	omitted := schemas.Ptr("none")
	for _, test := range []struct {
		name, fields string
		want         schemas.ResponsesParametersReasoning
	}{
		{"a budget", `"thinking":{"type":"enabled","budget_tokens":31999,"display":"omitted"}`,
			schemas.ResponsesParametersReasoning{MaxTokens: schemas.Ptr(31999), Summary: omitted}},
		{"a budget with an effort", `"thinking":{"type":"enabled","budget_tokens":31999,"display":"omitted"},"output_config":{"effort":"high"}`,
			schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("high"), MaxTokens: schemas.Ptr(31999), Summary: omitted}},
		{"adaptive thinking with an effort", `"thinking":{"type":"adaptive","display":"omitted"},"output_config":{"effort":"high"}`,
			schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("high"), Summary: omitted}},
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
			schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("high"), MaxTokens: schemas.Ptr(31999)}},
		{"budgets alone", Deployment{Reasoning: "optional", ReasoningMaxTokens: budgets},
			schemas.ResponsesParametersReasoning{MaxTokens: schemas.Ptr(31999)}},
		{"efforts alone", Deployment{Reasoning: "optional", ReasoningEfforts: efforts},
			schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("high")}},
	} {
		reasoning := schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("high"), MaxTokens: schemas.Ptr(31999)}
		if err := normalizeMessagesReasoning(&reasoning, test.deployment, 32000); err != nil || !reflect.DeepEqual(reasoning, test.want) {
			t.Errorf("%s: %+v, err = %v, want %+v", test.name, reasoning, err, test.want)
		}
	}
	// Adaptive thinking without an effort runs at the model's own, and as a budget on a model from
	// before it.
	for _, test := range []struct {
		deployment Deployment
		want       schemas.ResponsesParametersReasoning
	}{
		{Deployment{ModelID: "claude-opus-5-5", Reasoning: "required", ReasoningEfforts: efforts}, schemas.ResponsesParametersReasoning{}},
		{Deployment{ModelID: "claude-sonnet-4-6", Reasoning: "optional", ReasoningMaxTokens: budgets, ReasoningEfforts: efforts}, schemas.ResponsesParametersReasoning{}},
		{Deployment{ModelID: "claude-opus-4-5", Reasoning: "optional", ReasoningMaxTokens: budgets, ReasoningEfforts: efforts},
			schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("high")}},
		{Deployment{ModelID: "claude-haiku-4-5", Reasoning: "optional", ReasoningMaxTokens: budgets},
			schemas.ResponsesParametersReasoning{MaxTokens: schemas.Ptr(25804)}},
	} {
		var reasoning schemas.ResponsesParametersReasoning
		if err := normalizeMessagesReasoning(&reasoning, test.deployment, 32000); err != nil || !reflect.DeepEqual(reasoning, test.want) {
			t.Errorf("adaptive thinking on %s: %s, err = %v, want %s", test.deployment.ModelID, encodeReasoning(reasoning), err, encodeReasoning(test.want))
		}
	}
}

func encodeReasoning(reasoning schemas.ResponsesParametersReasoning) string {
	encoded, _ := json.Marshal(reasoning)
	return string(encoded)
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
		return `{"model":"azure-claude-haiku-5-5-v2","max_tokens":16,"messages":[{"role":"user","content":[` + content + `]},` +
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
		resolved, err := ResolveRequest(RequestInput{Body: []byte(body), Method: "POST", Path: "/v1/messages",
			AvailableCredentials: map[string][]int{"azure": {0}}})
		if err != nil {
			t.Fatal(err)
		}
		estimate, _ := resolved.EstimatedInputTokens()
		return estimate
	}
	// Blocks of the two kinds differ in framing alone, by far less than 1%, where a count of the
	// base64 form beside the text would add more than half again.
	documentHold, textHold := hold(documents), hold(body(`{"type":"text","text":"`+text+`"}`))
	if difference := documentHold - textHold; difference*100 > textHold || -difference*100 > textHold {
		t.Fatalf("the documents hold %d tokens, and the same text in text blocks %d", documentHold, textHold)
	}
}

// A Messages request reaches only the deployments of its own interface. One that selects what only
// the other interfaces serve says so, unless the key could not use it there either, and one that
// the policies leave no Standard deployment names speed, which selects the tier on Messages.
func TestMessagesNamesWhatWouldServe(t *testing.T) {
	loadTestCatalog(t)
	const others = "Your key can use the model only through Chat Completions and Responses, and not through Messages."
	for _, test := range []struct{ model, routing, want string }{
		{"provider:openai", ``, others},
		{"gpt-5.6-sol", ``, others},
		{"gpt-5.6-sol", `,"models":{"allow":["provider:azure"]}`, others},
		{"gpt-5.6-sol", `,"models":{"allow":["author:anthropic"]}`, ErrModelUnavailable.Message},
		{"provider:anthropic", `,"models":{"allow":["anthropic-claude-opus-5-5-fast"]}`, "Your key can use the model only at speed fast."},
		{"provider:anthropic", `,"models":{"allow":["author:openai"]}`,
			"The routing lists and filters of the organization policy leave no deployment for this request. Change the request or the policy."},
	} {
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"` + test.model + `","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`),
			Method: "POST", Path: "/v1/messages", Policy: composedPolicy(t, `{"routing":{"sort":[{"by":"deployment.id"}]`+test.routing+`}}`)})
		if public := PublicError(err); public.Message != test.want {
			t.Errorf("%s with %q: %+v, want %q", test.model, test.routing, public, test.want)
		}
	}
}

// System messages in a row stand as one: any of them with content puts them all under Anthropic's
// rule for its place, which a server tool result that ends the assistant's turn meets as a user
// message does.
func TestMessagesSystemTurnsStandAsOne(t *testing.T) {
	const (
		user, assistant = `{"role":"user","content":"hi"}`, `{"role":"assistant","content":"hello"}`
		served          = `{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"q"}},{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[]}]}`
		system, effort  = `{"role":"system","content":"be brief"}`, `{"role":"system","content":[],"output_config":{"effort":"low"}}`
	)
	follow, precede := "role 'system' must follow a 'user' message", "role 'system' must precede an 'assistant' message"
	for _, test := range []struct {
		messages []string
		want     string
	}{
		{[]string{user, system, system, assistant, user}, ""},
		{[]string{user, system, effort}, ""},
		{[]string{user, assistant, effort, user, effort}, ""},
		{[]string{user, served, system}, ""},
		{[]string{user, served, system, assistant, user}, ""},
		{[]string{system, user}, ""},
		{[]string{user, assistant, effort, system}, "messages.3: " + follow},
		{[]string{user, effort, system, user}, "messages.2: " + precede},
		{[]string{user, served, system, user}, "messages.2: " + precede},
	} {
		body := `{"model":"m","max_tokens":1,"messages":[` + strings.Join(test.messages, ",") + `]}`
		_, _, err := messagesToResponses(messagesFields(t, body))
		if (err == nil) != (test.want == "") || err != nil && !strings.HasPrefix(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", body, err, test.want)
		}
	}
}
