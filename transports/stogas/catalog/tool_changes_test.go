package catalog

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"
)

const (
	offeredTool   = `{"type":"tool_addition","tool":{"type":"tool_reference","name":"get_time"}}`
	withdrawnTool = `{"type":"tool_removal","tool":{"type":"tool_reference","name":"get_time"}}`
	countOrders   = `{"name":"count_orders","description":"Counts the orders of a day. Ask owner@corp.io.","input_schema":{"type":"object","properties":{"day":{"type":"string","description":"As owner@corp.io writes it."}}}}`
	definedOrders = `{"type":"tool_addition","tool":{"type":"tool_definition","definition":` + countOrders + `}}`
)

// changedTools is a Messages request whose system message holds the given blocks, with more fields after it.
func changedTools(model, blocks, more string) RequestInput {
	return RequestInput{Path: "/v1/messages", Body: []byte(`{"model":"` + model + `","max_tokens":512,
		"messages":[{"role":"user","content":"How many orders came in?"},{"role":"system","content":[{"type":"text","text":"Your tools change."},` + blocks + `]}]` + more + `}`)}
}

// Claude reads a tool change in its place from Opus 4.8 on, and a tool that a message defines wherever Anthropic runs
// it (captures anthropic/tool-changes and azure/claude-tool-changes). An older Claude refuses the change, as routing does
// at the change's own place. Another author's model gets the tools that the changes leave it with.
func TestToolChangesReachDeploymentsThatFollowThem(t *testing.T) {
	useFallback(t)
	const tools = `,"tools":[{"name":"get_time","input_schema":{"type":"object"}}]`
	const reference, definition = "messages.1.content.1.tool_addition", "messages.1.content.1.tool_addition.tool.tool_definition"
	for deployment, places := range map[string][3]string{
		"anthropic-claude-opus-5-5":                      {},
		"azure-claude-opus-5-5-v1-anthropic-hosted":      {},
		"aws-claude-fable-5-1-anthropic-hosted":          {},
		"google-cloud-claude-fable-5-1-anthropic-hosted": {},
		"aws-claude-fable-5-1":                           {"", "", definition},
		"google-cloud-claude-fable-5-1":                  {"", "", definition},
		"anthropic-claude-haiku-4-5":                     {reference, "messages.1.content.1.tool_removal", reference},
		"openai-gpt-5.6-sol":                             {},
		"google-cloud-gemini-3.8-flash":                  {},
		"azure-kimi-k3.1-pro":                            {},
	} {
		for index, blocks := range []string{offeredTool, withdrawnTool, definedOrders} {
			_, err := ResolveRequest(changedTools("deployment:"+deployment, blocks, tools))
			var refusal APIError
			switch want := places[index]; {
			case want == "" && err != nil:
				t.Errorf("%s with %s: %v", deployment, blocks, err)
			case want != "" && (!errors.As(err, &refusal) || refusal.StatusCode != http.StatusBadRequest || !strings.HasPrefix(refusal.Message, "'"+want+"' is not supported on deployment "+deployment)):
				t.Errorf("%s with %s: %v, want a refusal of %s", deployment, blocks, err, want)
			}
		}
	}

	// A model whose first deployment reads no definition serves the request on the next one that does.
	input := changedTools("claude-fable-5-1", definedOrders, "")
	input.Policy = composedPolicy(t, `{"routing":{"nodes":{"allow":["deployment:aws-claude-fable-5-1","deployment:aws-claude-fable-5-1-anthropic-hosted"]},"sort":[{"by":"deployment.id"}]}}`)
	resolution, err := ResolveRequest(input)
	if err != nil || resolution.Deployment.ID != "aws-claude-fable-5-1-anthropic-hosted" {
		t.Errorf("resolved %+v, %v", resolution, err)
	}
}

// A hosted tool that a conversation takes away, or an MCP server that loses one of its tools, does not reach a model that
// reads no such change. One that comes back does.
func TestATakenAwayToolReachesNoOtherModel(t *testing.T) {
	useFallback(t)
	const more = `,"mcp_servers":[{"type":"url","name":"crm","url":"https://crm.example.com/mcp"}],
		"tools":[{"name":"crm","input_schema":{"type":"object"}},{"type":"web_search_20250305","name":"web_search"},{"type":"mcp_toolset","mcp_server_name":"crm"}]`
	change := func(kind, tool string) string { return `{"type":"tool_` + kind + `","tool":{"type":` + tool + `}}` }
	const function, search = `"tool_reference","name":"crm"`, `"tool_reference","name":"web_search"`
	const server, one = `"mcp_toolset_reference","server_name":"crm"`, `"mcp_tool_reference","server_name":"crm","name":"delete"`
	for _, test := range []struct{ changes, lost string }{
		{change("removal", function), ""},
		{change("removal", search), "tools.web_search_20250305"},
		{change("removal", search) + "," + change("addition", search), ""},
		{change("addition", search) + "," + change("removal", search), "tools.web_search_20250305"},
		{change("removal", server), "tools.mcp"},
		{change("removal", server) + "," + change("addition", server), ""},
		{change("removal", one), "tools.mcp"},
		{change("removal", one) + "," + change("addition", one), ""},
		{change("addition", one), ""},
		{change("removal", one) + "," + change("removal", search), "tools.web_search_20250305,tools.mcp"},
	} {
		resolution, err := ResolveRequest(changedTools("deployment:openai-gpt-5.6-sol", test.changes, more))
		if err != nil {
			t.Errorf("%s: %v", test.changes, err)
			continue
		}
		if lost := strings.Join(resolution.DroppedFields(), ","); lost != test.lost {
			t.Errorf("%s: goes without %q, want %q", test.changes, lost, test.lost)
		}
	}
}

// A tool that only a message defines is one of the request's tools: rules see its name, the hold counts it, a redaction
// reads its texts and leaves its name, and a tool choice applies to it.
func TestToolsThatAMessageDefinesAreTheRequestsTools(t *testing.T) {
	useFallback(t)
	const model = "deployment:anthropic-claude-haiku-5-5"
	resolve := func(t *testing.T, input RequestInput) *ResolvedRequest {
		t.Helper()
		resolution, err := ResolveRequest(input)
		if err != nil {
			t.Fatal(err)
		}
		return resolution
	}
	declared := changedTools(model, `{"type":"text","text":"Go on."}`, `,"tools":[`+countOrders+`]`)
	defined := changedTools(model, definedOrders, "")

	t.Run("rules", func(t *testing.T) {
		for filter, refused := range map[string]bool{"!('count_orders' in request.clientTools)": true, "!('get_time' in request.clientTools)": false} {
			input := defined
			input.Policy = composedPolicy(t, `{"routing":{"filter":"`+filter+`"}}`)
			if _, err := ResolveRequest(input); (err != nil) != refused {
				t.Errorf("%s: %v", filter, err)
			}
		}
	})
	t.Run("hold", func(t *testing.T) {
		own, without := resolve(t, declared).EstimatedInputTokens(), resolve(t, changedTools(model, `{"type":"text","text":"Go on."}`, "")).EstimatedInputTokens()
		if got := resolve(t, defined).EstimatedInputTokens(); got*100 < own*95 || without*2 > own {
			t.Errorf("a defined tool holds %d tokens, a declared one %d and none %d", got, own, without)
		}
	})
	t.Run("redaction", func(t *testing.T) {
		input := defined
		input.RedactionPolicy = testEmailRedactionPolicy(t)
		resolution := resolve(t, input)
		sent := resolution.RawBody()["input"]
		if summary := resolution.StructuredPIIRedactionSummary(); summary.ItemsRedacted != 2 || bytes.Contains(sent, []byte("owner@corp.io")) || !bytes.Contains(sent, []byte(`"count_orders"`)) {
			t.Errorf("redacted %d texts of %s", summary.ItemsRedacted, sent)
		}
	})
	t.Run("tool choice", func(t *testing.T) {
		for choice, want := range map[string]string{
			`{"type":"none"}`: `"none"`,
			`{"type":"tool","name":"count_orders","disable_parallel_tool_use":true}`: `{"type":"function","name":"count_orders"}`,
			// Without the tool, a choice of none has nothing to keep Claude from.
			"": "",
		} {
			blocks, more := definedOrders, `,"tool_choice":`+choice
			if choice == "" {
				blocks, more = `{"type":"text","text":"Go on."}`, `,"tool_choice":{"type":"none"}`
			}
			body := resolve(t, changedTools(model, blocks, more)).RawBody()
			if got := string(body["tool_choice"]); got != want {
				t.Errorf("tool_choice %s became %s, want %s", choice, got, want)
			}
			if parallel := string(body["parallel_tool_calls"]); (parallel == "false") != strings.Contains(choice, "disable_parallel") {
				t.Errorf("tool_choice %s: parallel_tool_calls = %q", choice, parallel)
			}
		}
	})
}
