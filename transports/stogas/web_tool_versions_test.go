package stogas

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// claudeCodeExecutionDeployments are the test catalog's Claude deployments on each hosting where
// Anthropic runs code execution for the web tools: the Claude API, Claude Platform on AWS, Claude
// on Google Cloud that Anthropic manages, and Microsoft Foundry where Anthropic hosts the model.
var claudeCodeExecutionDeployments = []string{
	"anthropic-claude-haiku-5-5", "aws-claude-fable-5-1-anthropic-hosted", "google-cloud-claude-fable-5-1-anthropic-hosted",
	"azure-claude-haiku-5-5-v1-anthropic-hosted",
}

// Each request of captures anthropic/web-dynamic-filtering and anthropic/web-search-dynamic-filtering
// that the gateway takes reaches every hosting that runs code execution with its tools and messages
// as the client sent them: the tool version that the client named, who may call the tool, and each
// block of an earlier reply. Claude binds the thinking of a reply to the request's tools and earlier
// messages, so a change to either can fail the next request.
func TestClaudeWebToolVersionsReachTheHostingAsSent(t *testing.T) {
	for _, item := range []struct {
		capture string
		names   []string
	}{
		{"anthropic/web-dynamic-filtering", []string{
			"filtered", "filtered streamed", "filtered sent back", "filtered sent back to a direct tool",
			"filtered sent back to the basic version", "direct", "direct without the cache", "results left out",
		}},
		{"anthropic/web-search-dynamic-filtering", []string{"filtered", "filtered streamed", "direct"}},
		{"anthropic/web-search-and-fetch", []string{"both tools"}},
	} {
		capture := providerCapture(t, item.capture)
		for _, name := range item.names {
			claudeWebToolRequestReachesTheHostingsAsSent(t, exchange(t, capture, name), name)
		}
	}
}

func claudeWebToolRequestReachesTheHostingsAsSent(t *testing.T, recorded providerExchange, name string) {
	t.Helper()
	sent := withoutNulls(claudeMCPAsTheGatewaySendsIt(t, recorded.Request.Body)).(map[string]any)
	for _, deploymentID := range claudeCodeExecutionDeployments {
		hosting, _, _, _ := claudeMessagesProviderCall(t, claudeCodeRequest{Name: name, Body: recorded.Request.Body}, deploymentID)
		var differences []string
		for _, field := range []string{"tools", "messages"} {
			jsonDifferences(field, sent[field], hosting[field], &differences)
		}
		if _, named := hosting["container"]; named {
			differences = append(differences, "the request names a container")
		}
		if len(differences) > 0 {
			t.Errorf("%s on %s:\n%s", name, deploymentID, strings.Join(differences, "\n"))
		}
	}
}

// withoutNulls drops the members of a decoded JSON value that hold null, which the gateway leaves
// out and Claude reads as absent, such as the abort_reason of a code execution result.
func withoutNulls(value any) any {
	switch value := value.(type) {
	case map[string]any:
		for key, member := range value {
			if member == nil {
				delete(value, key)
				continue
			}
			value[key] = withoutNulls(member)
		}
	case []any:
		for index, member := range value {
			value[index] = withoutNulls(member)
		}
	}
	return value
}

// Claude's recorded replies pass the gateway's checks, whole and streamed. A reply whose code
// called the tool counts the code execution and the fetch as hosted calls, and lists code
// execution among the tools that ran, so the request's data handling includes its container.
func TestRecordedClaudeWebToolVersionRepliesPass(t *testing.T) {
	const fetches, searches = "anthropic/web-dynamic-filtering", "anthropic/web-search-dynamic-filtering"
	fetch, search, code := catalog.HostedToolWebFetch, catalog.HostedToolWebSearch, catalog.HostedToolCodeInterpreter
	for _, item := range []struct {
		capture, name string
		hostedCalls   int
		ran           []catalog.HostedTool
	}{
		{fetches, "filtered", 2, []catalog.HostedTool{fetch, code}},
		{fetches, "filtered streamed", 2, []catalog.HostedTool{fetch, code}},
		{fetches, "filtered sent back", 0, nil},
		{fetches, "filtered sent back to a direct tool", 0, nil},
		{fetches, "filtered sent back to the basic version", 0, nil},
		{fetches, "direct", 1, []catalog.HostedTool{fetch}},
		{fetches, "direct without the cache", 1, []catalog.HostedTool{fetch}},
		// The reply leaves out the fetch that the code ran, which still counts as run.
		{fetches, "results left out", 1, []catalog.HostedTool{fetch, code}},
		{searches, "filtered", 2, []catalog.HostedTool{search, code}},
		// The model ran code a second time after the search, without searching again.
		{searches, "filtered streamed", 3, []catalog.HostedTool{search, code}},
		{searches, "direct", 1, []catalog.HostedTool{search}},
		// The request offered the search too, and only the tool that ran counts.
		{"anthropic/web-search-and-fetch", "both tools", 1, []catalog.HostedTool{fetch}},
	} {
		t.Run(item.capture+" "+item.name, func(t *testing.T) {
			recorded := exchange(t, providerCapture(t, item.capture), item.name)
			_, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: item.name, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
			if _, err := claudeMCPReply(t, ctx, state, recorded); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			if hosted := state.responsesToolCalls - state.responsesClientCalls; hosted != item.hostedCalls || state.responsesClientCalls != 0 {
				t.Errorf("hosted calls %d, client calls %d, want %d and 0", hosted, state.responsesClientCalls, item.hostedCalls)
			}
			var ran []catalog.HostedTool
			for tool, called := range state.hostedCalls {
				if called {
					ran = append(ran, tool)
				}
			}
			slices.Sort(ran)
			want := slices.Clone(item.ran)
			slices.Sort(want)
			if !slices.Equal(ran, want) {
				t.Errorf("tools that ran %v, want %v", ran, want)
			}
		})
	}
}

// A Responses request reaches Claude with a web search and a web fetch as Anthropic took them in
// one request, each with its own cap (capture anthropic/web-search-and-fetch).
func TestClaudeTakesWebSearchAndWebFetchInOneResponsesRequest(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "anthropic/web-search-and-fetch"), "both tools")
	if recorded.Response.Status != 200 {
		t.Fatalf("Anthropic answered %d", recorded.Response.Status)
	}
	var took struct {
		Tools    []any                      `json:"tools"`
		Messages []struct{ Content string } `json:"messages"`
	}
	if err := json.Unmarshal(recorded.Request.Body, &took); err != nil {
		t.Fatal(err)
	}
	body, _, _ := providerBody(t, "/v1/responses", encodeJSON(t, map[string]any{
		"model": "anthropic-claude-haiku-5-5", "input": took.Messages[0].Content, "tools": took.Tools,
	}))
	var sent []any
	if err := json.Unmarshal(body["tools"], &sent); err != nil {
		t.Fatal(err)
	}
	var differences []string
	jsonDifferences("tools", took.Tools, withoutNulls(sent), &differences)
	if len(differences) > 0 {
		t.Fatalf("the gateway sends what Anthropic did not take:\n%s", strings.Join(differences, "\n"))
	}
}

// A web tool whose code may call it runs code execution, so the request needs a deployment that
// offers it, and the policy reads code_interpreter among the request's hosted tools. A tool that
// only the model calls needs none.
func TestClaudeWebToolCodeCallersNeedCodeExecution(t *testing.T) {
	tool := func(fields string) string {
		return `{"model":"%s","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"web_fetch"` + fields + `}]}`
	}
	for _, item := range []struct {
		name, deployment, fields string
		// refusal is part of the request error, and tools are the hosted tools of a request that
		// the gateway takes.
		refusal string
		tools   []string
	}{
		{name: "basic version", deployment: "anthropic-claude-haiku-5-5", fields: `,"type":"web_fetch_20250910"`, tools: []string{"web_fetch"}},
		{name: "newer version", deployment: "anthropic-claude-haiku-5-5", fields: `,"type":"web_fetch_20260209"`,
			tools: []string{"code_interpreter", "web_fetch"}},
		{name: "newer version called directly", deployment: "anthropic-claude-haiku-5-5",
			fields: `,"type":"web_fetch_20260318","allowed_callers":["direct"]`, tools: []string{"web_fetch"}},
		{name: "newer version called by either", deployment: "anthropic-claude-haiku-5-5",
			fields: `,"type":"web_fetch_20260318","allowed_callers":["direct","code_execution_20260120"]`,
			tools:  []string{"code_interpreter", "web_fetch"}},
		{name: "basic version with a code caller", deployment: "anthropic-claude-haiku-5-5",
			fields:  `,"type":"web_fetch_20250910","allowed_callers":["code_execution_20260120"]`,
			refusal: "web_fetch_20260209"},
		// A version newer than this build goes on with the customer's own credential, and like every
		// version since February 2026 it lets code call the tool unless it says otherwise.
		{name: "version that this build does not know", deployment: "anthropic-claude-haiku-5-5", fields: `,"type":"web_fetch_20270101"`,
			tools: []string{"code_interpreter", "web_fetch"}},
		{name: "unknown caller", deployment: "anthropic-claude-haiku-5-5",
			fields: `,"type":"web_fetch_20260318","allowed_callers":["code_execution_20250825"]`, refusal: "allowed_callers"},
		{name: "cache setting before its version", deployment: "anthropic-claude-haiku-5-5",
			fields: `,"type":"web_fetch_20260209","use_cache":false`, refusal: "use_cache"},
		{name: "inclusion setting before its version", deployment: "anthropic-claude-haiku-5-5",
			fields: `,"type":"web_fetch_20260309","response_inclusion":"excluded"`, refusal: "response_inclusion"},
		{name: "model whose code calls no tools", deployment: "anthropic-claude-haiku-4-5", fields: `,"type":"web_fetch_20260318"`,
			refusal: "No deployment for this request runs all of web_fetch_20260318, code_interpreter."},
		{name: "model whose code calls no tools, called directly", deployment: "anthropic-claude-haiku-4-5",
			fields: `,"type":"web_fetch_20260318","allowed_callers":["direct"]`, tools: []string{"web_fetch"}},
		{name: "hosting without code execution", deployment: "azure-claude-haiku-5-5-v2", fields: `,"type":"web_fetch_20260318"`,
			refusal: "No deployment for this request runs all of web_fetch_20260318, code_interpreter."},
		{name: "hosting without code execution, basic version", deployment: "azure-claude-haiku-5-5-v2",
			fields: `,"type":"web_fetch_20250910"`, tools: []string{"web_fetch"}},
		// Microsoft's own hosting runs the basic version alone, whoever may call the tool.
		{name: "hosting that runs the basic version alone", deployment: "azure-claude-haiku-5-5-v2",
			fields:  `,"type":"web_fetch_20260318","allowed_callers":["direct"]`,
			refusal: "No deployment for this request runs web_fetch_20260318."},
		{name: "hosting that runs the basic version alone, version that this build does not know", deployment: "azure-claude-haiku-5-5-v2",
			fields:  `,"type":"web_fetch_20270101","allowed_callers":["direct"]`,
			refusal: "No deployment for this request runs web_fetch_20270101."},
	} {
		t.Run(item.name, func(t *testing.T) {
			body := strings.Replace(tool(item.fields), "%s", item.deployment, 1)
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/messages", Body: []byte(body)})
			if err == nil {
				state := testPair(resolution)
				err = state.Adapter.ValidateRequest(state)
			}
			if item.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), item.refusal) {
					t.Fatalf("got %v, want a refusal that names %s", err, item.refusal)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var listed []string
			for _, hosted := range resolution.HostedTools() {
				listed = append(listed, string(hosted))
			}
			slices.Sort(listed)
			if !slices.Equal(listed, item.tools) {
				t.Fatalf("hosted tools %v, want %v", listed, item.tools)
			}
		})
	}
}

// The Responses route takes the same versions by the tool's type and sends Claude the tool as
// Anthropic defines it, and a request names no container, which only Anthropic's own code
// execution tool would use.
func TestResponsesRouteTakesClaudeWebToolVersions(t *testing.T) {
	request := func(tool string, extra string) string {
		return `{"model":"anthropic-claude-haiku-5-5","input":"hi","tools":[` + tool + `]` + extra + `}`
	}
	for tool, want := range map[string]string{
		`{"type":"web_search_20260318","response_inclusion":"excluded","allowed_callers":["direct"]}`: `{"type":"web_search_20260318","name":"web_search","response_inclusion":"excluded","allowed_callers":["direct"]}`,
		`{"type":"web_fetch_20260309","use_cache":false}`:                                             `{"type":"web_fetch_20260309","name":"web_fetch","use_cache":false}`,
		`{"type":"web_search"}`:          `{"type":"web_search_20250305","name":"web_search"}`,
		`{"type":"web_search_20270101"}`: `{"type":"web_search_20270101","name":"web_search"}`,
	} {
		body, _, _ := providerBody(t, "/v1/responses", request(tool, ""))
		var sent, wanted any
		if err := json.Unmarshal(body["tools"], &sent); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte("["+want+"]"), &wanted); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(sent, wanted) {
			t.Errorf("%s reached Claude as %s", tool, body["tools"])
		}
	}
	for body, refusal := range map[string]string{
		request(`{"type":"web_search_20260318","response_inclusion":"excluded"}`, ""):        "",
		request(`{"type":"web_fetch_20260309","use_cache":false}`, ""):                       "",
		request(`{"type":"web_fetch","allowed_callers":["code_execution_20260120"]}`, ""):    "web_fetch_20260209",
		request(`{"type":"web_search_20260209","response_inclusion":"excluded"}`, ""):        "response_inclusion",
		request(`{"type":"web_fetch_20260318","response_inclusion":"some"}`, ""):             "response_inclusion",
		request(`{"type":"web_fetch_20260318"}`, `,"container":"container_012MKBtgTSbSEgs"`): "container",
		request(`{"type":"code_execution_20260120","name":"code_execution"}`, ""):            "code execution",
	} {
		err := requestCheckError(t, "/v1/responses", body)
		if refusal == "" && err != nil || refusal != "" && (err == nil || !strings.Contains(err.Error(), refusal)) {
			t.Errorf("%s: got %v, want %s", body, err, strconv.Quote(refusal))
		}
	}
}

// The hold of a request whose web tool lets code call it covers the code execution tool's own
// input tokens in each sampling pass, which Anthropic adds to the request.
func TestClaudeCodeExecutionHoldCoversItsToolTokens(t *testing.T) {
	hold := func(fields string) int {
		body := `{"model":"anthropic-claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],` +
			`"tools":[{"name":"web_fetch","max_uses":1,"max_content_tokens":1000` + fields + `}]}`
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/messages", Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		state := testPair(resolution)
		if err := state.Adapter.ValidateRequest(state); err != nil {
			t.Fatal(err)
		}
		input, _, err := anthropicTokenHoldQuantities(anthropicAdapterContextForState(state))
		if err != nil {
			t.Fatal(err)
		}
		return input
	}
	direct := hold(`,"type":"web_fetch_20260318","allowed_callers":["direct"]`)
	filtered := hold(`,"type":"web_fetch_20260318"`)
	if filtered-direct < hostedCallContentTokens {
		t.Fatalf("hold with code execution %d, without %d: want at least %d more", filtered, direct, hostedCallContentTokens)
	}
}
