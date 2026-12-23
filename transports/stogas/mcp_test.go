package stogas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const mcpServerTool = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/sse","authorization":"token-must-stay-private","headers":{"X-Api-Key":"header-must-stay-private"}}`

func TestResponsesPolicyAcceptsRemoteMCP(t *testing.T) {
	for _, body := range []string{
		// Azure takes the same tool, server forms and items (captures azure/mcp-*).
		`{"model":"azure-gpt-5.6-sol","input":"hi","tools":[` + mcpServerTool + `]}`,
		`{"model":"azure-gpt-5.6-sol","input":"hi","tools":[{"type":"mcp","server_label":"calendar","connector_id":"connector_googlecalendar","authorization":"oauth","require_approval":"never"}],"max_tool_calls":3}`,
		`{"model":"azure-gpt-5.6-sol","tools":[` + mcpServerTool + `],"input":[
			{"role":"user","content":"Look it up"},
			{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki","tools":[{"name":"ask","input_schema":{"type":"object"}}]},
			{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"ask","arguments":"{}"},
			{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"calendar","connector_id":"connector_googlecalendar","authorization":"oauth","require_approval":"never"}],"max_tool_calls":3}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"tunnel","tunnel_id":"tun_1","server_description":"Internal docs","allowed_tools":["search","fetch"],"require_approval":"always"}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","allowed_tools":{"tool_names":["search"],"read_only":true},"require_approval":{"never":{"tool_names":["search"]},"always":{"read_only":false}},"allowed_callers":["direct"],"defer_loading":false}]}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `,{"type":"mcp","server_label":"docs","server_url":"https://docs.example.com/mcp"},{"type":"function","name":"search"}],"tool_choice":{"type":"mcp","server_label":"docs","name":"lookup"}}`,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `,{"type":"web_search"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"mcp","server_label":"wiki"},{"type":"web_search"}]}}`,
		// A stateless continuation replays the listing and the approval request, then answers it.
		`{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[
			{"role":"user","content":"Look it up"},
			{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki","tools":[{"name":"ask","input_schema":{"type":"object"},"description":"Ask the wiki"}]},
			{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"ask","arguments":"{\"q\":\"x\"}"},
			{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true,"reason":"fine"}]}`,
		`{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[
			{"role":"user","content":"Look it up"},
			{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{}","output":"answer","error":null,"status":"completed","approval_request_id":"mcpr_1"},
			{"type":"mcp_call","id":"mcp_2","server_label":"wiki","name":"ask","arguments":"","error":{"type":"http_error","code":500,"message":"down"},"status":"failed"},
			{"role":"user","content":"Thanks"}]}`,
		// An approval answers the model as a tool result does, so it needs no new message.
		`{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[
			{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki","tools":[{"name":"ask","input_schema":{"type":"object"}}]},
			{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"ask","arguments":"{}"},
			{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`,
		// History can name a server that the request no longer declares, once its calls ran.
		`{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[
			{"role":"user","content":"Look it up"},
			{"type":"mcp_approval_request","id":"mcpr_1","server_label":"docs","name":"ask","arguments":"{}"},
			{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true},
			{"type":"mcp_call","id":"mcp_1","server_label":"docs","name":"ask","arguments":"{}","output":"answer","approval_request_id":"mcpr_1"},
			{"type":"mcp_approval_request","id":"mcpr_2","server_label":"docs","name":"ask","arguments":"{}"},
			{"type":"mcp_approval_response","approval_request_id":"mcpr_2","approve":false},
			{"role":"user","content":"Thanks"}]}`,
		// MCP items can sit between a client call and its output, as a response returns them.
		`{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `,{"type":"function","name":"lookup"}],"input":[
			{"role":"user","content":"Both"},
			{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},
			{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"ask","arguments":"{}"},
			{"type":"function_call_output","call_id":"call_1","output":"done"},
			{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":false}]}`,
	} {
		if err := validateResolvedResponses(t, body); err != nil {
			t.Fatalf("expected the MCP request to pass: %v\nbody=%s", err, body)
		}
	}
}

func TestResponsesPolicyRefusesUnsupportedRemoteMCP(t *testing.T) {
	for _, item := range []struct{ name, body, want string }{
		{"missing label", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_url":"https://mcp.example.com"}]}`, "server_label must name the server"},
		{"padded label", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":" wiki","server_url":"https://mcp.example.com"}]}`, "server_label must name the server"},
		// A server that no policy can name would pass every rule that denies servers by name.
		{"no server", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki"}]}`, "tools[0] must name its server"},
		{"a path another reader resolves", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/allowed/../denied"}]}`, "tools[0] must name its server"},
		{"an unnamed URL beside a connector", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","connector_id":"connector_gmail","server_url":"https://mcp.example.com\\@evil.example/"}]}`, "tools[0] must name its server"},
		{"a connector ID that is no ID", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","connector_id":"connector_gmail#*"}]}`, "tools[0] must name its server"},
		{"duplicate label", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `,` + mcpServerTool + `]}`, "duplicates another MCP server"},
		{"unknown key", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","future":true}]}`, "tools[0].future is not supported"},
		{"header values", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","headers":{"X":1}}]}`, "tools[0].headers.X has an invalid type or value"},
		{"approval setting", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"sometimes"}]}`, "require_approval must be always, never"},
		{"approval filter key", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":{"maybe":{}}}]}`, "require_approval.maybe is not supported"},
		{"approval list", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":{"never":["search"]}}]}`, "tools[0].require_approval.never[0] has an invalid type or value"},
		// The forwarded filter would leave an empty tool_names out and so cover every tool.
		{"empty allowed filter", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","allowed_tools":{"tool_names":[]}}]}`, "allowed_tools.tool_names must name at least one tool"},
		{"empty never filter", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":{"never":{"tool_names":[],"read_only":true}}}]}`, "require_approval.never.tool_names must name at least one tool"},
		{"programmatic callers", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","allowed_callers":["programmatic"]}]}`, "programmatic calls are not supported"},
		{"deferred loading without a search", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","defer_loading":true}]}`, "tools[0].defer_loading needs a tool_search tool"},
		{"deferred loading that is not a boolean", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","defer_loading":"yes"},{"type":"tool_search"}]}`, "tools[0].defer_loading must be a boolean"},
		{"undeclared server choice", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `],"tool_choice":{"type":"mcp","server_label":"docs"}}`, "selects an undeclared MCP server"},
		{"undeclared allowed server", `{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"mcp","server_label":"docs"}]}}`, "selects an undeclared MCP server"},
		{"approval without decision", `{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},{"type":"mcp_approval_response","approval_request_id":"mcpr_1"}]}`, "approve must be a boolean"},
		{"approval without its request", `{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`, "must answer an mcp_approval_request in the same input"},
		{"approval for an undeclared server", `{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},{"type":"mcp_approval_request","id":"mcpr_1","server_label":"docs","name":"ask","arguments":"{}"},{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`, "approves a call to an MCP server that tools does not declare"},
		{"listing without tools", `{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki"}]}`, "tools must list the server's tools"},
		{"call without name", `{"model":"provider:openai gpt-5.5","tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},{"type":"mcp_call","id":"mcp_1","server_label":"wiki","arguments":"{}"}]}`, "name is required"},
		// Azure's Chat Completions route runs no remote MCP.
		{"Azure chat model", `{"model":"azure-mistral-large-2512-v1","input":"hi","tools":[` + mcpServerTool + `]}`, "No deployment for this request runs mcp."},
		{"replayed item without a deployment that runs MCP", `{"model":"aws-claude-haiku-5-5","input":[{"role":"user","content":"hi"},{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`,
			"input items are supported only on deployments that run remote MCP tools"},
		// The request's policies read the tools that allowed_tools names, so an approval cannot let
		// another run.
		{"approval of a tool that allowed_tools leaves out", `{"model":"provider:openai gpt-5.5","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","allowed_tools":["search"]}],"input":[{"role":"user","content":"hi"},{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"delete","arguments":"{}"},{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`,
			"approves a call to a tool that allowed_tools leaves out"},
		{"approval of a tool that the filter leaves out", `{"model":"provider:openai gpt-5.5","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","allowed_tools":{"tool_names":["search"]}}],"input":[{"role":"user","content":"hi"},{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"delete","arguments":"{}"},{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`,
			"approves a call to a tool that allowed_tools leaves out"},
	} {
		t.Run(item.name, func(t *testing.T) {
			err := validateResolvedResponses(t, item.body)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}
}

// heldInputTokens sums the input tokens of every hold meter, at any rate.
func heldInputTokens(t *testing.T, body string) (int64, *State) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatal(err)
	}
	return heldInputTokensOf(t, state), state
}

// heldInputTokensOf sums the input tokens of every hold meter of a checked request, at any rate.
func heldInputTokensOf(t *testing.T, state *State) int64 {
	t.Helper()
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatal(err)
	}
	total := new(big.Int)
	for _, meter := range state.Hold.Meters {
		if meter.MeterKey != billing.MeterInputTokens {
			continue
		}
		quantity, ok := new(big.Int).SetString(meter.Quantity, 10)
		if !ok {
			t.Fatalf("bad quantity %q", meter.Quantity)
		}
		total.Add(total, quantity)
	}
	return total.Int64()
}

// The hold takes one typical hosted call's content for each tool list that OpenAI or Azure
// fetches and each call that the request lets run.
func TestRemoteMCPHoldsATypicalResultForEachListingAndCall(t *testing.T) {
	const unattended = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"}`
	listing := `{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki","tools":[]}`
	request := func(id string) string {
		return `{"type":"mcp_approval_request","id":"` + id + `","server_label":"wiki","name":"ask","arguments":"{}"}`
	}
	approval := func(id string, approve bool) string {
		return `{"type":"mcp_approval_response","approval_request_id":"` + id + `","approve":` + strconv.FormatBool(approve) + `}`
	}
	ran := func(id string) string {
		return `{"type":"mcp_call","id":"mcp_` + id + `","server_label":"wiki","name":"ask","arguments":"{}","output":"x","approval_request_id":"` + id + `"}`
	}
	const openAI = `"model":"provider:openai gpt-5.5"`
	for _, model := range []string{openAI, `"model":"azure-gpt-5.6-sol"`} {
		for _, item := range []struct {
			name  string
			body  string
			reads int64
		}{
			{"a listing", `{` + model + `,"input":"hi","tools":[` + mcpServerTool + `]}`, 1},
			{"a replayed listing", `{` + model + `,"tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},` + listing + `]}`, 0},
			{"one approved call", `{` + model + `,"tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},` + listing + `,` +
				request("mcpr_1") + `,` + request("mcpr_2") + `,` + approval("mcpr_1", true) + `,` + approval("mcpr_2", false) + `]}`, 1},
			// A replay repeats earlier approvals with the calls that ran, and only the new one runs.
			{"replayed approvals", `{` + model + `,"tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},` + listing + `,` +
				request("mcpr_1") + `,` + approval("mcpr_1", true) + `,` + ran("mcpr_1") + `,` + request("mcpr_2") + `,` + approval("mcpr_2", true) + `,` + ran("mcpr_2") +
				`,{"role":"assistant","content":"Done"},{"role":"user","content":"Again"},` + request("mcpr_3") + `,` + approval("mcpr_3", true) + `,` + approval("mcpr_3", true) + `]}`, 1},
			// An approved call answers an earlier request, whatever tool_choice now selects.
			{"approved call without a choice of MCP", `{` + model + `,"tool_choice":"none","tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},` +
				request("mcpr_1") + `,` + approval("mcpr_1", true) + `]}`, 2},
			{"calls without approval up to the default", `{` + model + `,"input":"hi","tools":[` + unattended + `]}`, 1 + defaultResponsesHostedToolCalls},
			{"calls without approval up to the cap", `{` + model + `,"input":"hi","max_tool_calls":3,"tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":{"never":{"read_only":true}}}]}`, 4},
			// Hosted tools share max_tool_calls, so the web search hold already covers these calls.
			{"calls without approval beside a web search", `{` + model + `,"input":"hi","tools":[` + unattended + `,{"type":"web_search"}]}`, 1},
			// OpenAI fetches a declared server's tool list whatever tool_choice says.
			{"no callable server", `{` + model + `,"input":"hi","tools":[` + unattended + `],"tool_choice":"none"}`, 1},
			{"another tool forced", `{` + model + `,"input":"hi","tools":[` + unattended + `,{"type":"function","name":"lookup"}],"tool_choice":{"type":"function","name":"lookup"}}`, 1},
		} {
			// Only OpenAI runs web search.
			if model != openAI && strings.Contains(item.body, `"web_search"`) {
				continue
			}
			t.Run(model+"/"+item.name, func(t *testing.T) {
				_, state := heldInputTokens(t, item.body)
				var held int64
				for _, meter := range openAIResponsesMCPHoldMeters(openAIAdapterContextForHold(state)) {
					quantity, err := strconv.ParseInt(meter.Quantity, 10, 64)
					if err != nil || meter.MeterKey != billing.MeterInputTokens || !meter.HoldRequired {
						t.Fatalf("unexpected meter %+v", meter)
					}
					held += quantity
				}
				if want := item.reads * hostedCallContentTokens; held != want {
					t.Fatalf("held input = %d, want %d reads of %d", held, item.reads, hostedCallContentTokens)
				}
			})
		}
	}
}

func TestRemoteMCPRequestsSendOnlyTheClientsCap(t *testing.T) {
	for body, want := range map[string]*int{
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `]}`:                                                                                  nil,
		`{"model":"provider:openai gpt-5.5","input":"hi","max_tool_calls":2,"tools":[` + mcpServerTool + `]}`:                                                               schemas.Ptr(2),
		`{"model":"provider:openai gpt-5.5","input":"hi","tool_choice":"none","tools":[` + mcpServerTool + `]}`:                                                             nil,
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"}]}`: nil,
	} {
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		if err := state.Adapter.ValidateRequest(state); err != nil {
			t.Fatal(err)
		}
		if err := state.Adapter.SanitizeRequest(state); err != nil {
			t.Fatal(err)
		}
		request, err := resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
		if err != nil {
			t.Fatal(err)
		}
		got := request.ResponsesRequest.Params.MaxToolCalls
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Fatalf("max_tool_calls = %v, want %v\n%s", got, want, body)
		}
		// The provider receives the server's credentials as the client sent them.
		tools := request.ResponsesRequest.Params.Tools
		if len(tools) != 1 || tools[0].ResponsesToolMCP == nil || tools[0].ResponsesToolMCP.ServerLabel != "wiki" {
			t.Fatalf("provider tools = %#v", tools)
		}
	}
}

// OpenAI and Azure receive each MCP tool as the client sent it, so no allowlist or approval
// setting widens on the way.
func TestRemoteMCPToolsReachTheProviderAsSent(t *testing.T) {
	for _, tool := range []string{
		`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","allowed_tools":[],"require_approval":"never"}`,
		`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","allowed_tools":["search"],"require_approval":"always","headers":{},"authorization":""}`,
		`{"type":"mcp","server_label":"wiki","connector_id":"connector_dropbox","allowed_tools":{"read_only":false},"require_approval":{"never":{"read_only":true},"always":{"tool_names":["delete"]}}}`,
		`{"type":"mcp","server_label":"wiki","tunnel_id":"tun_1","server_description":"Docs","allowed_tools":{"tool_names":["search"],"read_only":true},"require_approval":{"always":{}},"allowed_callers":["direct"]}`,
	} {
		for _, model := range []string{"provider:openai gpt-5.5", "azure-gpt-5.6-sol"} {
			body := `{"model":"` + model + `","input":"hi","tools":[` + tool + `]}`
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			wire, bifrostErr := prepareOpenAIResponsesBody(ctx, request.ResponsesRequest, false)
			if bifrostErr != nil {
				t.Fatal(bifrostErr.Error)
			}
			var sent struct {
				Tools []any `json:"tools"`
			}
			var want any
			if err := json.Unmarshal(wire, &sent); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tool), &want); err != nil {
				t.Fatal(err)
			}
			if len(sent.Tools) != 1 || !reflect.DeepEqual(sent.Tools[0], want) {
				t.Fatalf("%s receives %v, want %s", resolution.Provider, sent.Tools, tool)
			}
		}
	}
}

func mcpOutputItem(itemType schemas.ResponsesMessageType, id, label string, tool schemas.ResponsesToolMessage) schemas.ResponsesMessage {
	tool.ServerLabel = schemas.Ptr(label)
	return schemas.ResponsesMessage{ID: schemas.Ptr(id), Type: schemas.Ptr(itemType), ResponsesToolMessage: &tool}
}

func mcpListing(id, label string) schemas.ResponsesMessage {
	return mcpOutputItem(schemas.ResponsesMessageTypeMCPListTools, id, label, schemas.ResponsesToolMessage{
		ResponsesMCPListTools: &schemas.ResponsesMCPListTools{Tools: []schemas.ResponsesMCPTool{
			{Name: "ask", InputSchema: map[string]any{"type": "object"}, Description: schemas.Ptr("Ask the wiki")},
		}},
	})
}

func mcpCall(id, label string) schemas.ResponsesMessage {
	item := mcpOutputItem(schemas.ResponsesMessageTypeMCPCall, id, label, schemas.ResponsesToolMessage{
		Name: schemas.Ptr("ask"), Arguments: schemas.Ptr(`{"q":"x"}`),
		Output: &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: schemas.Ptr("answer")},
	})
	item.Status = schemas.Ptr("completed")
	return item
}

func mcpApprovalRequest(id, label string) schemas.ResponsesMessage {
	return mcpOutputItem(schemas.ResponsesMessageTypeMCPApprovalRequest, id, label, schemas.ResponsesToolMessage{
		Name: schemas.Ptr("ask"), Arguments: schemas.Ptr(`{"q":"x"}`),
	})
}

func TestProviderResponsesAcceptRemoteMCPItemsFromDeclaredServers(t *testing.T) {
	approvalRequest := `{"model":"provider:openai gpt-5.5","input":"hi","tool_choice":"required","tools":[` + mcpServerTool + `]}`
	state := resolvedResponseValidationState(t, approvalRequest)
	response := validUnaryResponsesProviderResponse("resp_mcp_approval")
	response.Output = []schemas.ResponsesMessage{mcpListing("mcpl_1", "wiki"), mcpApprovalRequest("mcpr_1", "wiki")}
	if err := validateProviderResponsesResponse(state, response); err != nil {
		t.Fatalf("listing and approval request rejected: %v", err)
	}
	// The approval request satisfies a required tool_choice, but no call ran.
	if state.responsesHostedCalls != 0 || state.responsesDeclaredCalls != 1 {
		t.Fatalf("hosted calls %d, declared calls %d", state.responsesHostedCalls, state.responsesDeclaredCalls)
	}
	// The reply's copy of the tool reads as OpenAI writes it: no credential, and the URL as sent.
	echoed, err := json.Marshal(response.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"type":"mcp","server_label":"wiki","authorization":"\u003credacted\u003e","headers":{"X-Api-Key":"\u003credacted\u003e"},"server_url":"https://mcp.example.com/sse"}]`; !sameJSON(t, echoed, []byte(want)) {
		t.Fatalf("echoed tools = %s", echoed)
	}

	unattended := `{"model":"provider:openai gpt-5.5","input":"hi","max_tool_calls":2,"tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"}]}`
	state = resolvedResponseValidationState(t, unattended)
	response = validUnaryResponsesProviderResponse("resp_mcp_calls")
	failed := mcpCall("mcp_2", "wiki")
	failed.Status = schemas.Ptr("failed")
	failed.ResponsesToolMessage.Output = nil
	failed.ResponsesToolMessage.Error = &schemas.ResponsesToolMessageError{ResponsesToolMessageErrorStruct: &schemas.ResponsesToolMessageErrorStruct{
		Type: "mcp_protocol_error", Code: json.RawMessage(`-32600`), Message: schemas.Ptr("bad request"),
	}}
	response.Output = []schemas.ResponsesMessage{mcpListing("mcpl_1", "wiki"), mcpCall("mcp_1", "wiki"), failed}
	if err := validateProviderResponsesResponse(state, response); err != nil {
		t.Fatalf("calls within the cap rejected: %v", err)
	}
	if state.responsesHostedCalls != 2 {
		t.Fatalf("hosted calls = %d, want 2", state.responsesHostedCalls)
	}

	changed := func(item schemas.ResponsesMessage, change func(*schemas.ResponsesMessage)) []schemas.ResponsesMessage {
		change(&item)
		return []schemas.ResponsesMessage{item}
	}
	for name, item := range map[string]struct {
		request string
		output  []schemas.ResponsesMessage
	}{
		"undeclared server":   {unattended, []schemas.ResponsesMessage{mcpCall("mcp_1", "docs")}},
		"server not allowed":  {`{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `,{"type":"mcp","server_label":"docs","server_url":"https://docs.example.com"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"mcp","server_label":"docs"}]}}`, []schemas.ResponsesMessage{mcpCall("mcp_1", "wiki")}},
		"no MCP tool":         {`{"model":"provider:openai gpt-5.5","input":"hi"}`, []schemas.ResponsesMessage{mcpListing("mcpl_1", "wiki")}},
		"hosted tool allowed": {`{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + mcpServerTool + `,{"type":"web_search"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}}`, []schemas.ResponsesMessage{mcpCall("mcp_1", "wiki")}},
		"calls above the cap": {unattended, []schemas.ResponsesMessage{mcpCall("mcp_1", "wiki"), mcpCall("mcp_2", "wiki"), mcpCall("mcp_3", "wiki")}},
		"call still running":  {unattended, changed(mcpCall("mcp_1", "wiki"), func(call *schemas.ResponsesMessage) { call.Status = schemas.Ptr("calling") })},
		"call without name":   {unattended, changed(mcpCall("mcp_1", "wiki"), func(call *schemas.ResponsesMessage) { call.ResponsesToolMessage.Name = nil })},
		"call without input":  {unattended, changed(mcpCall("mcp_1", "wiki"), func(call *schemas.ResponsesMessage) { call.ResponsesToolMessage.Arguments = nil })},
		"approval with output": {approvalRequest, changed(mcpApprovalRequest("mcpr_1", "wiki"), func(request *schemas.ResponsesMessage) {
			request.ResponsesToolMessage.Output = &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: schemas.Ptr("x")}
		})},
		"listing with a call id": {unattended, changed(mcpListing("mcpl_1", "wiki"), func(listing *schemas.ResponsesMessage) { listing.ResponsesToolMessage.CallID = schemas.Ptr("call_1") })},
	} {
		t.Run(name, func(t *testing.T) {
			response := validUnaryResponsesProviderResponse("resp_mcp_bad")
			response.Output = item.output
			if err := validateProviderResponsesResponse(resolvedResponseValidationState(t, item.request), response); !errors.Is(err, ErrProviderResponseMalformed) {
				t.Fatalf("error = %v, want malformed provider response", err)
			}
		})
	}
}

func TestProviderResponsesStreamFollowsRemoteMCPLifecycles(t *testing.T) {
	request := `{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"}]}`
	run := func(argumentFragments []string, doneArguments, finalArguments string, skipCallEvents bool) error {
		state := resolvedResponseValidationState(t, request)
		sequence := 0
		send := func(event *schemas.BifrostResponsesStreamResponse) error {
			event.SequenceNumber = sequence
			sequence++
			if err := validateProviderResponsesStream(state, event); err != nil {
				return fmt.Errorf("%s: %w", event.Type, err)
			}
			return nil
		}
		if err := send(validResponsesProviderEvent(schemas.ResponsesStreamResponseTypeCreated, 0, "resp_mcp_stream")); err != nil {
			return err
		}
		listIndex, callIndex := 0, 1
		listing := mcpListing("mcpl_1", "wiki")
		addedListing := listing
		addedListing.ResponsesToolMessage = &schemas.ResponsesToolMessage{ServerLabel: schemas.Ptr("wiki"), ResponsesMCPListTools: &schemas.ResponsesMCPListTools{Tools: []schemas.ResponsesMCPTool{}}}
		for _, event := range []*schemas.BifrostResponsesStreamResponse{
			{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: &listIndex, Item: &addedListing},
			{Type: schemas.ResponsesStreamResponseTypeMCPListToolsInProgress, OutputIndex: &listIndex, ItemID: itemIDPtr("mcpl_1")},
			{Type: schemas.ResponsesStreamResponseTypeMCPListToolsCompleted, OutputIndex: &listIndex, ItemID: itemIDPtr("mcpl_1")},
			{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: &listIndex, Item: &listing},
		} {
			if err := send(event); err != nil {
				return err
			}
		}
		call := mcpCall("mcp_1", "wiki")
		call.ResponsesToolMessage.Arguments = schemas.Ptr(finalArguments)
		added := mcpOutputItem(schemas.ResponsesMessageTypeMCPCall, "mcp_1", "wiki", schemas.ResponsesToolMessage{Name: schemas.Ptr("ask"), Arguments: schemas.Ptr("")})
		added.Status = schemas.Ptr("in_progress")
		if err := send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: &callIndex, Item: &added}); err != nil {
			return err
		}
		if !skipCallEvents {
			if err := send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeMCPCallInProgress, OutputIndex: &callIndex, ItemID: itemIDPtr("mcp_1")}); err != nil {
				return err
			}
			for _, fragment := range argumentFragments {
				if err := send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta, OutputIndex: &callIndex, ItemID: itemIDPtr("mcp_1"), Delta: schemas.Ptr(fragment), Obfuscation: schemas.Ptr("pad")}); err != nil {
					return err
				}
			}
			if err := send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone, OutputIndex: &callIndex, ItemID: itemIDPtr("mcp_1"), Arguments: schemas.Ptr(doneArguments)}); err != nil {
				return err
			}
			if err := send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeMCPCallCompleted, OutputIndex: &callIndex, ItemID: itemIDPtr("mcp_1")}); err != nil {
				return err
			}
		}
		if err := send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: &callIndex, Item: &call}); err != nil {
			return err
		}
		terminal := validResponsesProviderEvent(schemas.ResponsesStreamResponseTypeCompleted, sequence, "resp_mcp_stream")
		terminal.Response.Output = []schemas.ResponsesMessage{listing, call}
		if err := send(terminal); err != nil {
			return err
		}
		if state.responsesHostedCalls != 1 {
			return errors.New("the call was not counted once")
		}
		return nil
	}
	if err := run([]string{`{"q":`, `"x"}`}, `{"q":"x"}`, `{"q":"x"}`, false); err != nil {
		t.Fatalf("valid MCP stream rejected: %v", err)
	}
	// The model writes the arguments, which do not always hold the JSON object that they should.
	if err := run([]string{`{"q":`}, `{"q":`, `{"q":`, false); err != nil {
		t.Fatalf("a call with invalid arguments rejected: %v", err)
	}
	// A call that ran after an approval can come without lifecycle or argument events.
	if err := run(nil, "", `{"q":"x"}`, true); err != nil {
		t.Fatalf("approved call without events rejected: %v", err)
	}
	for name, item := range map[string]struct {
		fragments   []string
		done, final string
	}{
		"done differs from the deltas":  {[]string{`{"q":"x"}`}, `{"q":"y"}`, `{"q":"x"}`},
		"final differs from the deltas": {[]string{`{"q":"x"}`}, `{"q":"x"}`, `{"q":"y"}`},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(item.fragments, item.done, item.final, false); !errors.Is(err, ErrProviderResponseMalformed) {
				t.Fatalf("error = %v, want malformed provider response", err)
			}
		})
	}

	// Lifecycle events cannot repeat, and an MCP event needs an MCP item.
	state := resolvedResponseValidationState(t, request)
	index := 0
	listing := mcpListing("mcpl_1", "wiki")
	for position, event := range []*schemas.BifrostResponsesStreamResponse{
		validResponsesProviderEvent(schemas.ResponsesStreamResponseTypeCreated, 0, "resp_mcp_repeat"),
		{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: &index, Item: &listing},
		{Type: schemas.ResponsesStreamResponseTypeMCPListToolsInProgress, OutputIndex: &index, ItemID: itemIDPtr("mcpl_1")},
	} {
		event.SequenceNumber = position
		if err := validateProviderResponsesStream(state, event); err != nil {
			t.Fatalf("event %d rejected: %v", position, err)
		}
	}
	for _, event := range []*schemas.BifrostResponsesStreamResponse{
		{Type: schemas.ResponsesStreamResponseTypeMCPListToolsInProgress, OutputIndex: &index, ItemID: itemIDPtr("mcpl_1"), SequenceNumber: 3},
		{Type: schemas.ResponsesStreamResponseTypeMCPCallInProgress, OutputIndex: &index, ItemID: itemIDPtr("mcpl_1"), SequenceNumber: 3},
		{Type: schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta, OutputIndex: &index, ItemID: itemIDPtr("mcpl_1"), Delta: schemas.Ptr("{"), SequenceNumber: 3},
	} {
		if err := validateProviderResponsesStream(state, event); !errors.Is(err, ErrProviderResponseMalformed) {
			t.Fatalf("%s error = %v, want malformed provider response", event.Type, err)
		}
	}
}

// OpenAI's own replies pass the gateway's checks, and each call counts toward max_tool_calls as
// OpenAI counts it (captures openai/mcp-approval-replay, openai/mcp-listing,
// openai/mcp-empty-allowed-tools and openai/mcp-max-tool-calls), and Azure's alike (azure/mcp-*).
func TestRecordedRemoteMCPRepliesPass(t *testing.T) {
	for _, item := range []struct {
		capture, name string
		hostedCalls   int
	}{
		{"openai/mcp-approval-replay", "approval request", 0},
		// The server refused the call, which still ran and counts.
		{"openai/mcp-approval-replay", "approved call", 1},
		{"openai/mcp-listing", "tool_choice none", 0},
		{"openai/mcp-listing", "replayed listing", 0},
		// An empty allowed_tools lists every tool of the server.
		{"openai/mcp-empty-allowed-tools", "empty allowed_tools", 0},
		{"openai/mcp-max-tool-calls", "three calls under a cap of one", 1},
		{"azure/mcp-approval-replay", "approval request", 0},
		{"azure/mcp-approval-replay", "approved call", 1},
		{"azure/mcp-listing", "tool_choice none", 0},
		{"azure/mcp-listing", "replayed listing", 0},
		{"azure/mcp-empty-allowed-tools", "empty allowed_tools", 0},
		{"azure/mcp-max-tool-calls", "three calls under a cap of one", 1},
		{"azure/mcp-server-forms", "connector", 0},
	} {
		t.Run(item.capture+"/"+item.name, func(t *testing.T) {
			recorded := exchange(t, providerCapture(t, item.capture), item.name)
			state := resolvedResponseValidationState(t, cutToolCallRequest(t, recorded))
			if err := validateProviderResponsesResponse(state, recorded.responsesReply(t)); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			if state.responsesHostedCalls != item.hostedCalls {
				t.Fatalf("hosted calls = %d, want %d", state.responsesHostedCalls, item.hostedCalls)
			}
		})
	}
}

// mcpItemsAsTheProviderTook compares the MCP and tool search items that the gateway sends with those
// of a request that the provider took. The gateway leaves a call's status and its null error out,
// which the provider takes (capture openai/mcp-call-replay).
func mcpItemsAsTheProviderTook(t *testing.T, sent, took json.RawMessage) {
	t.Helper()
	var sentItems, tookItems []map[string]any
	if json.Unmarshal(sent, &sentItems) != nil || json.Unmarshal(took, &tookItems) != nil || len(sentItems) != len(tookItems) {
		t.Fatalf("the gateway sends %s, and the provider took %s", sent, took)
	}
	for index, want := range tookItems {
		kind, _ := want["type"].(string)
		if !strings.HasPrefix(kind, "mcp_") && !strings.HasPrefix(kind, "tool_search") {
			continue
		}
		if kind == "mcp_call" {
			delete(want, "status")
			if want["error"] == nil {
				delete(want, "error")
			}
		}
		var differences []string
		jsonDifferences(fmt.Sprintf("input.%d", index), want, sentItems[index], &differences)
		if len(differences) > 0 {
			t.Fatalf("the gateway sends another %s than the provider took: %v", kind, differences)
		}
	}
}

// A client sends a reply's items back as the gateway returned them, and the provider takes them.
// Until December 14, 2026 core wrote the decision of an approval on each mcp_call, in the reply and
// in the request, and OpenAI and Azure refuse approve on a call (captures openai/mcp-call-replay
// and azure/mcp-call-replay), so the second request of a conversation that ran a call failed.
func TestRemoteMCPCallsGoBackAsReturned(t *testing.T) {
	for _, provider := range []string{"openai", "azure"} {
		t.Run(provider, func(t *testing.T) {
			capture := providerCapture(t, provider+"/mcp-call-replay")
			took := exchange(t, capture, "call as the gateway writes it")
			var recorded struct {
				Input []json.RawMessage `json:"input"`
			}
			var tookBody map[string]json.RawMessage
			if json.Unmarshal(took.Request.Body, &recorded) != nil || json.Unmarshal(took.Request.Body, &tookBody) != nil {
				t.Fatal("the recorded request does not decode")
			}
			reply := exchange(t, capture, "call").responsesReply(t)
			input := []json.RawMessage{recorded.Input[0]}
			for index := range reply.Output {
				returned, err := json.Marshal(&reply.Output[index])
				if err != nil {
					t.Fatal(err)
				}
				var item map[string]json.RawMessage
				if err := json.Unmarshal(returned, &item); err != nil {
					t.Fatal(err)
				}
				if rawString(item["type"]) == "mcp_call" {
					if _, decided := item["approve"]; decided || string(item["approval_request_id"]) != "null" {
						t.Fatalf("the client gets the call %s", returned)
					}
				}
				input = append(input, returned)
			}
			input = append(input, recorded.Input[len(recorded.Input)-1])
			request := changedRequest(t, cutToolCallRequest(t, took), func(body map[string]any) {
				body["input"] = input
			})
			body, _, _ := providerBody(t, "/v1/responses", request)
			mcpItemsAsTheProviderTook(t, body["input"], tookBody["input"])
			// A call holds no decision, so the gateway refuses one before the provider does.
			decided := cutToolCallRequest(t, exchange(t, capture, "call with a decision"))
			if err := validateResolvedResponses(t, decided); err == nil || !strings.Contains(err.Error(), ".approve is not supported") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// A remote MCP server with defer_loading stays out of the model's context until the provider's own
// tool search loads it, as a namespace of functions named mcp_ and the server's label (captures
// openai/mcp-deferred and azure/mcp-deferred, December 14, 2026). The gateway sends each recorded
// request with its tools and items as the provider took them, and each recorded reply passes: the
// listing and the search count nothing, and the call counts as one hosted call.
func TestDeferredRemoteMCPServersLoadThroughToolSearch(t *testing.T) {
	for _, provider := range []string{"openai", "azure"} {
		capture := providerCapture(t, provider+"/mcp-deferred")
		for _, item := range []struct {
			name        string
			hostedCalls int
		}{
			{"deferred server stream", 1},
			{"deferred server replay", 1},
			// An approval request ran no call.
			{"deferred server approval", 0},
		} {
			t.Run(provider+"/"+item.name, func(t *testing.T) {
				recorded := exchange(t, capture, item.name)
				request := cutToolCallRequest(t, recorded)
				body, _, _ := providerBody(t, "/v1/responses", request)
				var took map[string]json.RawMessage
				if err := json.Unmarshal(recorded.Request.Body, &took); err != nil {
					t.Fatal(err)
				}
				var sent, want any
				if json.Unmarshal(body["tools"], &sent) != nil || json.Unmarshal(took["tools"], &want) != nil {
					t.Fatal("tools do not decode")
				}
				var differences []string
				if jsonDifferences("tools", want, sent, &differences); len(differences) > 0 {
					t.Fatalf("the gateway sends other tools than the provider took: %v", differences)
				}
				if recorded.Name == "deferred server replay" {
					mcpItemsAsTheProviderTook(t, body["input"], took["input"])
				}
				state := resolvedResponseValidationState(t, request)
				var err error
				if len(recorded.Response.Events) > 0 {
					err = replayLocalToolStream(state, recorded.responsesStream(t))
				} else {
					err = validateProviderResponsesResponse(state, recorded.responsesReply(t))
				}
				if err != nil {
					t.Fatalf("recorded reply refused: %v", err)
				}
				if state.responsesHostedCalls != item.hostedCalls {
					t.Fatalf("hosted calls = %d, want %d", state.responsesHostedCalls, item.hostedCalls)
				}
			})
		}
		// The provider refuses a deferred server without a tool search, and the gateway refuses
		// it before any provider is charged.
		t.Run(provider+"/without a tool search", func(t *testing.T) {
			recorded := exchange(t, capture, "deferred server without tool_search")
			if recorded.Response.Status != 400 {
				t.Fatalf("recorded status = %d", recorded.Response.Status)
			}
			err := validateResolvedResponses(t, cutToolCallRequest(t, recorded))
			if err == nil || !strings.Contains(err.Error(), "tools[0].defer_loading needs a tool_search tool") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// claudeMCPDeployments are the test catalog's Claude deployments on each hosting that runs
// Anthropic's MCP connector: the Claude API, Claude Platform on AWS, Claude on Google Cloud that
// Anthropic manages, and both hostings of Microsoft Foundry.
var claudeMCPDeployments = []string{
	"anthropic-claude-haiku-5-5", "aws-claude-fable-5-1-anthropic-hosted", "google-cloud-claude-haiku-4-5-anthropic-hosted",
	"azure-claude-haiku-5-5-v2", "azure-claude-haiku-5-5-v1-anthropic-hosted",
}

// claudeMCPAsTheGatewaySendsIt decodes a recorded Messages request in the form in which the gateway
// sends it. The gateway sends a message's text as a text block, as for every Claude request. It
// leaves out the caller of a client tool's call, which core's Responses form has no field for and
// which can only be direct (messagesCaller), and Claude reads a call without one as direct.
func claudeMCPAsTheGatewaySendsIt(t *testing.T, body json.RawMessage) map[string]any {
	t.Helper()
	var sent map[string]any
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatal(err)
	}
	for _, message := range sent["messages"].([]any) {
		message := message.(map[string]any)
		if text, ok := message["content"].(string); ok {
			message["content"] = []any{map[string]any{"type": "text", "text": text}}
			continue
		}
		for _, block := range message["content"].([]any) {
			if block := block.(map[string]any); block["type"] == "tool_use" {
				delete(block, "caller")
			}
		}
	}
	return sent
}

// claudeMCPDifferences lists where the servers, tools and messages of a request that a hosting got
// differ from the recorded ones. Claude streams the input of each client tool, as the gateway asks
// for every Claude request (streamToolInput).
func claudeMCPDifferences(sent, hosting map[string]any) []string {
	for _, tool := range hosting["tools"].([]any) {
		if tool := tool.(map[string]any); tool["type"] == nil {
			delete(tool, "eager_input_streaming")
		}
	}
	var differences []string
	for _, field := range []string{"mcp_servers", "tools", "messages"} {
		jsonDifferences(field, sent[field], hosting[field], &differences)
	}
	return differences
}

// Each request of capture anthropic/mcp-connector that Anthropic took reaches every hosting that
// runs the connector with its servers, tools and messages as the client sent them, and with the
// connector's beta. Claude binds the thinking of its reply to the request's tools and earlier
// messages, so a change to either can fail the next request.
func TestClaudeMCPRequestsReachEveryConnectorHostingAsSent(t *testing.T) {
	capture := providerCapture(t, "anthropic/mcp-connector")
	for _, name := range []string{
		"call", "call streamed", "reply sent back", "call beside a client tool", "deferred call run",
		"deferred result sent back", "server refuses the credential",
	} {
		recorded := exchange(t, capture, name)
		sent := claudeMCPAsTheGatewaySendsIt(t, recorded.Request.Body)
		for _, deploymentID := range claudeMCPDeployments {
			record := claudeCodeRequest{Name: name, AnthropicBeta: anthropicprovider.AnthropicMCPClientBetaHeader, Body: recorded.Request.Body}
			hosting, notes, _, _ := claudeMessagesProviderCall(t, record, deploymentID)
			if differences := claudeMCPDifferences(sent, hosting); len(differences) > 0 {
				t.Errorf("%s on %s:\n%s", name, deploymentID, strings.Join(differences, "\n"))
			}
			var betas []string
			for _, note := range notes {
				if values, ok := strings.CutPrefix(note, "anthropic-beta "); ok {
					for value := range strings.SplitSeq(values, ",") {
						if strings.HasPrefix(value, anthropicprovider.AnthropicMCPClientBetaHeaderPrefix) {
							betas = append(betas, value)
						}
					}
				}
			}
			if !slices.Equal(betas, []string{anthropicprovider.AnthropicMCPClientBetaHeader}) {
				t.Errorf("%s on %s: MCP betas %v, want only %s", name, deploymentID, betas, anthropicprovider.AnthropicMCPClientBetaHeader)
			}
		}
	}
}

// claudeMCPListingDeployments are those of claudeMCPDeployments whose hosting runs the connector
// version that lists and pins a server's tools: the Claude API and Claude on Google Cloud that
// Anthropic manages.
var claudeMCPListingDeployments = []string{"anthropic-claude-haiku-5-5", "google-cloud-claude-haiku-4-5-anthropic-hosted"}

// claudeMCPBetas returns the versions of the MCP connector that a prepared call names.
func claudeMCPBetas(ctx *schemas.BifrostContext) []string {
	var betas []string
	headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	for _, header := range headers[anthropicprovider.AnthropicBetaHeader] {
		for value := range strings.SplitSeq(header, ",") {
			if strings.HasPrefix(value, anthropicprovider.AnthropicMCPClientBetaHeaderPrefix) {
				betas = append(betas, value)
			}
		}
	}
	return betas
}

// A Messages request that names the connector version that lists a server's tools, or that pins a
// toolset's tools, reaches each hosting that runs the version as the client sent it and under that
// version alone, and fails for a hosting that runs only the older one, which refuses both (capture
// anthropic/mcp-tool-listing).
func TestClaudeMCPToolListingReachesOnlyTheHostingsThatRunIt(t *testing.T) {
	capture := providerCapture(t, "anthropic/mcp-tool-listing")
	for _, item := range []struct {
		name, beta string
	}{
		{"listing", catalog.ClaudeMCPToolListingVersion},
		{"listing sent back", catalog.ClaudeMCPToolListingVersion},
		{"tool_choice none", catalog.ClaudeMCPToolListingVersion},
		{"pinned tools", catalog.ClaudeMCPToolListingVersion},
		// A pinned list needs the version whether or not the request names it, and an empty one
		// reaches Claude as the client sent it: Claude then offers no tool and asks no server.
		{"pinned tools", ""},
		{"empty pinned list", catalog.ClaudeMCPToolListingVersion},
		{"empty pinned list", ""},
	} {
		recorded := exchange(t, capture, item.name)
		sent := claudeMCPAsTheGatewaySendsIt(t, recorded.Request.Body)
		for _, deploymentID := range claudeMCPDeployments {
			record := claudeCodeRequest{Name: item.name, AnthropicBeta: item.beta, Body: recorded.Request.Body}
			if !slices.Contains(claudeMCPListingDeployments, deploymentID) {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(recorded.Request.Body, &fields); err != nil {
					t.Fatal(err)
				}
				fields["model"] = json.RawMessage(strconv.Quote(deploymentID))
				body, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				betas, err := catalog.MessagesBetas([]string{item.beta})
				if err != nil {
					t.Fatal(err)
				}
				_, err = catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/messages", Body: body, AnthropicBeta: betas})
				if err == nil || !strings.Contains(err.Error(), "No deployment for this request runs "+catalog.ClaudeMCPToolListingVersion+".") {
					t.Errorf("%s on %s: %v", item.name, deploymentID, err)
				}
				continue
			}
			hosting, _, ctx, _ := claudeMessagesProviderCall(t, record, deploymentID)
			if differences := claudeMCPDifferences(sent, hosting); len(differences) > 0 {
				t.Errorf("%s on %s:\n%s", item.name, deploymentID, strings.Join(differences, "\n"))
			}
			if betas := claudeMCPBetas(ctx); !slices.Equal(betas, []string{catalog.ClaudeMCPToolListingVersion}) {
				t.Errorf("%s on %s: MCP betas %v, want only %s", item.name, deploymentID, betas, catalog.ClaudeMCPToolListingVersion)
			}
		}
	}
}

// A listing is only a record of what the connector fetched, so a hosting that runs the older
// connector version gets a conversation without it, under the older version, and asks the server
// again. A Responses client holds one from any earlier reply, and a Messages client that names no
// version sends one back the same way.
func TestClaudeMCPToolListingStaysOutWhereTheHostingRunsTheOlderVersion(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "anthropic/mcp-tool-listing"), "listing sent back")
	sent := claudeMCPAsTheGatewaySendsIt(t, recorded.Request.Body)
	for _, deploymentID := range claudeMCPDeployments {
		hosting, _, ctx, _ := claudeMessagesProviderCall(t, claudeCodeRequest{Name: "listing sent back", Body: recorded.Request.Body}, deploymentID)
		want, version := sent, catalog.ClaudeMCPToolListingVersion
		if !slices.Contains(claudeMCPListingDeployments, deploymentID) {
			want, version = claudeMCPAsTheGatewaySendsIt(t, recorded.Request.Body), anthropicprovider.AnthropicMCPClientBetaHeader
			reply := want["messages"].([]any)[1].(map[string]any)
			reply["content"] = reply["content"].([]any)[1:]
		}
		if differences := claudeMCPDifferences(want, hosting); len(differences) > 0 {
			t.Errorf("%s:\n%s", deploymentID, strings.Join(differences, "\n"))
		}
		if betas := claudeMCPBetas(ctx); !slices.Equal(betas, []string{version}) {
			t.Errorf("%s: MCP betas %v, want only %s", deploymentID, betas, version)
		}
	}
}

// A Responses client can send back the tool list of a server that its request no longer declares,
// which Claude refuses (capture anthropic/mcp-tool-listing, "listing of an undeclared server sent
// back"). The gateway leaves that list out and keeps the reasoning after it, which Claude accepts
// without the list ("thinking sent back without its listing"). A list that failed holds as a
// server that the provider still has to ask.
func TestClaudeGetsNoToolListOfAnUndeclaredServer(t *testing.T) {
	const wiki = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.deepwiki.com/mcp","require_approval":"never"}`
	list := func(label, extra string) string {
		return `{"type":"mcp_list_tools","id":"mcpl_` + label + `","server_label":"` + label + `","tools":[]` + extra + `}`
	}
	messages := func(tools, input string) []any {
		t.Helper()
		fields, _, _ := providerBody(t, "/v1/responses", `{"model":"anthropic-claude-haiku-5-5","max_output_tokens":100,"tools":[`+tools+`],"input":[{"role":"user","content":"hi"},`+input+`,{"role":"assistant","content":"OK"},{"role":"user","content":"again"}]}`)
		return decodedJSON(t, fields)["messages"].([]any)
	}
	listed := func(messages []any) (labels []string) {
		for _, message := range messages {
			blocks, _ := message.(map[string]any)["content"].([]any)
			for _, block := range blocks {
				if block := block.(map[string]any); block["type"] == "mcp_tool_listing" {
					labels = append(labels, block["mcp_server_name"].(string))
				}
			}
		}
		return labels
	}
	if got := listed(messages(wiki, list("wiki", "")+","+list("other", ""))); !slices.Equal(got, []string{"wiki"}) {
		t.Errorf("with the server declared, Claude got the lists of %v", got)
	}
	if got := listed(messages(`{"type":"function","name":"look","parameters":{"type":"object"}}`, list("wiki", ""))); len(got) != 0 {
		t.Errorf("without the tool, Claude got the lists of %v", got)
	}
	for name, test := range map[string]struct {
		input string
		reads int64
	}{
		"a list":             {list("wiki", ""), 0},
		"a list that failed": {list("wiki", `,"error":"timeout"`), 1},
	} {
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses",
			Body: []byte(`{"model":"anthropic-claude-haiku-5-5","max_output_tokens":100,"tool_choice":"none","tools":[` + wiki + `],"input":[{"role":"user","content":"hi"},` + test.input + `,{"role":"assistant","content":"OK"},{"role":"user","content":"again"}]}`)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := mcpListedServers(resolved.RawBody()["input"]); got["wiki"] != (test.reads == 0) {
			t.Errorf("%s: listed servers %v", name, got)
		}
	}
}

// Claude takes the earlier calls of an MCP server without the server only under a version of its
// connector (capture anthropic/mcp-calls-without-server). A request on either interface names one
// where its client names none that the hosting runs, also when a list of allowed tools leaves the
// server out, and with the server the newest that the hosting runs, whose replies list its tools as OpenAI's
// do. Arguments that the output limit cut reach Claude in an object, as those of a function do.
func TestClaudeReadsEarlierMCPCallsWithoutTheirServer(t *testing.T) {
	capture := providerCapture(t, "anthropic/mcp-calls-without-server")
	const older, newer = anthropicprovider.AnthropicMCPClientBetaHeader, catalog.ClaudeMCPToolListingVersion
	for name, status := range map[string]int{"no version": http.StatusBadRequest, older: http.StatusOK, newer: http.StatusOK} {
		if got := exchange(t, capture, name).Response.Status; got != status {
			t.Fatalf("%s: Claude answered %d, want %d", name, got, status)
		}
	}
	client := exchange(t, capture, "no version").Request.Body
	const history = `"input":[{"role":"user","content":"Which pages does the wiki have?"},` +
		`{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"read","arguments":"{\"page\":","output":"1 Overview","status":"completed"},` +
		`{"role":"assistant","content":"One page."},{"role":"user","content":"Thanks"}]`
	const look = `{"type":"function","name":"look","parameters":{"type":"object","properties":{}}}`
	const server = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"}`
	for _, deploymentID := range claudeMCPDeployments {
		lists := slices.Contains(claudeMCPListingDeployments, deploymentID)
		for beta, want := range map[string]string{"": older, older: older, newer: older} {
			if beta == newer && lists {
				want = newer
			}
			hosting, _, ctx, _ := claudeMessagesProviderCall(t, claudeCodeRequest{Name: "earlier calls", AnthropicBeta: beta, Body: client}, deploymentID)
			if betas := claudeMCPBetas(ctx); !slices.Equal(betas, []string{want}) || hosting["mcp_servers"] != nil {
				t.Errorf("%s: a Messages request with %q reaches Claude under %v, want %s", deploymentID, beta, betas, want)
			}
		}
		if _, ctx, _ := providerBody(t, "/v1/responses", `{"model":"`+deploymentID+`","tools":[`+server+`],`+history+`}`); lists && !slices.Equal(claudeMCPBetas(ctx), []string{newer}) {
			t.Errorf("%s: a request with the server reaches Claude under %v, want %s", deploymentID, claudeMCPBetas(ctx), newer)
		}
		for name, tools := range map[string]string{
			"no tools": `"tools":[]`,
			"a server that a list leaves out": `"tools":[` + server + `,` + look + `],` +
				`"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"look"}]}`,
		} {
			fields, ctx, _ := providerBody(t, "/v1/responses", `{"model":"`+deploymentID+`",`+tools+`,`+history+`}`)
			arguments := gjson.GetBytes(fields["messages"], `1.content.#(type=="mcp_tool_use").input.INVALID_JSON`).Str
			if betas := claudeMCPBetas(ctx); !slices.Equal(betas, []string{older}) || fields["mcp_servers"] != nil || arguments != `{"page":` {
				t.Errorf("%s, %s: Claude gets %s under %v", deploymentID, name, fields["messages"], betas)
			}
		}
	}
	// A conversation without such a call names no version.
	if _, ctx, _ := providerBody(t, "/v1/responses", `{"model":"anthropic-claude-haiku-5-5","input":"hi","tools":[`+look+`]}`); len(claudeMCPBetas(ctx)) != 0 {
		t.Errorf("a request without MCP names %v", claudeMCPBetas(ctx))
	}
}

// Bedrock and Vertex AI run Claude without the MCP connector, so a request that names an MCP
// server fails before it reaches them, on the Messages route and on the Responses route.
func TestClaudeMCPFailsWhereTheHostingDoesNotRunIt(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "anthropic/mcp-connector"), "call")
	for _, deploymentID := range []string{"aws-claude-haiku-5-5", "google-cloud-claude-fable-5-1"} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(recorded.Request.Body, &fields); err != nil {
			t.Fatal(err)
		}
		fields["model"] = json.RawMessage(strconv.Quote(deploymentID))
		messages, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		responses := `{"model":"` + deploymentID + `","input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.deepwiki.com/mcp","require_approval":"never"}]}`
		for path, body := range map[string]string{"/v1/messages": string(messages), "/v1/responses": responses} {
			if err := requestCheckError(t, path, body); err == nil || !strings.Contains(err.Error(), "No deployment for this request runs mcp.") {
				t.Errorf("%s on %s: %v", path, deploymentID, err)
			}
		}
	}
}

// claudeMCPReply runs a recorded reply through the checks of the request whose state it is, as the
// gateway gets it from core, whole or streamed, and returns the reply's output items.
func claudeMCPReply(t *testing.T, ctx *schemas.BifrostContext, state *State, recorded providerExchange) ([]schemas.ResponsesMessage, error) {
	t.Helper()
	reply, err := claudeReply(t, ctx, state, recorded)
	if reply == nil {
		return nil, err
	}
	return reply.Output, err
}

// claudeReply is claudeMCPReply with the whole reply that ends the response or the stream.
func claudeReply(t *testing.T, ctx *schemas.BifrostContext, state *State, recorded providerExchange) (*schemas.BifrostResponsesResponse, error) {
	t.Helper()
	if len(recorded.Response.Events) == 0 {
		var message anthropicprovider.AnthropicMessageResponse
		if err := json.Unmarshal(recorded.Response.Body, &message); err != nil {
			t.Fatal(err)
		}
		reply := message.ToBifrostResponsesResponse(ctx)
		return reply, state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: reply}, nil)
	}
	streamState := anthropicprovider.AcquireAnthropicResponsesStreamState()
	defer anthropicprovider.ReleaseAnthropicResponsesStreamState(streamState)
	var reply *schemas.BifrostResponsesResponse
	sequence := 0
	for _, data := range recorded.Response.Events {
		var event anthropicprovider.AnthropicStreamEvent
		if err := json.Unmarshal(data, &event); err != nil {
			t.Fatal(err)
		}
		chunks, bifrostErr, _ := event.ToBifrostResponsesStream(ctx, sequence, streamState)
		if bifrostErr != nil {
			t.Fatalf("convert %s: %v", event.Type, bifrostErr.Error)
		}
		for _, chunk := range chunks {
			if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk}); err != nil {
				encoded, _ := json.Marshal(chunk)
				return nil, fmt.Errorf("%s: %w", encoded, err)
			}
			if chunk.Type == schemas.ResponsesStreamResponseTypeCompleted || chunk.Type == schemas.ResponsesStreamResponseTypeIncomplete {
				reply = chunk.Response
			}
			// The HTTP layer writes each event with its defaults before the next one is checked,
			// which marks an added item in progress.
			chunk.WithDefaults()
		}
		sequence += len(chunks)
	}
	return reply, nil
}

// Claude's recorded replies pass the gateway's checks, whole and streamed, and each MCP call that
// Claude made counts once as a hosted call: a deferred call in the reply that made it, and not
// again where its result opens the next reply. The request log names the tool of each call, and
// none for a deferred call's result, which names no tool.
func TestRecordedClaudeMCPRepliesPass(t *testing.T) {
	capture := providerCapture(t, "anthropic/mcp-connector")
	for _, item := range []struct {
		name                     string
		hostedCalls, clientCalls int
		logged                   []string
	}{
		{"call", 1, 0, []string{"mcp_call wiki/read_wiki_structure"}},
		{"call streamed", 1, 0, []string{"mcp_call wiki/read_wiki_structure"}},
		{"reply sent back", 0, 0, nil},
		{"call beside a client tool", 1, 1, []string{"function_call /get_weather", "mcp_call wiki/read_wiki_structure"}},
		// A deferred call's result names only the call, as Claude writes it.
		{"deferred call run", 0, 0, []string{"mcp_call /"}},
		{"deferred result sent back", 0, 0, nil},
		{"server refuses the credential", 2, 0, []string{"mcp_call wiki/read_wiki_structure", "mcp_call wiki/read_wiki_structure"}},
	} {
		t.Run(item.name, func(t *testing.T) {
			recorded := exchange(t, capture, item.name)
			_, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: item.name, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
			if _, err := claudeMCPReply(t, ctx, state, recorded); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			if state.responsesHostedCalls != item.hostedCalls || state.responsesClientCalls != item.clientCalls {
				t.Fatalf("hosted calls %d, client calls %d, want %d and %d", state.responsesHostedCalls, state.responsesClientCalls, item.hostedCalls, item.clientCalls)
			}
			var logged []string
			for _, call := range state.loggedToolCalls() {
				logged = append(logged, call.Type+" "+call.Server+"/"+call.Name)
			}
			if !slices.Equal(logged, item.logged) {
				t.Fatalf("logged calls %q, want %q", logged, item.logged)
			}
		})
	}
}

// A reply fails when its MCP items do not follow from the request: a call of a server or a tool
// that the request does not let Claude call, a result of a call that the request does not run, and
// a deferred call without the call of a client tool that defers it.
func TestClaudeMCPRepliesThatTheRequestDoesNotExplainFail(t *testing.T) {
	capture := providerCapture(t, "anthropic/mcp-connector")
	changed := func(name string, change func(body map[string]any)) providerExchange {
		recorded := exchange(t, capture, name)
		var body map[string]any
		if err := json.Unmarshal(recorded.Response.Body, &body); err != nil {
			t.Fatal(err)
		}
		change(body)
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		recorded.Response.Body = encoded
		return recorded
	}
	block := func(body map[string]any, index int) map[string]any {
		return body["content"].([]any)[index].(map[string]any)
	}
	for _, item := range []struct {
		name, request string
		reply         providerExchange
	}{
		{"a call of an undeclared server", "call", changed("call", func(body map[string]any) { block(body, 0)["server_name"] = "docs" })},
		{"a call of a tool that the toolset turns off", "call", changed("call", func(body map[string]any) { block(body, 0)["name"] = "ask_question" })},
		{"the result of a call that the request does not run", "call", exchange(t, capture, "deferred call run")},
		{"a deferred call without a client call", "call beside a client tool", changed("call beside a client tool", func(body map[string]any) {
			body["content"] = body["content"].([]any)[1:]
		})},
	} {
		t.Run(item.name, func(t *testing.T) {
			recorded := exchange(t, capture, item.request)
			_, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: item.name, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
			if _, err := claudeMCPReply(t, ctx, state, item.reply); !errors.Is(err, ErrProviderResponseMalformed) {
				t.Fatalf("error = %v, want malformed provider response", err)
			}
		})
	}
}

// anthropicStreamedContent is the content of a recorded Anthropic stream, as its events build it.
func anthropicStreamedContent(t *testing.T, events []json.RawMessage) []any {
	t.Helper()
	var content []any
	inputs := map[int]string{}
	for _, data := range events {
		var event struct {
			Type         string         `json:"type"`
			Index        int            `json:"index"`
			ContentBlock map[string]any `json:"content_block"`
			Delta        struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				Signature   string `json:"signature"`
				PartialJSON string `json:"partial_json"`
			} `json:"delta"`
		}
		if err := json.Unmarshal(data, &event); err != nil {
			t.Fatal(err)
		}
		switch event.Type {
		case "content_block_start":
			content = append(content, event.ContentBlock)
		case "content_block_delta":
			block := content[event.Index].(map[string]any)
			switch event.Delta.Type {
			case "text_delta":
				block["text"] = block["text"].(string) + event.Delta.Text
			case "thinking_delta":
				block["thinking"] = block["thinking"].(string) + event.Delta.Thinking
			case "signature_delta":
				block["signature"] = block["signature"].(string) + event.Delta.Signature
			case "input_json_delta":
				inputs[event.Index] += event.Delta.PartialJSON
			}
		case "content_block_stop":
			if partial := inputs[event.Index]; partial != "" {
				var input any
				if err := json.Unmarshal([]byte(partial), &input); err != nil {
					t.Fatal(err)
				}
				content[event.Index].(map[string]any)["input"] = input
			}
		}
	}
	return content
}

// decodedJSON decodes a value that the test encodes, such as a body that a provider gets.
func decodedJSON(t *testing.T, value any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

// A Responses conversation with Claude's MCP connector gives Claude what the recorded Messages
// conversation gave it. A call that Claude deferred beside a client call and its result stay in
// their own assistant messages, and a failed call's result and the thinking between calls come back
// as Claude wrote them.
func TestClaudeMCPConversationsRoundTripThroughResponses(t *testing.T) {
	for _, conversation := range []struct {
		name, capture string
		turns         []string
	}{
		{"a call", "anthropic/mcp-connector", []string{"call", "reply sent back"}},
		{"a streamed call", "anthropic/mcp-connector", []string{"call streamed"}},
		{"a call deferred beside a client call", "anthropic/mcp-connector", []string{"call beside a client tool", "deferred call run", "deferred result sent back"}},
		{"calls that fail", "anthropic/mcp-connector", []string{"server refuses the credential"}},
		// The connector's later version starts a reply with the tools that the server lists, which
		// the client gets as OpenAI's mcp_list_tools item and sends back.
		{"a listing", "anthropic/mcp-tool-listing", []string{"listing", "listing sent back"}},
		{"a streamed listing", "anthropic/mcp-tool-listing", []string{"listing streamed"}},
		// Thinking that follows a listing starts the reply, so it comes back with the listing.
		{"thinking after a listing", "anthropic/mcp-tool-listing", []string{"listing before thinking", "thinking after a listing sent back"}},
	} {
		t.Run(conversation.name, func(t *testing.T) {
			claudeResponsesConversation(t, providerCapture(t, conversation.capture), conversation.turns)
		})
	}
}

// claudeResponsesConversation holds a recorded Messages conversation through the Responses route
// and checks what Claude gets: the recorded request in each turn, with its servers, tools and
// credentials, and at the end the last reply, as the gateway returned it, as the blocks that Claude
// sent, whole or streamed. Claude binds the thinking of a reply to the conversation before it, so a
// block that changes on its way back can fail the next request. It returns the items of each reply.
func claudeResponsesConversation(t *testing.T, capture map[string]providerExchange, turns []string) [][]schemas.ResponsesMessage {
	t.Helper()
	first := claudeMCPAsTheGatewaySendsIt(t, exchange(t, capture, turns[0]).Request.Body)
	tools := []any{}
	for _, tool := range first["tools"].([]any) {
		switch tool := tool.(map[string]any); {
		case tool["type"] == "mcp_toolset":
			server := first["mcp_servers"].([]any)[0].(map[string]any)
			wiki := map[string]any{
				"type": "mcp", "server_label": server["name"], "server_url": server["url"],
				"require_approval": "never", "allowed_tools": []string{"read_wiki_structure"},
			}
			if token, ok := server["authorization_token"]; ok {
				wiki["authorization"] = token
			}
			tools = append(tools, wiki)
		case tool["input_schema"] != nil:
			tools = append(tools, map[string]any{
				"type": "function", "name": tool["name"], "description": tool["description"], "parameters": tool["input_schema"],
			})
		default:
			// The Responses form of a web tool holds its domains in filters.
			filters := map[string]any{}
			for _, field := range []string{"allowed_domains", "blocked_domains"} {
				if domains, ok := tool[field]; ok {
					filters[field] = domains
					delete(tool, field)
				}
			}
			if len(filters) > 0 {
				tool["filters"] = filters
			}
			tools = append(tools, tool)
		}
	}
	userText := first["messages"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"]
	input := []any{map[string]any{"role": "user", "content": userText}}
	request := func() string {
		return encodeJSON(t, map[string]any{
			"model": "anthropic-claude-haiku-5-5", "max_output_tokens": first["max_tokens"],
			"include": []string{"reasoning.encrypted_content"}, "tools": tools, "input": input,
		})
	}
	var reply []any
	var outputs [][]schemas.ResponsesMessage
	for _, name := range turns {
		recorded := exchange(t, capture, name)
		fields, ctx, state := providerBody(t, "/v1/responses", request())
		sent := claudeMCPAsTheGatewaySendsIt(t, recorded.Request.Body)
		for _, message := range sent["messages"].([]any) {
			if message := message.(map[string]any); message["role"] == "assistant" {
				message["content"] = claudeReplySentBackByResponses(message["content"].([]any))
			}
		}
		hosting := decodedJSON(t, fields)
		hosting["messages"] = joinedClaudeTurns(hosting["messages"].([]any))
		if differences := claudeMCPDifferences(sent, hosting); len(differences) > 0 {
			t.Fatalf("%s:\n%s", name, strings.Join(differences, "\n"))
		}
		output, err := claudeMCPReply(t, ctx, state, recorded)
		if err != nil {
			t.Fatalf("%s: recorded reply refused: %v", name, err)
		}
		outputs = append(outputs, output)
		// The client sends the reply back with a result for each call of its own tool, or
		// with its next message, as the recorded conversation did.
		var results []any
		for _, item := range output {
			input = append(input, item)
			if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeFunctionCall {
				results = append(results, map[string]any{"type": "function_call_output", "call_id": *item.CallID, "output": "18 C"})
			}
		}
		if len(results) == 0 {
			results = []any{map[string]any{"role": "user", "content": "Thanks. Reply with OK."}}
		}
		input = append(input, results...)
		if len(recorded.Response.Events) > 0 {
			reply = anthropicStreamedContent(t, recorded.Response.Events)
		} else {
			reply = decodedJSON(t, recorded.Response.Body)["content"].([]any)
		}
	}
	fields, _, _ := providerBody(t, "/v1/responses", request())
	messages := joinedClaudeTurns(decodedJSON(t, fields)["messages"].([]any))
	last := messages[len(messages)-2].(map[string]any)
	var differences []string
	jsonDifferences("content", claudeReplySentBackByResponses(reply), last["content"], &differences)
	if last["role"] != "assistant" || len(differences) > 0 {
		t.Fatalf("the last reply came back as a %s message:\n%s", last["role"], strings.Join(differences, "\n"))
	}
	return outputs
}

// joinedClaudeTurns gives the turns that Claude reads in a request's messages: it joins consecutive
// messages of one role into one turn, and core writes the calls of a reply and its text as two.
func joinedClaudeTurns(messages []any) []any {
	var turns []any
	for _, message := range messages {
		message := message.(map[string]any)
		if len(turns) > 0 {
			if turn := turns[len(turns)-1].(map[string]any); turn["role"] == message["role"] {
				turn["content"] = append(turn["content"].([]any), message["content"].([]any)...)
				continue
			}
		}
		turns = append(turns, message)
	}
	return turns
}

// claudeReplySentBackByResponses gives the blocks of a reply as a Responses conversation sends them
// back to Claude. One item holds a call and its result, so a result stands right after its call. Only
// the thinking that starts the reply comes back (core's leaveOutLaterThinking), and a listing before
// it leaves it at the start.
func claudeReplySentBackByResponses(reply []any) []any {
	var blocks []any
	answered := false
	for _, block := range withoutNulls(reply).([]any) {
		block := block.(map[string]any)
		switch block["type"] {
		case "thinking", "redacted_thinking":
			if answered {
				continue
			}
		case "mcp_tool_listing":
		default:
			answered = true
		}
		if block["type"] == "tool_use" {
			delete(block, "caller")
		}
		place := len(blocks)
		for index, call := range blocks {
			if id := call.(map[string]any)["id"]; id != nil && id == block["tool_use_id"] {
				place = index + 1
			}
		}
		blocks = slices.Insert(blocks, place, any(block))
	}
	return blocks
}

// A Messages client that sends back a reply with thinking between MCP calls gives Claude each block
// in its place, which Claude's check of the thinking requires.
func TestClaudeMCPThinkingBetweenCallsComesBackInPlace(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "anthropic/mcp-connector"), "server refuses the credential")
	var body map[string]any
	if err := json.Unmarshal(recorded.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	reply := decodedJSON(t, recorded.Response.Body)["content"]
	body["messages"] = append(body["messages"].([]any),
		map[string]any{"role": "assistant", "content": reply},
		map[string]any{"role": "user", "content": "Thanks. Reply with OK."})
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	sent := claudeMCPAsTheGatewaySendsIt(t, encoded)
	for _, deploymentID := range claudeMCPDeployments {
		hosting, _, _, _ := claudeMessagesProviderCall(t, claudeCodeRequest{Name: "reply sent back", AnthropicBeta: anthropicprovider.AnthropicMCPClientBetaHeader, Body: encoded}, deploymentID)
		if differences := claudeMCPDifferences(sent, hosting); len(differences) > 0 {
			t.Errorf("%s:\n%s", deploymentID, strings.Join(differences, "\n"))
		}
	}
}

// A Responses request runs Anthropic's MCP connector on Claude with a server that the request
// names, a list of the tools that Claude may call, and require_approval never, because Claude runs
// each call without asking. Its input replays calls with their results, and a call that Claude
// deferred beside a client call before its result.
func TestClaudeResponsesMCPRequests(t *testing.T) {
	const model = `"model":"anthropic-claude-haiku-5-5"`
	const wiki = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","authorization":"token","require_approval":"never","allowed_tools":["search"]}`
	const weather = `{"type":"function","name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}`
	request := func(tools string, input ...string) string {
		return `{` + model + `,"tools":[` + tools + `],"input":[{"role":"user","content":"hi"}` + strings.Join(append([]string{""}, input...), ",") + `]}`
	}
	const deferred = `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"search","arguments":"{}","status":"in_progress"}`
	const clientCall = `{"type":"function_call","call_id":"toolu_1","name":"get_weather","arguments":"{}"},` + deferred + `,{"type":"function_call_output","call_id":"toolu_1","output":"18 C"}`
	const result = `{"type":"mcp_call","id":"mcptoolu_1","output":"found","status":"completed"}`
	for _, body := range []string{
		`{` + model + `,"input":"hi","tools":[` + wiki + `]}`,
		`{` + model + `,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"}]}`,
		request(wiki, `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"search","arguments":"{}","output":[{"type":"output_text","text":"a"},{"type":"output_text","text":"b"}],"status":"completed"}`,
			`{"type":"mcp_call","id":"mcptoolu_2","server_label":"wiki","name":"search","arguments":"{}","error":{"type":"mcp_tool_execution_error","content":[{"type":"text","text":"down"}]},"status":"failed"}`,
			`{"role":"assistant","content":"Done"}`, `{"role":"user","content":"Again"}`),
		request(wiki+`,`+weather, clientCall),
		request(wiki+`,`+weather, clientCall, result, `{"role":"assistant","content":"Done"}`, `{"role":"user","content":"Thanks"}`),
		// The connector takes back the tools that a server listed (capture anthropic/mcp-tool-listing).
		request(wiki, `{"type":"mcp_list_tools","id":"mcpl_wiki","server_label":"wiki","tools":[{"name":"search","input_schema":{"type":"object"}}]}`,
			`{"role":"assistant","content":"Done"}`, `{"role":"user","content":"Again"}`),
	} {
		if err := validateResolvedResponses(t, body); err != nil {
			t.Fatalf("expected the request to pass: %v\nbody=%s", err, body)
		}
	}
	for _, item := range []struct{ name, body, want string }{
		{"approval asked", `{` + model + `,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"always"}]}`, "require_approval must be never"},
		{"approval left to OpenAI's default", `{` + model + `,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp"}]}`, "require_approval must be never"},
		{"approval by tool", `{` + model + `,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":{"never":{"tool_names":["search"]}}}]}`, "require_approval must be never"},
		{"headers", `{` + model + `,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never","headers":{"X-Key":"k"}}]}`, "tools[0].headers is not supported"},
		{"OpenAI connector", `{` + model + `,"input":"hi","tools":[{"type":"mcp","server_label":"mail","connector_id":"connector_gmail","require_approval":"never"}]}`, "tools[0].connector_id is not supported"},
		{"tool filter", `{` + model + `,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never","allowed_tools":{"tool_names":["search"],"read_only":true}}]}`, "allowed_tools must list the names of the tools that Claude may call"},
		// Claude's tool_choice names no MCP server.
		{"a forced server", `{` + model + `,"input":"hi","tools":[` + wiki + `],"tool_choice":{"type":"mcp","server_label":"wiki"}}`, "tool_choice can select only function, web_search and web_fetch tools on Claude"},
		{"an allowed server", `{` + model + `,"input":"hi","tools":[` + wiki + `],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"mcp","server_label":"wiki"}]}}`, "tool_choice can select only function, web_search and web_fetch tools on Claude"},
		{"a cap on calls", `{` + model + `,"input":"hi","max_tool_calls":2,"tools":[` + wiki + `]}`, "max_tool_calls is not supported beside remote MCP tools on Claude"},
		{"a replayed approval", request(wiki, `{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"search","arguments":"{}"}`, `{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}`), "mcp_approval_request input items are not supported for Claude"},
		{"a result without its call", request(wiki, result), "holds the result of an MCP call that the input does not hold before it"},
		{"a second result", request(wiki+`,`+weather, clientCall, result, result), "holds the result of an MCP call that the input does not hold before it"},
		{"a deferred call of an undeclared server", request(wiki+`,`+weather, strings.Replace(clientCall, `"server_label":"wiki"`, `"server_label":"docs"`, 1)), "runs a call to an MCP server that tools does not declare"},
		{"a deferred call of a tool that allowed_tools leaves out", request(wiki+`,`+weather, strings.Replace(clientCall, `"name":"search"`, `"name":"delete"`, 1)), "runs a call to a tool that allowed_tools leaves out"},
		{"a repeated call ID", request(wiki+`,`+weather, clientCall, deferred), "id repeats the ID of an MCP call before it"},
		{"a result and an error", request(wiki, `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"search","arguments":"{}","output":"a","error":{"type":"mcp_tool_execution_error","content":[]}}`), "must hold either output or error"},
		{"a status that the result contradicts", request(wiki, `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"search","arguments":"{}","output":"a","status":"failed"}`), "status must be in_progress or incomplete for a call without a result, completed for one with output, or failed for one with error"},
		{"an image in the result", request(wiki, `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"search","arguments":"{}","output":[{"type":"input_image","image_url":"https://example.com/a.png"}]}`), "must be a text part"},
		{"an error that OpenAI writes", request(wiki, `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"search","arguments":"{}","error":{"type":"http_error","code":500,"message":"down"}}`), "error must be an mcp_tool_execution_error"},
	} {
		t.Run(item.name, func(t *testing.T) {
			err := validateResolvedResponses(t, item.body)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("error = %v, want %q", err, item.want)
			}
		})
	}
}

// A Claude request with remote MCP servers holds ten sampling passes, the most that Anthropic runs
// for server tools in one request, because the connector takes no cap on its calls. Every pass
// reads the tool list of each declared server and the content of each call before it, and the
// first pass also reads the result of each call that Claude deferred from the previous reply,
// which runs whatever tool_choice says. With tool_choice none, Claude makes no call, so the hold
// covers one pass. A server whose tool list the input sends back adds no read where the connector
// takes the list, and still adds one on a hosting that gets the input without it.
func TestClaudeMCPHoldsEveryPassAndEachRead(t *testing.T) {
	const model = `"model":"anthropic-claude-haiku-5-5","max_output_tokens":64`
	const listed = `"input":[{"role":"user","content":"hi"},{"type":"mcp_list_tools","id":"mcpl_wiki","server_label":"wiki","tools":[{"name":"search","input_schema":{"type":"object"}}]},` +
		`{"role":"assistant","content":"Done"},{"role":"user","content":"Again"}]`
	const wiki = `{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com/mcp","require_approval":"never"}`
	const docs = `{"type":"mcp","server_label":"docs","server_url":"https://docs.example.com/mcp","require_approval":"never"}`
	const weather = `{"type":"function","name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}`
	const deferred = `"input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"toolu_1","name":"get_weather","arguments":"{}"},` +
		`{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"search","arguments":"{}","status":"in_progress"},` +
		`{"type":"function_call_output","call_id":"toolu_1","output":"18 C"}]`
	for _, item := range []struct {
		name          string
		body          string
		passes, reads int
	}{
		{"one server", `{` + model + `,"input":"hi","tools":[` + wiki + `]}`, 10, 1},
		{"two servers", `{` + model + `,"input":"hi","tools":[` + wiki + `,` + docs + `]}`, 10, 2},
		{"a deferred call", `{` + model + `,` + deferred + `,"tools":[` + wiki + `,` + weather + `]}`, 10, 2},
		{"no call", `{` + model + `,"input":"hi","tool_choice":"none","tools":[` + wiki + `]}`, 1, 1},
		{"a deferred call without another", `{` + model + `,` + deferred + `,"tool_choice":"none","tools":[` + wiki + `,` + weather + `]}`, 1, 2},
		{"a list sent back", `{` + model + `,` + listed + `,"tools":[` + wiki + `,` + docs + `]}`, 10, 1},
		{"a list sent back to the older connector", `{"model":"aws-claude-fable-5-1-anthropic-hosted","max_output_tokens":64,` + listed + `,"tools":[` + wiki + `,` + docs + `]}`, 10, 2},
	} {
		t.Run(item.name, func(t *testing.T) {
			_, state := heldInputTokens(t, item.body)
			req := anthropicAdapterContextForState(state)
			if got := anthropicSamplingIterationLimit(req); got != item.passes {
				t.Fatalf("sampling passes = %d, want %d", got, item.passes)
			}
			first := req.InputTokenLimit + item.reads*hostedCallContentTokens
			input := 0
			for calls := range item.passes {
				input += first + calls*hostedCallContentTokens
			}
			assertMeterQuantity(t, state.Hold.Meters, billing.MeterInputTokens, strconv.Itoa(input))
		})
	}
}

// The authorization token of a Messages request's MCP server is a credential, which error messages
// and exports leave out, as they leave out a Responses request's.
func TestClaudeMCPServerTokensStayOut(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "anthropic/mcp-connector"), "server refuses the credential")
	var body struct {
		MCPServers []struct {
			AuthorizationToken string `json:"authorization_token"`
		} `json:"mcp_servers"`
	}
	if err := json.Unmarshal(recorded.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	_, _, _, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: "token", AnthropicBeta: anthropicprovider.AnthropicMCPClientBetaHeader, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
	if token := body.MCPServers[0].AuthorizationToken; token == "" || !slices.Contains(ToolSecrets(state.Resolution.RawTools()), token) {
		t.Fatal("the server's token is not among the request's credentials")
	}
}
