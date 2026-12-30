package catalog

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/bridge"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// waitingCalls are the hosted calls that a Responses input leaves for the provider to run before
// the model writes, whatever tool_choice says. Claude writes a call without running it beside a
// call of a client's tool, when its turn pauses or where the output limit cuts the reply. It runs
// the call once the next request sends it back, and the result opens that request's reply. It
// refuses a call without a result after any later text or reply, in whichever message the client
// puts them (capture anthropic/server-tool-results).
type waitingCalls struct {
	// runs holds the tool of each call that Claude runs for this request, by the call's ID.
	runs map[string]HostedTool
	// lost holds the IDs of calls without a result that Claude no longer runs, of results that Claude
	// cannot take back or whose call the input does not hold before them, and of other providers' calls.
	lost map[string]bool
	// approved reports an MCP call that an approval approves, which OpenAI runs.
	approved bool
}

// claudeCallID starts the ID of each hosted call that Claude makes, but for those of MCP servers. Claude
// takes no call with another ID back, and no MCP call's matters to it (capture
// anthropic/call-ids-of-other-providers).
const claudeCallID = "srvtoolu_"

// claudeMCPCallID starts the ID of each call that Claude makes of an MCP server. OpenAI and Azure take such a call back
// where its output is a string, but show their models no earlier MCP call (capture openai/mcp-calls-in-history). In a
// conversation with Claude the model has read it, so another one gets it as a note (bridge.CallAsText).
const claudeMCPCallID = "mcptoolu_"

// readWaitingCalls reads a Responses input once, in order.
func readWaitingCalls(input json.RawMessage) waitingCalls {
	calls := waitingCalls{runs: map[string]HostedTool{}, lost: map[string]bool{}}
	if !slices.ContainsFunc([]string{"mcp_", "web_", "code_interpreter_call", "tool_search_call"}, func(text string) bool { return bytes.Contains(input, []byte(text)) }) {
		return calls
	}
	lose := func() {
		for id := range calls.runs {
			calls.lost[id] = true
		}
		clear(calls.runs)
	}
	// answered is set once a client's result has ended the reply that holds the calls in runs, after
	// which the next reply opens with their results.
	answered := false
	items, _ := rawjson.Array(input)
	for _, raw := range items {
		object, _ := rawObjectValue(raw)
		kind, role := schemas.ResponsesMessageType(rawStringValue(object["type"])), schemas.ResponsesMessageRoleType(rawStringValue(object["role"]))
		item := schemas.ResponsesMessage{Type: &kind}
		if role != "" {
			item.Role = &role
		}
		tool, hosted := hostedCallTool(&item, nil)
		if hosted && sonic.Unmarshal(raw, &item) != nil {
			continue
		}
		call, result := anthropicprovider.ServerCallBlocks(&item)
		id := ""
		if item.ID != nil {
			id = strings.Clone(*item.ID) // Not the item, which can hold the pages of a search.
		}
		switch {
		case role != "" && role != schemas.ResponsesInputMessageRoleAssistant, kind == schemas.ResponsesMessageTypeAgentMessage:
			lose()
			answered = false
		case bridge.ClientTurnItem(&item):
			answered = true
			calls.approved = calls.approved || kind == schemas.ResponsesMessageTypeMCPApprovalResponses && rawJSONTrue(object["approve"])
		case hosted && result && !call:
			_, waits := calls.runs[id]
			delete(calls.runs, id)
			if !waits || !claudeReadsResult(item.ResponsesToolMessage, tool) {
				calls.lost[id] = true
			}
		case hosted && result && codeCallerID(&item) != "" && calls.runs[codeCallerID(&item)] == HostedToolCodeInterpreter:
			// Code that ran for this request called a web tool before its own result came.
		case kind == schemas.ResponsesMessageTypeReasoning || kind == schemas.ResponsesMessageTypeMCPListTools:
		default:
			if answered {
				lose()
				answered = false
			}
			switch {
			case !hosted || !call:
			case tool != HostedToolMCP && !strings.HasPrefix(id, claudeCallID):
				calls.lost[id] = true
			case result:
			case item.Status == nil || *item.Status == "in_progress":
				calls.runs[id] = tool
			default:
				// The output limit cut the call, or the client left its result out.
				calls.lost[id] = true
			}
		}
	}
	return calls
}

// first lists the hosted tools of the calls that run before the model writes.
func (c waitingCalls) first() []HostedTool {
	var tools []HostedTool
	if c.approved {
		tools = addHostedTool(tools, HostedToolMCP)
	}
	for _, tool := range c.runs {
		tools = addHostedTool(tools, tool)
	}
	return tools
}

// codeCallerID is the ID of the code execution that made a call of a web tool, or "".
func codeCallerID(item *schemas.ResponsesMessage) string {
	if call := item.ResponsesToolMessage; call != nil && call.Caller != nil && call.Caller.ToolID != nil {
		return *call.Caller.ToolID
	}
	return ""
}

// WaitingCalls holds the tool of each hosted call that the request sends back unrun and that Claude
// runs before it writes its reply, by the call's ID. Claude runs only a call of a tool that the
// request declares.
func (r *ResolvedRequest) WaitingCalls() map[string]HostedTool {
	if r == nil || r.tools.waiting == nil || !r.UsesClaudeWire() {
		return nil
	}
	calls := map[string]HostedTool{}
	for id, tool := range r.tools.waiting().runs {
		if !r.claudeLost(id) {
			calls[id] = tool
		}
	}
	return calls
}

// CallableToolTypes lists the types of the declared tools whose calls the reply can hold: those that
// tool_choice leaves callable (EffectiveToolTypes) and, whatever it says, the web tools
// that the waiting calls run, which are the tool of each search or fetch and every tool that a run
// of code can call.
func (r *ResolvedRequest) CallableToolTypes() []string {
	types := EffectiveToolTypes(r.RawBody(), r.ToolTypes())
	waiting := slices.Collect(maps.Values(r.WaitingCalls()))
	if len(waiting) == 0 {
		return types
	}
	types = slices.Clone(types)
	for _, tool := range r.RawTools() {
		hosted, _ := HostedToolOf(tool)
		kind := string(CanonicalResponsesToolType(rawStringValue(tool["type"])))
		if hosted != HostedToolMCP && !slices.Contains(types, kind) && (slices.Contains(waiting, hosted) ||
			WebToolLetsCodeCall(tool) && slices.Contains(waiting, HostedToolCodeInterpreter)) {
			types = append(types, kind)
		}
	}
	return types
}

// claudeLost reports whether Claude takes back neither the call nor the result with this ID: the call runs
// no more, Claude gets no declaration of its tool, or another provider made it.
func (r *ResolvedRequest) claudeLost(id string) bool {
	if r.tools.waiting == nil {
		return false
	}
	waiting := r.tools.waiting()
	tool, runs := waiting.runs[id]
	return waiting.lost[id] || runs && !r.claudeGets(tool)
}

// claudeGets reports whether Claude gets the declaration of a hosted tool that the request lists. A
// list of allowed tools leaves Claude only the tools that it names, so it leaves out every MCP
// server, which Claude's tool_choice cannot name.
func (r *ResolvedRequest) claudeGets(tool HostedTool) bool {
	choice, _ := rawObjectValue(r.RawBody()["tool_choice"])
	if ReadAllowedTools(choice) == nil {
		// A later version of the tool, which the gateway does not know, is not among the listed ones.
		return slices.Contains(r.tools.listed, tool) || slices.Contains(r.tools.enabled, tool)
	}
	allowed := EffectiveToolTypes(r.RawBody(), r.ToolTypes())
	return slices.ContainsFunc(r.RawTools(), func(declared map[string]json.RawMessage) bool {
		hosted, _ := HostedToolOf(declared)
		return (hosted == tool || tool == HostedToolCodeInterpreter && WebToolLetsCodeCall(declared)) &&
			slices.Contains(allowed, string(CanonicalResponsesToolType(rawStringValue(declared["type"]))))
	})
}

// claudeReadsResult reports whether Claude takes back the result that a hosted call holds: the pages
// of a search, each with its encrypted content, or the search's error, what a fetch got, what a
// run of code returned, and the names of the tools that a tool search loaded. Codex keeps only a
// search's query, so Claude does not read a search that Codex sends back.
func claudeReadsResult(call *schemas.ResponsesToolMessage, tool HostedTool) bool {
	switch tool {
	case HostedToolWebSearch:
		return call.Error.IsError() || call.Action != nil && claudeSearchResults(call.Action.ResponsesWebSearchToolCallAction)
	case HostedToolWebFetch:
		return call.ResponsesWebFetchCall != nil && call.ResponsesWebFetchCall.ResultType != ""
	case HostedToolCodeInterpreter:
		run := call.ResponsesCodeExecutionCall
		return run != nil && run.ToolName != "" && run.ResultType != ""
	case HostedToolToolSearch:
		return call.Error.IsError() || call.ResponsesToolSearchCall != nil
	}
	return tool == HostedToolMCP
}

// claudeSearchResults reports whether a web search holds Claude's results, each with its encrypted
// content, which is what Claude reads of them. A search that found nothing holds an empty list.
func claudeSearchResults(search *schemas.ResponsesWebSearchToolCallAction) bool {
	if search == nil || search.Sources == nil {
		return false
	}
	for _, source := range search.Sources {
		if source.EncryptedContent == nil || *source.EncryptedContent == "" {
			return false
		}
	}
	return true
}
