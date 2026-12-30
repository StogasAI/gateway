package catalog

import (
	"slices"
	"strings"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
)

// hostedCallTool reads an input item as a step of a hosted tool, if it is one: a call, the output of
// a hosted shell, or the approval of a call and the request for it. shells holds the call IDs of the
// input's hosted shell calls (hostedShellCalls).
func hostedCallTool(item *schemas.ResponsesMessage, shells map[string]bool) (HostedTool, bool) {
	if item.Type == nil {
		return "", false
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeWebSearchCall:
		return HostedToolWebSearch, true
	case schemas.ResponsesMessageTypeWebFetchCall:
		return HostedToolWebFetch, true
	case schemas.ResponsesMessageTypeFileSearchCall:
		return HostedToolFileSearch, true
	case schemas.ResponsesMessageTypeCodeInterpreterCall:
		return HostedToolCodeInterpreter, true
	case schemas.ResponsesMessageTypeImageGenerationCall:
		return HostedToolImageGeneration, true
	case schemas.ResponsesMessageTypeMCPCall, schemas.ResponsesMessageTypeMCPApprovalRequest, schemas.ResponsesMessageTypeMCPApprovalResponses:
		return HostedToolMCP, true
	case schemas.ResponsesMessageTypeShellCall, schemas.ResponsesMessageTypeShellCallOutput:
		if call := item.ResponsesToolMessage; call != nil && call.CallID != nil && shells[*call.CallID] {
			return HostedToolShell, true
		}
	case schemas.ResponsesMessageTypeToolSearchCall, schemas.ResponsesMessageTypeToolSearchOutput:
		return HostedToolToolSearch, !item.IsClientToolSearchItem()
	}
	return "", false
}

// hostedShellCalls returns the call IDs of the input's shell calls that ran in a container, which
// their outputs name.
func hostedShellCalls(input []schemas.ResponsesMessage) map[string]bool {
	var shells map[string]bool
	for index := range input {
		item := &input[index]
		if item.Type == nil || *item.Type != schemas.ResponsesMessageTypeShellCall || item.ResponsesToolMessage == nil ||
			item.ResponsesToolMessage.CallID == nil || item.ResponsesShellCall == nil || item.Environment == nil {
			continue
		}
		if kind := item.Environment.Type; kind != "" && kind != "local" {
			if shells == nil {
				shells = make(map[string]bool)
			}
			shells[*item.ResponsesToolMessage.CallID] = true
		}
	}
	return shells
}

// readsHostedCall reports whether the deployment takes back an earlier step of a hosted tool. Only
// a route that runs the tool takes its steps, and only in the form that its provider reads: OpenAI
// takes web searches with their IDs (openAIWebSearchCallID), file searches with results of its own
// files, every call of its own code interpreter and of a hosted shell, with the shell's outputs, and every step of
// an MCP server but Claude's calls, which its models would not see (claudeMCPCallID); Claude takes the calls of
// its own tools with their results (claudeReadsResult), and each call that it left unrun, where its
// result comes later in the input or the request runs it (waitingCalls). A file search without its
// results names a stored reply's search, whose results OpenAI would read where no input check can,
// and which it refuses when the reply was not stored (capture openai/file-search). It also refuses a
// result without the ID of its file, which none of Gemini's has (capture openai/file-search-replay).
// An image is read by its ID, where the provider's account keeps it. The steps that the deployment
// does not read go, as reasoning that it does not read goes.
func (r *ResolvedRequest) readsHostedCall(item *schemas.ResponsesMessage, tool HostedTool) bool {
	switch tool {
	case HostedToolImageGeneration:
		return r.Deployment.keepsProviderState(r.Provider, r.Route)
	case HostedToolToolSearch:
		// Each search names the tools that it loaded in its author's own form.
		if searched := item.ID != nil && strings.HasPrefix(*item.ID, claudeCallID); searched != r.UsesClaudeWire() {
			return false
		}
		if !r.UsesClaudeWire() {
			return r.RunsOpenAIModel() && r.WireRoute() == RouteResponses
		}
		_, answered := anthropicprovider.ServerCallBlocks(item)
		return !r.claudeLost(*item.ID) && (!answered || claudeReadsResult(item.ResponsesToolMessage, tool))
	}
	call := item.ResponsesToolMessage
	if _, runs := r.Deployment.HostedTools[tool]; !runs || call == nil {
		return false
	}
	switch {
	case r.UsesClaudeWire():
		if item.ID == nil || r.claudeLost(*item.ID) {
			return false
		}
		// A call that code execution made names that call, which only a deployment that runs
		// code execution takes back.
		if call.Caller != nil && call.Caller.Type != "direct" {
			if _, runs := r.Deployment.HostedTools[HostedToolCodeInterpreter]; !runs || r.claudeLost(codeCallerID(item)) {
				return false
			}
		}
		// Claude runs each MCP call without asking, so it has no approvals.
		asked, answered := anthropicprovider.ServerCallBlocks(item)
		return (asked || answered) && (!answered || claudeReadsResult(call, tool))
	case r.RunsOpenAIModel() && r.WireRoute() == RouteResponses:
		switch tool {
		case HostedToolFileSearch:
			search := call.ResponsesFileSearchToolCall
			return search != nil && search.Results != nil &&
				!slices.ContainsFunc(search.Results, func(found schemas.ResponsesFileSearchToolCallResult) bool { return found.FileID == nil })
		case HostedToolWebSearch:
			return item.ID != nil && openAIWebSearchCallID(*item.ID) && !(r.Messages && searchesNothing(call))
		case HostedToolCodeInterpreter:
			// OpenAI refuses a run without its container (capture openai/container-replay), and Gemini's
			// runs have none. Claude's code execution names its own tool.
			return call.ResponsesCodeInterpreterToolCall != nil && call.ResponsesCodeInterpreterToolCall.ContainerID != "" &&
				(call.ResponsesCodeExecutionCall == nil || call.ResponsesCodeExecutionCall.ToolName == "")
		case HostedToolMCP:
			return item.ID == nil || !strings.HasPrefix(*item.ID, claudeMCPCallID)
		case HostedToolShell:
			return true
		}
	}
	return false
}

// searchesNothing reports a search without a query, which a Messages client sends back where a model of OpenAI's opened a
// page without naming it. OpenAI looks such a call up by its ID, which fails unless it stored the reply (capture
// openai/searches-from-messages).
func searchesNothing(call *schemas.ResponsesToolMessage) bool {
	return call.Action == nil || call.Action.ResponsesWebSearchToolCallAction == nil || call.Action.ResponsesWebSearchToolCallAction.Query == nil ||
		strings.TrimSpace(*call.Action.ResponsesWebSearchToolCallAction.Query) == ""
}

// openAIWebSearchCallID reports whether core sends a web search call to OpenAI with its ID: ws_ and
// more than digits. OpenAI takes any ID that begins with ws, even one that it never issued, and
// refuses another, such as Claude's (testdata/provider/openai/web-search-call-replay.json). Core
// sends any other call without its ID and status, because Gemini's calls take ws_ and a number
// (isNativeWebSearchCall), and no recording shows OpenAI taking that form.
func openAIWebSearchCallID(id string) bool {
	suffix, ok := strings.CutPrefix(id, "ws_")
	return ok && strings.Trim(suffix, "0123456789") != ""
}
