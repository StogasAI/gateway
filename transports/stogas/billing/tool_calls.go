package billing

import (
	"math"
	"strings"
	"time"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// MaxLoggedToolCalls is how many tool calls, and how many answered calls, a request log keeps,
// which bounds the size of the largest log. The meters still count every call.
const MaxLoggedToolCalls = 32

// ToolCall is one tool call of the response in its request log. The log keeps no arguments or
// results: only the call's Responses item type, the name of the tool that a function, custom tool
// or MCP call names, the namespace of a function or custom tool in one, the label of an MCP item's
// server, when the call started and how long it took on the request clock, and the ID that the
// client's result names.
type ToolCall struct {
	Type string `json:"type"`
	// Name is left out for a call that names no tool, Namespace for one outside a namespace, and
	// Server for one that names no server.
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Server    string `json:"server,omitempty"`
	// StartMS is null for a call that arrived in a whole response. LatencyMS is null also for a
	// streamed call that never finished.
	StartMS   *uint32 `json:"start_ms"`
	LatencyMS *uint32 `json:"latency_ms"`
	CallID    string  `json:"call_id,omitempty"`
}

// ToolCallInput is one tool call as the gateway observed it. CallID is empty for a call that the
// provider runs. StartedAt is zero for a call that arrived in a whole response, and DoneAt for one
// that did not finish.
type ToolCallInput struct {
	Type      string
	Name      string
	Namespace string
	Server    string
	CallID    string
	StartedAt time.Time
	DoneAt    time.Time
}

// maxToolCallNameBytes is the longest tool name that OpenAI, Azure, Claude and Gemini take, 128
// characters (capture openai/tool-name-length).
// maxToolCallIDBytes keeps whole the function call IDs that the recorded provider exchanges show,
// 23 to 33 characters, and fits the largest log within its limit. OpenAI's 55-character IDs of MCP
// approval requests and tool search calls lose their end, as they do in the request that answers
// them, so the two still match.
const (
	maxToolCallNameBytes = 128
	maxToolCallIDBytes   = 40
)

// toolCallText is a tool name or call ID as the request log keeps it: its first limit characters,
// each of them printable ASCII other than the quotation mark and the backslash, which JSON writes
// in two bytes. Any other character becomes a question mark, so the largest log has a known size.
// Providers take only such names and issue only such IDs, so the log changes only what a client
// wrote outside their rules.
func toolCallText(text string, limit int) string {
	var kept strings.Builder
	for _, char := range text {
		if kept.Len() == limit {
			break
		}
		if char < 0x20 || char > 0x7e || char == '"' || char == '\\' {
			char = '?'
		}
		kept.WriteRune(char)
	}
	return kept.String()
}

// requestToolCalls keeps the first calls in output order, placed on the request clock.
func requestToolCalls(calls []ToolCallInput, startedAt time.Time, totalMS uint32) []ToolCall {
	calls = calls[:min(len(calls), MaxLoggedToolCalls)]
	if len(calls) == 0 {
		return nil
	}
	logged := make([]ToolCall, len(calls))
	for index, call := range calls {
		logged[index].Type = call.Type
		logged[index].Name = toolCallText(call.Name, maxToolCallNameBytes)
		logged[index].Namespace = toolCallText(call.Namespace, maxToolCallNameBytes)
		logged[index].Server = toolCallText(call.Server, maxToolCallNameBytes)
		logged[index].CallID = toolCallText(call.CallID, maxToolCallIDBytes)
		if call.StartedAt.IsZero() || call.StartedAt.Before(startedAt) {
			continue
		}
		start := min(uint32Duration(call.StartedAt.Sub(startedAt)), totalMS)
		logged[index].StartMS = &start
		if !call.DoneAt.IsZero() && !call.DoneAt.Before(call.StartedAt) {
			latency := min(uint32Duration(call.DoneAt.Sub(call.StartedAt)), totalMS-start)
			logged[index].LatencyMS = &latency
		}
	}
	return logged
}

// MaxLoggedTools is how many offered tools a request log names: OpenAI's limit of functions in a
// request. Claude takes thousands when it searches them, so the log then counts the rest.
const MaxLoggedTools = 128

// maxToolTypeBytes keeps whole every tool type that a provider documents, such as
// tool_search_tool_regex_20251119.
const maxToolTypeBytes = 40

// Tool is one tool that a request offered: its type, the name of a tool that has one, the label of an
// MCP server or the model of an advisor, and the namespace that holds a function or custom tool. The
// log keeps no descriptions or schemas.
type Tool struct {
	Type      string `json:"type"`
	Name      string `json:"name,omitempty"`
	Namespace string `json:"namespace,omitempty"`
}

// OfferedTools collects the tools of a request for its log, each once and in the request's order.
// A name is cut as a call's name is, so that a call names the tool that it calls. Two namespaces
// can each hold a tool of one name, and both stay in the log.
type OfferedTools struct {
	tools []Tool
	seen  map[Tool]bool
}

func (o *OfferedTools) add(toolType, namespace, name string) {
	tool := Tool{
		Type:      toolCallText(toolType, maxToolTypeBytes),
		Name:      toolCallText(name, maxToolCallNameBytes),
		Namespace: toolCallText(namespace, maxToolCallNameBytes),
	}
	if tool.Type == "" || o.seen[tool] {
		return
	}
	if o.seen == nil {
		o.seen = make(map[Tool]bool)
	}
	o.seen[tool] = true
	if len(o.tools) < MaxLoggedTools {
		o.tools = append(o.tools, tool)
	}
}

// AddChatTools adds the tools of a Chat Completions request: functions and custom tools.
func (o *OfferedTools) AddChatTools(tools []schemas.ChatTool) {
	for _, tool := range tools {
		switch {
		case tool.Function != nil:
			o.add(string(tool.Type), "", tool.Function.Name)
		case tool.Custom != nil:
			o.add(string(tool.Type), "", tool.Custom.Name)
		}
	}
}

// AddResponsesTools adds the tools of a Responses request: each tool of a namespace under its own
// name and its namespace's, as its calls name it, an MCP server under its label and an advisor
// under its model.
func (o *OfferedTools) AddResponsesTools(tools []schemas.ResponsesTool) {
	o.addResponsesTools(tools, "")
}

func (o *OfferedTools) addResponsesTools(tools []schemas.ResponsesTool, namespace string) {
	for _, tool := range tools {
		switch {
		case tool.ResponsesToolNamespace != nil:
			// OpenAI's models take the tools of the functions namespace as top-level tools, and
			// their calls name no namespace.
			if tool.Name != nil && *tool.Name != providerUtils.DefaultToolNamespace {
				o.addResponsesTools(tool.ResponsesToolNamespace.Tools, *tool.Name)
			} else {
				o.addResponsesTools(tool.ResponsesToolNamespace.Tools, "")
			}
		case tool.ResponsesToolMCP != nil:
			o.add(string(tool.Type), "", tool.ServerLabel)
		case tool.ResponsesToolAdvisor != nil:
			o.add(string(tool.Type), "", tool.ResponsesToolAdvisor.Model)
		case tool.Name != nil:
			o.add(string(tool.Type), namespace, *tool.Name)
		default:
			o.add(string(tool.Type), "", "")
		}
	}
}

// Record writes the tools into a request's settings. The count is left out when the log names
// every tool.
func (o *OfferedTools) Record(settings *RequestParams) {
	settings.Tools = o.tools
	settings.ToolCount = nil
	if len(o.seen) > len(o.tools) {
		count := uint32(min(len(o.seen), math.MaxUint32))
		settings.ToolCount = &count
	}
}

// requestAnsweredCalls keeps the IDs of the last results, which answer the latest calls.
func requestAnsweredCalls(callIDs []string) []string {
	callIDs = callIDs[max(len(callIDs)-MaxLoggedToolCalls, 0):]
	if len(callIDs) == 0 {
		return nil
	}
	kept := make([]string, len(callIDs))
	for index, id := range callIDs {
		kept[index] = toolCallText(id, maxToolCallIDBytes)
	}
	return kept
}
