package billing

import (
	"strings"
	"time"
)

// MaxLoggedToolCalls is how many tool calls, and how many answered calls, a request log keeps,
// which bounds the size of the largest log. The meters still count every call.
const MaxLoggedToolCalls = 32

// ToolCall is one tool call of the response in its request log. The log keeps no arguments or
// results: only the call's Responses item type, the name of the tool that a function, custom tool
// or MCP call names, when the call started and how long it took on the request clock, and the ID
// that the client's result names.
type ToolCall struct {
	Type string `json:"type"`
	// Name is left out for a call that names no tool.
	Name string `json:"name,omitempty"`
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
	CallID    string
	StartedAt time.Time
	DoneAt    time.Time
}

// maxToolCallNameBytes is the longest tool name that a provider takes: Claude's 128 characters.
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
