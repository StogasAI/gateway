package billing

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A name or ID that a provider would refuse still reaches the log, cut to its limit and with each
// character that JSON escapes or that is not printable ASCII as a question mark.
func TestToolCallTextKeepsWhatTheLogCanHold(t *testing.T) {
	long := strings.Repeat("n", maxToolCallNameBytes)
	for _, test := range []struct {
		text  string
		limit int
		want  string
	}{
		{"lookup_weather", maxToolCallNameBytes, "lookup_weather"},
		{long + "tail", maxToolCallNameBytes, long},
		{"get\nweather", maxToolCallNameBytes, "get?weather"},
		{`say "hi"\`, maxToolCallNameBytes, "say ?hi??"},
		{"t\u00f6\u00f6l", maxToolCallNameBytes, "t??l"},
		{"bad\xffbyte", maxToolCallNameBytes, "bad?byte"},
		{"call 1/2+3=4|x.y:z#\u00e4" + strings.Repeat("a", 60), maxToolCallIDBytes, "call 1/2+3=4|x.y:z#?" + strings.Repeat("a", 20)},
	} {
		if got := toolCallText(test.text, test.limit); got != test.want {
			t.Errorf("toolCallText(%q, %d) = %q, want %q", test.text, test.limit, got, test.want)
		}
	}
}

func TestRequestLogPlacesToolCallsOnTheRequestClock(t *testing.T) {
	start := time.Date(2026, time.November, 3, 12, 0, 0, 0, time.UTC)
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	ms := func(value uint32) *uint32 { return &value }
	logged := requestToolCalls([]ToolCallInput{
		{Type: "web_search_call", StartedAt: at(100), DoneAt: at(600)},
		{Type: "function_call", CallID: "call_1", StartedAt: at(700), DoneAt: at(750)},
		// A whole response has no times.
		{Type: "function_call", CallID: "call_2"},
		// A call that never finished keeps its start.
		{Type: "mcp_call", StartedAt: at(800)},
		// A time before the request cannot be placed.
		{Type: "mcp_list_tools", StartedAt: at(-5), DoneAt: at(10)},
		// The clock ends with the request.
		{Type: "web_fetch_call", StartedAt: at(900), DoneAt: at(5000)},
		{Type: "mcp_approval_request", CallID: "mcpr_1", StartedAt: at(5000), DoneAt: at(6000)},
	}, start, 1000)
	want := []ToolCall{
		{Type: "web_search_call", StartMS: ms(100), LatencyMS: ms(500)},
		{Type: "function_call", StartMS: ms(700), LatencyMS: ms(50), CallID: "call_1"},
		{Type: "function_call", CallID: "call_2"},
		{Type: "mcp_call", StartMS: ms(800)},
		{Type: "mcp_list_tools"},
		{Type: "web_fetch_call", StartMS: ms(900), LatencyMS: ms(100)},
		{Type: "mcp_approval_request", StartMS: ms(1000), LatencyMS: ms(0), CallID: "mcpr_1"},
	}
	if !slices.EqualFunc(logged, want, func(a, b ToolCall) bool {
		return a.Type == b.Type && a.CallID == b.CallID && equalMS(a.StartMS, b.StartMS) && equalMS(a.LatencyMS, b.LatencyMS)
	}) {
		t.Fatalf("logged calls = %s, want %s", formatToolCalls(logged), formatToolCalls(want))
	}
	if requestToolCalls(nil, start, 1000) != nil || requestAnsweredCalls(nil) != nil {
		t.Fatal("a request without calls logs no lists, so its record leaves them out")
	}

	var calls []ToolCallInput
	var ids []string
	for index := range MaxLoggedToolCalls + 8 {
		calls = append(calls, ToolCallInput{Type: "function_call", CallID: fmt.Sprint(index)})
		ids = append(ids, fmt.Sprint(index))
	}
	if kept := requestToolCalls(calls, start, 1000); len(kept) != MaxLoggedToolCalls || kept[0].CallID != "0" {
		t.Fatalf("kept %d calls from %s, want the first %d", len(kept), kept[0].CallID, MaxLoggedToolCalls)
	}
	// The last results answer the latest calls, which no earlier request answered.
	if kept := requestAnsweredCalls(ids); len(kept) != MaxLoggedToolCalls || kept[0] != "8" || kept[MaxLoggedToolCalls-1] != fmt.Sprint(MaxLoggedToolCalls+7) {
		t.Fatalf("kept %v, want the last %d results", kept, MaxLoggedToolCalls)
	}
}

func equalMS(a, b *uint32) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func formatToolCalls(calls []ToolCall) string {
	text := ""
	for _, call := range calls {
		value := func(ms *uint32) string {
			if ms == nil {
				return "null"
			}
			return fmt.Sprint(*ms)
		}
		text += fmt.Sprintf("{%s %s %s %s} ", call.Type, value(call.StartMS), value(call.LatencyMS), call.CallID)
	}
	return text
}
