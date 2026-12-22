package anthropic

import (
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// An assistant turn that thinks again after a tool call, and the user turn that answers it with
// text after the tool result, each reach Anthropic as one message, as Claude Code sends them,
// while two assistant messages that the client sent apart stay apart.
func TestRoundTrip_InterleavedTurnsKeepTheirMessages(t *testing.T) {
	body := requestRoundTrip(t, `{"model":"claude-opus-5-5","max_tokens":16,
		"tools":[{"name":"read","input_schema":{"type":"object"}}],
		"messages":[
		{"role":"user","content":"go"},
		{"role":"assistant","content":[{"type":"thinking","thinking":"a","signature":"c2E="},{"type":"tool_use","id":"toolu_1","name":"read","input":{}},{"type":"thinking","thinking":"b","signature":"c2I="},{"type":"text","text":"reading"}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"r"},{"type":"text","text":"next"}]},
		{"role":"assistant","content":[{"type":"text","text":"one"}]},
		{"role":"assistant","content":[{"type":"text","text":"two"}]},
		{"role":"user","content":"end"}]}`)
	var shape []string
	for _, m := range gjson.GetBytes(body, "messages").Array() {
		var types []string
		for _, b := range m.Get("content").Array() {
			types = append(types, b.Get("type").String())
		}
		shape = append(shape, m.Get("role").String()+":"+strings.Join(types, "+"))
	}
	got := strings.Join(shape, " ")
	want := "user:text assistant:thinking+tool_use+thinking+text user:tool_result+text assistant:text assistant:text user:text"
	if got != want {
		t.Fatalf("message shape changed:\n got %s\nwant %s", got, want)
	}
}
