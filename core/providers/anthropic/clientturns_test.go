package anthropic

import (
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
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

// A Messages request keeps a tool result that answers no call, and a last turn that only thinks: Claude judges
// both, and its answer reaches the client.
func TestRoundTrip_WhatClaudeRefusesReachesClaude(t *testing.T) {
	const image = `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}`
	for name, messages := range map[string]string{
		"a result without its call": `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[` + image + `]}]}]`,
		"thinking at the end": `[{"role":"user","content":[{"type":"text","text":"go"}]},` +
			`{"role":"assistant","content":[{"type":"thinking","thinking":"a","signature":"c2E="}]}]`,
	} {
		body := requestRoundTrip(t, `{"model":"claude-opus-5-5","max_tokens":16,"messages":`+messages+`}`)
		if sent := gjson.GetBytes(body, "messages").Raw; sent != messages {
			t.Errorf("%s: sent %s, want %s", name, sent, messages)
		}
	}
}

// An output that answers no call goes to Claude as text of the user, with its images and files beside it.
func TestAnUnaskedOutputKeepsItsAttachments(t *testing.T) {
	body, _ := claudeBody(t, schemas.Anthropic, false, "claude-opus-5-5",
		`[{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"Two bars"},{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}]}]`,
		`{"max_output_tokens":16}`)
	content := gjson.Get(body, "messages.0.content")
	if content.Get("0.text").String() != "Tool result: Two bars" || content.Get("1.source.data").String() != "iVBORw0KGgo=" {
		t.Fatalf("content = %s", content.Raw)
	}
}
