package bridge

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A model that reads images, files or audio only from the user gets those of a tool's result behind all results of the
// turn: in the user's own message where one follows, and in one of their own anywhere else.
func TestMediaOfToolResultsGoesIntoAUserMessage(t *testing.T) {
	const (
		chatCalls = `{"role":"assistant","content":null,"refusal":null,"tool_calls":[{"index":0,"type":"function","id":"a","function":{"name":"see","arguments":"{}"}},{"index":0,"type":"function","id":"b","function":{"name":"see","arguments":"{}"}}]}`
		image     = `{"type":"image_url","image_url":{"url":"data:image/png;base64,QQ==","detail":"high"}}`
		photo     = `{"type":"image_url","image_url":{"url":"https://example.com/b.png"},"cache_control":{"type":"ephemeral"}}`
		file      = `{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}}`
		sound     = `{"type":"input_audio","input_audio":{"data":"UklGRg==","format":"wav"}}`
	)
	text := func(value string) string { return `{"type":"text","text":"` + value + `"}` }
	here := func(name string) string { return text("[" + name + " is in the next user message]") }
	from := func(name string) string { return text("[" + name + ", returned by a tool and not sent by the user]") }
	user := func(parts ...string) string {
		return `{"role":"user","content":[` + strings.Join(parts, ",") + `]}`
	}
	result := func(id string, parts ...string) string {
		return `{"role":"tool","tool_call_id":"` + id + `","content":[` + strings.Join(parts, ",") + `]}`
	}
	const hi, next, later = `{"role":"user","content":"hi"}`, `{"role":"user","content":"What is it?"}`, `{"role":"system","content":"Be brief."}`
	for _, test := range []struct {
		name, moves string
		input, want []string // want is nil for a conversation that stays as it is.
	}{
		{"an image that ends the conversation", "image",
			[]string{hi, chatCalls, result("a", text("A plot."), image, text("Done."))},
			[]string{hi, chatCalls, result("a", text("A plot."), here("image 1"), text("Done.")), user(from("image 1"), image)}},
		{"images of two results before the user's text", "image",
			[]string{hi, chatCalls, result("a", image), result("b", photo, image), next},
			[]string{hi, chatCalls, result("a", here("image 1")), result("b", here("image 2"), here("image 3")),
				user(from("image 1"), image, from("image 2"), photo, from("image 3"), image, text("What is it?"))}},
		{"an image before the user's own", "image",
			[]string{hi, chatCalls, result("a", image), `{"role":"tool","tool_call_id":"b","content":"none"}`, user(photo, text("And this?"))},
			[]string{hi, chatCalls, result("a", here("image 1")), `{"role":"tool","tool_call_id":"b","content":"none"}`, user(from("image 1"), image, photo, text("And this?"))}},
		{"images of two turns, and a system message", "image",
			[]string{chatCalls, result("a", image), chatCalls, result("b", image), later, next},
			[]string{chatCalls, result("a", here("image 1")), user(from("image 1"), image), chatCalls, result("b", here("image 1")), user(from("image 1"), image), later, next}},
		{"a file and audio beside an image that stays", "file audio",
			[]string{chatCalls, result("a", image, file, sound)},
			[]string{chatCalls, result("a", image, here("file 1"), here("audio 2")), user(from("file 1"), file, from("audio 2"), sound)}},
		{"an image at a URL beside one that stays", "url", []string{chatCalls, result("a", photo, image)},
			[]string{chatCalls, result("a", here("image 1"), image), user(from("image 1"), photo)}},
		{"an image of the user", "image", []string{user(image), chatCalls, `{"role":"tool","tool_call_id":"a","content":"none"}`, next}, nil},
		{"an image that the model reads in the result", "file audio", []string{hi, chatCalls, result("a", image), next}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			chat := "[" + strings.Join(test.input, ",") + "]"
			want := chat
			if test.want != nil {
				want = "[" + strings.Join(test.want, ",") + "]"
			}
			moves := func(kind, url string) bool {
				return strings.Contains(test.moves, kind) || test.moves == "url" && strings.HasPrefix(url, "https:")
			}

			var messages []schemas.ChatMessage
			if err := schemas.Unmarshal([]byte(chat), &messages); err != nil {
				t.Fatal(err)
			}
			written := ChatMediaBehindResults(messages, moves)
			jsonEqual(t, written, want)
			jsonEqual(t, messages, chat) // The next deployment gets the client's own.
			if test.want == nil && &written[0] != &messages[0] {
				t.Error("the conversation was copied")
			}

			// The same conversation on Responses.
			items := func(messages []schemas.ChatMessage) ([]schemas.ResponsesMessage, string) {
				input := ResponsesRequest(&schemas.BifrostChatRequest{Input: messages}).Input
				text, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				return input, string(text)
			}
			input, before := items(messages)
			_, after := items(written)
			jsonEqual(t, MediaBehindResults(input, moves), after)
			jsonEqual(t, input, before)
		})
	}
}

// The images that an MCP server returned go with the note that another model gets of the call.
func TestImagesOfAnMCPCallFollowItsNote(t *testing.T) {
	const image = `{"type":"input_image","image_url":"data:image/png;base64,QQ=="}`
	var item schemas.ResponsesMessage
	if err := schemas.Unmarshal([]byte(`{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"plot","arguments":"{}","output":[{"type":"output_text","text":"A plot."},`+image+`]}`), &item); err != nil {
		t.Fatal(err)
	}
	note, ok := CallAsText(&item, true)
	if !ok {
		t.Fatal("the call has no note")
	}
	const text = "An earlier model called plot of the MCP server wiki:\\n\\n```\\n{}\\n```\\n\\nOutput:\\n\\n```\\nA plot.\\n```\\n\\n[image 1 follows this note]"
	jsonEqual(t, note, `{"type":"message","role":"user","content":[{"type":"input_text","text":"`+text+`"},`+image+`]}`)
}
