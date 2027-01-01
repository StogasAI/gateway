package replybody

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/tidwall/gjson"
)

// recorded is a reply of a provider capture, as a client gets it: whole, or in the events of its stream.
type recorded struct {
	name   string
	format redaction.ReplyShape
	body   []byte
	events [][]byte
}

// recordedReplies returns every successful reply that a capture holds. Core reads Chat Completions replies, which
// providers write in several ways.
func recordedReplies(t *testing.T) (replies []recorded) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "testdata", "provider", "*", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no provider captures: %v", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var capture struct {
			Exchanges []struct {
				Name     string
				Request  struct{ Path string }
				Response struct {
					Status int
					Body   json.RawMessage
					Events []json.RawMessage
				}
			}
		}
		if err := json.Unmarshal(data, &capture); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, exchange := range capture.Exchanges {
			reply := recorded{name: fmt.Sprintf("%s %q", strings.TrimPrefix(file, "../testdata/provider/"), exchange.Name)}
			read := func(raw json.RawMessage) []byte { return raw }
			switch path := exchange.Request.Path; {
			case exchange.Response.Status != 200:
				continue
			case strings.HasSuffix(path, "/chat/completions"):
				reply.format = redaction.ReplyChat
				read = func(raw json.RawMessage) []byte {
					chat := &schemas.BifrostChatResponse{}
					if err := schemas.Unmarshal(raw, chat); err != nil {
						t.Fatalf("%s: %v", reply.name, err)
					}
					encoded, err := schemas.Marshal(chat)
					if err != nil {
						t.Fatalf("%s: %v", reply.name, err)
					}
					return encoded
				}
			case strings.HasSuffix(path, "/responses"):
				reply.format = redaction.ReplyResponses
			case strings.HasSuffix(path, "/v1/messages"):
				reply.format = redaction.ReplyMessages
			default:
				continue
			}
			for _, event := range exchange.Response.Events {
				reply.events = append(reply.events, read(event))
			}
			if reply.events == nil {
				reply.body = read(exchange.Response.Body)
			}
			replies = append(replies, reply)
		}
	}
	return replies
}

// join returns the reply that events make, and the texts that a failure may have cut off.
func join(t *testing.T, name string, format redaction.ReplyShape, files bool, events ...[]byte) ([]byte, string) {
	t.Helper()
	stream := NewStream(format, files)
	for _, event := range events {
		if _, err := stream.Add(event); err != nil {
			t.Fatalf("%s: %s: %v", name, event, err)
		}
	}
	reply, unfinished := stream.End()
	return reply, strings.Join(unfinished, " ")
}

// same fails unless got and want are the same JSON.
func same(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	var left, right any
	if err := json.Unmarshal(got, &left); err != nil {
		t.Fatalf("%s: %.500s: %v", name, got, err)
	}
	if err := json.Unmarshal([]byte(want), &right); err != nil {
		t.Fatalf("%s: %.500s: %v", name, want, err)
	}
	if !reflect.DeepEqual(left, right) {
		t.Errorf("%s:\n got %.2000s\nwant %.2000s", name, got, want)
	}
}

// places adds the place of every value to into, with the types of the objects around it and without the numbers of
// lists.
func places(value any, place string, into map[string]bool) {
	switch value := value.(type) {
	case map[string]any:
		kind, _ := value["type"].(string)
		for member, inner := range value {
			places(inner, place+" "+kind+"."+member, into)
		}
	case []any:
		for _, inner := range value {
			places(inner, place+"[]", into)
		}
	default:
		into[fmt.Sprintf("%s %T", place, value)] = true
	}
}

// The events of every recorded stream make a reply with the members of the whole replies that providers sent, and
// what a stream counts for its memory is never less than what it holds.
func TestAStreamMakesAReplyOfTheSameFormAsAWholeOne(t *testing.T) {
	whole, joined := map[redaction.ReplyShape]map[string]bool{}, 0
	replies := recordedReplies(t)
	decode := func(reply recorded, body []byte) map[string]bool {
		var value any
		if err := json.Unmarshal(body, &value); err != nil {
			t.Fatalf("%s: %.300s: %v", reply.name, body, err)
		}
		into := map[string]bool{}
		places(value, "", into)
		return into
	}
	for _, reply := range replies {
		if reply.events == nil {
			if whole[reply.format] == nil {
				whole[reply.format] = map[string]bool{}
			}
			maps.Copy(whole[reply.format], decode(reply, reply.body))
		}
	}
	for _, reply := range replies {
		if reply.events == nil {
			continue
		}
		joined++
		stream, held := NewStream(reply.format, true), 0
		for _, event := range reply.events {
			grown, err := stream.Add(event)
			if err != nil || grown < 0 {
				t.Fatalf("%s: %s: %d, %v", reply.name, event, grown, err)
			}
			held += grown
		}
		body, unfinished := stream.End()
		if unfinished != nil {
			t.Errorf("%s: %v of a whole reply are unfinished", reply.name, unfinished)
		}
		if held < len(body) {
			t.Errorf("%s: %d bytes counted for a reply of %d", reply.name, held, len(body))
		}
		// The event that ends a Responses stream holds the whole response as its provider wrote it.
		if reply.format == redaction.ReplyResponses {
			continue
		}
		for place := range decode(reply, body) {
			// Claude's safeguards name each call by its ID, a call that was cut off leaves its input as text, and a
			// stream lists what a provider's filter says of each chunk.
			if !whole[reply.format][place] && !strings.Contains(place, ".safeguard_results") && !strings.Contains(place, ".content_filter_results[]") &&
				place != " message.content[] tool_use.input string" {
				t.Errorf("%s: no whole reply holds%s", reply.name, place)
			}
		}
	}
	if joined < 100 {
		t.Fatalf("joined only %d recorded streams", joined)
	}
}

// A stream can be read after any of its events, which gives what a stream that ended there would, with the texts that
// can still go on. Reading changes nothing of what later events make of it, and never lowers what it counts.
func TestAStreamIsReadBeforeItEnds(t *testing.T) {
	read := 0
	for _, reply := range recordedReplies(t) {
		if reply.events == nil {
			continue
		}
		watched, alone, counted, most := NewStream(reply.format, true), NewStream(reply.format, true), 0, 0
		if body, unfinished := watched.SoFar(); body != nil || unfinished != nil {
			t.Fatalf("%s: a stream without an event is %s, %v", reply.name, body, unfinished)
		}
		// A long stream is read as often as a short one.
		every := len(reply.events)/40 + 1
		for index, event := range reply.events {
			grown, err := watched.Add(event)
			if err != nil {
				t.Fatal(err)
			}
			expected, _ := alone.Add(event)
			counted, most = counted+grown, most+expected
			if index%every != 0 {
				continue
			}
			read++
			body, unfinished := watched.SoFar()
			want, _ := join(t, reply.name, reply.format, true, reply.events[:index+1]...)
			same(t, fmt.Sprintf("%s after event %d", reply.name, index), body, string(want))
			for _, path := range unfinished {
				if gjson.GetBytes(body, path).Type != gjson.String {
					t.Errorf("%s: no text at %s", reply.name, path)
				}
			}
		}
		body, _ := watched.End()
		if counted < most || counted < len(body) {
			t.Errorf("%s: %d bytes counted for a stream of %d that was read, and %d for one that was not", reply.name, counted, len(body), most)
		}
		want, _ := alone.End()
		same(t, reply.name, body, string(want))
	}
	if read < 1_000 {
		t.Fatalf("read only %d replies", read)
	}
	// What can go on is what has not ended, whether or not the reply failed.
	stream := NewStream(redaction.ReplyMessages, true)
	for _, step := range []struct{ event, unfinished string }{
		{`{"type":"message_start","message":{"id":"msg_1","content":[]}}`, ""},
		{`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`, ""},
		{`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}`, "content.0.text"},
		{`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t_1","name":"dial","input":{}}}`, "content.0.text"},
		{`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"to\":"}}`, "content.0.text content.1.input"},
		{`{"type":"content_block_stop","index":0}`, "content.1.input"},
		// Nothing can follow a complete input.
		{`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"1}"}}`, ""},
		{`{"type":"content_block_stop","index":1}`, ""},
	} {
		if _, err := stream.Add([]byte(step.event)); err != nil {
			t.Fatal(err)
		}
		if _, unfinished := stream.SoFar(); strings.Join(unfinished, " ") != step.unfinished {
			t.Errorf("after %s, %q can go on, want %q", step.event, unfinished, step.unfinished)
		}
	}
	body, _ := stream.End()
	same(t, "a tool's input that ended", body, `{"id":"msg_1","content":[{"type":"text","text":"Hi"},{"type":"tool_use","id":"t_1","name":"dial","input":{"to":1}}]}`)
}

// A Responses stream repeats the reply three times: in the pieces of its texts, in the items that ended and in the
// event that ends it. Each of them alone makes the same reply.
func TestEveryPartOfAResponsesStreamMakesTheSameReply(t *testing.T) {
	checked := 0
	for _, reply := range recordedReplies(t) {
		if reply.format != redaction.ReplyResponses || reply.events == nil {
			continue
		}
		var pieces, items [][]byte
		terminal, done := "", []string{}
		for _, event := range reply.events {
			switch kind := gjson.GetBytes(event, "type").Str; kind {
			case "response.completed", "response.incomplete":
				terminal = gjson.GetBytes(event, "response").Raw
			case "response.output_item.done":
				items = append(items, event)
				done = append(done, gjson.GetBytes(event, "item").Raw)
			default:
				pieces, items = append(pieces, event), append(items, event)
			}
		}
		if terminal == "" {
			continue
		}
		checked++
		output := func(events [][]byte) gjson.Result {
			body, _ := join(t, reply.name, reply.format, true, events...)
			return gjson.GetBytes(body, "output")
		}
		body, _ := join(t, reply.name, reply.format, true, reply.events...)
		same(t, reply.name, body, terminal)
		same(t, reply.name+", items", []byte(output(items).Raw), "["+strings.Join(done, ",")+"]")
		// What the pieces lack is only what an item states when it ends, such as its status.
		started := output(pieces).Array()
		if len(started) != len(done) {
			t.Fatalf("%s: %d items of %d", reply.name, len(started), len(done))
		}
		for index, item := range done {
			for _, path := range []string{"arguments", "input", "code", "content.#.text", "content.#.refusal", "summary.#.text", "action.commands", "output.#.stdout"} {
				got, want := started[index].Get(path), gjson.Get(item, path)
				if strings.Trim(want.Raw, `[]"`) == "" || reflect.DeepEqual(got.Value(), want.Value()) {
					continue
				}
				// Some texts come whole with their item: a program, a search for tools, and the arguments that
				// OpenAI encrypts.
				if kind := gjson.Get(item, "type").Str; kind == "program" || kind == "tool_search_call" || strings.HasPrefix(reply.name, "openai/agent-messages") {
					continue
				}
				t.Errorf("%s: %s of item %d is %.300s, want %.300s", reply.name, path, index, got.Raw, want.Raw)
			}
		}
	}
	if checked < 30 {
		t.Fatalf("checked only %d recorded streams", checked)
	}
}

// A stream that failed leaves what came before its error, with the places of the texts that more pieces could have
// continued. An error without anything before it stands alone.
func TestAFailedStreamKeepsWhatCameBeforeItsError(t *testing.T) {
	const (
		opened = `{"type":"response.created","response":{"id":"resp_1","status":"in_progress","error":null,"output":[]}}`
		ended  = `{"type":"message","id":"msg_1","status":"completed","content":[{"type":"output_text","text":"Dial"}]}`
	)
	for name, test := range map[string]struct {
		format     redaction.ReplyShape
		events     []string
		want       string
		unfinished string
	}{
		"a choice that ended and one that did not": {redaction.ReplyChat, []string{
			`{"id":"c_1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"},"finish_reason":null},{"index":1,"delta":{"role":"assistant","reasoning":"Hm","content":null}}]}`,
			`{"id":"c_1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":"stop"}]}`,
			`{"id":"c_1","choices":[{"index":1,"delta":{"tool_calls":[{"index":0,"id":"t_1","type":"function","function":{"name":"dial","arguments":"{\"to\":"}},{"index":1,"id":"t_2","type":"custom","custom":{"name":"note","input":"a"}}]}}]}`,
			`{"error":{"message":"Overloaded","code":"upstream_error"}}`},
			`{"id":"c_1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Hello"},"finish_reason":"stop"},` +
				`{"index":1,"message":{"role":"assistant","reasoning":"Hm","tool_calls":[{"index":0,"id":"t_1","type":"function","function":{"name":"dial","arguments":"{\"to\":"}},` +
				`{"index":1,"id":"t_2","type":"custom","custom":{"name":"note","input":"a"}}]}}],"error":{"message":"Overloaded","code":"upstream_error"}}`,
			"choices.1.message.reasoning choices.1.message.tool_calls.0.function.arguments choices.1.message.tool_calls.1.custom.input"},
		"items that ended and some that did not": {redaction.ReplyResponses, []string{opened,
			`{"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"msg_1","status":"in_progress","content":[]}}`,
			`{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"Di"}`,
			`{"type":"response.output_item.done","output_index":0,"item":` + ended + `}`,
			`{"type":"response.output_item.added","output_index":1,"item":{"type":"reasoning","id":"rs_1","summary":[]}}`,
			`{"type":"response.reasoning_summary_text.delta","output_index":1,"summary_index":1,"delta":"Then"}`,
			`{"type":"response.reasoning_summary_text.delta","output_index":1,"summary_index":0,"delta":"First"}`,
			`{"type":"response.output_item.added","output_index":2,"item":{"type":"custom_tool_call","id":"ctc_1","call_id":"t_1","name":"note","input":""}}`,
			`{"type":"response.custom_tool_call_input.delta","output_index":2,"delta":"SEL"}`,
			`{"type":"response.custom_tool_call_input.delta","output_index":2,"delta":"ECT"}`,
			`{"type":"response.output_item.added","output_index":3,"item":{"type":"shell_call","id":"sh_1","action":{"commands":[]}}}`,
			`{"type":"response.shell_call_command.delta","output_index":3,"command_index":0,"delta":"ls"}`,
			`{"type":"error","sequence_number":9,"error":{"message":"Overloaded","code":"upstream_error"}}`},
			`{"id":"resp_1","status":"failed","error":{"message":"Overloaded","code":"upstream_error"},"output":[` + ended +
				`,{"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"First"},{"type":"summary_text","text":"Then"}]},` +
				`{"type":"custom_tool_call","id":"ctc_1","call_id":"t_1","name":"note","input":"SELECT"},{"type":"shell_call","id":"sh_1","action":{"commands":["ls"]}}]}`,
			"output.1.summary.0.text output.1.summary.1.text output.2.input output.3.action.commands.0"},
		"a response that failed after its items": {redaction.ReplyResponses, []string{opened,
			`{"type":"response.output_item.done","output_index":0,"item":` + ended + `}`,
			`{"type":"response.failed","response":{"id":"resp_1","status":"failed","error":{"code":"server_error","message":"No"},"output":[]}}`},
			`{"id":"resp_1","status":"failed","error":{"code":"server_error","message":"No"},"output":[` + ended + `]}`, ""},
		"blocks that ended and one that did not": {redaction.ReplyMessages, []string{
			`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"stop_reason":null,"usage":{"input_tokens":3,"output_tokens":1}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t_1","name":"dial","input":{}}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"to\":"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"1}"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t_2","name":"dial","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"to\":"}}`,
			`{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"Hi"}}`,
			`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`},
			`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"tool_use","id":"t_1","name":"dial","input":{"to":1}},{"type":"tool_use","id":"t_2","name":"dial","input":"{\"to\":"},` +
				`{"type":"text","text":"Hi"}],"stop_reason":null,"usage":{"input_tokens":3,"output_tokens":1},"error":{"type":"overloaded_error","message":"Overloaded"}}`,
			"content.1.input content.2.text"},
		"only an error of Chat Completions": {redaction.ReplyChat, []string{`{"error":{"message":"No"}}`}, `{"error":{"message":"No"}}`, ""},
		"only an error of Responses":        {redaction.ReplyResponses, []string{`{"type":"error","sequence_number":0,"error":{"message":"No"}}`}, `{"error":{"message":"No"}}`, ""},
		"only an error of Claude":           {redaction.ReplyMessages, []string{`{"type":"error","error":{"message":"No"}}`}, `{"type":"error","error":{"message":"No"}}`, ""},
	} {
		events := make([][]byte, len(test.events))
		for index, event := range test.events {
			events[index] = []byte(event)
		}
		got, unfinished := join(t, name, test.format, false, events...)
		same(t, name, got, test.want)
		if unfinished != test.unfinished {
			t.Errorf("%s: unfinished %s, want %s", name, unfinished, test.unfinished)
		}
		for _, path := range strings.Fields(unfinished) {
			if gjson.GetBytes(got, path).Str == "" {
				t.Errorf("%s: no text at %s", name, path)
			}
		}
	}
	if got, _ := join(t, "a stream without an event", redaction.ReplyChat, false); got != nil {
		t.Errorf("a stream without an event is %s", got)
	}
}

// A whole reply that the client did not get becomes what a failed stream leaves of one: the reply with the error, and
// on Responses with the status of a response that failed.
func TestAWholeReplyTakesItsError(t *testing.T) {
	for format, test := range map[redaction.ReplyShape]struct{ reply, answer, want string }{
		redaction.ReplyChat: {`{"id":"c_1","choices":[{"index":0,"message":{"content":"Hi"},"finish_reason":"stop"}]}`, `{"error":{"message":"No","code":"screening_refused"}}`,
			`{"id":"c_1","choices":[{"index":0,"message":{"content":"Hi"},"finish_reason":"stop"}],"error":{"message":"No","code":"screening_refused"}}`},
		redaction.ReplyResponses: {`{"id":"resp_1","status":"completed","error":null,"output":[]}`, `{"error":{"message":"No"}}`,
			`{"id":"resp_1","status":"failed","error":{"message":"No"},"output":[]}`},
		redaction.ReplyMessages: {`{"id":"msg_1","type":"message","content":[{"type":"text","text":"Hi"}],"stop_reason":"end_turn"}`, `{"type":"error","error":{"type":"invalid_request_error","message":"No"},"request_id":"r"}`,
			`{"id":"msg_1","type":"message","content":[{"type":"text","text":"Hi"}],"stop_reason":"end_turn","error":{"type":"invalid_request_error","message":"No"}}`},
	} {
		got, err := Failed([]byte(test.reply), format, []byte(test.answer))
		if err != nil {
			t.Fatal(err)
		}
		same(t, "a reply with its error", got, test.want)
	}
}

// What the interfaces send in pieces beside texts, and what this release does not know.
func TestAStreamJoinsEveryKindOfPiece(t *testing.T) {
	const digest = `"size":5,"sha512":"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"}`
	for name, test := range map[string]struct {
		format redaction.ReplyShape
		files  bool
		events []string
		want   string
	}{
		"a described image beside text": {redaction.ReplyChat, false, []string{
			`{"choices":[{"index":0,"delta":{"content":"Here"}}]}`, `{"choices":[{"index":0,"delta":{"content":".","images":[{"index":0,"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"images":[{"index":0,"type":"image_url","image_url":{"url":"https://example.com/b.png"}}]}}]}`},
			`{"object":"chat.completion","choices":[{"index":0,"message":{"content":"Here.","images":[{"index":0,"type":"image_url","image_url":{"url":{"media_type":"image/png",` + digest + `}},{"index":0,"type":"image_url","image_url":{"url":"https://example.com/b.png"}}]}}]}`},
		"what each chunk repeats, and what comes with one": {redaction.ReplyChat, true, []string{
			`{"id":"","created":0,"model":"","object":"","system_fingerprint":"","choices":[],"prompt_filter_results":[{"prompt_index":0}]}`,
			`{"id":"c_1","created":5,"model":"m","system_fingerprint":"","choices":[{"index":0,"delta":{"role":"assistant","content":"a","refusal":null},"logprobs":{"content":[{"token":"a"}],"refusal":null},"finish_reason":null}],"usage":null}`,
			`{"id":"c_2","created":6,"model":"n","system_fingerprint":"fp","choices":[{"index":0,"delta":{"role":"assistant","content":"b","annotations":[{"type":"url_citation"}]},"logprobs":{"content":[{"token":"b"}]},"content_filter_results":{"hate":{"filtered":false}}}],"usage":{"prompt_tokens":1}}`,
			`{"id":"c_1","service_tier":"default","choices":[{"index":0,"delta":{"annotations":[{"type":"file"}]},"content_filter_results":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2},"diagnostics":null}`},
			`{"id":"c_1","created":5,"model":"m","system_fingerprint":"fp","object":"chat.completion","prompt_filter_results":[{"prompt_index":0}],"service_tier":"default","usage":{"prompt_tokens":1,"completion_tokens":2},` +
				`"choices":[{"index":0,"message":{"role":"assistant","content":"ab","annotations":[{"type":"url_citation"},{"type":"file"}]},"logprobs":{"content":[{"token":"a"},{"token":"b"}]},` +
				`"content_filter_results":[{"hate":{"filtered":false}},{}],"finish_reason":"stop"}]}`},
		"calls that repeat their names empty": {redaction.ReplyChat, true, []string{
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"t_1","type":"function","function":{"name":"dial","arguments":""},"cache_control":{"type":"ephemeral"}},{"index":1,"id":"t_2","type":"custom","custom":{"name":"note","input":""}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"","type":"function","function":{"name":"","arguments":"{}"}},{"index":1,"custom":{"input":"a"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"reasoning_details":[{"index":0,"type":"reasoning.text","text":"Hm"}]}}]}`,
			`{"choices":[{"index":0,"delta":{"reasoning_details":[{"index":0,"type":"reasoning.text","text":".","signature":"sig"},{"index":1,"type":"reasoning.encrypted","data":"abc"}]}}]}`},
			`{"object":"chat.completion","choices":[{"index":0,"message":{"tool_calls":[{"index":0,"id":"t_1","type":"function","function":{"name":"dial","arguments":"{}"},"cache_control":{"type":"ephemeral"}},` +
				`{"index":1,"id":"t_2","type":"custom","custom":{"name":"note","input":"a"}}],"reasoning_details":[{"index":0,"type":"reasoning.text","text":"Hm.","signature":"sig"},{"index":1,"type":"reasoning.encrypted","data":"abc"}]}}]}`},
		"choices and calls that come out of order": {redaction.ReplyChat, true, []string{
			`{"choices":[{"index":10,"delta":{"content":"k"}},{"index":2,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"{"}}]}}]}`,
			`{"choices":[{"index":2,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"[]"}},{"index":1,"function":{"arguments":"}"}}]}}]}`},
			`{"object":"chat.completion","choices":[{"index":2,"message":{"tool_calls":[{"index":0,"function":{"arguments":"[]"}},{"index":1,"function":{"arguments":"{}"}}]}},{"index":10,"message":{"content":"k"}}]}`},
		"escapes between two pieces": {redaction.ReplyChat, true, []string{
			`{"choices":[{"index":0,"delta":{"content":"a\n\ud83d"}}]}`, `{"choices":[{"index":0,"delta":{"content":"\ude00\"b"}}]}`},
			`{"object":"chat.completion","choices":[{"index":0,"message":{"content":"a\n\ud83d\ude00\"b"}}]}`},
		"citations, signatures and what follows a message": {redaction.ReplyMessages, true, []string{
			`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":1}}}`,
			`{"type":"ping"}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Hm"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"","citations":[]}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"citations_delta","citation":{"cited_text":"a"}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"x"}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"citations_delta","citation":{"cited_text":"b"}}}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":9,"cache_read_input_tokens":null},"context_management":{"applied_edits":[]}}`,
			`{"type":"message_stop","amazon-bedrock-invocationMetrics":{"inputTokenCount":3}}`},
			`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"thinking","thinking":"Hm","signature":"sig"},{"type":"text","text":"x","citations":[{"cited_text":"a"},{"cited_text":"b"}]}],` +
				`"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":9},"context_management":{"applied_edits":[]},"amazon-bedrock-invocationMetrics":{"inputTokenCount":3}}`},
		"a message that starts with a block, and inputs that are no objects": {redaction.ReplyMessages, true, []string{
			`{"type":"message_start","message":{"id":"msg_1","content":[{"type":"text","text":"a"}],"usage":null}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"b"}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t_1","name":"x","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":""}}`,
			`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t_2","name":"x","input":{}}}`,
			`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"[1]"}}`,
			`{"type":"message_delta","usage":{"output_tokens":9}}`},
			`{"id":"msg_1","content":[{"type":"text","text":"ab"},{"type":"tool_use","id":"t_1","name":"x","input":{}},{"type":"tool_use","id":"t_2","name":"x","input":"[1]"}],"usage":{"output_tokens":9}}`},
		"a compaction and an unknown delta": {redaction.ReplyMessages, true, []string{
			`{"type":"message_start","message":{"id":"msg_1","content":[]}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"compaction","content":null}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"compaction_delta","content":"Summary","encrypted_content":"sealed"}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"future"}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"future_delta","words":"+44 20 "}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"future_delta","words":"7123 4567"}}`,
			`{"type":"future_event","text":"x"}`},
			`{"id":"msg_1","content":[{"type":"compaction","content":"Summary","encrypted_content":"sealed"},{"type":"future","words":"+44 20 7123 4567"}]}`},
		"a shell that runs and a patch": {redaction.ReplyResponses, true, []string{
			`{"type":"response.output_item.added","output_index":0,"item":{"type":"shell_call","id":"sh_1","action":{"commands":[],"timeout_ms":null}}}`,
			`{"type":"response.shell_call_command.added","output_index":0,"command_index":0,"command":""}`,
			`{"type":"response.shell_call_command.delta","output_index":0,"command_index":0,"delta":"echo"}`,
			`{"type":"response.shell_call_command.delta","output_index":0,"command_index":1,"delta":"ls"}`,
			`{"type":"response.shell_call_command.delta","output_index":0,"command_index":0,"delta":" 1"}`,
			`{"type":"response.output_item.added","output_index":1,"item":{"type":"shell_call_output","id":"sho_1","output":[]}}`,
			`{"type":"response.shell_call_output_content.delta","output_index":1,"command_index":0,"delta":{"stdout":"1"}}`,
			`{"type":"response.shell_call_output_content.delta","output_index":1,"command_index":0,"delta":{"stdout":"\n","stderr":"no"}}`,
			`{"type":"response.output_item.added","output_index":2,"item":{"type":"apply_patch_call","id":"apc_1","operation":{"type":"create_file","path":"a.md","diff":""}}}`,
			`{"type":"response.apply_patch_call_operation_diff.delta","output_index":2,"delta":"+a"}`,
			`{"type":"response.apply_patch_call_operation_diff.delta","output_index":2,"delta":"\n"}`},
			`{"output":[{"type":"shell_call","id":"sh_1","action":{"commands":["echo 1","ls"],"timeout_ms":null}},{"type":"shell_call_output","id":"sho_1","output":[{"stdout":"1\n","stderr":"no"}]},` +
				`{"type":"apply_patch_call","id":"apc_1","operation":{"type":"create_file","path":"a.md","diff":"+a\n"}}]}`},
		"a stream cut before its response": {redaction.ReplyResponses, true, []string{
			`{"type":"response.created","response":{"id":"resp_1","status":"in_progress","output":[]}}`,
			`{"type":"response.output_item.added","output_index":0,"item":{"type":"code_interpreter_call","id":"ci_1","code":""}}`,
			`{"type":"response.code_interpreter_call_code.delta","output_index":0,"delta":"pri"}`,
			`{"type":"response.code_interpreter_call_code.delta","output_index":0,"delta":"nt()"}`,
			`{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"without its item"}`,
			`{"type":"response.future.delta","output_index":0,"delta":"x"}`},
			`{"id":"resp_1","status":"in_progress","output":[{"type":"code_interpreter_call","id":"ci_1","code":"print()"},{"content":[{"type":"output_text","text":"without its item"}]}]}`},
	} {
		events := make([][]byte, len(test.events))
		for index, event := range test.events {
			events[index] = []byte(event)
		}
		got, _ := join(t, name, test.format, test.files, events...)
		same(t, name, got, test.want)
	}
}

// A stream keeps nothing of the events that it gets, whose memory the gateway uses again.
func TestAStreamCopiesWhatItKeeps(t *testing.T) {
	for _, reply := range recordedReplies(t) {
		if reply.events == nil {
			continue
		}
		stream := NewStream(reply.format, true)
		for _, event := range reply.events {
			borrowed := bytes.Clone(event)
			if _, err := stream.Add(borrowed); err != nil {
				t.Fatal(err)
			}
			clear(borrowed)
		}
		if body, _ := stream.End(); !json.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
			t.Fatalf("%s: %.300q", reply.name, body)
		}
	}
	for _, event := range []string{``, `[]`, `{"choices":`} {
		if _, err := NewStream(redaction.ReplyChat, false).Add([]byte(event)); err == nil {
			t.Errorf("%q is an event", event)
		}
	}
}
