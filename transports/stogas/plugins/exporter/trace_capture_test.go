package exporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

// recordedReply is one exchange of a provider capture, as the gateway's own tests read them.
type recordedReply struct {
	Name    string `json:"name"`
	Request struct {
		Path string `json:"path"`
	} `json:"request"`
	Response struct {
		Status int               `json:"status"`
		Body   json.RawMessage   `json:"body"`
		Events []json.RawMessage `json:"events"`
	} `json:"response"`
}

// replyKeysWithoutText are the members of a reply that an export does not repeat: what an object
// is and why a reply ended, which the conventions name in their own words, and the IDs, states and
// positions of items, which hold no content.
var replyKeysWithoutText = map[string]bool{
	"type": true, "role": true, "status": true, "object": true, "id": true, "index": true,
	"finish_reason": true, "stop_reason": true,
}

// textLeaves adds every string of value to leaves, and of a reply only those that hold content.
// A string that is itself a JSON object or array, as the arguments of a tool call are, counts by
// its own strings, because an export holds such arguments as a value.
func textLeaves(value any, key string, reply bool, leaves map[string]bool) {
	switch value := value.(type) {
	case map[string]any:
		for member, inner := range value {
			textLeaves(inner, member, reply, leaves)
		}
	case []any:
		for _, inner := range value {
			textLeaves(inner, key, reply, leaves)
		}
	case string:
		if reply && replyKeysWithoutText[key] || value == "" {
			return
		}
		if trimmed := strings.TrimSpace(value); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var inner any
			if json.Unmarshal([]byte(trimmed), &inner) == nil {
				textLeaves(inner, "", reply, leaves)
				return
			}
		}
		leaves[value] = true
	}
}

// chatReplyOfCore is a Chat Completions reply, or a chunk of one, as a client gets it: with what core reads
// of it, which joins the parts in which Mistral's models stream their content.
func chatReplyOfCore(t *testing.T, name string, raw []byte) []byte {
	t.Helper()
	reply := &schemas.BifrostChatResponse{}
	if err := schemas.Unmarshal(raw, reply); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	encoded, err := schemas.Marshal(reply)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return encoded
}

// recordedReplies calls visit with each successful reply of the recorded exchanges, whole or streamed.
func recordedReplies(t *testing.T, visit func(name, requestInterface string, exchange recordedReply, bodies *traceBodies)) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "provider", "*", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no provider captures: %v", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var capture struct {
			Exchanges []recordedReply `json:"exchanges"`
		}
		if err := json.Unmarshal(data, &capture); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, exchange := range capture.Exchanges {
			var requestInterface string
			switch path := exchange.Request.Path; {
			case strings.HasSuffix(path, "/chat/completions"):
				requestInterface, _ = billing.RequestShape(string(schemas.ChatCompletionRequest))
			case strings.HasSuffix(path, "/responses"):
				requestInterface, _ = billing.RequestShape(string(schemas.ResponsesRequest))
			case strings.HasSuffix(path, "/v1/messages"):
				requestInterface = "messages"
			default:
				continue
			}
			if exchange.Response.Status != 200 {
				continue
			}
			name, bodies := fmt.Sprintf("%s %q", file, exchange.Name), &traceBodies{}
			for _, event := range exchange.Response.Events {
				if requestInterface == "chat_completions" {
					event = chatReplyOfCore(t, name, event)
				}
				bodies.events = append(bodies.events, event)
			}
			if len(bodies.events) == 0 {
				bodies.response = exchange.Response.Body
			}
			visit(name, requestInterface, exchange, bodies)
		}
	}
}

// A trace export holds every text of a reply. The replies are the ones that providers sent in
// the recorded exchanges, whole and streamed, so a kind of output that a provider adds shows
// here as soon as a capture records it.
func TestTraceExportKeepsEveryTextOfRecordedReplies(t *testing.T) {
	checked := 0
	recordedReplies(t, func(name, requestInterface string, exchange recordedReply, bodies *traceBodies) {
		want := map[string]bool{}
		if len(exchange.Response.Events) > 0 {
			if !streamedTextLeaves(exchange.Response.Events, requestInterface, want) {
				return
			}
		} else {
			var reply map[string]any
			if json.Unmarshal(exchange.Response.Body, &reply) != nil {
				return
			}
			switch requestInterface {
			case "responses":
				textLeaves(reply["output"], "", true, want)
			case "messages":
				textLeaves(reply["content"], "", true, want)
			default:
				textLeaves(reply["choices"], "", true, want)
			}
		}
		if len(want) == 0 {
			return
		}
		event := traceEvent()
		event.Interface = requestInterface
		trace := encodeTrace(t, conventions141, event, `{}`, Trace{}, bodies)
		got := map[string]bool{}
		textLeaves(messages(t, trace, "gen_ai.output.messages"), "", false, got)
		exported := make([]string, 0, len(got))
		for leaf := range got {
			exported = append(exported, leaf)
		}
		all := strings.Join(exported, "\x00")
		var missing []string
		for leaf := range want {
			if !strings.Contains(all, leaf) {
				if len(leaf) > 120 {
					leaf = leaf[:120] + "…"
				}
				missing = append(missing, leaf)
			}
		}
		checked++
		if len(missing) > 0 {
			sort.Strings(missing)
			t.Errorf("%s: the export lacks %d texts of the reply: %q", name, len(missing), missing)
		}
	})
	if checked < 50 {
		t.Fatalf("checked only %d recorded replies", checked)
	}
}

// replyKeysWithoutValues are the members of a reply whose strings a redaction leaves as they are: words of
// the protocol, identifiers, and what only a provider reads.
var replyKeysWithoutValues = map[string]bool{
	"type": true, "role": true, "id": true, "model": true, "object": true, "service_tier": true, "status": true, "name": true,
	"speed": true, "inference_geo": true, "traffic_type": true, "weight_version": true, "mode": true, "verbosity": true, "truncation": true,
	"finish_reason": true, "stop_reason": true, "context_compression": true, "version": true, "signature": true, "tool_use_id": true,
	"severity": true, "phase": true, "encrypted_content": true, "encrypted_index": true, "call_id": true, "execution": true, "cyber": true,
	"obfuscation": true, "media_type": true, "tool_choice": true, "file_id": true, "source_type": true, "payer": true, "effort": true,
	"tool_id": true, "tool_name": true, "serving_pipereplica": true, "caller_id": true, "item_id": true, "namespace": true, "fingerprint": true, "system_fingerprint": true,
	"toolset_name": true, "container_id": true, "background": true, "syntax": true, "vector_store_ids": true, "server_name": true, "required": true,
	"search_context_size": true, "search_content_types": true, "file_ids": true, "prompt_cache_retention": true, "partial_image_b64": true,
	"$id": true, "$ref": true,
}

// replyPlacesWithoutValues are those of members whose names hold text elsewhere: settings, the protocol's
// reasons, and the files of a reply, which an export describes.
var replyPlacesWithoutValues = []string{
	"reasoning.context", "reasoning.summary", "incomplete_details.reason", "cache_miss.reason", "input_transformations reasoning.action",
	"input_transformations reasoning.reason", "image_generation_call.action", "image_generation_call.result", "code_interpreter_call.outputs image.url",
	"video_read_call.modalities", "video_read_call_output.output.frames.image_url", "video_read_call_output.output.audio.audio_url",
}

// replyTexts adds the strings of value to texts under their places. The pieces of a streamed text have one
// place, which the numbers beside them name.
func replyTexts(value any, place, key string, texts map[string]*strings.Builder) {
	switch value := value.(type) {
	case map[string]any:
		for _, name := range []string{"type", "index", "output_index", "content_index", "summary_index", "command_index"} {
			if value[name] != nil {
				place += fmt.Sprint(" ", value[name])
			}
		}
		for member, inner := range value {
			replyTexts(inner, place+"."+member, member, texts)
		}
	case []any:
		for _, inner := range value {
			replyTexts(inner, place, key, texts)
		}
	case string:
		if replyKeysWithoutValues[key] || slices.ContainsFunc(replyPlacesWithoutValues, func(end string) bool { return strings.HasSuffix(place, end) }) {
			return
		}
		if texts[place] == nil {
			texts[place] = &strings.Builder{}
		} else if !strings.Contains(place, "delta") {
			texts[place].WriteByte('\n')
		}
		texts[place].WriteString(value)
	}
}

// longWord finds the words that the test redacts, and jsonEscape an escape in a JSON text.
var longWord, jsonEscape = regexp.MustCompile(`[A-Za-z]{5,}`), regexp.MustCompile(`\\+[bfnrtu]`)

// An export holds no text that a redaction of replies matches, wherever a reply holds it: in the pieces of
// a stream, in the events that repeat them, in tool calls, sources and log probabilities. The replies are the
// recorded ones, so a member that a provider adds shows here as soon as a capture records it.
func TestAnExportOfARecordedReplyHoldsNoRedactedValue(t *testing.T) {
	formats := map[string]redaction.ReplyShape{"chat_completions": redaction.ReplyChat, "responses": redaction.ReplyResponses, "messages": redaction.ReplyMessages}
	unlimited := func(int) error { return nil }
	checked := 0
	recordedReplies(t, func(name, requestInterface string, _ recordedReply, bodies *traceBodies) {
		read := func(exchange *redaction.Exchange) map[string]string {
			texts, joined := map[string]*strings.Builder{}, map[string]string{}
			for _, raw := range append(exchange.Events[:len(exchange.Events):len(exchange.Events)], exchange.Response) {
				var value any
				if len(raw) > 0 && json.Unmarshal(raw, &value) == nil {
					replyTexts(value, "", "", texts)
				}
			}
			for place, text := range texts {
				// The letter of an escape in a call's arguments belongs to no word.
				joined[place] = jsonEscape.ReplaceAllString(text.String(), " ")
			}
			return joined
		}
		exchange := &redaction.Exchange{Response: bodies.response, Events: bodies.events, Format: formats[requestInterface]}
		if exchange.Format == redaction.ReplyChat && len(exchange.Response) > 0 {
			exchange.Response = chatReplyOfCore(t, name, exchange.Response)
		}
		words := map[string]bool{}
		for _, text := range read(exchange) {
			longest := ""
			for _, word := range longWord.FindAllString(text, -1) {
				if len(word) > len(longest) && len(word) <= redaction.MaxLiteralBytes {
					longest = word
				}
			}
			if longest != "" {
				words[longest] = true
			}
		}
		if len(words) == 0 {
			return
		}
		whole := false
		options := redaction.Options{Parts: redaction.RequestParts | redaction.PartsOf(redaction.PartResponse)}
		for word := range words {
			options.Literals = append(options.Literals, redaction.Literal{Text: word, WholeWord: &whole})
		}
		policy, err := redaction.CompilePolicy(options)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := exchange.Redact(policy.ForExports(), false, unlimited, func() error { return nil }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		checked++
		for place, text := range read(exchange) {
			for word := range words {
				if strings.Contains(text, word) {
					t.Errorf("%s: the export holds %q at%s", name, word, place)
				}
			}
		}
	})
	if checked < 50 {
		t.Fatalf("checked only %d recorded replies", checked)
	}
}

// streamedTextLeaves adds the texts of a recorded stream to leaves: those of the response that
// the event that ends a Responses stream holds, the joined deltas of a Chat Completions stream,
// and the blocks of Claude's stream with their joined deltas. It reports false for a stream that
// it cannot read whole.
func streamedTextLeaves(events []json.RawMessage, requestInterface string, leaves map[string]bool) bool {
	joined := map[string]*strings.Builder{}
	add := func(key, text string) {
		if joined[key] == nil {
			joined[key] = &strings.Builder{}
		}
		joined[key].WriteString(text)
	}
	switch requestInterface {
	case "responses":
		for _, raw := range slices.Backward(events) {
			var event struct {
				Type     string         `json:"type"`
				Response map[string]any `json:"response"`
			}
			if json.Unmarshal(raw, &event) != nil {
				continue
			}
			switch event.Type {
			case "response.completed", "response.incomplete", "response.failed":
				textLeaves(event.Response["output"], "", true, leaves)
				return true
			}
		}
		return false
	case "messages":
		for _, raw := range events {
			var event struct {
				Type  string         `json:"type"`
				Index int            `json:"index"`
				Block map[string]any `json:"content_block"`
				Delta map[string]any `json:"delta"`
			}
			if json.Unmarshal(raw, &event) != nil {
				continue
			}
			switch event.Type {
			case "content_block_start":
				textLeaves(event.Block, "", true, leaves)
			case "content_block_delta":
				for key, value := range event.Delta {
					if text, ok := value.(string); ok && key != "type" && key != "signature" {
						add(strconv.Itoa(event.Index)+key, text)
					} else {
						textLeaves(value, key, true, leaves)
					}
				}
			}
		}
	default:
		for _, raw := range events {
			var chunk struct {
				Choices []struct {
					Index int            `json:"index"`
					Delta map[string]any `json:"delta"`
				} `json:"choices"`
			}
			if json.Unmarshal(raw, &chunk) != nil {
				continue
			}
			for _, choice := range chunk.Choices {
				prefix := strconv.Itoa(choice.Index)
				for key, value := range choice.Delta {
					switch value := value.(type) {
					case string:
						if !replyKeysWithoutText[key] {
							add(prefix+key, value)
						}
					case []any:
						if key == "content" {
							for _, part := range value {
								part, _ := part.(map[string]any)
								text, _ := part["text"].(string)
								add(prefix+key, text)
								pieces, _ := part["thinking"].([]any)
								for _, piece := range pieces {
									piece, _ := piece.(map[string]any)
									text, _ := piece["text"].(string)
									add(prefix+"reasoning", text)
								}
							}
							continue
						}
						if key != "tool_calls" {
							textLeaves(value, key, true, leaves)
							continue
						}
						for _, call := range value {
							call, _ := call.(map[string]any)
							function, _ := call["function"].(map[string]any)
							position, _ := call["index"].(float64)
							// A provider may repeat a call's name in every chunk.
							if name, _ := function["name"].(string); name != "" {
								leaves[name] = true
							}
							arguments, _ := function["arguments"].(string)
							add(prefix+"tool"+strconv.Itoa(int(position)), arguments)
						}
					default:
						textLeaves(value, key, true, leaves)
					}
				}
			}
		}
	}
	for _, text := range joined {
		textLeaves(text.String(), "", true, leaves)
	}
	return true
}
