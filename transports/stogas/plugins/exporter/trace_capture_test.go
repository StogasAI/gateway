package exporter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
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

// A trace export holds every text of a reply. The replies are the ones that providers sent in
// the recorded exchanges, whole and streamed, so a kind of output that a provider adds shows
// here as soon as a capture records it.
func TestTraceExportKeepsEveryTextOfRecordedReplies(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "provider", "*", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no provider captures: %v", err)
	}
	checked := 0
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
			want := map[string]bool{}
			bodies := &traceBodies{}
			if len(exchange.Response.Events) > 0 {
				for _, event := range exchange.Response.Events {
					if requestInterface == "chat_completions" {
						// A client gets a chunk as core reads it, which joins the parts in which Mistral's
						// models stream their content.
						chunk := &schemas.BifrostChatResponse{}
						if err := schemas.Unmarshal(event, chunk); err != nil {
							t.Fatalf("%s %q: %v", file, exchange.Name, err)
						}
						event, _ = schemas.Marshal(chunk)
					}
					bodies.events = append(bodies.events, event)
				}
				if !streamedTextLeaves(exchange.Response.Events, requestInterface, want) {
					continue
				}
			} else {
				bodies.response = exchange.Response.Body
				var reply map[string]any
				if json.Unmarshal(exchange.Response.Body, &reply) != nil {
					continue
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
				continue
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
				t.Errorf("%s %q: the export lacks %d texts of the reply: %q", file, exchange.Name, len(missing), missing)
			}
		}
	}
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
		for index := len(events) - 1; index >= 0; index-- {
			var event struct {
				Type     string         `json:"type"`
				Response map[string]any `json:"response"`
			}
			if json.Unmarshal(events[index], &event) != nil {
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
