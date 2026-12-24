package stogas

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/schemaforms"
	"github.com/tidwall/gjson"
)

// geminiUsage is the usage that the replies of these tests report, 9 tokens of input and 4 of output.
const geminiUsage = `"usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":4,"totalTokenCount":13}`

// geminiEvent is a whole reply of Gemini's, or an event of its stream, with the given fields.
func geminiEvent(fields ...string) string {
	return `{` + strings.Join(append(fields, `"modelVersion":"gemini-3.8-flash"`, `"responseId":"reply_1"`), ",") + `}`
}

// geminiCandidate is the field of a reply's candidate with these parts, which ended for finish or goes on.
func geminiCandidate(finish string, parts ...string) string {
	candidate := `"candidates":[{"content":{"role":"model","parts":[` + strings.Join(parts, ",") + `]},"index":0`
	if finish != "" {
		candidate += `,"finishReason":"` + finish + `"`
	}
	return candidate + `}]`
}

// geminiRequestWithTool asks both interfaces the same, with a function that Gemini can call.
func geminiRequestWithTool(deployment, path string, stream bool) string {
	body := `{"model":"` + deployment + `","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look","parameters":{"type":"object","properties":{"at":{"type":"string"}}}}}]`
	if path == geminiResponsesPath {
		body = `{"model":"` + deployment + `","input":"hi","tools":[{"type":"function","name":"look","parameters":{"type":"object","properties":{"at":{"type":"string"}}}}]`
	}
	if stream {
		body += `,"stream":true`
	}
	return body + `}`
}

// view is what a client reads of a call: the text, the calls, why the reply ended and its usage. Whole or
// streamed, a reply reads the same. A call that failed ends with its outcome, after what the client had
// read, and with the usage that it is charged for.
func (c geminiCall) view(refused error) string {
	var text strings.Builder
	var calls []string
	end, usage := "", ""
	call := func(name *string, arguments string) {
		if name != nil && *name != "" {
			calls = append(calls, *name)
		}
		calls[len(calls)-1] += arguments
	}
	count := func(reported *schemas.BifrostLLMUsage) {
		if reported != nil {
			usage = fmt.Sprintf("%d+%d", reported.PromptTokens, reported.CompletionTokens)
		}
	}
	response := func(reply *schemas.BifrostResponsesResponse) {
		end = *reply.Status
		if reply.IncompleteDetails != nil {
			end += ": " + reply.IncompleteDetails.Reason
		}
		if reply.Usage != nil {
			usage = fmt.Sprintf("%d+%d", reply.Usage.InputTokens, reply.Usage.OutputTokens)
		}
	}
	if c.reply != nil && c.reply.ChatResponse != nil {
		choice := c.reply.ChatResponse.Choices[0]
		if content := choice.ChatNonStreamResponseChoice.Message.Content; content != nil {
			text.WriteString(stringValue(content.ContentStr))
		}
		if assistant := choice.ChatNonStreamResponseChoice.Message.ChatAssistantMessage; assistant != nil {
			for _, one := range assistant.ToolCalls {
				call(one.Function.Name, one.Function.Arguments)
			}
		}
		end = *choice.FinishReason
		count(c.reply.ChatResponse.Usage)
	}
	if c.reply != nil && c.reply.ResponsesResponse != nil {
		for _, item := range c.reply.ResponsesResponse.Output {
			switch *item.Type {
			case schemas.ResponsesMessageTypeMessage:
				for _, block := range item.Content.ContentBlocks {
					text.WriteString(*block.Text)
				}
			case schemas.ResponsesMessageTypeFunctionCall:
				call(item.ResponsesToolMessage.Name, *item.ResponsesToolMessage.Arguments)
			}
		}
		response(c.reply.ResponsesResponse)
	}
	for _, chunk := range c.chunks {
		if reply := chunk.BifrostChatResponse; reply != nil {
			count(reply.Usage)
			for _, choice := range reply.Choices {
				text.WriteString(stringValue(choice.ChatStreamResponseChoice.Delta.Content))
				for _, one := range choice.ChatStreamResponseChoice.Delta.ToolCalls {
					call(one.Function.Name, one.Function.Arguments)
				}
				if choice.FinishReason != nil {
					end = *choice.FinishReason
				}
			}
		}
		if event := chunk.BifrostResponsesStreamResponse; event != nil {
			switch event.Type {
			case schemas.ResponsesStreamResponseTypeOutputTextDelta:
				text.WriteString(*event.Delta)
			case schemas.ResponsesStreamResponseTypeOutputItemDone:
				if *event.Item.Type == schemas.ResponsesMessageTypeFunctionCall {
					call(event.Item.ResponsesToolMessage.Name, *event.Item.ResponsesToolMessage.Arguments)
				}
			case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete:
				response(event.Response)
			}
		}
	}
	if refused != nil {
		end, usage = refused.Error(), ""
		if signals := c.state.Signals; signals != nil {
			usage = fmt.Sprintf("%d+%d", signals.PromptTokens(), signals.CompletionTokens())
		}
	}
	if c.failure != nil {
		end, usage = string(outcome.Of(c.failure)), ""
		count(c.failure.ExtraFields.BilledUsage)
	}
	return strings.Join(slices.DeleteFunc(append(append([]string{text.String()}, calls...), end, usage), func(piece string) bool { return piece == "" }), " | ")
}

// geminiClient writes a recorded request of one turn as a client of an interface would, or returns "" where the
// interface cannot state it: Gemini's own tools are on Responses alone, and a seed and stop sequences on Chat
// Completions.
func geminiClient(t *testing.T, recorded providerExchange, path string) string {
	t.Helper()
	var asked struct {
		Model    string
		Contents []struct {
			Role  string
			Parts []struct {
				Text                 string
				InlineData, FileData *struct{ Data, FileURI, MimeType string }
			}
		}
		GenerationConfig struct {
			MaxOutputTokens    int
			Temperature, TopP  *float64
			Seed               *int
			StopSequences      []string
			ResponseJSONSchema json.RawMessage
			ThinkingConfig     struct {
				IncludeThoughts bool
				ThinkingLevel   string
			}
		}
		ServiceTier string
		Tools       []map[string]json.RawMessage
	}
	if err := json.Unmarshal(recorded.Request.Body, &asked); err != nil {
		t.Fatal(err)
	}
	chat, config := path == geminiChatPath, asked.GenerationConfig
	ownTools := slices.ContainsFunc(asked.Tools, func(tool map[string]json.RawMessage) bool { return tool["functionDeclarations"] == nil })
	if chat && ownTools || !chat && (config.Seed != nil || config.StopSequences != nil) {
		return ""
	}
	quoted := func(value any) string { return encodeJSON(t, value) }
	var turns []string
	for _, content := range asked.Contents {
		var parts []string
		for _, part := range content.Parts {
			kind := map[bool]string{true: "text", false: "input_text"}[chat]
			if content.Role == "model" && !chat {
				kind = "output_text"
			}
			written := `{"type":"` + kind + `","text":` + quoted(part.Text) + `}`
			if file := cmp.Or(part.InlineData, part.FileData); file != nil {
				url := cmp.Or(file.FileURI, "data:"+file.MimeType+";base64,"+file.Data)
				form := map[string][2]string{
					"image": {`{"type":"image_url","image_url":{"url":%[1]s}}`, `{"type":"input_image","image_url":%[1]s}`},
					"video": {`{"type":"video_url","video_url":{"url":%[1]s}}`, `{"type":"input_video","video_url":%[1]s}`},
					"audio": {`{"type":"input_audio","input_audio":{"data":%[2]s,"format":"wav"}}`, `{"type":"input_audio","audio_url":%[1]s}`},
				}[strings.Split(file.MimeType, "/")[0]]
				if form[0] == "" {
					form = [2]string{`{"type":"file","file":{"filename":"note","file_data":%[1]s}}`, `{"type":"input_file","filename":"note","file_data":%[1]s}`}
				}
				if strings.HasPrefix(file.FileURI, "https://www.youtube.com/") {
					form = [2]string{`{"type":"video_url","video_url":{"url":%[1]s}}`, `{"type":"input_video","video_url":%[1]s}`}
				} else if file.FileURI != "" {
					form = [2]string{`{"type":"file","file":{"file_url":%[1]s}}`, `{"type":"input_file","file_url":%[1]s}`}
				}
				written = strings.ReplaceAll(strings.ReplaceAll(form[map[bool]int{true: 0, false: 1}[chat]], "%[1]s", quoted(url)), "%[2]s", quoted(file.Data))
			}
			parts = append(parts, written)
		}
		turns = append(turns, `{"role":"`+cmp.Or(map[string]string{"model": "assistant"}[content.Role], content.Role)+`","content":[`+strings.Join(parts, ",")+`]}`)
	}
	fields := map[string]any{
		"model": recorded.Provider + "-" + asked.Model + map[string]string{"flex": "-flex", "priority": "-fast"}[asked.ServiceTier],
		"input": json.RawMessage("[" + strings.Join(turns, ",") + "]"), "max_output_tokens": config.MaxOutputTokens, "store": false,
	}
	effort := strings.ToLower(config.ThinkingConfig.ThinkingLevel)
	fields["reasoning"] = map[string]any{"effort": effort, "summary": map[bool]string{true: "auto", false: "none"}[config.ThinkingConfig.IncludeThoughts]}
	if config.ResponseJSONSchema != nil {
		fields["text"] = map[string]any{"format": map[string]any{"type": "json_schema", "name": "answer", "schema": config.ResponseJSONSchema}}
	}
	if chat {
		fields["messages"], fields["max_completion_tokens"] = fields["input"], fields["max_output_tokens"]
		fields["reasoning"] = map[string]any{"effort": effort, "display": map[bool]string{true: "summarized", false: "omitted"}[config.ThinkingConfig.IncludeThoughts]}
		delete(fields, "input")
		delete(fields, "max_output_tokens")
		if config.Seed != nil {
			fields["seed"] = config.Seed
		}
		if config.StopSequences != nil {
			fields["stop"] = config.StopSequences
		}
	}
	if config.Temperature != nil {
		// The penalties are sent too, which Google refuses.
		fields["temperature"], fields["top_p"], fields["frequency_penalty"], fields["presence_penalty"] = config.Temperature, config.TopP, 0.2, 0.1
	}
	if recorded.Response.Events != nil {
		fields["stream"] = true
	}
	if len(asked.Tools) > 0 {
		tools := geminiClientTools(t, recorded)
		if chat {
			tools = geminiClientFunctions(t, asked.Tools[0]["functionDeclarations"], path)
		}
		fields["tools"] = json.RawMessage("[" + tools + "]")
	}
	return quoted(fields)
}

// geminiSaid is what a client should read of a recorded reply, in the form of geminiCall.view, and the tokens that
// the request is charged, in the form of geminiCharged.
func geminiSaid(t *testing.T, recorded providerExchange, path string) (view, charged string) {
	t.Helper()
	var said []string
	var calls []string
	text := ""
	parts, _ := geminiRecordedReply(t, recorded)
	for _, part := range parts {
		if part.FunctionCall != nil {
			calls = append(calls, part.FunctionCall.Name+encodeJSON(t, part.FunctionCall.Args))
		} else if !part.Thought {
			text += part.Text
		}
	}
	last := recorded.Response.Body
	if events := recorded.Response.Events; events != nil {
		last = events[len(events)-1]
	}
	count := func(name string) int64 { return gjson.GetBytes(last, "usageMetadata."+name+"TokenCount").Int() }
	input, output, thoughts := count("prompt")+count("toolUsePrompt"), count("candidates"), count("thoughts")
	finish := gjson.GetBytes(last, "candidates.0.finishReason").Str
	end := map[string]string{"STOP": "completed", "MAX_TOKENS": "incomplete: max_output_tokens", "RECITATION": "incomplete: content_filter",
		"MALFORMED_FUNCTION_CALL": "provider_error"}[finish]
	if path == geminiChatPath {
		end = map[string]string{"STOP": "stop", "MAX_TOKENS": "length", "RECITATION": "content_filter", "MALFORMED_FUNCTION_CALL": "provider_error"}[finish]
		if len(calls) > 0 && finish == "STOP" {
			end = "tool_calls"
		}
	}
	if text != "" {
		said = append(said, text)
	}
	said = append(append(said, calls...), end, fmt.Sprintf("%d+%d", input, output+thoughts))
	if recorded.Provider == "google-ai-studio" && recorded.Response.Events == nil && end == "provider_error" {
		return end, "0 0 0 0"
	}
	if finish == "RECITATION" && text == "" && recorded.Provider == "google-ai-studio" {
		return strings.Join(said, " | "), "0 0 0 0"
	}
	return strings.Join(said, " | "), fmt.Sprintf("%d %d %d %d", input-count("cachedContent"), count("cachedContent"), output, thoughts)
}

// TestGeminiAnswersRealRequests has clients of both interfaces ask what recordings of both of Google's APIs
// answer. Google gets each request as it was recorded, and the open objects of a schema as texts, at which
// Gemini broke off a call. The client gets the text, the calls and the end of the reply. The request costs the
// tokens that the last event reports, at the tier that ran, which the hold covers, and nothing where Google AI
// Studio withheld or broke off the whole reply.
func TestGeminiAnswersRealRequests(t *testing.T) {
	catalogtest.UseFallback(t)
	answered := map[string]int{}
	for _, capture := range []string{"google-ai-studio/generate-content-code-execution", "google-ai-studio/generate-content-files",
		"google-ai-studio/generate-content-implicit-caching", "google-ai-studio/generate-content-malformed-calls", "google-ai-studio/generate-content-models",
		"google-ai-studio/generate-content-quotes",
		"google-ai-studio/generate-content-request-fields", "google-ai-studio/generate-content-service-tiers", "google-ai-studio/generate-content-tool-combination",
		"google-ai-studio/generate-content-trailing-model-turn", "google-ai-studio/generate-content-url-context",
		"google-cloud/generate-content-code-execution", "google-cloud/generate-content-implicit-caching", "google-cloud/generate-content-malformed-calls",
		"google-cloud/generate-content-quotes", "google-cloud/generate-content-trailing-model-turn", "google-cloud/generate-content-url-context"} {
		for name, took := range providerCapture(t, capture) {
			if took.Response.Status != http.StatusOK || strings.Contains(string(took.Request.Body), `"functionResponse"`) {
				continue // Other tests send the results of functions.
			}
			for _, path := range []string{geminiChatPath, geminiResponsesPath} {
				client := geminiClient(t, took, path)
				if client == "" {
					continue
				}
				t.Run(capture+": "+name+path, func(t *testing.T) {
					call := callGemini(t, path, client, took)
					want, _ := schemaforms.ForGemini(took.Request.Body)
					if !sameJSON(t, call.sent, want) {
						t.Fatalf("sent %s, Google took %s", call.sent, took.Request.Body)
					}
					said, charged := geminiSaid(t, took, path)
					if got := call.view(nil); got != said {
						t.Errorf("the client reads %q, want %q", got, said)
					}
					if err := call.state.Adapter.CalculateUpstreamCost(call.state); err != nil {
						t.Fatal(err)
					}
					if got := geminiCharged(call.state); got != charged {
						t.Errorf("charged %s, want %s", got, charged)
					}
					if compareMoneyStrings(call.state.Hold.EstimatedUpstreamCostUSD, call.state.UpstreamCostUSD) < 0 {
						t.Errorf("hold %s does not cover the cost %s", call.state.Hold.EstimatedUpstreamCostUSD, call.state.UpstreamCostUSD)
					}
					// Google ran a request for Priority at Standard, because the project has no billing.
					settled := ExecutionDeployment(call.state).ID
					if want := strings.TrimSuffix(call.state.Resolution.Deployment.ID, "-fast"); settled != want {
						t.Errorf("settled at %s, want %s", settled, want)
					}
				})
				answered[took.Provider+path]++
			}
		}
	}
	if answered["google-ai-studio"+geminiChatPath] < 30 || answered["google-ai-studio"+geminiResponsesPath] < 40 || answered["google-cloud"+geminiResponsesPath] < 20 {
		t.Errorf("the recordings answer %v", answered)
	}
}

// TestAClientLearnsWhyGoogleStoppedAReply has both interfaces pass on Google's reason and message for an answer
// that it withheld or cut and for a prompt that it blocked, and nothing of the kind for any other end.
func TestAClientLearnsWhyGoogleStoppedAReply(t *testing.T) {
	catalogtest.UseFallback(t)
	var withheld bytes.Buffer
	if err := json.Compact(&withheld, exchange(t, providerCapture(t, "google-ai-studio/generate-content-quotes"), "a withheld quote").Response.Body); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, event, want string }{
		{"a passage that Google withheld", withheld.String(),
			`{"type":"refusal","category":"RECITATION","explanation":` + gjson.Get(withheld.String(), "candidates.0.finishMessage").Raw + `}`},
		{"no message", geminiEvent(geminiCandidate("SAFETY"), geminiUsage), `{"type":"refusal","category":"SAFETY"}`},
		{"an answer that a filter cut", geminiEvent(geminiCandidate("MODEL_ARMOR", `{"text":"Hi"}`), geminiUsage), `{"type":"refusal","category":"MODEL_ARMOR"}`},
		{"an account that Google limits", geminiEvent(geminiCandidate("PUP_LIMITED_DISABLED"), geminiUsage), `{"type":"refusal","category":"PUP_LIMITED_DISABLED"}`},
		{"a blocked prompt", geminiEvent(`"promptFeedback":{"blockReason":"PROHIBITED_CONTENT"}`, geminiUsage),
			`{"type":"refusal","category":"PROHIBITED_CONTENT","explanation":"Google blocked the prompt."}`},
		{"a blocked prompt with a message", geminiEvent(`"promptFeedback":{"blockReason":"SAFETY","blockReasonMessage":"Rephrase it."}`, geminiUsage),
			`{"type":"refusal","category":"SAFETY","explanation":"Rephrase it."}`},
		{"a finished reply", geminiEvent(`"candidates":[{"content":{"role":"model","parts":[{"text":"Hi"}]},"finishReason":"STOP","finishMessage":"Done."}]`, geminiUsage), "null"},
		{"the output limit", geminiEvent(geminiCandidate("MAX_TOKENS", `{"text":"Hi"}`), geminiUsage), "null"},
	} {
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s%s/stream %t", test.name, path, stream), func(t *testing.T) {
					call, err := runGemini(t, path, geminiRequestWithTool("google-ai-studio-"+gjson.Get(test.event, "modelVersion").Str, path, stream), geminiEvents(test.event))
					if err != nil {
						t.Fatal(err)
					}
					var stated []*schemas.ResponsesStopDetails
					if reply := call.reply; reply != nil {
						if path == geminiChatPath {
							stated = append(stated, reply.ChatResponse.Choices[0].StopDetails)
						} else {
							stated = append(stated, reply.ResponsesResponse.StopDetails)
						}
					}
					for _, chunk := range call.chunks {
						if reply := chunk.BifrostChatResponse; reply != nil && len(reply.Choices) > 0 && reply.Choices[0].FinishReason != nil {
							stated = append(stated, reply.Choices[0].StopDetails)
						}
						if event := chunk.BifrostResponsesStreamResponse; event != nil &&
							(event.Type == schemas.ResponsesStreamResponseTypeCompleted || event.Type == schemas.ResponsesStreamResponseTypeIncomplete) {
							stated = append(stated, event.Response.StopDetails)
						}
					}
					if len(stated) != 1 || encodeJSON(t, stated[0]) != test.want {
						t.Errorf("the client reads %s, want %s", encodeJSON(t, stated), test.want)
					}
				})
			}
		}
	}
}

// TestGeminiRepliesEndAsGoogleSays gives both interfaces the ends of Google's replies, whole and streamed
// alike. Every reason is one that Google documents, or one that it could add.
func TestGeminiRepliesEndAsGoogleSays(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		word     = `{"text":"Hi"}`
		call     = `{"functionCall":{"id":"call_1","name":"look","args":{"at":"sky"}}}`
		blocked  = `"promptFeedback":{"blockReason":"PROHIBITED_CONTENT"}`
		noReason = `"promptFeedback":{"blockReason":"BLOCK_REASON_UNSPECIFIED"}`
		lost     = "connection_error"
		failed   = "provider_error"
		filtered = "content_filter"
	)
	ended := func(finish string, parts ...string) []string {
		return []string{geminiEvent(geminiCandidate(finish, parts...), geminiUsage)}
	}
	for _, test := range []struct {
		name            string
		events          []string // one event is also a whole reply
		chat, responses string
	}{
		{"a finished reply", ended("STOP", word), "Hi | stop | 9+4", "Hi | completed | 9+4"},
		{"no reason given", ended("FINISH_REASON_UNSPECIFIED", word), "Hi | stop | 9+4", "Hi | completed | 9+4"},
		{"another reason", ended("OTHER", word), "Hi | stop | 9+4", "Hi | completed | 9+4"},
		{"the output limit", ended("MAX_TOKENS", word), "Hi | length | 9+4", "Hi | incomplete: max_output_tokens | 9+4"},
		{"the output segment", ended("CONTINUATION", word), "Hi | length | 9+4", "Hi | incomplete: max_output_tokens | 9+4"},
		{"the output limit within the thoughts", ended("MAX_TOKENS"), "length | 9+4", "incomplete: max_output_tokens | 9+4"},
		{"a language that Gemini does not speak", ended("LANGUAGE", word), "Hi | " + filtered + " | 9+4", "Hi | incomplete: " + filtered + " | 9+4"},
		{"Model Armor", ended("MODEL_ARMOR", word), "Hi | " + filtered + " | 9+4", "Hi | incomplete: " + filtered + " | 9+4"},
		{"Model Armor without content", []string{geminiEvent(`"candidates":[{"finishReason":"MODEL_ARMOR","finishMessage":"The response was blocked by Model Armor."}]`, geminiUsage)},
			filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"safety", ended("SAFETY"), filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"recitation", ended("RECITATION"), filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"a blocklist", ended("BLOCKLIST"), filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"prohibited content", ended("PROHIBITED_CONTENT"), filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"an escalation rule", ended("ESCALATION"), filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"an account that Google limits", ended("PUP_LIMITED_DISABLED"), filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"personal data", ended("SPII"), filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"a reason that Google adds later", ended("ANOTHER_LIMIT", word), "Hi | ANOTHER_LIMIT | 9+4", "Hi | incomplete: ANOTHER_LIMIT | 9+4"},
		{"a filter after a call", ended("MODEL_ARMOR", call), `look{"at":"sky"} | ` + filtered + " | 9+4", `look{"at":"sky"} | incomplete: ` + filtered + " | 9+4"},

		// Gemini gives no reply that a client could use.
		{"a call that cannot be read", ended("MALFORMED_FUNCTION_CALL"), failed + " | 9+4", failed + " | 9+4"},
		{"a reply that cannot be read", ended("MALFORMED_RESPONSE"), failed + " | 9+4", failed + " | 9+4"},
		{"a call of no tool", ended("UNEXPECTED_TOOL_CALL"), failed + " | 9+4", failed + " | 9+4"},
		{"too many calls in a row", ended("TOO_MANY_TOOL_CALLS"), failed + " | 9+4", failed + " | 9+4"},
		{"a missing signature", ended("MISSING_THOUGHT_SIGNATURE"), failed + " | 9+4", failed + " | 9+4"},
		{"a call that cannot be read after text", []string{
			geminiEvent(geminiCandidate("", word)),
			geminiEvent(`"candidates":[{"finishReason":"MALFORMED_FUNCTION_CALL","finishMessage":"Malformed function call: look("}]`, geminiUsage),
		}, "Hi | " + failed + " | 9+4", "Hi | " + failed + " | 9+4"},
		{"calls without a name", ended("MALFORMED_FUNCTION_CALL", `{"functionCall":{}}`), failed + " | 9+4", failed + " | 9+4"},

		// A client can still run a whole call.
		{"a call beside one that cannot be read", ended("MALFORMED_FUNCTION_CALL", word, call), `Hi | look{"at":"sky"} | tool_calls | 9+4`, `Hi | look{"at":"sky"} | completed | 9+4`},
		{"a call before one that cannot be read", []string{
			geminiEvent(geminiCandidate("", call)),
			geminiEvent(`"candidates":[{"finishReason":"MALFORMED_FUNCTION_CALL","finishMessage":"Malformed function call: look("}]`, geminiUsage),
		}, `look{"at":"sky"} | tool_calls | 9+4`, `look{"at":"sky"} | completed | 9+4`},
		{"too many calls", ended("TOO_MANY_TOOL_CALLS", call, strings.Replace(call, "call_1", "call_2", 1)),
			strings.Repeat(`look{"at":"sky"} | `, 2) + "tool_calls | 9+4", strings.Repeat(`look{"at":"sky"} | `, 2) + "completed | 9+4"},
		{"a call before a filter", []string{geminiEvent(geminiCandidate("", call)), geminiEvent(geminiCandidate("SAFETY"), geminiUsage)},
			`look{"at":"sky"} | ` + filtered + " | 9+4", `look{"at":"sky"} | incomplete: ` + filtered + " | 9+4"},

		// Google blocks a prompt without a candidate, and reports usage in the same event or after it.
		{"a blocked prompt", []string{geminiEvent(blocked, geminiUsage)}, filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"a blocked prompt before its usage", []string{geminiEvent(blocked), geminiEvent(geminiUsage)}, filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"no reason for a block", []string{geminiEvent(noReason, geminiUsage), geminiEvent(geminiCandidate("STOP", word), geminiUsage)}, "Hi | stop | 9+4", "Hi | completed | 9+4"},

		// A stream states its usage anywhere, and its end in any event.
		{"usage before and between", []string{geminiEvent(geminiUsage), geminiEvent(geminiCandidate("", word)), geminiEvent(geminiUsage), geminiEvent(geminiCandidate("STOP", word), geminiUsage)}, "HiHi | stop | 9+4", "HiHi | completed | 9+4"},
		{"usage after the end", []string{geminiEvent(geminiCandidate("MAX_TOKENS", word)), geminiEvent(geminiUsage)}, "Hi | length | 9+4", "Hi | incomplete: max_output_tokens | 9+4"},
		{"no text in the last event", []string{geminiEvent(geminiCandidate("", word)), geminiEvent(`"candidates":[{"finishReason":"STOP"}]`, geminiUsage)}, "Hi | stop | 9+4", "Hi | completed | 9+4"},

		// Google marks no event as the last one, so the reply goes on until the body ends.
		{"text after the end", []string{geminiEvent(geminiCandidate("STOP", word), geminiUsage), geminiEvent(geminiCandidate("", word)), geminiEvent(geminiUsage)}, "HiHi | stop | 9+4", "HiHi | completed | 9+4"},
		{"the end twice", []string{geminiEvent(geminiCandidate("STOP", word), geminiUsage), geminiEvent(geminiCandidate("STOP", word), geminiUsage)}, "HiHi | stop | 9+4", "HiHi | completed | 9+4"},
		{"another end", []string{geminiEvent(geminiCandidate("STOP", word), geminiUsage), geminiEvent(geminiCandidate("MAX_TOKENS", word), geminiUsage)}, "HiHi | length | 9+4", "HiHi | incomplete: max_output_tokens | 9+4"},
		{"a call after the end", []string{geminiEvent(geminiCandidate("STOP", word), geminiUsage), geminiEvent(geminiCandidate("", call))}, `Hi | look{"at":"sky"} | tool_calls | 9+4`, `Hi | look{"at":"sky"} | completed | 9+4`},
		{"a filter after the end", []string{geminiEvent(geminiCandidate("STOP", word), geminiUsage), geminiEvent(geminiCandidate("SAFETY", word), geminiUsage)}, "Hi | " + filtered + " | 9+4", "Hi | incomplete: " + filtered + " | 9+4"},
		{"no candidate after the end", []string{geminiEvent(geminiCandidate("STOP", word), geminiUsage), geminiEvent(`"candidates":[]`), geminiEvent(`"candidates":[null]`), geminiEvent(`"candidates":[{}]`)}, "Hi | stop | 9+4", "Hi | completed | 9+4"},
		{"an error after the end", []string{geminiEvent(geminiCandidate("STOP", word), geminiUsage), `{"error":{"code":503,"message":"The model is overloaded.","status":"UNAVAILABLE"}}`}, "Hi | stop | 9+4", "Hi | completed | 9+4"},
		{"text after a filter", []string{geminiEvent(geminiCandidate("SAFETY", word)), geminiEvent(geminiCandidate("STOP", word)), geminiEvent(geminiUsage)}, filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},
		{"text after a blocked prompt", []string{geminiEvent(blocked), geminiEvent(geminiCandidate("STOP", word)), geminiEvent(noReason, geminiUsage)}, filtered + " | 9+4", "incomplete: " + filtered + " | 9+4"},

		// A stream that breaks off is a lost connection, charged what it had reported on Agent Platform.
		{"nothing", []string{}, lost, lost},
		{"no candidate", []string{geminiEvent(`"candidates":[]`, geminiUsage)}, lost + " | 9+4", lost + " | 9+4"},
		{"null for a candidate", []string{geminiEvent(`"candidates":[null]`, geminiUsage)}, lost + " | 9+4", lost + " | 9+4"},
		{"a break after text", []string{geminiEvent(geminiCandidate("", word), geminiUsage)}, "Hi | " + lost + " | 9+4", "Hi | " + lost + " | 9+4"},
		{"a break before usage", []string{geminiEvent(geminiCandidate("", word))}, "Hi | " + lost, "Hi | " + lost},
		{"usage alone", []string{geminiEvent(geminiUsage)}, lost + " | 9+4", lost + " | 9+4"},

		// Calls end a turn that Google ends with STOP.
		{"a call", ended("STOP", call), `look{"at":"sky"} | tool_calls | 9+4`, `look{"at":"sky"} | completed | 9+4`},
		{"a call before the last event", []string{geminiEvent(geminiCandidate("", call)), geminiEvent(geminiCandidate("STOP", `{"text":""}`), geminiUsage)}, `look{"at":"sky"} | tool_calls | 9+4`, `look{"at":"sky"} | completed | 9+4`},
		{"text, a call and text", ended("STOP", word, call, word), `HiHi | look{"at":"sky"} | tool_calls | 9+4`, `HiHi | look{"at":"sky"} | completed | 9+4`},
		{"calls in several events", []string{
			geminiEvent(geminiCandidate("", call, strings.Replace(call, "call_1", "call_2", 1))),
			geminiEvent(geminiCandidate("STOP", strings.Replace(call, "call_1", "call_3", 1)), geminiUsage),
		}, strings.Repeat(`look{"at":"sky"} | `, 3) + "tool_calls | 9+4", strings.Repeat(`look{"at":"sky"} | `, 3) + "completed | 9+4"},
		{"a call without arguments", ended("STOP", `{"functionCall":{"id":"call_1","name":"look"}}`), "look{} | tool_calls | 9+4", "look{} | completed | 9+4"},
		{"a call with null for arguments", ended("STOP", `{"functionCall":{"id":"call_1","name":"look","args":null}}`), "look{} | tool_calls | 9+4", "look{} | completed | 9+4"},
		{"arguments kept as written", ended("STOP", `{"functionCall":{"id":"call_1","name":"look","args":{"at":"é\u2028","n":1.0,"deep":[{"x":null}]}}}`),
			`look{"at":"é\u2028","n":1.0,"deep":[{"x":null}]} | tool_calls | 9+4`, `look{"at":"é\u2028","n":1.0,"deep":[{"x":null}]} | completed | 9+4`},

		// Parts of one text, and parts that carry none.
		{"text in several parts", ended("STOP", `{"text":"H"}`, `{"text":"i"}`), "Hi | stop | 9+4", "Hi | completed | 9+4"},
		{"a signature on an empty text", []string{geminiEvent(geminiCandidate("", word)), geminiEvent(geminiCandidate("STOP", `{"text":"","thoughtSignature":"c2ln"}`), geminiUsage)}, "Hi | stop | 9+4", "Hi | completed | 9+4"},
		{"no parts", ended("STOP"), "stop | 9+4", "completed | 9+4"},
		{"parts that the gateway does not know", ended("STOP", `{"somethingNew":{"a":1}}`, word), "Hi | stop | 9+4", "Hi | completed | 9+4"},
	} {
		for _, provider := range []string{"google-cloud", "google-ai-studio"} {
			for path, want := range map[string]string{geminiChatPath: test.chat, geminiResponsesPath: test.responses} {
				streamed := want
				if provider == "google-ai-studio" && (strings.Contains(want, failed) || strings.Contains(want, lost)) {
					// It bills nothing of either (TestGoogleAIStudioBillsAStoppedReplyAsGoogleSays).
					streamed = strings.TrimSuffix(want, " | 9+4")
				}
				t.Run(test.name+"/"+provider+path+"/streamed", func(t *testing.T) {
					call, err := runGemini(t, path, geminiRequestWithTool(provider+"-gemini-3.8-flash", path, true), geminiEvents(test.events...))
					if got := call.view(err); got != streamed {
						t.Fatalf("the client gets %q, want %q", got, streamed)
					}
				})
				if len(test.events) != 1 {
					continue
				}
				if at := strings.Index(want, lost); at >= 0 {
					// A whole reply cannot break off, so one that does not say why it ended is no reply.
					want = strings.Replace(want[at:], lost, "upstream_response_invalid", 1)
				} else {
					want = streamed
				}
				t.Run(test.name+"/"+provider+path+"/whole", func(t *testing.T) {
					call, err := runGemini(t, path, geminiRequestWithTool(provider+"-gemini-3.8-flash", path, false), geminiEvents(test.events...))
					if got := call.view(err); got != want {
						t.Fatalf("the client gets %q, want %q", got, want)
					}
				})
			}
		}
	}
}

// geminiEvents answers with a stream of events, or with the first of them to a request that wants a whole
// reply.
func geminiEvents(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Accept") != "text/event-stream" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, events[0])
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, event := range events {
			_, _ = io.WriteString(w, "data: "+event+"\r\n\r\n")
		}
	}
}

// TestGeminiStreamsKeepTheirEvents reads one reply from each form that a stream of events can take on its
// way: the line ends and the other fields of the format, an end without a blank line, and events that
// arrive in pieces or together.
func TestGeminiStreamsKeepTheirEvents(t *testing.T) {
	catalogtest.UseFallback(t)
	signature := strings.Repeat("c2ln", 100_000)
	first := geminiEvent(geminiCandidate("", `{"text":"One\u2028\r\ndata: two "}`))
	last := geminiEvent(geminiCandidate("STOP", `{"text":"é`+"\u2028"+`","thoughtSignature":"`+signature+`"}`), geminiUsage)
	const want = "One\u2028\r\ndata: two é\u2028 | stop | 9+4"
	for name, pieces := range map[string][]string{
		"line feeds":                {"data: " + first + "\n\ndata: " + last + "\n\n"},
		"carriage returns":          {"data: " + first + "\r\n\r\n", "data: " + last + "\r\n\r\n"},
		"no space after the colon":  {"data:" + first + "\n\n", "data:" + last + "\n\n"},
		"comments and other fields": {": ping\n\nevent: message\nid: 7\nretry: 100\ndata: " + first + "\n\n", ": ping\n\ndata: " + last + "\n\n: bye\n\n"},
		"a marker of the end":       {"data: " + first + "\n\ndata: " + last + "\n\ndata: [DONE]\n\n"},
		"no blank line at the end":  {"data: " + first + "\n\ndata: " + last},
		"events in pieces":          {"da", "ta: " + first[:9], first[9:40], first[40:] + "\n", "\nda", "ta: " + last[:1000], last[1000:], "\n", "\n"},
		"a character in two pieces": {"data: " + first + "\n\ndata: " + last[:strings.Index(last, "\u2028")+1], last[strings.Index(last, "\u2028")+1:] + "\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			call, err := runGemini(t, geminiChatPath, geminiRequestWithTool("google-ai-studio-gemini-3.8-flash", geminiChatPath, true), func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for _, piece := range pieces {
					_, _ = io.WriteString(w, piece)
					w.(http.Flusher).Flush()
				}
			})
			if got := call.view(err); got != want {
				t.Fatalf("the client gets %q, want %q", got, want)
			}
			details := call.chunks[1].BifrostChatResponse.Choices[0].ChatStreamResponseChoice.Delta.ReasoningDetails
			if len(details) != 1 || !strings.HasSuffix(*details[0].Data, ":"+signature) {
				t.Fatal("the client gets another signature")
			}
		})
	}
}

// TestGeminiRepliesHaveOpenAIsFields reads each field of a Chat Completions reply. As from OpenAI, only calls
// stand beside a null content, each chunk of a stream holds only what it adds, and the usage counts searches
// only for a request that offers one. A reply that Google withheld is empty text.
func TestGeminiRepliesHaveOpenAIsFields(t *testing.T) {
	catalogtest.UseFallback(t)
	const text, call = `{"text":"Hi"}`, `{"functionCall":{"id":"call_1","name":"look","args":{"at":"sky"}}}`
	const called = `"tool_calls":[{"index":0,"type":"function","id":"call_1","function":{"name":"look","arguments":"{\"at\":\"sky\"}"}}]`
	for name, test := range map[string]struct {
		events  []string
		message string
		deltas  []string
	}{
		"text": {[]string{geminiEvent(geminiCandidate("STOP", text), geminiUsage)},
			`"content":"Hi"`, []string{`{"role":"assistant","content":"Hi"}`, `{}`}},
		"text in two events": {[]string{geminiEvent(geminiCandidate("", text)), geminiEvent(geminiCandidate("STOP", text), geminiUsage)},
			"", []string{`{"role":"assistant","content":"Hi"}`, `{"content":"Hi"}`, `{}`}},
		"a call": {[]string{geminiEvent(geminiCandidate("STOP", call), geminiUsage)},
			`"content":null,` + called, []string{`{"role":"assistant",` + called + `}`, `{}`}},
		"text and a call": {[]string{geminiEvent(geminiCandidate("STOP", text, call), geminiUsage)},
			`"content":"Hi",` + called, []string{`{"role":"assistant","content":"Hi",` + called + `}`, `{}`}},
		"withheld": {[]string{geminiEvent(geminiCandidate("SAFETY"), geminiUsage)},
			`"content":""`, []string{`{"role":"assistant"}`, `{}`}},
	} {
		for _, stream := range []bool{false, true} {
			if !stream && test.message == "" {
				continue
			}
			reply, err := runGemini(t, geminiChatPath, geminiRequestWithTool("google-ai-studio-gemini-3.8-flash", geminiChatPath, stream), geminiEvents(test.events...))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			want, got, usage := test.deltas, []string(nil), (*schemas.BifrostLLMUsage)(nil)
			if stream {
				for _, chunk := range reply.chunks {
					got = append(got, encodeJSON(t, chunk.BifrostChatResponse.Choices[0].ChatStreamResponseChoice.Delta))
					usage = chunk.BifrostChatResponse.Usage
				}
			} else {
				want = []string{`{"role":"assistant","refusal":null,` + test.message + `}`}
				got = []string{encodeJSON(t, reply.reply.ChatResponse.Choices[0].ChatNonStreamResponseChoice.Message)}
				usage = reply.reply.ChatResponse.Usage
			}
			if !slices.EqualFunc(got, want, func(got, want string) bool { return sameJSON(t, []byte(got), []byte(want)) }) {
				t.Errorf("%s, streamed %v: the client got %s, want %s", name, stream, got, want)
			}
			if got := encodeJSON(t, usage); got != `{"prompt_tokens":9,"completion_tokens":4,"total_tokens":13}` {
				t.Errorf("%s, streamed %v: the client got the usage %s", name, stream, got)
			}
		}
	}
}

// TestGeminiErrorsInsideAStream reads the error that Google sends after a stream began, which has the code
// and the status of an answer's error and charges what the stream had reported.
func TestGeminiErrorsInsideAStream(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		quota    = `{"error":{"code":429,"message":"Resource exhausted. Please try again later.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"7s"}]}}`
		overload = `{"error":{"code":503,"message":"This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later.","status":"UNAVAILABLE"}}`
		internal = `{"error":{"code":500,"message":"An internal error has occurred.","status":"INTERNAL"}}`
	)
	begun := geminiEvent(geminiCandidate("", `{"text":"Hi"}`), geminiUsage)
	recorded := answered(t, providerCapture(t, "google-ai-studio/generate-content-server-timeout"), "google-ai-studio, standard: 20 seconds, streamed", http.StatusOK)
	var deadline []string
	for _, event := range recorded.Response.Events {
		var line bytes.Buffer
		if err := json.Compact(&line, event); err != nil {
			t.Fatal(err)
		}
		deadline = append(deadline, line.String())
	}
	for _, test := range []struct {
		name   string
		events []string
		// usage is what Agent Platform charges. Google AI Studio bills nothing of a stream that broke off.
		want, usage string
		status      int
		wait        int64
	}{
		{"a rate limit after text", []string{begun, quota}, "Hi | rate_limited", " | 9+4", 429, 7000},
		// Google AI Studio writes the error once more behind the event, as the body of an answer (December 24, 2026).
		{"an overload after text", []string{begun, overload + "\r\n\r\n" + overload}, "Hi | provider_unavailable", " | 9+4", 503, 0},
		{"a failure at once", []string{internal}, "provider_error", "", 500, 0},
		{"a deadline while the model thinks", deadline, "timeout", " | 22+485", 504, 0},
		{"a cancellation", []string{begun, `{"error":{"code":499,"message":"The operation was cancelled.","status":"CANCELLED"}}`}, "Hi | provider_error", " | 9+4", 499, 0},
		{"an error without a code", []string{begun, `{"error":{"message":"Something broke."}}`}, "Hi | provider_error", " | 9+4", 0, 0},
	} {
		for provider, want := range map[string]string{"google-cloud": test.want + test.usage, "google-ai-studio": test.want} {
			for _, path := range []string{geminiChatPath, geminiResponsesPath} {
				t.Run(test.name+"/"+provider+path, func(t *testing.T) {
					call, err := runGemini(t, path, geminiRequestWithTool(provider+"-gemini-3.8-flash", path, true), geminiEvents(test.events...))
					if got := call.view(err); got != want {
						t.Fatalf("the client gets %q, want %q", got, want)
					}
					status := 0
					if call.failure.StatusCode != nil {
						status = *call.failure.StatusCode
					}
					if status != test.status || call.failure.ExtraFields.RetryAfter != test.wait {
						t.Fatalf("status %d, wait %d", status, call.failure.ExtraFields.RetryAfter)
					}
				})
			}
		}
	}
}

// TestGeminiCountsWhatItsRepliesReport settles usage in the forms that no recording holds, whole and in a
// stream: input that a tool gave beside the prompt, a prompt read from the cache, counts that Google
// leaves out, whose tokens cost nothing, and counts that rise over a stream's events, of which the last
// is the reply's.
func TestGeminiCountsWhatItsRepliesReport(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, test := range []struct {
		name, usage, earlier string
		// The tokens charged as input, cached input, output and reasoning.
		want string
	}{
		{"an answer", `"promptTokenCount":100,"candidatesTokenCount":10,"totalTokenCount":110`, "", "100 0 10 0"},
		{"thoughts", `"promptTokenCount":100,"candidatesTokenCount":10,"thoughtsTokenCount":5,"totalTokenCount":115`, "", "100 0 10 5"},
		{"input of a tool", `"promptTokenCount":100,"toolUsePromptTokenCount":50,"candidatesTokenCount":10,"thoughtsTokenCount":5,"totalTokenCount":165`, "", "150 0 10 5"},
		{"a cached prompt", `"promptTokenCount":100,"cachedContentTokenCount":80,"candidatesTokenCount":10,"totalTokenCount":110`, "", "20 80 10 0"},
		{"a cached prompt and input of a tool", `"promptTokenCount":100,"cachedContentTokenCount":80,"toolUsePromptTokenCount":50,"candidatesTokenCount":10,"totalTokenCount":160`, "", "70 80 10 0"},
		{"a prompt that is all cached", `"promptTokenCount":100,"cachedContentTokenCount":100,"candidatesTokenCount":10,"totalTokenCount":110`, "", "0 100 10 0"},
		{"more cached than the whole input", `"promptTokenCount":100,"cachedContentTokenCount":900,"candidatesTokenCount":10,"totalTokenCount":110`, "", "100 0 10 0"},
		{"counts by modality", `"promptTokenCount":300,"candidatesTokenCount":10,"totalTokenCount":310,"promptTokensDetails":[{"modality":"TEXT","tokenCount":42},{"modality":"IMAGE","tokenCount":258}],"candidatesTokensDetails":[{"modality":"TEXT","tokenCount":10}]`, "", "300 0 10 0"},
		{"no count of the answer", `"promptTokenCount":100,"totalTokenCount":100`, "", "100 0 0 0"},
		{"no total", `"promptTokenCount":100,"candidatesTokenCount":10`, "", "100 0 10 0"},
		{"fields that Google adds later", `"promptTokenCount":100,"candidatesTokenCount":10,"totalTokenCount":110,"newTokenCount":7,"newDetails":[{"a":1}]`, "", "100 0 10 0"},
		{"counts that rise", `"promptTokenCount":100,"candidatesTokenCount":10,"thoughtsTokenCount":5,"totalTokenCount":115`,
			`"promptTokenCount":100,"candidatesTokenCount":2,"thoughtsTokenCount":5,"totalTokenCount":107`, "100 0 10 5"},
	} {
		events := []string{geminiEvent(geminiCandidate("STOP", `{"text":"Hi"}`), `"usageMetadata":{`+test.usage+`}`)}
		if test.earlier != "" {
			events = append([]string{geminiEvent(geminiCandidate("", `{"text":"Oh, "}`), `"usageMetadata":{`+test.earlier+`}`)}, events...)
		}
		for _, provider := range []string{"google-cloud", "google-ai-studio"} {
			for _, stream := range []bool{true, false} {
				if !stream && test.earlier != "" {
					continue
				}
				name := fmt.Sprintf("%s/%s/stream=%t", test.name, provider, stream)
				call, err := runGemini(t, geminiChatPath, geminiRequestWithTool(provider+"-gemini-3.8-flash", geminiChatPath, stream), geminiEvents(events...))
				if err != nil || call.failure != nil {
					t.Errorf("%s: %v, %+v", name, err, call.failure)
					continue
				}
				if err := call.state.Adapter.CalculateUpstreamCost(call.state); err != nil {
					t.Fatal(err)
				}
				if got := geminiCharged(call.state); got != test.want {
					t.Errorf("%s: charged %s, want %s", name, got, test.want)
				}
				var usage *schemas.BifrostLLMUsage
				if call.reply != nil {
					usage = call.reply.ChatResponse.Usage
				}
				for _, chunk := range call.chunks {
					usage = cmp.Or(chunk.BifrostChatResponse.Usage, usage)
				}
				cached := 0
				if usage.PromptTokensDetails != nil {
					cached = usage.PromptTokensDetails.CachedReadTokens
				}
				if charged := strings.Fields(test.want)[1]; charged != strconv.Itoa(cached) {
					t.Errorf("%s: the client reads %d cached tokens, want %s", name, cached, charged)
				}
			}
		}
	}
}

// TestGoogleAIStudioBillsAStoppedReplyAsGoogleSays charges a reply that Google stopped as the table in its
// billing guide says (https://aistudio.google.com/docs/billing): its input when the safety filters did or
// when a stream had begun, the output of the events before its end, and nothing of its last event. A stream
// that broke off costs what it held at the last event from which Google can continue it
// (https://aistudio.google.com/docs/long-decode?generate-content=true#understand-billing). Google Cloud's
// price list charges every answer, so there each costs what it reports.
func TestGoogleAIStudioBillsAStoppedReplyAsGoogleSays(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		first = `"usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":20,"candidatesTokenCount":2,"thoughtsTokenCount":5,"totalTokenCount":107}`
		last  = `"usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":20,"candidatesTokenCount":10,"thoughtsTokenCount":6,"totalTokenCount":116}`
		word  = `{"text":"Hi"}`
		// The tokens charged as input, cached input, output and reasoning.
		all, input, begun, nothing = "80 20 10 6", "80 20 0 0", "80 20 2 5", "0 0 0 0"
		unknown                    = "an unspecified block reason"
	)
	for _, test := range []struct {
		end string
		// What a reply costs that this ends, whole or with the first event of a stream, and after another event.
		atOnce, later string
	}{
		{"STOP", all, all},
		{"MAX_TOKENS", all, all},
		{"CONTINUATION", all, all},
		{"SAFETY", input, begun},
		{"RECITATION", nothing, begun},
		{"PROHIBITED_CONTENT", nothing, begun},
		{"BLOCKLIST", nothing, begun},
		{"SPII", nothing, begun},
		{"LANGUAGE", nothing, begun},
		{"ESCALATION", nothing, begun},
		{"PUP_LIMITED_DISABLED", nothing, begun},
		{"OTHER", nothing, begun},
		{"FINISH_REASON_UNSPECIFIED", nothing, begun},
		{"ANOTHER_LIMIT", nothing, begun},
		{"MALFORMED_FUNCTION_CALL", nothing, begun},
		{"MALFORMED_RESPONSE", nothing, begun},
		{"UNEXPECTED_TOOL_CALL", nothing, begun},
		{"TOO_MANY_TOOL_CALLS", nothing, begun},
		{"MISSING_THOUGHT_SIGNATURE", nothing, begun},
		{"a blocked prompt", nothing, ""},
		{unknown, nothing, ""},
	} {
		ended, apart := geminiEvent(geminiCandidate(test.end, word), last), []string{geminiEvent(geminiCandidate("", word), first), geminiEvent(geminiCandidate(test.end, word)), geminiEvent(last)}
		switch test.end {
		case "a blocked prompt":
			ended = geminiEvent(`"promptFeedback":{"blockReason":"SAFETY"}`, last)
		case unknown:
			ended = geminiEvent(`"promptFeedback":{"blockReason":"BLOCK_REASON_UNSPECIFIED"}`, last)
		}
		for name, run := range map[string]struct {
			stream bool
			events []string
			want   string
		}{
			"whole":              {false, []string{ended}, test.atOnce},
			"the first event":    {true, []string{ended}, test.atOnce},
			"after another":      {true, []string{geminiEvent(geminiCandidate("", word), first), ended}, test.later},
			"after two":          {true, []string{geminiEvent(geminiCandidate("", word)), geminiEvent(geminiCandidate("", word), first), ended}, test.later},
			"after unknown ones": {true, []string{geminiEvent(geminiCandidate("", word)), ended}, strings.Replace(test.later, begun, input, 1)},
			"before its usage":   {true, apart, test.later},
		} {
			for provider, want := range map[string]string{"google-ai-studio": run.want, "google-cloud": all} {
				if run.want == "" || test.end == unknown && !run.stream {
					continue // The gateway refuses a whole reply that does not say why it ended.
				}
				t.Run(test.end+"/"+provider+"/"+name, func(t *testing.T) {
					call, err := runGemini(t, geminiChatPath, geminiRequestWithTool(provider+"-gemini-3.8-flash", geminiChatPath, run.stream), geminiEvents(run.events...))
					if err != nil {
						t.Fatal(err)
					}
					switch {
					case call.failure != nil && name == "after unknown ones":
						// Nothing tells what a failed stream had cost before its end.
						want = map[string]string{"google-ai-studio": nothing, "google-cloud": all}[provider]
					case call.failure != nil && name == "before its usage":
						// The gateway reads no more of a stream that failed, and an end without usage reads as a break.
						want = map[string]string{"google-ai-studio": nothing, "google-cloud": begun}[provider]
					}
					if err := call.state.Adapter.CalculateUpstreamCost(call.state); err != nil {
						t.Fatal(err)
					}
					if got := geminiCharged(call.state); got != want {
						t.Fatalf("charged %s, want %s", got, want)
					}
					if provider == "google-cloud" && call.state.RunningUsage() {
						t.Fatal("the call would stop with its client, which Google Cloud's prices do not account for")
					}
				})
			}
		}
		// A reply that reports no usage costs nothing that the gateway could name.
		silent, err := runGemini(t, geminiChatPath, geminiRequestWithTool("google-ai-studio-gemini-3.8-flash", geminiChatPath, true), geminiEvents(geminiEvent(geminiCandidate(test.end, word))))
		if err != nil {
			t.Fatal(err)
		}
		if err := silent.state.Adapter.CalculateUpstreamCost(silent.state); err != nil {
			t.Fatal(err)
		}
		if got := geminiCharged(silent.state); got != nothing || silent.state.RunningUsage() {
			t.Fatalf("%s without usage: charged %s, stops with its client: %t", test.end, got, silent.state.RunningUsage())
		}
	}

	event := func(token, usage string) string {
		return geminiEvent(strings.TrimSuffix(geminiCandidate("", word), "}]")+token+"}]", usage)
	}
	ended := func(finish string) string { return geminiEvent(geminiCandidate(finish, word), last) }
	const token = `,"continuationToken":"dG9rZW4="`
	for name, test := range map[string]struct {
		events        []string
		studio, cloud string
	}{
		"a break":                       {[]string{event("", first), event("", last)}, nothing, all},
		"an error":                      {[]string{event("", first), event("", last), `{"error":{"code":503,"message":"This model is overloaded.","status":"UNAVAILABLE"}}`}, nothing, all},
		"a break behind a token":        {[]string{event(token, first), event("", last)}, begun, all},
		"a break at a token":            {[]string{event("", first), event(token, last)}, all, all},
		"an end behind a token":         {[]string{event(token, first), ended("STOP")}, all, all},
		"a filter behind a token":       {[]string{event(token, first), ended("RECITATION")}, begun, all},
		"a failed end behind the token": {[]string{event(token, first), ended("MALFORMED_RESPONSE")}, begun, all},
	} {
		for provider, want := range map[string]string{"google-ai-studio": test.studio, "google-cloud": test.cloud} {
			call, err := runGemini(t, geminiChatPath, geminiRequestWithTool(provider+"-gemini-3.8-flash", geminiChatPath, true), geminiEvents(test.events...))
			if err != nil {
				t.Fatal(err)
			}
			if err := call.state.Adapter.CalculateUpstreamCost(call.state); err != nil {
				t.Fatal(err)
			}
			if got := geminiCharged(call.state); got != want {
				t.Errorf("%s on %s: charged %s, want %s", name, provider, got, want)
			}
		}
	}
}

// TestGoogleAIStudioStopsWithItsClient lets the client of each recorded stream leave while Gemini writes. The
// gateway then ends the call and charges what an event had reported, because on Google AI Studio each one
// counts the reply so far (the catalog's supportsCancellation). Once one of Gemini's own tools has run, the
// events count the output anew until the last one, so a request with such a tool runs on, and so does each
// request on Google Cloud, whose usage comes at the end.
func TestGoogleAIStudioStopsWithItsClient(t *testing.T) {
	catalogtest.UseFallback(t)
	stopped := 0
	for id, capture := range providerCaptures(t) {
		for name, recorded := range capture {
			if recorded.Response.Events == nil || !strings.Contains(recorded.Request.Path, ":streamGenerateContent") {
				continue
			}
			state, err := resolveGoogleState(t, geminiResponsesPath, geminiStreamRequest(t, recorded))
			if err != nil {
				t.Fatalf("%s: %s: %v", id, name, err)
			}
			if recorded.Provider != "google-ai-studio" || len(geminiBuiltInTools(state)) > 0 {
				if _, err := runCall(t, state, answerAsGoogle(recorded)); err != nil || state.RunningUsage() {
					t.Errorf("%s: %s: stops with its client: %t, %v", id, name, state.RunningUsage(), err)
				}
				continue
			}
			written, reported := recorded, []string{}
			written.Response.Events = nil
			for _, event := range recorded.Response.Events {
				if gjson.GetBytes(event, "error").Exists() || gjson.GetBytes(event, "candidates.0.finishReason").Exists() {
					break
				}
				count := func(name string) int64 { return gjson.GetBytes(event, "usageMetadata."+name+"TokenCount").Int() }
				written.Response.Events = append(written.Response.Events, event)
				reported = append(reported, fmt.Sprint(count("prompt"), 0, count("candidates"), count("thoughts")))
			}
			if !slices.ContainsFunc(written.Response.Events, func(event json.RawMessage) bool {
				return !gjson.GetBytes(event, `candidates.0.content.parts.#(text=="")`).Exists()
			}) {
				continue // A stream starts with its first output, and until then no client leaves it.
			}
			stopped++
			left := make(chan struct{})
			gateway, ctx, request, _ := prepareCall(t, state, func(w http.ResponseWriter, call *http.Request) {
				answerAsGoogle(written)(w, call)
				w.(http.Flusher).Flush()
				<-call.Context().Done()
				close(left)
			})
			stream, failure := gateway.Stream(ctx, request)
			if failure != nil {
				t.Fatalf("%s: %s: %+v", id, name, failure)
			}
			ended := false
			take := func(chunk *schemas.BifrostStreamChunk) {
				if err := state.Adapter.IngestChunk(state, chunk); err != nil {
					t.Fatalf("%s: %s: %v", id, name, err)
				}
				if ended = ended || chunk.BifrostError != nil; state.RunningUsage() {
					ctx.Cancel()
				}
			}
			for _, chunk := range stream.Started {
				take(chunk)
			}
			for chunk := range stream.Chunks {
				take(chunk)
			}
			if !ended {
				take(StoppedCallChunk(ctx))
			}
			select {
			case <-left:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: %s: the call ran on without its client", id, name)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			if got := geminiCharged(state); outcome.Of(state.BifrostError) != outcome.Cancelled || !slices.Contains(reported, got) {
				t.Fatalf("%s: %s: ended as %s for %s, want what an event reported of %q", id, name, outcome.Of(state.BifrostError), got, reported)
			}
		}
	}
	if stopped == 0 {
		t.Fatal("no recorded stream can stop")
	}
}

// geminiCharged lists the tokens that a request is charged as input, cached input, output and reasoning.
func geminiCharged(state *State) string {
	var charged []string
	for _, meter := range []string{billing.MeterInputTokens, billing.MeterCachedInputTokens, billing.MeterOutputTokens, billing.MeterReasoningTokens} {
		charged = append(charged, cmp.Or(meterQuantity(findMeterEstimate(state.FinalMeters, meter)), "0"))
	}
	return strings.Join(charged, " ")
}

// TestGeminiNamesTheSourcesThatItQuotes gives a client each source of a passage that Gemini repeats from
// elsewhere, as Google's terms have a customer pass it on: at its place in characters, once in a stream
// that names it again while it grows, with the license of code, on both interfaces and without any tool.
func TestGeminiNamesTheSourcesThatItQuotes(t *testing.T) {
	catalogtest.UseFallback(t)
	quoted := 0
	recorded := map[string]providerExchange{}
	for _, provider := range []string{"google-cloud", "google-ai-studio"} {
		for name, took := range providerCapture(t, provider+"/generate-content-quotes") {
			recorded[provider+": "+name] = took
		}
	}
	for name, took := range recorded {
		var want []geminiCited
		var answer strings.Builder
		type passage struct {
			StartIndex, EndIndex int
			URI, License         string
		}
		var grown []passage
		bodies := took.Response.Events
		if bodies == nil {
			bodies = []json.RawMessage{took.Response.Body}
		}
		for _, body := range bodies {
			var reply struct {
				Candidates []struct {
					Content          struct{ Parts []geminiPart }
					CitationMetadata struct{ Citations, CitationSources []passage }
				}
			}
			if err := json.Unmarshal(body, &reply); err != nil {
				t.Fatal(err)
			}
			for _, part := range reply.Candidates[0].Content.Parts {
				answer.WriteString(part.Text)
			}
			named := reply.Candidates[0].CitationMetadata
			for _, next := range append(named.Citations, named.CitationSources...) {
				if last := len(grown) - 1; last >= 0 && grown[last].StartIndex == next.StartIndex && grown[last].URI == next.URI {
					grown[last] = next
				} else {
					grown = append(grown, next)
				}
			}
		}
		units := utf16.Encode([]rune(answer.String()))
		for _, one := range grown {
			if one.URI != "" && one.EndIndex <= len(units) {
				title := one.URI
				if one.License != "" {
					title += " (" + one.License + ")"
				}
				want = append(want, geminiCited{string(utf16.Decode(units[one.StartIndex:one.EndIndex])), one.URI, title})
			}
		}
		quoted += len(want)
		model := took.Provider + "-" + gjson.GetBytes(took.Request.Body, "model").String()
		for path, body := range map[string]string{
			geminiChatPath:      `{"model":"` + model + `","messages":[{"role":"user","content":"hi"}]` + geminiStreamField(took) + `}`,
			geminiResponsesPath: `{"model":"` + model + `","input":"hi"` + geminiStreamField(took) + `}`,
		} {
			if got := callGemini(t, path, body, took).cited(t); !slices.Equal(got, want) {
				t.Errorf("%s%s: the reply cites %q, want %q", name, path, got, want)
			}
		}
	}
	if quoted < 5 {
		t.Fatalf("the recordings quote %d sources", quoted)
	}

	// What no recording holds.
	event := func(finish, text, passages string) string {
		candidate := strings.TrimSuffix(geminiCandidate(finish, text), "}]")
		return geminiEvent(candidate+`,"citationMetadata":{"citations":[`+passages+`]}}]`, geminiUsage)
	}
	at := func(start, end int, rest string) string {
		return fmt.Sprintf(`{"startIndex":%d,"endIndex":%d%s}`, start, end, rest)
	}
	const (
		zurich = `{"text":"Zürich 𝕏 ist groß."}`
		a, b   = `,"uri":"https://example.com/a"`, `,"uri":"https://example.com/b"`
	)
	named := func(words, source string) geminiCited {
		return geminiCited{words, "https://example.com/" + source, "https://example.com/" + source}
	}
	for _, test := range []struct {
		name   string
		events []string // one event is also a whole reply
		want   []geminiCited
	}{
		{"places in code units", []string{event("STOP", zurich, at(7, 9, a)+","+at(10, 18, b))}, []geminiCited{named("𝕏", "a"), named("ist groß", "b")}},
		{"a start that Google leaves out", []string{event("STOP", zurich, `{"endIndex":6`+a+`}`)}, []geminiCited{named("Zürich", "a")}},
		{"a title and a license", []string{event("STOP", zurich, at(0, 6, a+`,"title":"A guide","license":"mit"`))},
			[]geminiCited{{"Zürich", "https://example.com/a", "A guide (mit)"}}},
		{"a source without an address", []string{event("STOP", zurich, at(0, 6, "")+","+at(0, 6, b))}, []geminiCited{named("Zürich", "b")}},
		{"an address that is no link", []string{event("STOP", zurich, at(0, 6, `,"uri":"javascript:alert(1)"`)+","+at(0, 6, `,"uri":"gs://bucket/a"`))}, nil},
		{"a passage that ends behind the text", []string{event("STOP", zurich, at(10, 900, a))}, []geminiCited{named("ist groß.", "a")}},
		{"a passage of withheld text", []string{event("RECITATION", `{"text":""}`, at(3, 90, a))}, nil},
		{"the same passage twice", []string{event("STOP", zurich, at(0, 6, a)+","+at(0, 6, a))}, []geminiCited{named("Zürich", "a")}},
		{"one source of two passages", []string{event("STOP", zurich, at(0, 6, a)+","+at(10, 18, a))}, []geminiCited{named("Zürich", "a"), named("ist groß", "a")}},
		{"two sources of one passage", []string{event("STOP", zurich, at(0, 6, a)+","+at(0, 6, b))}, []geminiCited{named("Zürich", "a"), named("Zürich", "b")}},
		{"no passage", []string{event("STOP", zurich, "")}, nil},
		{"null for the list", []string{geminiEvent(strings.TrimSuffix(geminiCandidate("STOP", zurich), "}]")+`,"citationMetadata":null}]`, geminiUsage)}, nil},
		{"beside a call", []string{event("STOP", zurich+`,{"functionCall":{"id":"call_1","name":"look","args":{}}}`, at(0, 6, a))}, []geminiCited{named("Zürich", "a")}},
		{"a passage that grows", []string{
			event("", `{"text":"Zürich 𝕏"}`, at(0, 6, a)),
			event("", `{"text":" ist"}`, at(0, 13, a)+","+at(10, 13, b)),
			event("", `{"text":" groß"}`, at(10, 18, b)),
			geminiEvent(geminiCandidate("STOP", `{"text":"."}`), geminiUsage),
		}, []geminiCited{named("Zürich 𝕏 ist", "a"), named("ist groß", "b")}},
		{"two passages from one place, of which one grows", []string{
			event("", `{"text":"Zürich 𝕏"}`, at(0, 6, a)+","+at(0, 6, b)),
			event("STOP", `{"text":" ist"}`, at(0, 13, a)),
		}, []geminiCited{named("Zürich", "b"), named("Zürich 𝕏 ist", "a")}},
		{"another passage of the same source", []string{
			event("", `{"text":"Zürich 𝕏"}`, at(0, 6, a)),
			event("STOP", `{"text":" ist"}`, at(10, 13, a)),
		}, []geminiCited{named("Zürich", "a"), named("ist", "a")}},
		{"a passage that grows to the end", []string{
			event("", `{"text":"Zürich 𝕏 ist"}`, at(10, 13, a)),
			event("STOP", `{"text":" groß."}`, at(10, 18, a)),
		}, []geminiCited{named("ist groß", "a")}},
		{"a passage named after the end", []string{
			geminiEvent(geminiCandidate("STOP", zurich), geminiUsage),
			event("", "", at(0, 6, a)),
		}, []geminiCited{named("Zürich", "a")}},
		{"a passage before a signature", []string{
			event("", `{"text":"Zürich"}`, at(0, 6, a)),
			geminiEvent(geminiCandidate("STOP", `{"text":"","thoughtSignature":"c2ln"}`), geminiUsage),
		}, []geminiCited{named("Zürich", "a")}},
		{"a passage before a call", []string{
			event("", `{"text":"Zürich"}`, at(0, 6, a)),
			geminiEvent(geminiCandidate("STOP", `{"functionCall":{"id":"call_1","name":"look","args":{}},"thoughtSignature":"c2ln"}`), geminiUsage),
		}, []geminiCited{named("Zürich", "a")}},
	} {
		for _, provider := range []string{"google-cloud", "google-ai-studio"} {
			for _, path := range []string{geminiChatPath, geminiResponsesPath} {
				for _, stream := range []bool{true, false} {
					if !stream && len(test.events) > 1 {
						continue
					}
					t.Run(fmt.Sprintf("%s/%s%s/stream=%t", test.name, provider, path, stream), func(t *testing.T) {
						call, err := runGemini(t, path, geminiRequestWithTool(provider+"-gemini-3.8-flash", path, stream), geminiEvents(test.events...))
						if err != nil || call.failure != nil {
							t.Fatalf("%v, %+v", err, call.failure)
						}
						if got := call.cited(t); !slices.Equal(got, test.want) {
							t.Fatalf("the reply cites %q, want %q", got, test.want)
						}
					})
				}
			}
		}
	}
}
