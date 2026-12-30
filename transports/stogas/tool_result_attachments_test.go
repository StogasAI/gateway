package stogas

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// toolResultRequest is a tool loop whose result holds text, a PDF and an image, as each
// interface spells it. The file and the image are those of the recorded exchange.
func toolResultRequest(t *testing.T, route, model string) (body string, pdf, image string) {
	t.Helper()
	recorded := exchange(t, providerCapture(t, "openai/tool-result-attachments"), "openai Responses")
	var request struct {
		Input []struct {
			Output json.RawMessage `json:"output"`
		} `json:"input"`
	}
	if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
		t.Fatal(err)
	}
	var parts []struct {
		Type     string `json:"type"`
		FileData string `json:"file_data"`
		ImageURL string `json:"image_url"`
	}
	if err := json.Unmarshal(request.Input[2].Output, &parts); err != nil {
		t.Fatal(err)
	}
	pdf, image = parts[1].FileData, parts[2].ImageURL
	if route == "responses" {
		return `{"model":"` + model + `","input":[{"role":"user","content":"Read the evidence."},` +
			`{"type":"function_call","call_id":"call_1","name":"get_evidence","arguments":"{}"},` +
			`{"type":"function_call_output","call_id":"call_1","output":` + string(request.Input[2].Output) + `}]}`, pdf, image
	}
	return `{"model":"` + model + `","messages":[{"role":"user","content":"Read the evidence."},` +
		`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_evidence","arguments":"{}"}}]},` +
		`{"role":"tool","tool_call_id":"call_1","content":[{"type":"text","text":"The file and the image follow."},` +
		`{"type":"file","file":{"filename":"evidence.pdf","file_data":"` + pdf + `"}},` +
		`{"type":"image_url","image_url":{"url":"` + image + `"}}]}]}`, pdf, image
}

// A tool result's image and file reach each provider in the parts that it took in the recorded
// exchange: Responses parts at OpenAI, and an image and a document inside Claude's tool result, which
// the Claude API, Bedrock and Azure all took.
func TestToolResultAttachmentsReachTheProvider(t *testing.T) {
	recorded := providerCapture(t, "openai/tool-result-attachments")
	t.Run("Responses at OpenAI", func(t *testing.T) {
		body, _, _ := toolResultRequest(t, "responses", "provider:openai gpt-5.5")
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		if estimate, ok := resolved.EstimatedInputTokens(); !ok || estimate < catalog.FileHoldTokens || estimate >= catalog.FileHoldTokens+2000 {
			t.Fatalf("the hold is %d tokens, want about %d for the PDF and the small image", estimate, catalog.FileHoldTokens)
		}
		if files := resolved.InputFiles(); files.Count != 2 {
			t.Fatalf("the request counts %d files, want 2", files.Count)
		}
		var sent, took struct {
			Input []struct {
				Type   string `json:"type"`
				Output any    `json:"output"`
			} `json:"input"`
		}
		fields, _, _ := providerBody(t, "/v1/responses", body)
		if err := json.Unmarshal(fields["input"], &sent.Input); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(exchange(t, recorded, "openai Responses").Request.Body, &took); err != nil {
			t.Fatal(err)
		}
		last := sent.Input[len(sent.Input)-1]
		want, _ := json.Marshal(took.Input[2].Output)
		// Core names the image's detail, auto, which is the provider's default.
		got, _ := json.Marshal(last.Output)
		if got := strings.Replace(string(got), `"detail":"auto",`, "", 1); last.Type != "function_call_output" || got != string(want) {
			t.Fatalf("the provider gets another tool output than the one it took:\n%.300s", got)
		}
	})
	for _, route := range []string{"chat/completions", "responses"} {
		t.Run("Claude through "+route, func(t *testing.T) {
			body, pdf, image := toolResultRequest(t, strings.TrimPrefix(route, "chat/"), "provider:anthropic deployment:anthropic-claude-sonnet-4-6")
			if route == "chat/completions" {
				body, pdf, image = toolResultRequest(t, "chat", "provider:anthropic deployment:anthropic-claude-sonnet-4-6")
			}
			body = strings.Replace(body, `{"model"`, `{"max_tokens":50,"model"`, 1)
			if route == "responses" {
				body = strings.Replace(body, `"max_tokens"`, `"max_output_tokens"`, 1)
			}
			type toolResult []struct {
				Type    string `json:"type"`
				Content []struct {
					Type   string `json:"type"`
					Source struct {
						Type      string `json:"type"`
						MediaType string `json:"media_type"`
						Data      string `json:"data"`
					} `json:"source"`
				} `json:"content"`
			}
			var sent, took struct {
				Messages []struct {
					Content json.RawMessage `json:"content"`
				} `json:"messages"`
			}
			last := func(messages []struct {
				Content json.RawMessage `json:"content"`
			}) toolResult {
				var content toolResult
				if err := json.Unmarshal(messages[len(messages)-1].Content, &content); err != nil {
					t.Fatal(err)
				}
				return content
			}
			fields, _, _ := providerBody(t, "/v1/"+route, body)
			if err := json.Unmarshal(fields["messages"], &sent.Messages); err != nil {
				t.Fatal(err)
			}
			for _, taken := range []providerExchange{
				exchange(t, recorded, "Claude on Amazon Bedrock"),
				exchange(t, providerCapture(t, "azure/tool-result-attachments"), "Claude on Azure"),
				exchange(t, providerCapture(t, "anthropic/tool-result-attachments"), "Claude on the Claude API"),
			} {
				if err := json.Unmarshal(taken.Request.Body, &took); err != nil {
					t.Fatal(err)
				}
				result, wanted := last(sent.Messages)[0], last(took.Messages)[0]
				if result.Type != "tool_result" || len(result.Content) != len(wanted.Content) {
					t.Fatalf("Claude gets %+v, want a tool result with %d parts", result, len(wanted.Content))
				}
				for i, part := range result.Content {
					want := wanted.Content[i]
					if part.Type != want.Type || part.Source.Type != want.Source.Type || part.Source.MediaType != want.Source.MediaType {
						t.Fatalf("part %d is a %s of %s, want the %s of %s that Claude took", i, part.Type, part.Source.MediaType, want.Type, want.Source.MediaType)
					}
					// The client's own bytes, because the image of a later recording is compressed anew.
					if _, data, _ := strings.Cut([]string{"", pdf, image}[i], "base64,"); part.Source.Data != data {
						t.Fatalf("part %d holds another file than the client sent", i)
					}
				}
			}
		})
	}
}

// Chat Completions at OpenAI answers 200 for an image in a tool message that the model never
// sees, and several providers refuse one there. Such a model gets each image, file and sound of a
// result that it reads from the user in the next user message, on every interface.
func TestToolResultAttachmentsReachModelsThatReadThemFromTheUserAlone(t *testing.T) {
	recorded := exchange(t, providerCapture(t, "openai/tool-result-attachments"), "openai Chat Completions, image")
	var reply struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(recorded.Response.Body, &reply); err != nil || recorded.Response.Status != 200 || strings.Contains(strings.ToLower(reply.Choices[0].Message.Content), "red") {
		t.Fatalf("the recorded reply must be a 200 that does not name the image's color: %v %s", err, recorded.Response.Body)
	}
	catalogtest.UseFallback(t)
	_, pdf, image := toolResultRequest(t, "chat", "")
	const (
		here = `{"type":"%s","text":"[%s is in the next user message]"}`
		from = `{"type":"%s","text":"[%s, returned by a tool and not sent by the user]"}`
	)
	chatFile, chatImage := `{"type":"file","file":{"filename":"evidence.pdf","file_data":"`+pdf+`"}}`, `{"type":"image_url","image_url":{"url":"`+image+`"}}`
	file, picture := `{"type":"input_file","filename":"evidence.pdf","file_data":"`+pdf+`"}`, `{"type":"input_image","image_url":"`+image+`","detail":"auto"}`
	in := func(format, kind, name string) string { return fmt.Sprintf(format, kind, name) }
	screenshot := `{"type":"computer_call","id":"cu_1","call_id":"call_1","status":"completed","actions":[{"type":"screenshot"}],"pending_safety_checks":[]},` +
		`{"type":"computer_call_output","call_id":"call_1","output":{"type":"computer_screenshot","image_url":"` + image + `"}}`
	const chatPath, responsesPath, messagesPath = "/v1/chat/completions", "/v1/responses", "/v1/messages"
	call := `{"type":"function_call","call_id":"call_1","name":"get_evidence","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[%s]}`
	for _, test := range []struct {
		name, deployment, path, conversation string
		// want holds the last messages that the provider gets.
		want []string
	}{
		{"OpenAI's Chat Completions", "openai-gpt-6-luna route:openai-chat-completions", chatPath,
			`{"role":"user","content":"Read it."},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_evidence","arguments":"{}"}}]},` +
				`{"role":"tool","tool_call_id":"call_1","content":[` + chatFile + `,` + chatImage + `]},{"role":"user","content":"What is it?"}`,
			[]string{`{"role":"tool","tool_call_id":"call_1","content":[` + in(here, "text", "file 1") + `,` + in(here, "text", "image 2") + `]}`,
				`{"role":"user","content":[` + in(from, "text", "file 1") + `,` + chatFile + `,` + in(from, "text", "image 2") + `,` + chatImage + `,{"type":"text","text":"What is it?"}]}`}},
		{"an open model for a Responses client", "aws-gemma-3-27b-us", responsesPath, fmt.Sprintf(call, picture),
			[]string{`{"role":"tool","tool_call_id":"call_1","content":[` + in(here, "text", "image 1") + `]}`,
				`{"role":"user","content":[` + in(from, "text", "image 1") + `,{"type":"image_url","image_url":{"url":"` + image + `","detail":"auto"}}]}`}},
		{"an open model for a Messages client", "aws-gemma-3-27b-us", messagesPath,
			`{"role":"user","content":"Read it."},{"role":"assistant","content":[{"type":"tool_use","id":"call_1","name":"get_evidence","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1",` +
				`"content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + strings.TrimPrefix(image, "data:image/png;base64,") + `"}}]},{"type":"text","text":"What is it?"}]}`,
			[]string{`{"role":"tool","tool_call_id":"call_1","content":[` + in(here, "text", "image 1") + `]}`,
				`{"role":"user","content":[` + in(from, "text", "image 1") + `,` + chatImage + `,{"type":"text","text":"What is it?"}]}`}},
		{"Mistral, which refuses the user right behind a tool", "aws-mistral-large-2512-us", responsesPath, strings.ReplaceAll(fmt.Sprintf(call, picture), "call_1", "calllook1"),
			[]string{`{"role":"tool","tool_call_id":"calllook1","content":[` + in(here, "text", "image 1") + `]}`, `{"role":"assistant","content":" "}`,
				`{"role":"user","content":[` + in(from, "text", "image 1") + `,{"type":"image_url","image_url":{"url":"` + image + `","detail":"auto"}}]}`}},
		{"a computer's screenshot for a model without the tool", "aws-gemma-3-27b-us", responsesPath, screenshot,
			[]string{`{"role":"tool","tool_call_id":"call_1","content":[` + in(here, "text", "image 1") + `]}`, `{"role":"user","content":[` + in(from, "text", "image 1") + `,` + chatImage + `]}`}},
		{"Grok on AWS", "aws-grok-4.7", responsesPath, fmt.Sprintf(call, picture),
			[]string{`{"type":"function_call_output","call_id":"call_1","output":"[image 1 is in the next user message]"}`, `{"type":"message","role":"user","content":[` + in(from, "input_text", "image 1") + `,` + picture + `]}`}},
		{"GPT on AWS, which reads the image in place", "aws-gpt-6-luna", responsesPath, fmt.Sprintf(call, file+","+picture),
			[]string{`{"type":"function_call_output","call_id":"call_1","output":[` + in(here, "input_text", "file 1") + `,` + picture + `]}`, `{"type":"message","role":"user","content":[` + in(from, "input_text", "file 1") + `,` + file + `]}`}},
		{"Gemini on Google AI Studio, whose older models read a URL there alone", "google-ai-studio-gemini-3.8-flash", responsesPath, fmt.Sprintf(call, `{"type":"input_image","image_url":"https://example.com/a.png"}`),
			[]string{`{"role":"user","parts":[{"functionResponse":{"id":"call_1","name":"get_evidence","response":{"content":"[image 1 is in the next user message]"}}}]}`,
				`{"role":"user","parts":[{"text":"[image 1, returned by a tool and not sent by the user]"},{"fileData":{"fileUri":"https://example.com/a.png","mimeType":"image/png"}}]}`}},
	} {
		field := `"max_tokens":100,"messages"`
		if test.path == responsesPath {
			field = `"input"`
		}
		sent, _, _ := providerBody(t, test.path, `{"model":"deployment:`+test.deployment+`",`+field+`:[`+test.conversation+`]}`)
		messages := gjson.ParseBytes(slices.Concat(sent["messages"], sent["input"], sent["contents"])).Array()
		if len(messages) < len(test.want) {
			t.Fatalf("%s gets %v", test.name, messages)
		}
		for index, want := range test.want {
			if got := messages[len(messages)-len(test.want)+index].Raw; !sameJSON(t, []byte(got), []byte(want)) {
				t.Errorf("%s gets\n%s\nwant\n%s", test.name, got, want)
			}
		}
	}

	// A model that reads no image, file or sound from the user reads none of a tool's.
	for deployment, want := range map[string]string{
		"azure-deepseek-v4-flash-0423": "input[1].output[0] image input is not supported by",
		"azure-kimi-k3.1-pro":          "input[1].output[1] documents are not supported by",
		"anthropic-claude-haiku-5-5":   "input[1].output[2] audio input is not supported by",
	} {
		body := `{"model":"deployment:` + deployment + `","input":[` + fmt.Sprintf(call, picture+","+file+`,{"type":"input_audio","audio_url":"data:audio/wav;base64,UklGRiQAAABXQVZF"}`) + `]}`
		if err := requestCheckError(t, responsesPath, body); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: %v, want %q", deployment, err, want)
		}
	}
}

// TestAttachmentsChooseTheInterfaceThatReadsThem sends attachments from a Chat Completions client to models
// that take both interfaces. What Chat Completions read stays there, and so does a file that text extraction
// can turn into text. An image or a file ID in a tool's result goes through Responses, which alone read it there,
// also when the request turns reasoning off or declares no tools. Where Responses cannot carry the rest, Chat
// Completions get it in a message of the user.
func TestAttachmentsChooseTheInterfaceThatReadsThem(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		image  = `{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}`
		pdf    = `{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjQK"}}`
		csv    = `{"type":"file","file":{"filename":"a.csv","file_data":"data:text/csv;base64,YSxiCg=="}}`
		fileID = `{"type":"file","file":{"file_id":"file-abc"}}`
		text   = `{"type":"text","text":"done"}`
	)
	message := func(part string) string { return `{"role":"user","content":[` + part + `]}` }
	result := func(part string) string {
		return `{"role":"user","content":"Look."},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look","arguments":"{}"}}]},` +
			`{"role":"tool","tool_call_id":"call_1","content":[` + part + `]}`
	}
	const quiet = `,"reasoning_effort":"none","tools":[{"type":"function","function":{"name":"look"}}]`
	extracting := organizationPolicy(t, `{"plugins":{"textExtraction":{"text":"auto","pdf":"auto"}}}`)
	for _, test := range []struct {
		name, messages, rest string
		// want is the interface that serves the request, or the refusal.
		want string
	}{
		{"text in a result", result(text), quiet, "chat-completions"},
		{"an image in a message", message(image), "", "chat-completions"},
		{"a PDF in a message", message(pdf), "", "chat-completions"},
		{"a file ID in a message", message(fileID), "", "chat-completions"},
		{"a table in a message", message(csv), "", "chat-completions"},
		{"a table in a result", result(csv), quiet, "chat-completions"},
		{"an image in a result", result(image), quiet, "responses"},
		{"an image in a result without tools", result(text + "," + image), "", "responses"},
		{"a file ID in a result", result(fileID), quiet, "responses"},
		{"an image in a result beside a stop sequence", result(image), quiet + `,"stop":["END"]`, "chat-completions"},
	} {
		for _, model := range []string{"openai-gpt-5.6-luna", "azure-gpt-5.6-sol"} {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/chat/completions", Policy: extracting,
				Body: []byte(`{"model":"deployment:` + model + `","messages":[` + test.messages + `]` + test.rest + `}`),
			})
			switch {
			case err != nil && err.Error() != test.want:
				t.Errorf("%s, %s: %v, want %s", model, test.name, err, test.want)
			case err == nil && string(resolved.WireRoute()) != test.want:
				t.Errorf("%s, %s: served through %s, want %s", model, test.name, resolved.WireRoute(), test.want)
			}
		}
	}
}

// TestToolResultAudioReachesTheModelsThatHearIt sends audio in the output of a function and of a custom
// tool. GPT-6.3 Astra gets it as it took it, and the hold covers what OpenAI billed. Gemini gets a function's
// audio in the parts that hold the files of a result, on both interfaces. No other model takes it.
func TestToolResultAudioReachesTheModelsThatHearIt(t *testing.T) {
	recorded := providerCapture(t, "openai/tool-result-audio")
	catalogtest.UseFallback(t)
	client := func(t *testing.T, name, model string) string {
		t.Helper()
		body, err := sjson.Set(string(exchange(t, recorded, name).Request.Body), "model", model)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	held := func(name string) int64 {
		tokens, _ := strconv.ParseInt(heldMeters(t, client(t, name, "deployment:openai-gpt-6.3-astra"))["cache_write_input_tokens"], 10, 64)
		return tokens
	}
	billed := func(name string) int64 {
		return gjson.GetBytes(exchange(t, recorded, name).Response.Body, "usage.input_tokens").Int()
	}
	for _, name := range []string{"text and audio", "audio alone", "raw samples", "a custom tool's audio"} {
		sent, _, _ := providerBody(t, "/v1/responses", client(t, name, "deployment:openai-gpt-6.3-astra"))
		took := exchange(t, recorded, name)
		if want := gjson.GetBytes(took.Request.Body, "input").Raw; took.Response.Status != http.StatusOK || !sameJSON(t, sent["input"], []byte(want)) {
			t.Errorf("%s: sent %.600s", name, sent["input"])
		}
		if more, wanted := held(name)-held("text"), billed(name)-billed("text"); more < wanted || wanted < 40 {
			t.Errorf("%s: the hold grows by %d tokens, and OpenAI billed %d more", name, more, wanted)
		}
	}

	// On Chat Completions the file and its format stand apart, and OpenAI's models get the same output.
	spoken := gjson.GetBytes(exchange(t, recorded, "audio alone").Request.Body, "input.2.output")
	_, wavFile, _ := strings.Cut(spoken.Get("0.audio_url").Str, "base64,")
	chat := `{"model":"deployment:openai-gpt-6.3-astra","messages":[{"role":"user","content":"Record a sound."},` +
		`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"record","arguments":"{}"}}]},` +
		`{"role":"tool","tool_call_id":"call_1","content":[{"type":"input_audio","input_audio":{"data":"` + wavFile + `","format":"wav"}}]}]}`
	if sent, _, _ := providerBody(t, "/v1/chat/completions", chat); !sameJSON(t, []byte(gjson.GetBytes(sent["input"], "2.output").Raw), []byte(spoken.Raw)) {
		t.Errorf("a Chat Completions client's audio became %.600s", gjson.GetBytes(sent["input"], "2").Raw)
	}
	const unheard = "messages[2].content[0] audio input is not supported by"
	if err := requestCheckError(t, "/v1/chat/completions", strings.Replace(chat, `astra"`, `astra route:openai-chat-completions"`, 1)); err == nil || !strings.HasPrefix(err.Error(), unheard) {
		t.Errorf("OpenAI's Chat Completions: %v, want %q", err, unheard)
	}

	const wave = "UklGRiQAAABXQVZF"
	for _, deployment := range []string{"google-cloud-gemini-3.8-flash", "google-ai-studio-gemini-3.8-flash"} {
		for path, part := range map[string]string{
			geminiChatPath:      `{"type":"input_audio","input_audio":{"data":"` + wave + `","format":"wav"}}`,
			geminiResponsesPath: `{"type":"input_audio","audio_url":"data:audio/wav;base64,` + wave + `"}`,
		} {
			places, err := geminiFileParts(t, path, deployment, part)
			if err != nil {
				t.Fatal(err)
			}
			for place, got := range places {
				if want := `{"inlineData":{"data":"` + wave + `","mimeType":"audio/wav"}}`; !sameJSON(t, []byte(got.Raw), []byte(want)) {
					t.Errorf("%s: %s of %s holds %s, want %s", deployment, place, path, got.Raw, want)
				}
			}
		}
	}

	for policy, want := range map[string]string{
		`{"plugins":{"redaction":{"customPattern":"hello"}}}`:           "input[2].output[1] is an attachment, which plugins.redaction cannot check",
		`{"input":{"mediaTypes":{"allow":["text/plain"]}}}`:             "input[2].output[1] is audio/wav, which input.mediaTypes refuses",
		`{"input":{"mediaTypes":{"allow":["text/plain","audio/wav"]}}}`: "",
	} {
		_, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Policy: organizationPolicy(t, policy), Body: []byte(client(t, "text and audio", "deployment:openai-gpt-6.3-astra"))})
		if want == "" && err != nil || want != "" && (err == nil || err.Error() != want) {
			t.Errorf("under %s: %v, want %q", policy, err, want)
		}
	}

	if status := exchange(t, recorded, "another model").Response.Status; status != http.StatusBadRequest {
		t.Fatalf("OpenAI answered %d for a model that hears no audio", status)
	}
	for model, want := range map[string]string{
		"deployment:openai-gpt-6-luna":           "input[2].output[1] audio input is not supported by",
		"deployment:azure-gpt-6.3-astra":         "input[2].output[1] audio input is not supported by",
		"deployment:anthropic-claude-haiku-5-5":  "input[2].output[1] audio input is not supported by",
		"deployment:google-cloud-muse-ember-1.1": "input[2].output[1] audio input is not supported by",
		"deployment:google-cloud-grok-4.7":       "input[2].output[1] audio input is not supported by",
	} {
		if err := requestCheckError(t, "/v1/responses", client(t, "text and audio", model)); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: %v, want %q", model, err, want)
		}
	}
}

// TestFilesKeepTheirDetail sends how closely a model should read a file. OpenAI, Azure and Meta's models get
// it as they took it, in a message and in a function's output, and refuse on their own what they do not know.
// Claude and the models behind Chat Completions have no field for it, so they get the file without it. Gemini
// gets it as the resolution of the file (TestGeminiGetsMessagesAsGoogleTookThem).
func TestFilesKeepTheirDetail(t *testing.T) {
	recorded := providerCapture(t, "openai/file-detail")
	catalogtest.UseFallback(t)
	details := 0
	for name, took := range recorded {
		api, _, _ := strings.Cut(name, ": ")
		model, ok := map[string]string{"gpt-6-luna": "deployment:openai-gpt-6-luna", "gpt-5.6-sol on Azure": "deployment:azure-gpt-5.6-sol", "muse on Agent Platform": "deployment:google-cloud-muse-ember-1.1"}[api]
		if !ok {
			continue
		}
		client, err := sjson.Set(string(took.Request.Body), "model", model)
		if err != nil {
			t.Fatal(err)
		}
		sent, _, _ := providerBody(t, "/v1/responses", client)
		if want := gjson.GetBytes(took.Request.Body, "input").Raw; !sameJSON(t, sent["input"], []byte(want)) {
			t.Errorf("%s: sent %.600s", name, sent["input"])
		}
		if strings.Contains(string(sent["input"]), `"detail"`) {
			details++
		}
		if api != "gpt-6-luna" {
			continue
		}
		for _, model := range []string{"deployment:anthropic-claude-haiku-5-5", "deployment:azure-claude-haiku-5-5-v2"} {
			client, _ = sjson.Set(client, "model", model)
			if sent, _, _ := providerBody(t, "/v1/responses", client); !strings.Contains(string(sent["messages"]), `"document"`) || strings.Contains(string(sent["messages"]), `"detail"`) {
				t.Errorf("%s: %s gets %.600s", name, model, sent["messages"])
			}
		}
	}
	if details != 15 {
		t.Errorf("%d requests kept a detail, want 15", details)
	}
	const pdf = `"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjQK","detail":"high"`
	for _, model := range []string{"deployment:google-cloud-gemini-3.8-flash", "deployment:google-cloud-muse-ember-1.1", "deployment:openai-gpt-6-luna route:openai-chat-completions", "deployment:anthropic-claude-haiku-5-5"} {
		// The API has no detail for a file.
		sent, _, state := providerBody(t, "/v1/chat/completions", `{"model":"`+model+`","messages":[{"role":"user","content":[{"type":"file","file":{`+pdf+`}}]}]}`)
		if encoded := encodeJSON(t, sent); strings.Contains(encoded, `"detail"`) || !slices.Equal(state.Resolution.DroppedFields(), []string{"messages.content.file.detail"}) {
			t.Errorf("%s: a detail of a Chat Completions file: %v, %.400s", model, state.Resolution.DroppedFields(), encoded)
		}
	}
	for _, detail := range []string{`7`, `["high"]`} {
		body := `{"model":"deployment:openai-gpt-6-luna","input":[{"role":"user","content":[{"type":"input_file",` + strings.Replace(pdf, `"high"`, detail, 1) + `}]}]}`
		if err := requestCheckError(t, "/v1/responses", body); err == nil || !strings.Contains(err.Error(), "detail") {
			t.Errorf("the detail %s: %v", detail, err)
		}
	}
}

// TestTextPartsOfAToolResultReachEachModelAsItReadsThem sends a tool result in text parts on both
// interfaces. OpenAI and Azure get the parts as the client sent them, and count them as one text with
// nothing between them. Meta's models get one text with a line end between two parts, as they count the
// recorded parts. Parts with an image or a prompt cache breakpoint among them stay parts, and Chat
// Completions and Claude get them as the client sent them.
func TestTextPartsOfAToolResultReachEachModelAsItReadsThem(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/tool-result-text-parts")
	output := func(took providerExchange) json.RawMessage {
		var body struct {
			Input []struct {
				Output json.RawMessage `json:"output"`
			} `json:"input"`
		}
		if err := json.Unmarshal(took.Request.Body, &body); err != nil {
			t.Fatal(err)
		}
		return body.Input[len(body.Input)-1].Output
	}
	tokens := func(took providerExchange) int {
		var body struct {
			Usage struct {
				InputTokens int `json:"input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(took.Response.Body, &body); err != nil || body.Usage.InputTokens == 0 {
			t.Fatalf("%s: no input tokens (%v)", took.Name, err)
		}
		return body.Usage.InputTokens
	}
	request := func(path, model string, parts json.RawMessage) string {
		tools := `"tools":[{"type":"function","name":"look","parameters":{"type":"object","properties":{}}}]`
		if path == geminiResponsesPath {
			return `{"model":"` + model + `","input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"},` +
				`{"type":"function_call_output","call_id":"call_1","output":` + string(parts) + `}],` + tools + `}`
		}
		chat := strings.NewReplacer(`"input_text"`, `"text"`, `"input_image"`, `"image_url"`, `"image_url":"https://example.com/a.png"`, `"image_url":{"url":"https://example.com/a.png"}`)
		return `{"model":"` + model + `","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look","arguments":"{}"}}]},` +
			`{"role":"tool","tool_call_id":"call_1","content":` + chat.Replace(string(parts)) + `}],"tools":[{"type":"function","function":{"name":"look","parameters":{"type":"object","properties":{}}}}]}`
	}
	for _, test := range []struct{ model, recorded, counts, gets string }{
		{"deployment:openai-gpt-5.6-sol", "OpenAI responses", "joined", "parts"},
		{"deployment:azure-gpt-5.6-sol", "Azure responses", "joined", "parts"},
		{"deployment:google-cloud-muse-ember-1.1", "Muse Ember", "lines", "lines"},
	} {
		parts, counted, want := exchange(t, recorded, test.recorded+": parts"), exchange(t, recorded, test.recorded+": "+test.counts), exchange(t, recorded, test.recorded+": "+test.gets)
		if tokens(parts) != tokens(counted) {
			t.Fatalf("%s counted %d tokens for the parts and %d for the one text", test.recorded, tokens(parts), tokens(counted))
		}
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			body, _, _ := providerBody(t, path, request(path, test.model, output(parts)))
			var sent []struct {
				Output json.RawMessage `json:"output"`
			}
			if err := json.Unmarshal(body["input"], &sent); err != nil || len(sent) == 0 || !sameJSON(t, sent[len(sent)-1].Output, output(want)) {
				t.Errorf("%s on %s gets %s, want %s", test.model, path, body["input"], output(want))
			}
		}
	}
	const (
		mixed  = `[{"type":"input_text","text":"a"},{"type":"input_text","text":"b"},{"type":"input_image","image_url":"https://example.com/a.png"}]`
		marked = `[{"type":"input_text","text":"a","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"input_text","text":"b"}]`
	)
	for _, test := range []struct{ name, model, parts, want string }{
		{"an image among them", "deployment:openai-gpt-5.6-sol", mixed, `"output":[{"type":"input_text","text":"a"},{"type":"input_text","text":"b"},{"type":"input_image"`},
		{"a prompt cache breakpoint", "deployment:openai-gpt-5.6-sol", marked, `"output":[{"type":"input_text","text":"a","prompt_cache_breakpoint":{"mode":"explicit"}},{"type":"input_text","text":"b"}]`},
		{"an open model", "deployment:azure-deepseek-v4-flash-0423", `[{"type":"input_text","text":"a"},{"type":"input_text","text":"b"}]`, `"content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]`},
		{"Claude", "deployment:anthropic-claude-sonnet-4-6", `[{"type":"input_text","text":"a"},{"type":"input_text","text":"b"}]`, `"content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]`},
	} {
		body, _, _ := providerBody(t, geminiResponsesPath, request(geminiResponsesPath, test.model, json.RawMessage(test.parts)))
		if sent := string(body["input"]) + string(body["messages"]); !strings.Contains(sent, test.want) {
			t.Errorf("%s: the model gets %s, want %s", test.name, sent, test.want)
		}
	}
}

// A tool result's attachment gets the policy checks of one in a user message: text extraction
// turns a text file into text that redaction reads, and an image under redaction is refused.
func TestToolResultAttachmentsGetThePolicyChecksOfUserMessages(t *testing.T) {
	request := func(part string) []byte {
		return []byte(`{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"Read it."},` +
			`{"type":"function_call","call_id":"call_1","name":"get_evidence","arguments":"{}"},` +
			`{"type":"function_call_output","call_id":"call_1","output":[` + part + `]}]}`)
	}
	note := `{"type":"input_file","filename":"note.txt","file_data":"data:text/plain;base64,aGVsbG8="}`
	redaction := organizationPolicy(t, `{"plugins":{"textExtraction":{"text":"always"},"redaction":{"customPattern":"hello"}}}`)

	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Policy: redaction, Body: request(note)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(resolved.RawBody())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "base64") || strings.Contains(string(raw), "hello") || !strings.Contains(string(raw), "note.txt") {
		t.Fatalf("the file in the tool output was not extracted and redacted: %s", raw)
	}

	_, _, image := toolResultRequest(t, "responses", "provider:openai gpt-5.5")
	if _, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Policy: redaction, Body: request(`{"type":"input_image","image_url":"` + image + `"}`)}); err == nil || !strings.Contains(err.Error(), "input[2].output[0]") {
		t.Fatalf("an image in a tool output passed redaction: %v", err)
	}
	// Redaction reads the text parts of a tool output and leaves the image's bytes alone.
	resolved, err = catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST", Path: "/v1/responses", Policy: organizationPolicy(t, `{"plugins":{"redaction":{"customPattern":"hello"}},"input":{"mediaTypes":{"allow":["text/plain"]}}}`),
		Body: request(`{"type":"input_text","text":"hello there"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(resolved.RawBody()); strings.Contains(string(raw), "hello") {
		t.Fatalf("text in a tool output passed redaction: %s", raw)
	}
	if _, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST", Path: "/v1/responses", Policy: organizationPolicy(t, `{"input":{"mediaTypes":{"allow":["text/plain"]}}}`),
		Body: request(`{"type":"input_image","image_url":"` + image + `"}`),
	}); err == nil || !strings.Contains(err.Error(), "input[2].output[0]") {
		t.Fatalf("input.mediaTypes did not refuse an image in a tool output: %v", err)
	}
}
