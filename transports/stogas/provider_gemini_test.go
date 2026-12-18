package stogas

import (
	"context"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

const (
	geminiChatPath      = "/v1/chat/completions"
	geminiResponsesPath = "/v1/responses"
	// geminiWeather is the client's form of the function that the recorded tool requests declare.
	geminiWeather = `"tools":[{"type":"function","function":{"name":"get_weather","description":"Returns a city's weather.","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"],"additionalProperties":false}}}]`
	// geminiAsk is the client's form of the recorded tool requests without a tool choice.
	geminiAsk = `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"What is the weather in Paris and in Rome? Look up each city."}],"max_completion_tokens":2000,"reasoning_effort":"low",` + geminiWeather
)

// resolveGoogleState resolves a client's request for a Google Cloud deployment, through an account
// that the test pair's credential reaches, and checks it as the gateway does before it holds funds.
func resolveGoogleState(t *testing.T, path, body string) (*State, error) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: path, Body: []byte(body)})
	if err != nil {
		return nil, err
	}
	if resolution.Provider != catalog.ProviderGoogleCloud {
		t.Fatalf("provider = %q, want Google Cloud", resolution.Provider)
	}
	state := testPair(resolution)
	// Every request to Google Cloud uses the customer's own credential.
	_, state.PreparedCredential = customerOpenAICredential(t)
	if err := state.Adapter.ValidateRequest(state); err != nil {
		return nil, err
	}
	return state, state.Adapter.SanitizeRequest(state)
}

// googleBody prepares a client's request for a Google Cloud deployment, Gemini or an open model,
// and returns the body that Agent Platform receives.
func googleBody(t *testing.T, path, body string) []byte {
	t.Helper()
	state, err := resolveGoogleState(t, path, body)
	if err != nil {
		t.Fatal(err)
	}
	sent, _ := sentToGoogle(t, state)
	return sent
}

// sentToGoogle prepares a resolved request and returns the body and the headers beside the
// credential that Agent Platform receives.
func sentToGoogle(t *testing.T, state *State) ([]byte, map[string][]string) {
	t.Helper()
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	SetState(ctx, state)
	request, err := state.Resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	return preparedProviderBody(t, ctx, request.ChatRequest), headers
}

// geminiChatReply converts a recorded generateContent reply as core does.
func geminiChatReply(t *testing.T, recorded providerExchange) *schemas.BifrostChatResponse {
	t.Helper()
	response := &geminiprovider.GenerateContentResponse{}
	if err := sonic.Unmarshal(recorded.Response.Body, response); err != nil {
		t.Fatalf("%s: %v", recorded.Name, err)
	}
	return response.ToBifrostChatResponse()
}

// geminiClientReply returns a recorded generateContent reply to a client's request as the client gets
// it, through an account that the test pair's credential reaches.
func geminiClientReply(t *testing.T, client string, recorded providerExchange) *schemas.BifrostChatResponse {
	t.Helper()
	state, err := resolveGoogleState(t, geminiChatPath, client)
	if err != nil {
		t.Fatal(err)
	}
	reply := geminiChatReply(t, recorded)
	if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
		t.Fatalf("%s: %v", recorded.Name, err)
	}
	return reply
}

// geminiRecordedPart returns the first file of a recorded request, inline or by URL, as a client's
// content part: an image, a file or audio. Core sends an image URL with the type of its extension,
// or JPEG, and a file URL with its file_type, or the type of its extension.
func geminiRecordedPart(t *testing.T, recorded providerExchange) string {
	t.Helper()
	var request struct {
		Contents []struct {
			Parts []struct {
				InlineData struct {
					Data     string `json:"data"`
					MimeType string `json:"mimeType"`
				} `json:"inlineData"`
				FileData struct {
					FileURI  string `json:"fileUri"`
					MimeType string `json:"mimeType"`
				} `json:"fileData"`
			} `json:"parts"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(recorded.Request.Body, &request); err != nil || len(request.Contents) == 0 || len(request.Contents[0].Parts) == 0 {
		t.Fatalf("decode %s: %v", recorded.Name, err)
	}
	if linked := request.Contents[0].Parts[0].FileData; linked.FileURI != "" {
		uri, _ := json.Marshal(linked.FileURI)
		if strings.HasPrefix(linked.MimeType, "image/") {
			return `{"type":"image_url","image_url":{"url":` + string(uri) + `}}`
		}
		fileType := ""
		if path.Ext(linked.FileURI) == "" {
			fileType = `,"file_type":"` + linked.MimeType + `"`
		}
		return `{"type":"file","file":{"file_url":` + string(uri) + fileType + `}}`
	}
	inline := request.Contents[0].Parts[0].InlineData
	switch inline.MimeType {
	case "image/png":
		return `{"type":"image_url","image_url":{"url":"data:image/png;base64,` + inline.Data + `"}}`
	case "audio/wav":
		return `{"type":"input_audio","input_audio":{"data":"` + inline.Data + `","format":"wav"}}`
	}
	name := map[string]string{"application/pdf": "note.pdf", "text/plain": "note.txt"}[inline.MimeType]
	if name == "" {
		name = "report.docx"
	}
	return `{"type":"file","file":{"filename":"` + name + `","file_data":"data:` + inline.MimeType + `;base64,` + inline.Data + `"}}`
}

// geminiRecordedText returns the text of the last part of a recorded request's first message.
func geminiRecordedText(t *testing.T, recorded providerExchange) string {
	t.Helper()
	var request struct {
		Contents []struct {
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(recorded.Request.Body, &request); err != nil || len(request.Contents) == 0 || len(request.Contents[0].Parts) == 0 {
		t.Fatalf("decode %s: %v", recorded.Name, err)
	}
	text, _ := json.Marshal(request.Contents[0].Parts[len(request.Contents[0].Parts)-1].Text)
	return string(text)
}

// TestGeminiSendsWhatGoogleTook prepares clients' requests in OpenAI's fields, on both interfaces,
// for Gemini on Google Cloud, and each body must equal a request that Agent Platform took in the
// recordings. Gemini 3.8 Flash ignores temperature, top_p and top_k, and Agent Platform has no
// field for an end user, store or metadata, so none of them reaches it. A final assistant message
// stays, which Gemini 3.5 Flash continued. Google fetched each image and file URL, whatever it
// held, such as an MP3 that the request calls an image. The explicit cache mode without a
// breakpoint turns cache writes off, and a prompt cache key is Google's session ID.
func TestGeminiSendsWhatGoogleTook(t *testing.T) {
	catalogtest.UseFallback(t)
	fields := providerCapture(t, "google-cloud/generate-content-request-fields")
	tools := providerCapture(t, "google-cloud/generate-content-tools")
	files := providerCapture(t, "google-cloud/generate-content-files")
	stream := providerCapture(t, "google-cloud/generate-content-stream")
	caching := providerCapture(t, "google-cloud/generate-content-implicit-caching")
	cacheControl := providerCapture(t, "google-cloud/generate-content-cache-control")
	session := providerCapture(t, "google-cloud/generate-content-session-id")
	trailing := providerCapture(t, "google-cloud/generate-content-trailing-model-turn")
	invent := geminiRecordedText(t, exchange(t, fields, "gemini-3.1-flash-lite: seed 7, run 1"))
	file := func(name, question string) string {
		return `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":[` + geminiRecordedPart(t, exchange(t, files, name)) +
			`,{"type":"text","text":` + question + `}]}],"max_completion_tokens":2000,"reasoning_effort":"low"}`
	}
	linked := func(name string) string { return file(name, geminiRecordedText(t, exchange(t, files, name))) }
	// linkedOnResponses asks the question of linked on Responses, which reach Gemini through Chat
	// Completions with the URL and its file_type.
	linkedOnResponses := func(name string) string {
		var part struct {
			ImageURL *struct{ URL string } `json:"image_url"`
			File     map[string]string     `json:"file"`
		}
		if err := json.Unmarshal([]byte(geminiRecordedPart(t, exchange(t, files, name))), &part); err != nil {
			t.Fatal(err)
		}
		input := map[string]string{"type": "input_file"}
		if part.ImageURL != nil {
			input = map[string]string{"type": "input_image", "image_url": part.ImageURL.URL}
		}
		maps.Copy(input, part.File)
		encoded, _ := json.Marshal(input)
		return `{"model":"google-cloud-gemini-3.8-flash","input":[{"role":"user","content":[` + string(encoded) +
			`,{"type":"input_text","text":` + geminiRecordedText(t, exchange(t, files, name)) + `}]}],"max_output_tokens":2000,"reasoning":{"effort":"low"}}`
	}
	arithmetic := `"messages":[{"role":"user","content":"What is 17*23? Answer with the number only."}],"max_completion_tokens":4000`
	ok := `"messages":[{"role":"user","content":"Reply with OK."}],"max_completion_tokens":64,"reasoning_effort":"low"`
	for _, test := range []struct {
		took   providerExchange
		path   string
		client string
	}{
		{exchange(t, fields, "gemini-3.8-flash: a system instruction and stop sequences"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"developer","content":"Answer in one word."},{"role":"user","content":"Say OK."}],"max_completion_tokens":2000,"reasoning_effort":"low","stop":["END"],"temperature":0.2,"top_p":0.5,"top_k":5,"user":"user-1","safety_identifier":"user-hash","store":false,"metadata":{"run":"1"}}`},
		{exchange(t, fields, "gemini-3.5-flash: frequencyPenalty and presencePenalty 0.5"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.5-flash","messages":[{"role":"user","content":"Say OK."}],"max_tokens":2000,"reasoning_effort":"minimal","frequency_penalty":0.5,"presence_penalty":0.5}`},
		{exchange(t, fields, "gemini-3.1-flash-lite: seed 7, run 1"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.1-flash-lite","messages":[{"role":"user","content":` + invent + `}],"max_completion_tokens":2000,"reasoning_effort":"minimal","seed":7}`},
		{exchange(t, fields, "gemini-3.5-flash-lite: thinkingLevel MEDIUM"), geminiResponsesPath,
			`{"model":"google-cloud-gemini-3.5-flash-lite","input":"Say OK.","max_output_tokens":2000,"reasoning":{"effort":"medium","summary":"auto"},"store":false}`},
		{exchange(t, tools, "tools at mode AUTO"), geminiChatPath, geminiAsk + `}`},
		{exchange(t, tools, "mode ANY"), geminiChatPath, geminiAsk + `,"tool_choice":"required"}`},
		{exchange(t, tools, "mode ANY with allowedFunctionNames"), geminiChatPath, geminiAsk + `,"tool_choice":{"type":"function","function":{"name":"get_weather"}}}`},
		{exchange(t, tools, "responseJsonSchema"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Name the capital of France."}],"max_completion_tokens":2000,"reasoning_effort":"low","response_format":{"type":"json_schema","json_schema":{"name":"capital","strict":true,"schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"],"additionalProperties":false}}}}`},
		{exchange(t, files, "png"), geminiChatPath, file("png", `"What color is this image? Answer with one word."`)},
		{exchange(t, files, "pdf"), geminiChatPath, file("pdf", `"What is the code? Answer with it only."`)},
		{exchange(t, files, "txt"), geminiChatPath, file("txt", `"What is the code? Answer with it only."`)},
		{exchange(t, files, "wav"), geminiChatPath, file("wav", `"Describe this sound in a few words."`)},
		{exchange(t, files, "image url"), geminiChatPath, linked("image url")},
		{exchange(t, files, "image url on another host"), geminiChatPath, linked("image url on another host")},
		{exchange(t, files, "web page called an image"), geminiChatPath, linked("web page called an image")},
		{exchange(t, files, "mp3 called an image"), geminiChatPath, linked("mp3 called an image")},
		{exchange(t, files, "mp3 url"), geminiChatPath, linked("mp3 url")},
		{exchange(t, files, "pdf url"), geminiChatPath, linked("pdf url")},
		{exchange(t, files, "pdf url without an extension"), geminiChatPath, linked("pdf url without an extension")},
		{exchange(t, files, "image url"), geminiResponsesPath, linkedOnResponses("image url")},
		{exchange(t, files, "pdf url"), geminiResponsesPath, linkedOnResponses("pdf url")},
		{exchange(t, files, "pdf url without an extension"), geminiResponsesPath, linkedOnResponses("pdf url without an extension")},
		{exchange(t, stream, "stream with thought summaries"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash",` + arithmetic + `,"reasoning_effort":"medium","stream":true,"stream_options":{"include_usage":true}}`},
		{exchange(t, stream, "reply without thoughts"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash",` + arithmetic + `,"reasoning":{"effort":"medium","display":"omitted"}}`},
		{exchange(t, trailing, "gemini-3.5-flash: a trailing model turn"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.5-flash","messages":[{"role":"user","content":"Name one primary color. Answer with one short sentence."},{"role":"assistant","content":"The primary color I name is"}],"max_completion_tokens":500,"reasoning_effort":"minimal"}`},
		{exchange(t, caching, "first request"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":` + geminiRecordedText(t, exchange(t, caching, "first request")) + `}],"max_completion_tokens":2000,"reasoning_effort":"low"}`},
		{exchange(t, cacheControl, "gemini-3.8-flash: cache writes off"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash",` + ok + `,"prompt_cache_options":{"mode":"explicit"}}`},
		{exchange(t, cacheControl, "gemini-3.8-flash: cache writes off"), geminiResponsesPath,
			`{"model":"google-cloud-gemini-3.8-flash","input":"Reply with OK.","max_output_tokens":64,"reasoning":{"effort":"low"},"prompt_cache_options":{"mode":"explicit","ttl":"12h"}}`},
		{exchange(t, session, "gemini-3.1-flash-lite: session_id"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.1-flash-lite",` + ok + `,"prompt_cache_key":"contract-review-v3"}`},
		{exchange(t, session, "gemini-3.1-flash-lite: session_id in a stream"), geminiResponsesPath,
			`{"model":"google-cloud-gemini-3.1-flash-lite","input":"Reply with OK.","max_output_tokens":64,"reasoning":{"effort":"low"},"stream":true,"prompt_cache_key":"contract-review-v3"}`},
	} {
		t.Run(test.took.Name, func(t *testing.T) {
			if test.took.Response.Status != http.StatusOK {
				t.Fatalf("Agent Platform answered %d in the recording", test.took.Response.Status)
			}
			if sent := googleBody(t, test.path, test.client); !sameJSON(t, sent, test.took.Request.Body) {
				t.Fatalf("sent %s, Agent Platform took %s", sent, test.took.Request.Body)
			}
		})
	}
}

// TestGeminiRefusesWhatGoogleRefuses checks each request that Agent Platform refused or cannot
// carry out: log probabilities, one tool call per turn, which Gemini has no control for while it
// made two calls in one turn in the recording, a Word document, tool_choice none with tools, which
// each recorded Gemini model broke after an earlier call (TestToolChoiceNoneReachesOnlyDeploymentsThatHoldTheModelToIt),
// and penalties, temperature and thinking levels that a model refuses or ignores. The gateway
// refuses the first four before it holds funds, and leaves out the fields that only tune sampling.
func TestGeminiRefusesWhatGoogleRefuses(t *testing.T) {
	catalogtest.UseFallback(t)
	fields := providerCapture(t, "google-cloud/generate-content-request-fields")
	tools := providerCapture(t, "google-cloud/generate-content-tools")
	files := providerCapture(t, "google-cloud/generate-content-files")
	for _, recorded := range []providerExchange{
		exchange(t, fields, "gemini-3.8-flash: responseLogprobs"),
		exchange(t, files, "docx"),
	} {
		if recorded.Response.Status != http.StatusBadRequest {
			t.Fatalf("%s: Agent Platform answered %d in the recording", recorded.Name, recorded.Response.Status)
		}
	}
	if calls := geminiChatReply(t, exchange(t, tools, "tools at mode AUTO")).Choices[0].Message.ToolCalls; len(calls) != 2 {
		t.Fatalf("the recording holds %d calls in one turn, want 2", len(calls))
	}
	for name, client := range map[string]string{
		"logprobs":         `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Say OK."}],"logprobs":true,"top_logprobs":2}`,
		"top_logprobs":     `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Say OK."}],"top_logprobs":2}`,
		"tool_choice none": geminiAsk + `,"tool_choice":"none"}`,
		"a Word document": `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":[` +
			geminiRecordedPart(t, exchange(t, files, "docx")) + `,{"type":"text","text":"Summarize."}]}]}`,
		"a function tool on Responses that Claude defines": `{"model":"google-cloud-gemini-3.8-flash","input":"Hi","tools":[{"type":"bash_20250124","name":"bash"}]}`,
		"a hosted tool that Gemini lacks on Responses":     `{"model":"google-cloud-gemini-3.8-flash","input":"Hi","tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]}`,
		// Hosted tools arrive as Responses tools; core would ground a reply with Google Search for this field.
		"web_search_options":              `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Say OK."}],"web_search_options":{}}`,
		"web_search_options on Responses": `{"model":"google-cloud-gemini-3.8-flash","input":"Hi","web_search_options":{}}`,
		"the Flex tier":                   `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Say OK."}],"service_tier":"flex"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := geminiChatPath
			if strings.Contains(client, `"input"`) {
				path = geminiResponsesPath
			}
			if _, err := resolveGoogleState(t, path, client); err == nil {
				t.Fatal("the gateway took the request")
			}
		})
	}
	// The deployments run at Standard only, so a body names no tier.
	if body := googleBody(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Say OK."}],"service_tier":"default"}`); strings.Contains(string(body), "serviceTier") {
		t.Fatalf("sent %s", body)
	}
	// The gateway leaves out what a model refuses or ignores, and sends an effort as the nearest
	// thinking level that the model takes.
	for _, test := range []struct{ refused, client string }{
		{"gemini-3.8-flash: frequencyPenalty and presencePenalty 0.5", `"frequency_penalty":0.5,"presence_penalty":0.5,"reasoning_effort":"low"`},
		{"gemini-3.8-flash: thinkingLevel MINIMAL", `"reasoning_effort":"minimal"`},
		{"gemini-3.8-flash: thinkingLevel XHIGH", `"reasoning_effort":"xhigh"`},
	} {
		t.Run(test.refused, func(t *testing.T) {
			refused := exchange(t, fields, test.refused)
			if refused.Response.Status != http.StatusBadRequest {
				t.Fatalf("Agent Platform answered %d in the recording", refused.Response.Status)
			}
			var sent struct {
				GenerationConfig map[string]json.RawMessage `json:"generationConfig"`
			}
			body := googleBody(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Say OK."}],`+test.client+`}`)
			if err := json.Unmarshal(body, &sent); err != nil {
				t.Fatal(err)
			}
			var thinking struct {
				ThinkingLevel string `json:"thinkingLevel"`
			}
			_ = json.Unmarshal(sent.GenerationConfig["thinkingConfig"], &thinking)
			if _, penalty := sent.GenerationConfig["frequencyPenalty"]; penalty || !slices.Contains([]string{"LOW", "MEDIUM", "HIGH"}, thinking.ThinkingLevel) {
				t.Fatalf("sent %s", body)
			}
		})
	}
}

// TestGeminiTakesSystemMessagesOnlyBeforeTheConversation: generateContent takes system instructions
// before the conversation only, so a system or developer message after it starts gets 400 on
// either interface, as on Claude models without the role there, instead of becoming user text.
func TestGeminiTakesSystemMessagesOnlyBeforeTheConversation(t *testing.T) {
	for _, test := range []struct{ path, client, want string }{
		{geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Hi."},` +
			`{"role":"assistant","content":"Hello."},{"role":"developer","content":"Answer in French."},{"role":"user","content":"Again."}]}`,
			"messages[3].role cannot be preserved after the conversation starts on Gemini on Google Cloud"},
		{geminiResponsesPath, `{"model":"google-cloud-gemini-3.8-flash","instructions":"Be brief.","input":[{"role":"user","content":"Hi."},{"role":"developer","content":"Answer in French."}]}`,
			"input[1].role cannot be preserved after the conversation starts on Gemini on Google Cloud"},
	} {
		if _, err := resolveGoogleState(t, test.path, test.client); err == nil || err.Error() != test.want {
			t.Errorf("%s: error %v, want %q", test.path, err, test.want)
		}
	}
	body := googleBody(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"system","content":"Be brief."},{"role":"developer","content":"Answer in French."},{"role":"user","content":"Hi."}]}`)
	var sent struct {
		SystemInstruction struct {
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"systemInstruction"`
		Contents []json.RawMessage `json:"contents"`
	}
	if err := json.Unmarshal(body, &sent); err != nil || len(sent.SystemInstruction.Parts) != 2 || len(sent.Contents) != 1 {
		t.Fatalf("sent %s", body)
	}
}

// TestGeminiGetsAnEarlierRefusalAsText: Gemini has no refusal field, so an earlier refusal reaches
// it as the text that the model wrote, on either interface, as on Claude.
func TestGeminiGetsAnEarlierRefusalAsText(t *testing.T) {
	for path, client := range map[string]string{
		geminiChatPath: `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Hi."},{"role":"assistant","refusal":"I can't help with that."},{"role":"user","content":"Why?"}]}`,
		geminiResponsesPath: `{"model":"google-cloud-gemini-3.8-flash","input":[{"role":"user","content":"Hi."},` +
			`{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"I can't help with that."}]},{"role":"user","content":"Why?"}]}`,
	} {
		var sent struct {
			Contents []struct {
				Role  string `json:"role"`
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"contents"`
		}
		body := googleBody(t, path, client)
		if err := json.Unmarshal(body, &sent); err != nil || len(sent.Contents) != 3 || sent.Contents[1].Role != "model" ||
			len(sent.Contents[1].Parts) != 1 || sent.Contents[1].Parts[0].Text != "I can't help with that." {
			t.Fatalf("%s: sent %s", path, body)
		}
	}
}

// TestGeminiShowsThoughtSummariesAsAsked: Gemini returns summaries of its thoughts only when a
// request asks (includeThoughts), which the gateway does for every display but omitted and updates,
// and on Responses for every summary but Claude's none and updates, which mean the same.
func TestGeminiShowsThoughtSummariesAsAsked(t *testing.T) {
	chat, responses := `"messages":[{"role":"user","content":"Hi."}]`, `"input":"Hi."`
	for _, test := range []struct {
		path, client string
		shown        bool
	}{
		{geminiChatPath, chat, true},
		{geminiChatPath, chat + `,"reasoning_display":"summarized"`, true},
		{geminiChatPath, chat + `,"reasoning_display":"omitted"`, false},
		{geminiChatPath, chat + `,"reasoning_display":"updates"`, false},
		{geminiResponsesPath, responses, true},
		{geminiResponsesPath, responses + `,"reasoning":{"summary":"detailed"}`, true},
		{geminiResponsesPath, responses + `,"reasoning":{"summary":"none"}`, false},
		{geminiResponsesPath, responses + `,"reasoning":{"summary":"updates","effort":"high"}`, false},
	} {
		var sent struct {
			GenerationConfig struct {
				ThinkingConfig struct {
					IncludeThoughts bool `json:"includeThoughts"`
				} `json:"thinkingConfig"`
			} `json:"generationConfig"`
		}
		body := googleBody(t, test.path, `{"model":"google-cloud-gemini-3.8-flash",`+test.client+`}`)
		if err := json.Unmarshal(body, &sent); err != nil || sent.GenerationConfig.ThinkingConfig.IncludeThoughts != test.shown {
			t.Errorf("%s: sent %s", test.client, body)
		}
	}
}

// TestGeminiStatesWhatGoogleTook compares what the catalog states for each recorded Gemini model,
// on every endpoint, with what Agent Platform did in the recording: the efforts are the thinking
// levels that it took, penalties are taken where it took them, and temperature, top_p and top_k
// are applied where at least two of three candidates agreed. Every model took a seed.
func TestGeminiStatesWhatGoogleTook(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/generate-content-request-fields")
	for _, model := range []string{"gemini-3.8-flash", "gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.1-flash-lite"} {
		took := func(label string) bool {
			return exchange(t, recorded, model+": "+label).Response.Status == http.StatusOK
		}
		// distinct counts the different answers of three candidates, which core's conversion
		// leaves out after the first.
		distinct := func(label string) int {
			var reply struct {
				Candidates []struct {
					Content struct {
						Parts []struct {
							Text    string `json:"text"`
							Thought bool   `json:"thought"`
						} `json:"parts"`
					} `json:"content"`
				} `json:"candidates"`
			}
			if err := json.Unmarshal(exchange(t, recorded, model+": "+label+", three candidates").Response.Body, &reply); err != nil || len(reply.Candidates) != 3 {
				t.Fatalf("%s %s: %d candidates, %v", model, label, len(reply.Candidates), err)
			}
			answers := map[string]bool{}
			for _, candidate := range reply.Candidates {
				var answer strings.Builder
				for _, part := range candidate.Content.Parts {
					if !part.Thought {
						answer.WriteString(part.Text)
					}
				}
				answers[strings.TrimSpace(answer.String())] = true
			}
			return len(answers)
		}
		agree := func(label string) bool { return distinct(label) < 3 }
		if distinct("no sampling field") < 2 {
			t.Fatalf("%s: candidates agree without sampling fields, so agreement shows nothing", model)
		}
		var levels []string
		for _, level := range []string{"MINIMAL", "LOW", "MEDIUM", "HIGH", "XHIGH"} {
			if took("thinkingLevel " + level) {
				levels = append(levels, strings.ToLower(level))
			}
		}
		applied := catalog.Sampling{
			Temperature:      agree("temperature 0"),
			TopP:             agree("topP 0.01"),
			TopK:             agree("topK 1"),
			FrequencyPenalty: took("frequencyPenalty and presencePenalty 0.5"),
			PresencePenalty:  took("frequencyPenalty and presencePenalty 0.5"),
			Seed:             took("seed 7, run 1"),
		}
		for _, suffix := range []string{"", "-us", "-eu"} {
			deploymentID := "google-cloud-" + model + suffix
			t.Run(deploymentID, func(t *testing.T) {
				state, err := resolveGoogleState(t, geminiChatPath, `{"model":"`+deploymentID+`","messages":[{"role":"user","content":"Say OK."}]}`)
				if err != nil {
					t.Fatal(err)
				}
				deployment := state.Resolution.Deployment
				if !slices.Equal(deployment.ReasoningEfforts, levels) {
					t.Errorf("the catalog states efforts %v, and Agent Platform took %v", deployment.ReasoningEfforts, levels)
				}
				if deployment.Sampling != applied {
					t.Errorf("the catalog states sampling %+v, and the recording shows %+v", deployment.Sampling, applied)
				}
			})
		}
	}
}

// TestGeminiSendsToolCallsBackAsGoogleTookThem takes the recorded reply with two calls in one turn
// as a client gets it, sends the assistant message back with each call's result, and the body must
// equal the recorded request that Agent Platform answered: the calls with their IDs, the first with
// its thought signature and the second with Google's placeholder, and both results in one turn.
// Agent Platform refused the calls without signatures.
func TestGeminiSendsToolCallsBackAsGoogleTookThem(t *testing.T) {
	catalogtest.UseFallback(t)
	tools := providerCapture(t, "google-cloud/generate-content-tools")
	if refused := exchange(t, tools, "the calls back without signatures"); refused.Response.Status != http.StatusBadRequest {
		t.Fatalf("Agent Platform answered calls without signatures with %d", refused.Response.Status)
	}
	recorded := exchange(t, tools, "tools at mode AUTO")
	reply := geminiClientReply(t, geminiAsk+`}`, recorded)
	message := reply.Choices[0].Message
	if reply.Choices[0].FinishReason == nil || *reply.Choices[0].FinishReason != "tool_calls" || len(message.ToolCalls) != 2 {
		t.Fatalf("reply %+v", reply.Choices[0])
	}
	// The client gets the IDs that Gemini gave, the summary of its thoughts and the first call's
	// signature bound to the account.
	var made struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text             string `json:"text"`
					ThoughtSignature string `json:"thoughtSignature"`
					FunctionCall     *struct {
						ID string `json:"id"`
					} `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(recorded.Response.Body, &made); err != nil {
		t.Fatal(err)
	}
	parts := made.Candidates[0].Content.Parts
	assistant := message.ChatAssistantMessage
	details, _ := json.Marshal(assistant.ReasoningDetails)
	want, _ := json.Marshal([]schemas.ChatReasoningDetails{
		{Index: 0, Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: &parts[0].Text},
		{Index: 1, Type: schemas.BifrostReasoningDetailsTypeEncrypted, ID: schemas.Ptr("tool_call_" + parts[1].FunctionCall.ID), Data: schemas.Ptr("gemini:" + testAccount + ":" + parts[1].ThoughtSignature)},
	})
	if *message.ToolCalls[0].ID != parts[1].FunctionCall.ID || *message.ToolCalls[1].ID != parts[2].FunctionCall.ID ||
		assistant.Reasoning == nil || *assistant.Reasoning != parts[0].Text || string(details) != string(want) {
		encoded, _ := json.Marshal(message)
		t.Fatalf("the client got %s", encoded)
	}
	took := exchange(t, tools, "the calls back with their signatures")
	if sent := googleBody(t, geminiChatPath, geminiCallsBack(t, "gemini-3.8-flash", message)); !sameJSON(t, sent, took.Request.Body) {
		t.Fatalf("sent %s, Agent Platform took %s", sent, took.Request.Body)
	}
}

// TestGeminiTakesCallsOfOtherProviders sends a call that another provider made, with its result,
// and each body must equal a request that Agent Platform answered: Gemini took every ID that fits
// the gateway's 64 bytes, so each goes as the client wrote it, with Google's placeholder for the
// signature that no other provider writes.
func TestGeminiTakesCallsOfOtherProviders(t *testing.T) {
	catalogtest.UseFallback(t)
	ids := providerCapture(t, "google-cloud/generate-content-foreign-call-ids")
	for label, id := range map[string]string{
		"Kimi's ID":         "functions.get_weather:0",
		"Claude's ID":       "toolu_01A09q90qw90lq917835lq9",
		"an ID of 64 bytes": "call 1/2+3=4|x.y:z#\u00e4" + strings.Repeat("a", 43),
	} {
		took := exchange(t, ids, label)
		if took.Response.Status != http.StatusOK {
			t.Fatalf("%s: Agent Platform answered %d", label, took.Response.Status)
		}
		client := `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"What is the weather in Paris? Look it up."},` +
			`{"role":"assistant","tool_calls":[{"type":"function","id":` + strconv.Quote(id) + `,"function":{"name":"get_weather","arguments":"{\"city\":\"Paris\"}"}}]},` +
			`{"role":"tool","tool_call_id":` + strconv.Quote(id) + `,"content":"Sunny, 21 C"}],"max_completion_tokens":2000,"reasoning_effort":"low",` + geminiWeather + `}`
		if sent := googleBody(t, geminiChatPath, client); !sameJSON(t, sent, took.Request.Body) {
			t.Fatalf("%s: sent %s, Agent Platform took %s", label, sent, took.Request.Body)
		}
	}
}

// geminiCallsBack is a client's request to a Gemini model with the calls of an assistant message
// as the client got it, each with its result.
func geminiCallsBack(t *testing.T, model string, message *schemas.ChatMessage) string {
	t.Helper()
	return `{"model":"google-cloud-` + model + `","messages":` + geminiCallsBackMessages(t, message) + `,"max_completion_tokens":2000,"reasoning_effort":"low",` + geminiWeather + `}`
}

// geminiCallsBackMessages are the messages of geminiCallsBack.
func geminiCallsBackMessages(t *testing.T, message *schemas.ChatMessage) string {
	t.Helper()
	assistant, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	messages := []string{`{"role":"user","content":"What is the weather in Paris and in Rome? Look up each city."}`, string(assistant)}
	for _, call := range message.ToolCalls {
		result := "Sunny, 21 C"
		if strings.Contains(call.Function.Arguments, "Rome") {
			result = "Rain, 14 C"
		}
		messages = append(messages, `{"role":"tool","tool_call_id":`+strconv.Quote(*call.ID)+`,"content":`+strconv.Quote(result)+`}`)
	}
	return "[" + strings.Join(messages, ",") + "]"
}

// TestGeminiSendsSignaturesBackAsGoogleTookThem sends recorded replies back as a client got them,
// and each body must equal a request that Agent Platform answered: an answer with its signature on
// its text part, and the calls of Gemini 3.8 Flash with its signature to other Gemini models, which
// took them. Agent Platform refused a changed signature of either kind, so the gateway sends each
// back unchanged.
func TestGeminiSendsSignaturesBackAsGoogleTookThem(t *testing.T) {
	catalogtest.UseFallback(t)
	signatures := providerCapture(t, "google-cloud/generate-content-thought-signatures")
	for _, refused := range []string{"gemini-3.8-flash: the calls back with a changed signature", "gemini-3.8-flash: the answer back with a changed signature"} {
		if status := exchange(t, signatures, refused).Response.Status; status != http.StatusBadRequest {
			t.Fatalf("%s: Agent Platform answered %d", refused, status)
		}
	}
	question := `{"role":"user","content":"Name a color of the French flag. Answer with one word."}`
	answer := geminiClientReply(t, `{"model":"google-cloud-gemini-3.8-flash","messages":[`+question+`],"max_completion_tokens":2000,"reasoning_effort":"low"}`,
		exchange(t, signatures, "gemini-3.8-flash: an answer")).Choices[0].Message
	encoded, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	client := `{"model":"google-cloud-gemini-3.8-flash","messages":[` + question + `,` + string(encoded) + `,{"role":"user","content":"Name another one."}],"max_completion_tokens":2000,"reasoning_effort":"low"}`
	took := exchange(t, signatures, "gemini-3.8-flash: the answer back with its signature")
	if sent := googleBody(t, geminiChatPath, client); !sameJSON(t, sent, took.Request.Body) {
		t.Fatalf("sent %s, Agent Platform took %s", sent, took.Request.Body)
	}
	calls := geminiClientReply(t, geminiAsk+`}`, exchange(t, signatures, "gemini-3.8-flash: calls at mode AUTO")).Choices[0].Message
	for _, model := range []string{"gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.1-flash-lite"} {
		took := exchange(t, signatures, model+": the calls of gemini-3.8-flash back")
		if sent := googleBody(t, geminiChatPath, geminiCallsBack(t, model, calls)); !sameJSON(t, sent, took.Request.Body) {
			t.Fatalf("%s: sent %s, Agent Platform took %s", model, sent, took.Request.Body)
		}
	}
}

// TestGeminiStreamGivesSignaturesBack streams a recorded reply to a client: the thought summary
// arrives as reasoning text and one summary detail, and the answer's signature, which Gemini sends
// with an empty text part last, as encrypted reasoning bound to the account under an index of its
// own. The client's message, joined from the stream, takes the signature back to the answer's text
// part.
func TestGeminiStreamGivesSignaturesBack(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := exchange(t, providerCapture(t, "google-cloud/generate-content-stream"), "stream with thought summaries")
	ask := `"messages":[{"role":"user","content":"What is 17*23? Answer with the number only."}],"max_completion_tokens":4000,"reasoning_effort":"medium"`
	state, err := resolveGoogleState(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash",`+ask+`,"stream":true,"stream_options":{"include_usage":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	var thoughts, signature string
	stream := geminiprovider.NewGeminiStreamState()
	var content, reasoning strings.Builder
	details := map[int]schemas.ChatReasoningDetails{}
	for _, event := range recorded.Response.Events {
		var parts struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text             string `json:"text"`
						Thought          bool   `json:"thought"`
						ThoughtSignature string `json:"thoughtSignature"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(event, &parts); err != nil {
			t.Fatal(err)
		}
		for _, part := range parts.Candidates[0].Content.Parts {
			if part.Thought {
				thoughts += part.Text
			}
			if part.ThoughtSignature != "" {
				signature = part.ThoughtSignature
			}
		}
		response := &geminiprovider.GenerateContentResponse{}
		if err := sonic.Unmarshal(event, response); err != nil {
			t.Fatal(err)
		}
		chunks, bifrostErr, _ := response.ToBifrostChatCompletionStream(stream)
		if bifrostErr != nil {
			t.Fatal(bifrostErr.Error.Message)
		}
		for _, chunk := range chunks {
			if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostChatResponse: chunk}); err != nil {
				encoded, _ := json.Marshal(chunk)
				t.Fatalf("%v: %s", err, encoded)
			}
			for _, choice := range chunk.Choices {
				delta := choice.ChatStreamResponseChoice.Delta
				if delta.Content != nil {
					content.WriteString(*delta.Content)
				}
				if delta.Reasoning != nil {
					reasoning.WriteString(*delta.Reasoning)
				}
				// A client joins the parts of each detail by index.
				for _, detail := range delta.ReasoningDetails {
					joined, ok := details[detail.Index]
					if ok && detail.Summary != nil {
						detail.Summary = schemas.Ptr(*joined.Summary + *detail.Summary)
					}
					details[detail.Index] = detail
				}
			}
		}
	}
	if thoughts == "" || signature == "" || reasoning.String() != thoughts || len(details) != 2 ||
		details[0].Summary == nil || *details[0].Summary != thoughts ||
		details[1].Data == nil || *details[1].Data != "gemini:"+testAccount+":"+signature || details[1].ID != nil {
		t.Fatalf("the client got reasoning %q and details %+v", reasoning.String(), details)
	}
	message, err := json.Marshal(schemas.ChatMessage{
		Role:    schemas.ChatMessageRoleAssistant,
		Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr(content.String())},
		ChatAssistantMessage: &schemas.ChatAssistantMessage{
			Reasoning:        schemas.Ptr(reasoning.String()),
			ReasoningDetails: []schemas.ChatReasoningDetails{details[0], details[1]},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var sent struct {
		Contents []struct {
			Parts []map[string]json.RawMessage `json:"parts"`
		} `json:"contents"`
	}
	body := googleBody(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"What is 17*23? Answer with the number only."},`+string(message)+`,{"role":"user","content":"And 17*24?"}],"max_completion_tokens":4000,"reasoning_effort":"medium"}`)
	if err := json.Unmarshal(body, &sent); err != nil || len(sent.Contents) != 3 || len(sent.Contents[1].Parts) != 1 ||
		string(sent.Contents[1].Parts[0]["text"]) != strconv.Quote(content.String()) || string(sent.Contents[1].Parts[0]["thoughtSignature"]) != strconv.Quote(signature) {
		t.Fatalf("sent %s", body)
	}
}

// TestGeminiResponsesSendsCallsBackAsGoogleTookThem is TestGeminiSendsToolCallsBackAsGoogleTookThem
// on Responses: the reply's output items, appended to the input with each call's output, reach
// Agent Platform as the recorded request that it answered.
func TestGeminiResponsesSendsCallsBackAsGoogleTookThem(t *testing.T) {
	catalogtest.UseFallback(t)
	tools := providerCapture(t, "google-cloud/generate-content-tools")
	weather := `"tools":[{"type":"function","name":"get_weather","description":"Returns a city's weather.","strict":false,"parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"],"additionalProperties":false}}]`
	ask := `{"role":"user","content":"What is the weather in Paris and in Rome? Look up each city."}`
	request := func(input string) string {
		return `{"model":"google-cloud-gemini-3.8-flash","input":[` + input + `],"max_output_tokens":2000,"reasoning":{"effort":"low","summary":"auto"},"store":false,` + weather + `}`
	}
	state, err := resolveGoogleState(t, geminiResponsesPath, request(ask))
	if err != nil {
		t.Fatal(err)
	}
	reply := ingestBridgedReply(t, state, &schemas.BifrostResponse{ChatResponse: geminiChatReply(t, exchange(t, tools, "tools at mode AUTO"))})
	input := []string{ask}
	for _, item := range reply.Output {
		encoded, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		input = append(input, string(encoded))
	}
	for _, item := range reply.Output {
		if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeFunctionCall {
			result := "Sunny, 21 C"
			if strings.Contains(*item.Arguments, "Rome") {
				result = "Rain, 14 C"
			}
			input = append(input, `{"type":"function_call_output","call_id":`+strconv.Quote(*item.CallID)+`,"output":`+strconv.Quote(result)+`}`)
		}
	}
	took := exchange(t, tools, "the calls back with their signatures")
	if sent := googleBody(t, geminiResponsesPath, request(strings.Join(input, ","))); !sameJSON(t, sent, took.Request.Body) {
		t.Fatalf("sent %s, Agent Platform took %s", sent, took.Request.Body)
	}
}

// TestGeminiBillsWhatGoogleReports settles recorded replies as the gateway does: the prompt without
// what it read from the cache as input, the cache read at its own price, the answer as output and
// the thoughts, which Agent Platform counts apart, as reasoning. The hold covers each cost.
func TestGeminiBillsWhatGoogleReports(t *testing.T) {
	catalogtest.UseFallback(t)
	tools := providerCapture(t, "google-cloud/generate-content-tools")
	caching := providerCapture(t, "google-cloud/generate-content-implicit-caching")
	stream := providerCapture(t, "google-cloud/generate-content-stream")
	cached := exchange(t, caching, "same prompt again")
	streamed := exchange(t, stream, "stream with thought summaries")
	// maxOutputTokens bounds thoughts and answer together, so a hold for the limit covers both.
	cut := exchange(t, providerCapture(t, "google-cloud/generate-content-output-limit"), "gemini-3.8-flash: a limit of 64")
	for _, test := range []struct {
		name   string
		client string
		usage  func(t *testing.T) *schemas.BifrostLLMUsage
		report string
	}{
		{"tool calls with thoughts", geminiAsk + `}`, func(t *testing.T) *schemas.BifrostLLMUsage {
			return geminiChatReply(t, exchange(t, tools, "tools at mode AUTO")).Usage
		}, string(exchange(t, tools, "tools at mode AUTO").Response.Body)},
		{"a prompt read from the cache", `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":` + geminiRecordedText(t, cached) + `}],"max_completion_tokens":2000,"reasoning_effort":"low"}`,
			func(t *testing.T) *schemas.BifrostLLMUsage { return geminiChatReply(t, cached).Usage }, string(cached.Response.Body)},
		{"a reply cut at its limit", `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"How many prime numbers are there below 500? Check each candidate before you answer."}],"max_completion_tokens":64,"reasoning_effort":"high"}`,
			func(t *testing.T) *schemas.BifrostLLMUsage {
				reply := geminiChatReply(t, cut)
				if reply.Choices[0].FinishReason == nil || *reply.Choices[0].FinishReason != "length" {
					t.Fatalf("finish reason %v", reply.Choices[0].FinishReason)
				}
				return reply.Usage
			}, string(cut.Response.Body)},
		{"a stream", `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"What is 17*23? Answer with the number only."}],"max_completion_tokens":4000,"reasoning_effort":"medium","stream":true,"stream_options":{"include_usage":true}}`,
			func(t *testing.T) *schemas.BifrostLLMUsage {
				state := geminiprovider.NewGeminiStreamState()
				var usage *schemas.BifrostLLMUsage
				for _, event := range streamed.Response.Events {
					response := &geminiprovider.GenerateContentResponse{}
					if err := sonic.Unmarshal(event, response); err != nil {
						t.Fatal(err)
					}
					chunks, bifrostErr, _ := response.ToBifrostChatCompletionStream(state)
					if bifrostErr != nil {
						t.Fatal(bifrostErr.Error.Message)
					}
					for _, chunk := range chunks {
						if chunk.Usage != nil {
							usage = chunk.Usage
						}
					}
				}
				return usage
			}, string(streamed.Response.Events[len(streamed.Response.Events)-1])},
	} {
		t.Run(test.name, func(t *testing.T) {
			var report struct {
				UsageMetadata struct {
					PromptTokenCount        int `json:"promptTokenCount"`
					CandidatesTokenCount    int `json:"candidatesTokenCount"`
					ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
					CachedContentTokenCount int `json:"cachedContentTokenCount"`
				} `json:"usageMetadata"`
			}
			if err := json.Unmarshal([]byte(test.report), &report); err != nil {
				t.Fatal(err)
			}
			reported := report.UsageMetadata
			state, err := resolveGoogleState(t, geminiChatPath, test.client)
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			usage := test.usage(t)
			if usage == nil {
				t.Fatal("core reported no usage")
			}
			if err := ingestReportedUsage(state, usage); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			for meter, quantity := range map[string]int{
				billing.MeterInputTokens:       reported.PromptTokenCount - reported.CachedContentTokenCount,
				billing.MeterCachedInputTokens: reported.CachedContentTokenCount,
				billing.MeterOutputTokens:      reported.CandidatesTokenCount,
				billing.MeterReasoningTokens:   reported.ThoughtsTokenCount,
			} {
				billed := meterQuantity(findMeterEstimate(state.FinalMeters, meter))
				if quantity == 0 && (billed == "" || billed == "0") {
					continue
				}
				if billed != strconv.Itoa(quantity) {
					t.Errorf("%s billed %q, Agent Platform reported %d: %#v", meter, billed, quantity, state.FinalMeters)
				}
			}
			if reported.ThoughtsTokenCount == 0 || reported.CandidatesTokenCount == 0 {
				t.Fatalf("the recording reports no thoughts or no answer: %+v", reported)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
			}
		})
	}
}

// TestGeminiHoldsTheCacheWritesThatItCanMake prices cache writes in the hold of a Gemini deployment
// that charges for them, unless the request turns them off. Gemini takes no breakpoint, so a request
// that marks one keeps the cache that Gemini writes by default.
func TestGeminiHoldsTheCacheWritesThatItCanMake(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chatMark      = `{"role":"user","content":[{"type":"text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}`
		responsesMark = `[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]`
		explicit      = `,"prompt_cache_options":{"mode":"explicit"}`
	)
	chat := func(message, options string) string { return `"messages":[` + message + `]` + options }
	for _, test := range []struct {
		name, path, body string
		writes           bool
	}{
		{"no options", geminiChatPath, chat(`{"role":"user","content":"hi"}`, ""), true},
		{"the implicit mode", geminiChatPath, chat(`{"role":"user","content":"hi"}`, `,"prompt_cache_options":{"mode":"implicit","ttl":"30m"}`), true},
		{"the explicit mode", geminiChatPath, chat(`{"role":"user","content":"hi"}`, explicit), false},
		{"the explicit mode with a breakpoint", geminiChatPath, chat(chatMark, explicit), true},
		{"the explicit mode on Responses", geminiResponsesPath, `"input":"hi"` + explicit, false},
		{"the explicit mode with a breakpoint on Responses", geminiResponsesPath, `"input":[{"role":"user","content":` + responsesMark + `}]` + explicit, true},
		{"the explicit mode with a breakpoint in a tool result", geminiResponsesPath,
			`"input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"call_1","name":"read","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":` + responsesMark + `}]` + explicit, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			state, err := resolveGoogleState(t, test.path, `{"model":"google-cloud-gemini-3.8-flash",`+test.body+`}`)
			if err != nil {
				t.Fatal(err)
			}
			state.Resolution.Deployment.Pricing = clonePricing(state.Resolution.Deployment.Pricing)
			state.Resolution.Deployment.Pricing[billing.MeterCacheWriteInputTokens] = map[string]string{billing.RatePerMillionTokens: "1000"}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			if held := findMeterEstimate(state.Hold.Meters, billing.MeterCacheWriteInputTokens) != nil; held != test.writes {
				t.Errorf("hold prices cache writes: %t, want %t: %#v", held, test.writes, state.Hold.Meters)
			}
			var sent struct {
				CacheControl *struct{ Mode string } `json:"cacheControl"`
			}
			body, _ := sentToGoogle(t, state)
			if err := json.Unmarshal(body, &sent); err != nil {
				t.Fatal(err)
			}
			if off := sent.CacheControl != nil && sent.CacheControl.Mode == "OFF"; off == test.writes {
				t.Errorf("cache writes off: %t, want %t: %s", off, !test.writes, body)
			}
			if _, kept := state.Resolution.RawBody()["prompt_cache_options"]; kept == test.writes {
				t.Errorf("the request's record keeps prompt_cache_options: %t, want %t", kept, !test.writes)
			}
		})
	}
}

// TestGeminiSendsTheTierThatGoogleRan replays generateContent requests that Agent Platform ran at
// Standard, Flex and Priority PayGo (capture google-cloud/service-tiers). The gateway sends each
// deployment's tier in the header that the recorded request carries, settles a reply at the
// deployment of the tier that the reply reports, which for Priority can be Standard, and charges
// what Vertex AI's SKUs for that tier make of the reply's usage, written here apart from the
// catalog. Google refuses Flex outside the global endpoint, where the catalog has no Flex
// deployment.
func TestGeminiSendsTheTierThatGoogleRan(t *testing.T) {
	catalogtest.UseFallback(t)
	suffixes := map[string]string{"standard": "", "flex": "-flex", "priority": "-fast"}
	ran := map[string]string{"ON_DEMAND": "standard", "ON_DEMAND_FLEX": "flex", "ON_DEMAND_PRIORITY": "priority"}
	// Dollars per million text tokens of input, cached input and output in Vertex AI's SKUs on
	// December 3, 2026 (https://cloudbilling.googleapis.com/v1/services/C7E2-9256-1C43/skus), at the
	// global endpoint and in the us and eu multi-regions, which share the Regional SKUs.
	published := map[string][3]string{
		"gemini-3.1-flash-lite standard global":   {"0.25", "0.025", "1.5"},
		"gemini-3.1-flash-lite standard regional": {"0.275", "0.027", "1.65"},
		"gemini-3.1-flash-lite flex global":       {"0.125", "0.012", "0.75"},
		"gemini-3.1-flash-lite priority global":   {"0.45", "0.045", "2.7"},
		"gemini-3.1-flash-lite priority regional": {"0.495", "0.049", "2.97"},
		"gemini-3.5-flash standard global":        {"1.5", "0.15", "9"},
		"gemini-3.5-flash standard regional":      {"1.65", "0.165", "9.9"},
		"gemini-3.5-flash flex global":            {"0.75", "0.075", "4.5"},
		"gemini-3.5-flash priority global":        {"2.7", "0.27", "16.2"},
		"gemini-3.5-flash priority regional":      {"2.97", "0.297", "17.82"},
		"gemini-3.5-flash-lite standard global":   {"0.3", "0.03", "2.5"},
		"gemini-3.5-flash-lite standard regional": {"0.33", "0.033", "2.75"},
		"gemini-3.5-flash-lite flex global":       {"0.15", "0.015", "1.25"},
		"gemini-3.5-flash-lite priority global":   {"0.54", "0.054", "4.5"},
		"gemini-3.5-flash-lite priority regional": {"0.594", "0.059", "4.95"},
		"gemini-3.8-flash standard global":        {"1.5", "0.15", "7.5"},
		"gemini-3.8-flash standard regional":      {"1.65", "0.165", "8.25"},
		"gemini-3.8-flash flex global":            {"0.75", "0.075", "3.75"},
		"gemini-3.8-flash priority global":        {"2.7", "0.27", "13.5"},
		"gemini-3.8-flash priority regional":      {"2.97", "0.297", "14.85"},
	}
	for name, recorded := range providerCapture(t, "google-cloud/service-tiers") {
		t.Run(name, func(t *testing.T) {
			// A name gives the model, the tier and a location other than the global endpoint.
			fields := strings.Fields(name)
			model, tier, location, place := fields[0], fields[1], "global", ""
			if len(fields) == 3 {
				location, place = fields[2], "-"+fields[2]
			}
			client := func(tier string) string {
				return `{"model":"google-cloud-` + model + suffixes[tier] + place + `","messages":[{"role":"user","content":"Reply with OK."}],"max_completion_tokens":64,"reasoning_effort":"low"}`
			}
			state, err := resolveGoogleState(t, geminiChatPath, client(tier))
			if recorded.Response.Status != http.StatusOK {
				if err == nil {
					t.Fatalf("Agent Platform answered %d, and the catalog serves the request", recorded.Response.Status)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			body, headers := sentToGoogle(t, state)
			if !sameJSON(t, body, recorded.Request.Body) {
				t.Errorf("sent %s, the recording sent %s", body, recorded.Request.Body)
			}
			sent := map[string]string{}
			for header, values := range headers {
				sent[header] = strings.Join(values, ", ")
			}
			if !maps.Equal(sent, recorded.Request.Headers) {
				t.Errorf("sent the headers %v, the recording sent %v", sent, recorded.Request.Headers)
			}
			var reply struct {
				UsageMetadata struct {
					PromptTokenCount        int    `json:"promptTokenCount"`
					CandidatesTokenCount    int    `json:"candidatesTokenCount"`
					ThoughtsTokenCount      int    `json:"thoughtsTokenCount"`
					CachedContentTokenCount int    `json:"cachedContentTokenCount"`
					TrafficType             string `json:"trafficType"`
				} `json:"usageMetadata"`
			}
			if err := json.Unmarshal(recorded.Response.Body, &reply); err != nil {
				t.Fatal(err)
			}
			usage := reply.UsageMetadata
			executed, ok := ran[usage.TrafficType]
			if !ok {
				t.Fatalf("the reply ran at %q", usage.TrafficType)
			}
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: geminiChatReply(t, recorded)}, nil); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			if settled, want := ExecutionDeployment(state).ID, "google-cloud-"+model+suffixes[executed]+place; settled != want {
				t.Fatalf("settled at %s, the reply ran at %s", settled, usage.TrafficType)
			}
			region := "global"
			if location != "global" {
				region = "regional"
			}
			prices, ok := published[model+" "+executed+" "+region]
			if !ok {
				t.Fatalf("no published price for %s at %s %s", model, executed, region)
			}
			want := big.NewRat(0, 1)
			for index, quantity := range []int{
				usage.PromptTokenCount - usage.CachedContentTokenCount,
				usage.CachedContentTokenCount,
				usage.CandidatesTokenCount + usage.ThoughtsTokenCount,
			} {
				price, ok := new(big.Rat).SetString(prices[index])
				if !ok {
					t.Fatalf("price %q", prices[index])
				}
				want.Add(want, price.Mul(price, big.NewRat(int64(quantity), 1_000_000)))
			}
			if cost := mustMoney(state.UpstreamCostUSD); cost.Cmp(mustMoney(want.FloatString(12))) != 0 {
				t.Errorf("cost %s, published prices make %s of %+v", state.UpstreamCostUSD, want.FloatString(12), usage)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Errorf("hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
			}
		})
	}
}

// Google reports a call that a project's Provisioned Throughput ran as PROVISIONED_THROUGHPUT, which
// names no tier: the request settles at its own deployment, and the call's record says that
// reserved capacity ran it. The recording ran at Standard, so the test names Google's documented
// value in its reply.
func TestGeminiMarksProvisionedThroughput(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/service-tiers")["gemini-3.5-flash-lite standard"]
	var reply map[string]any
	if err := json.Unmarshal(recorded.Response.Body, &reply); err != nil {
		t.Fatal(err)
	}
	reply["usageMetadata"].(map[string]any)["trafficType"] = "PROVISIONED_THROUGHPUT"
	body, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	recorded.Response.Body = body
	state, err := resolveGoogleState(t, geminiChatPath, `{"model":"google-cloud-gemini-3.5-flash-lite","messages":[{"role":"user","content":"Reply with OK."}],"max_completion_tokens":64,"reasoning_effort":"low"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatal(err)
	}
	state.beginProviderAttempt(time.Now())
	if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: geminiChatReply(t, recorded)}, nil); err != nil {
		t.Fatalf("reply refused: %v", err)
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatal(err)
	}
	if settled := ExecutionDeployment(state).ID; settled != "google-cloud-gemini-3.5-flash-lite" {
		t.Fatalf("settled at %s", settled)
	}
	if attempts := state.providerAttemptInputs(); len(attempts) != 1 || !attempts[0].ReservedCapacity {
		t.Fatalf("the call record does not say that reserved capacity ran it: %+v", attempts)
	}
}

// TestGeminiEndsAReplyCutAtItsSegmentAtLength gives a client a reply that Gemini ended at its output
// segment, which holds fewer tokens than the request's limit, as a reply cut at its output limit, as
// OpenRouter does: Google ends it with CONTINUATION, which only its v1beta1 API resumes. The
// recorded reply cut at a limit of 64 stands in for one cut at a segment.
func TestGeminiEndsAReplyCutAtItsSegmentAtLength(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := exchange(t, providerCapture(t, "google-cloud/generate-content-output-limit"), "gemini-3.8-flash: a limit of 64")
	// A capture's writer puts a space after each colon.
	cut := strings.Replace(string(recorded.Response.Body), `"finishReason": "MAX_TOKENS"`, `"finishReason": "CONTINUATION"`, 1)
	if cut == string(recorded.Response.Body) {
		t.Fatalf("the recorded reply ends without MAX_TOKENS: %s", recorded.Response.Body)
	}
	recorded.Response.Body = json.RawMessage(cut)
	ask := `"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"How many prime numbers are there below 500? Check each candidate before you answer."}],"max_completion_tokens":2000,"reasoning_effort":"high"`
	if reason := geminiClientReply(t, `{`+ask+`}`, recorded).Choices[0].FinishReason; reason == nil || *reason != "length" {
		t.Fatalf("a reply got the reason %v", reason)
	}

	state, err := resolveGoogleState(t, geminiChatPath, `{`+ask+`,"stream":true,"stream_options":{"include_usage":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	response := &geminiprovider.GenerateContentResponse{}
	if err := sonic.Unmarshal(recorded.Response.Body, response); err != nil {
		t.Fatal(err)
	}
	chunks, bifrostErr, _ := response.ToBifrostChatCompletionStream(geminiprovider.NewGeminiStreamState())
	if bifrostErr != nil {
		t.Fatal(bifrostErr.Error.Message)
	}
	var reason *string
	for _, chunk := range chunks {
		if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostChatResponse: chunk}); err != nil {
			t.Fatal(err)
		}
		for _, choice := range chunk.Choices {
			if choice.FinishReason != nil {
				reason = choice.FinishReason
			}
		}
	}
	if reason == nil || *reason != "length" {
		t.Fatalf("a stream got the reason %v", reason)
	}

	state, err = resolveGoogleState(t, geminiResponsesPath, `{"model":"google-cloud-gemini-3.8-flash","input":"How many prime numbers are there below 500? Check each candidate before you answer.","max_output_tokens":2000,"reasoning":{"effort":"high"},"store":false}`)
	if err != nil {
		t.Fatal(err)
	}
	reply := ingestBridgedReply(t, state, &schemas.BifrostResponse{ChatResponse: geminiChatReply(t, recorded)})
	if reply.Status == nil || *reply.Status != schemas.ResponsesResponseStatusIncomplete ||
		reply.IncompleteDetails == nil || reply.IncompleteDetails.Reason != "max_output_tokens" {
		t.Fatalf("a Responses reply got the status %v and details %+v", reply.Status, reply.IncompleteDetails)
	}
}

// TestGeminiEndsAReplyThatModelArmorBlockedAsFiltered gives a client a reply that the Model Armor
// settings of the customer's project blocked as a filtered reply, as one that Google's own safety
// filters blocked: Google ends it with MODEL_ARMOR and without content. The recorded reply's usage
// stands in for the blocked reply's.
func TestGeminiEndsAReplyThatModelArmorBlockedAsFiltered(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := exchange(t, providerCapture(t, "google-cloud/generate-content-output-limit"), "gemini-3.8-flash: a limit of 64")
	var body map[string]any
	if err := json.Unmarshal(recorded.Response.Body, &body); err != nil {
		t.Fatal(err)
	}
	body["candidates"] = []any{map[string]any{"finishReason": "MODEL_ARMOR", "finishMessage": "The response was blocked by Model Armor."}}
	blocked, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	recorded.Response.Body = blocked
	ask := `"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"How many prime numbers are there below 500?"}],"max_completion_tokens":2000`
	if reason := geminiClientReply(t, `{`+ask+`}`, recorded).Choices[0].FinishReason; reason == nil || *reason != "content_filter" {
		t.Fatalf("a reply got the reason %v", reason)
	}

	state, err := resolveGoogleState(t, geminiChatPath, `{`+ask+`,"stream":true,"stream_options":{"include_usage":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	response := &geminiprovider.GenerateContentResponse{}
	if err := sonic.Unmarshal(recorded.Response.Body, response); err != nil {
		t.Fatal(err)
	}
	chunks, bifrostErr, _ := response.ToBifrostChatCompletionStream(geminiprovider.NewGeminiStreamState())
	if bifrostErr != nil {
		t.Fatal(bifrostErr.Error.Message)
	}
	var reason *string
	for _, chunk := range chunks {
		if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostChatResponse: chunk}); err != nil {
			t.Fatal(err)
		}
		for _, choice := range chunk.Choices {
			if choice.FinishReason != nil {
				reason = choice.FinishReason
			}
		}
	}
	if reason == nil || *reason != "content_filter" {
		t.Fatalf("a stream got the reason %v", reason)
	}

	state, err = resolveGoogleState(t, geminiResponsesPath, `{"model":"google-cloud-gemini-3.8-flash","input":"How many prime numbers are there below 500?","max_output_tokens":2000,"store":false}`)
	if err != nil {
		t.Fatal(err)
	}
	reply := ingestBridgedReply(t, state, &schemas.BifrostResponse{ChatResponse: geminiChatReply(t, recorded)})
	if reply.Status == nil || *reply.Status != schemas.ResponsesResponseStatusIncomplete ||
		reply.IncompleteDetails == nil || reply.IncompleteDetails.Reason != "content_filter" {
		t.Fatalf("a Responses reply got the status %v and details %+v", reply.Status, reply.IncompleteDetails)
	}
}

// geminiToolsRequest is a Responses request for Gemini 3.1 Flash-Lite with the given tools, as the
// recorded built-in tool requests ask.
func geminiToolsRequest(question, tools, rest string) string {
	return `{"model":"google-cloud-gemini-3.1-flash-lite","input":[{"role":"user","content":` + strconv.Quote(question) +
		`}],"max_output_tokens":2000,"reasoning":{"effort":"low","summary":"auto"},"store":false,"tools":[` + tools + `]` + rest + `}`
}

const (
	geminiSearchQuestion    = "Who won the 2022 FIFA World Cup? Search the web, then answer in one sentence."
	geminiResponsesFunction = `{"type":"function","name":"get_weather","description":"Returns a city's weather.","strict":false,"parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"],"additionalProperties":false}}`
)

// TestGeminiRunsItsOwnTools sends a Responses request's web search, web fetch and code interpreter
// as Google Search, URL context and code execution, after the request's functions, as Agent
// Platform took them, and refuses the options and tools that Gemini's tools lack.
func TestGeminiRunsItsOwnTools(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/generate-content-built-in-tools")
	took := exchange(t, recorded, "a function beside all three tools")
	client := geminiToolsRequest(geminiSearchQuestion,
		geminiResponsesFunction+`,{"type":"web_search"},{"type":"web_fetch"},{"type":"code_interpreter","container":{"type":"auto"}}`, "")
	if sent := googleBody(t, geminiResponsesPath, client); !sameJSON(t, sent, took.Request.Body) {
		t.Fatalf("sent %s, Agent Platform took %s", sent, took.Request.Body)
	}
	for name, test := range map[string]struct{ tools, rest, message string }{
		"a search option":      {`{"type":"web_search","search_context_size":"high"}`, "", "web_search.search_context_size is not supported for Gemini on Google Cloud"},
		"a fetch option":       {`{"type":"web_fetch","max_uses":2}`, "", "web_fetch.max_uses is not supported for Gemini on Google Cloud"},
		"a container of files": {`{"type":"code_interpreter","container":{"type":"auto","file_ids":["file_1"]}}`, "", "tools[0].container.file_ids needs one of OpenAI's models"},
		"remote MCP":           {`{"type":"mcp","server_label":"docs","server_url":"https://example.com/mcp"}`, "", "No deployment for this request runs mcp"},
		"a container by ID":    {`{"type":"code_interpreter","container":"cntr_1"}`, "", "needs one of OpenAI's models"},
		"a cap on tool calls":  {`{"type":"web_search"}`, `,"max_tool_calls":2`, "max_tool_calls"},
		"a Maps option":        {`{"type":"google_maps","enable_widget":true}`, "", "google_maps.enable_widget is not supported for Gemini on Google Cloud"},
		"both searches":        {`{"type":"web_search"},{"type":"enterprise_web_search"}`, "", "Use web_search or enterprise_web_search, not both"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := resolveGoogleState(t, geminiResponsesPath, geminiToolsRequest(geminiSearchQuestion, test.tools, test.rest))
			if err == nil || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("error %v, want %q", err, test.message)
			}
		})
	}
}

// TestGeminiGetsOnlyTheToolsThatItMayCall leaves out of the request each built-in tool that
// tool_choice rules out, since Gemini's function calling mode names functions only, so the data
// handling that policies read covers every tool that Gemini can run, and no hold covers a tool
// that it cannot.
func TestGeminiGetsOnlyTheToolsThatItMayCall(t *testing.T) {
	catalogtest.UseFallback(t)
	tools := geminiResponsesFunction + `,{"type":"web_search"},{"type":"web_fetch"},{"type":"code_interpreter","container":{"type":"auto"}}`
	for _, test := range []struct {
		name, choice string
		sent         []string
	}{
		{"auto", `,"tool_choice":"auto"`, []string{"googleSearch", "urlContext", "codeExecution"}},
		{"a function", `,"tool_choice":{"type":"function","name":"get_weather"}`, nil},
		{"required", `,"tool_choice":"required"`, []string{"googleSearch", "urlContext", "codeExecution"}},
		{"functions alone", `,"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"get_weather"}]}`, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := geminiToolsRequest(geminiSearchQuestion, tools, test.choice)
			var body struct {
				Tools []map[string]json.RawMessage `json:"tools"`
			}
			if err := json.Unmarshal(googleBody(t, geminiResponsesPath, client), &body); err != nil {
				t.Fatal(err)
			}
			var sent []string
			for _, tool := range body.Tools {
				for name := range tool {
					if name != "functionDeclarations" {
						sent = append(sent, name)
					}
				}
			}
			if !slices.Equal(sent, test.sent) {
				t.Fatalf("Gemini got %v, want %v", sent, test.sent)
			}
			state, err := resolveGoogleState(t, geminiResponsesPath, client)
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			held := findMeterEstimate(state.Hold.Meters, catalog.MeterGoogleSearchCalls) != nil
			reaches := slices.Contains(state.Resolution.ReachedHostedTools(), catalog.HostedToolWebSearch)
			if held != slices.Contains(test.sent, "googleSearch") || reaches != held {
				t.Fatalf("searches held %v and reached %v, sent %v", held, reaches, sent)
			}
			own := state.Resolution.Deployment.EffectiveDataHandling(nil, nil, false, false)
			joined := state.Resolution.EffectiveDataHandling()
			if (len(test.sent) == 0) != reflect.DeepEqual(joined, own) {
				t.Fatalf("data handling %+v with tools %v; the deployment's own is %+v", joined, sent, own)
			}
			// Gemini's built-in tools leave no item in its reply, so even a whole reply records each
			// tool that the request's content can reach.
			state.RequestType = string(state.Resolution.RequestType)
			state.beginProviderAttempt(time.Time{})
			state.Response = &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{}}
			if attempts := state.providerAttemptInputs(); string(attempts[0].DataHandling) != string(loggedDataHandling(&joined)) {
				t.Fatalf("a whole reply records %s, want %s", attempts[0].DataHandling, loggedDataHandling(&joined))
			}
		})
	}
}

// TestGeminiRunsGooglesGroundingTools sends enterprise_web_search and google_maps as Web Grounding
// for Enterprise and Grounding with Google Maps, as Agent Platform took them, bills each search of
// the first on its own meter and nothing for the second, whose queries no reply counts, and gives
// the client each place that Maps cites as a citation.
func TestGeminiRunsGooglesGroundingTools(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/generate-content-grounding-tools")
	const places = "Name two coffee shops near the Ferry Building in San Francisco. Use Google Maps."
	for _, test := range []struct {
		name, exchange, question, tool string
		searches                       bool
	}{
		{"enterprise search", "a function beside Web Grounding for Enterprise", geminiSearchQuestion, `{"type":"enterprise_web_search"}`, true},
		{"Maps", "a function beside Grounding with Google Maps", places, `{"type":"google_maps"}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			took := exchange(t, recorded, test.exchange)
			client := geminiToolsRequest(test.question, geminiResponsesFunction+","+test.tool, "")
			if sent := googleBody(t, geminiResponsesPath, client); !sameJSON(t, sent, took.Request.Body) {
				t.Fatalf("sent %s, Agent Platform took %s", sent, took.Request.Body)
			}
			var report struct {
				Candidates []struct {
					GroundingMetadata struct {
						WebSearchQueries []string `json:"webSearchQueries"`
						GroundingChunks  []struct {
							Maps struct {
								URI string `json:"uri"`
							} `json:"maps"`
						} `json:"groundingChunks"`
					} `json:"groundingMetadata"`
				} `json:"candidates"`
			}
			if err := json.Unmarshal(took.Response.Body, &report); err != nil {
				t.Fatal(err)
			}
			grounding := report.Candidates[0].GroundingMetadata
			state, err := resolveGoogleState(t, geminiResponsesPath, client)
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			reply := geminiChatReply(t, took)
			if err := ingestReportedUsage(state, reply.Usage); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			if findMeterEstimate(state.Hold.Meters, catalog.MeterGoogleSearchCalls) != nil || findMeterEstimate(state.FinalMeters, catalog.MeterGoogleSearchCalls) != nil {
				t.Fatalf("Google Search is on the bill: hold %#v, final %#v", state.Hold.Meters, state.FinalMeters)
			}
			held := findMeterEstimate(state.Hold.Meters, catalog.MeterGoogleEnterpriseWebSearchCalls)
			billed := meterQuantity(findMeterEstimate(state.FinalMeters, catalog.MeterGoogleEnterpriseWebSearchCalls))
			if !test.searches {
				if held != nil || billed != "" || len(grounding.WebSearchQueries) != 0 {
					t.Fatalf("Maps counts searches: hold %#v, billed %q, listed %v", state.Hold.Meters, billed, grounding.WebSearchQueries)
				}
				var cited []string
				for _, annotation := range reply.Choices[0].Message.Annotations {
					cited = append(cited, *annotation.URLCitation.URL)
				}
				for _, chunk := range grounding.GroundingChunks {
					if chunk.Maps.URI == "" || !slices.Contains(cited, chunk.Maps.URI) {
						t.Fatalf("the reply cites %v and leaves out the place %q", cited, chunk.Maps.URI)
					}
				}
				return
			}
			if held == nil || held.Quantity != strconv.Itoa(geminiBuiltInToolCallsHeld) || len(grounding.WebSearchQueries) == 0 || billed != strconv.Itoa(len(grounding.WebSearchQueries)) {
				t.Fatalf("held %#v and billed %q searches, Google listed %v", held, billed, grounding.WebSearchQueries)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
			}
		})
	}
}

// TestGeminiGroundsWithADataStore sends each vertex_ai_search tool as Google's retrieval tool, as
// Agent Platform took it: a data store, a result limit, a second data store and a search app. It
// bills one call for a request whatever it searched, which the hold covers, and gives the client
// each document that Gemini read as a citation, by its resource name where Google gives no URI.
func TestGeminiGroundsWithADataStore(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/generate-content-data-store")
	const (
		collection = "projects/{project}/locations/global/collections/default_collection"
		height     = "How tall is the Tamsin Point lighthouse? Use the data store."
		both       = "How tall is the Tamsin Point lighthouse, and how long is Marrowick Bridge? Use the data stores."
		harbor     = `{"type":"vertex_ai_search","datastore":"` + collection + `/dataStores/stogas-contract-store"}`
		bridge     = `{"type":"vertex_ai_search","datastore":"` + collection + `/dataStores/stogas-contract-store-b"}`
	)
	for _, test := range []struct {
		name, exchange, question, tools string
	}{
		{"a data store", "a data store", height, harbor},
		{"a function", "a function beside a data store", height, geminiResponsesFunction + "," + harbor},
		{"a result limit", "a data store with a result limit", height, `{"type":"vertex_ai_search","datastore":"` + collection + `/dataStores/stogas-contract-store","max_results":1}`},
		{"two data stores", "two data stores", both, harbor + "," + bridge},
		{"a search app", "a search app", both, `{"type":"vertex_ai_search","engine":"` + collection + `/engines/stogas-contract-app"}`},
		{"no search", "a request that searches nothing", "What is 2+2? Answer with the number only, and look nothing up.", harbor},
	} {
		t.Run(test.name, func(t *testing.T) {
			took := exchange(t, recorded, test.exchange)
			client := geminiToolsRequest(test.question, test.tools, "")
			if sent := googleBody(t, geminiResponsesPath, client); !sameJSON(t, sent, took.Request.Body) {
				t.Fatalf("sent %s, Agent Platform took %s", sent, took.Request.Body)
			}
			var report struct {
				Candidates []struct {
					GroundingMetadata struct {
						GroundingChunks []struct {
							RetrievedContext struct {
								DocumentName string `json:"documentName"`
								URI          string `json:"uri"`
							} `json:"retrievedContext"`
						} `json:"groundingChunks"`
						GroundingSupports []struct {
							GroundingChunkIndices []int `json:"groundingChunkIndices"`
						} `json:"groundingSupports"`
					} `json:"groundingMetadata"`
				} `json:"candidates"`
			}
			if err := json.Unmarshal(took.Response.Body, &report); err != nil {
				t.Fatal(err)
			}
			state, err := resolveGoogleState(t, geminiResponsesPath, client)
			if err != nil {
				t.Fatal(err)
			}
			// The documents are content in the customer's project that the gateway never reads.
			if read := state.Resolution.ProviderState(); !slices.Equal(read.Fields, []string{"vertex_ai_search"}) || read.Reads != read.DataStore || read.DataStore == "" {
				t.Fatalf("provider state %+v, want a data store that the request reads", read)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			reply := geminiChatReply(t, took)
			if err := ingestReportedUsage(state, reply.Usage); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			held := findMeterEstimate(state.Hold.Meters, catalog.MeterGoogleVertexAISearchCalls)
			billed := meterQuantity(findMeterEstimate(state.FinalMeters, catalog.MeterGoogleVertexAISearchCalls))
			if held == nil || held.Quantity != "1" || billed != "1" {
				t.Fatalf("held %#v and billed %q requests, want one of each", held, billed)
			}
			if findMeterEstimate(state.Hold.Meters, catalog.MeterGoogleSearchCalls) != nil || findMeterEstimate(state.FinalMeters, catalog.MeterGoogleSearchCalls) != nil {
				t.Fatalf("Google Search is on the bill: hold %#v, final %#v", state.Hold.Meters, state.FinalMeters)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
			}
			var cited []string
			for _, annotation := range reply.Choices[0].Message.Annotations {
				cited = append(cited, *annotation.URLCitation.URL)
			}
			grounding := report.Candidates[0].GroundingMetadata
			for _, support := range grounding.GroundingSupports {
				for _, index := range support.GroundingChunkIndices {
					document := grounding.GroundingChunks[index].RetrievedContext
					if document.URI != "" || document.DocumentName == "" || !slices.Contains(cited, document.DocumentName) {
						t.Fatalf("the reply cites %v and leaves out the document %+v", cited, document)
					}
				}
			}
			if test.name == "no search" && len(cited) != 0 {
				t.Fatalf("a reply that searched nothing cites %v", cited)
			}
		})
	}
	for name, test := range map[string]struct{ tools, message string }{
		"no source":          {`{"type":"vertex_ai_search"}`, "vertex_ai_search needs datastore or engine"},
		"both sources":       {`{"type":"vertex_ai_search","datastore":"a","engine":"b"}`, "vertex_ai_search needs datastore or engine"},
		"a source twice":     {harbor + "," + harbor, "tools[1] names the data store of another vertex_ai_search tool"},
		"no results":         {`{"type":"vertex_ai_search","datastore":"a","max_results":0}`, "vertex_ai_search.max_results must be a whole number of 1 or more"},
		"a source of a kind": {`{"type":"vertex_ai_search","datastore":7}`, "vertex_ai_search.datastore has the wrong type"},
		"another option":     {`{"type":"vertex_ai_search","datastore":"a","ranking":"x"}`, "vertex_ai_search.ranking is not supported for Gemini on Google Cloud"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := resolveGoogleState(t, geminiResponsesPath, geminiToolsRequest(height, test.tools, ""))
			if err == nil || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("error %v, want %q", err, test.message)
			}
		})
	}
	// Chat Completions takes only function and custom tools, so no request reaches a data store
	// through it.
	chat := `{"model":"google-cloud-gemini-3.1-flash-lite","messages":[{"role":"user","content":"` + height + `"}],"tools":[` + harbor + `]}`
	if _, err := resolveGoogleState(t, geminiChatPath, chat); err == nil || !strings.Contains(err.Error(), "Only function and custom tools are supported") {
		t.Fatalf("Chat Completions took a data store: %v", err)
	}
	// A reply without usage, such as an error, charged nothing.
	state, err := resolveGoogleState(t, geminiResponsesPath, geminiToolsRequest(height, harbor, ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatal(err)
	}
	if billed := findMeterEstimate(state.FinalMeters, catalog.MeterGoogleVertexAISearchCalls); billed != nil {
		t.Fatalf("a request without a reply is billed %#v", billed)
	}
}

// TestGeminiBillsItsOwnTools settles recorded replies: each search that Google lists at the price of
// one, and what URL context and code execution gave the model as input tokens, which Google counts
// apart from the prompt. The hold covers each cost.
func TestGeminiBillsItsOwnTools(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/generate-content-built-in-tools")
	for _, test := range []struct {
		name, exchange, question, tools string
	}{
		{"a search", "Google Search", geminiSearchQuestion, `{"type":"web_search"}`},
		{"a page", "URL context", "What is the title of the page at https://example.com/ ? Read the page.", `{"type":"web_fetch"}`},
		{"code", "code execution", "Run code to compute the sum of the first 50 prime numbers, then state it.", `{"type":"code_interpreter","container":{"type":"auto"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply := exchange(t, recorded, test.exchange)
			var report struct {
				Candidates []struct {
					GroundingMetadata struct {
						WebSearchQueries []string `json:"webSearchQueries"`
					} `json:"groundingMetadata"`
				} `json:"candidates"`
				UsageMetadata struct {
					PromptTokenCount        int `json:"promptTokenCount"`
					ToolUsePromptTokenCount int `json:"toolUsePromptTokenCount"`
				} `json:"usageMetadata"`
			}
			if err := json.Unmarshal(reply.Response.Body, &report); err != nil {
				t.Fatal(err)
			}
			state, err := resolveGoogleState(t, geminiResponsesPath, geminiToolsRequest(test.question, test.tools, ""))
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			if err := ingestReportedUsage(state, geminiChatReply(t, reply).Usage); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			searches := len(report.Candidates[0].GroundingMetadata.WebSearchQueries)
			if billed := meterQuantity(findMeterEstimate(state.FinalMeters, catalog.MeterGoogleSearchCalls)); searches == 0 && billed != "" && billed != "0" || searches > 0 && billed != strconv.Itoa(searches) {
				t.Fatalf("billed %q searches, Google listed %d: %#v", billed, searches, state.FinalMeters)
			}
			input := report.UsageMetadata.PromptTokenCount + report.UsageMetadata.ToolUsePromptTokenCount
			if billed := meterQuantity(findMeterEstimate(state.FinalMeters, billing.MeterInputTokens)); billed != strconv.Itoa(input) {
				t.Fatalf("billed %q input tokens, Google counted %d: %#v", billed, input, state.FinalMeters)
			}
			if test.tools == `{"type":"web_search"}` == (report.UsageMetadata.ToolUsePromptTokenCount > 0) {
				t.Fatalf("the recording counts %d tool tokens", report.UsageMetadata.ToolUsePromptTokenCount)
			}
			if held := findMeterEstimate(state.Hold.Meters, catalog.MeterGoogleSearchCalls); (held != nil) != (searches > 0) ||
				held != nil && held.Quantity != strconv.Itoa(geminiBuiltInToolCallsHeld) {
				t.Fatalf("held searches %#v", state.Hold.Meters)
			}
			if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
				t.Fatalf("hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
			}
		})
	}
}
