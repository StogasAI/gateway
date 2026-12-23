package stogas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path"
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

// resolveGoogleState resolves a client's request for a deployment of Google Cloud or Google AI Studio,
// through an account that the test pair's credential reaches, and checks it as the gateway does before
// it holds funds.
func resolveGoogleState(t *testing.T, path, body string) (*State, error) {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: path, Body: []byte(body)})
	if err != nil {
		return nil, err
	}
	if resolution.Provider != catalog.ProviderGoogleCloud && resolution.Provider != catalog.ProviderGoogleAIStudio {
		t.Fatalf("provider = %q, want one of Google's", resolution.Provider)
	}
	state := testPair(resolution)
	// Every request to Google uses the customer's own credential.
	_, state.PreparedCredential = customerOpenAICredential(t)
	if err := state.Adapter.ValidateRequest(state); err != nil {
		return nil, err
	}
	return state, state.Adapter.SanitizeRequest(state)
}

// googleBody prepares a client's request for a deployment of Google's, Gemini or an open model, and
// returns the body that Google receives.
func googleBody(t *testing.T, path, body string) []byte {
	t.Helper()
	state, err := resolveGoogleState(t, path, body)
	if err != nil {
		t.Fatal(err)
	}
	sent, _ := sentToGoogle(t, state)
	sameOnGoogleAIStudio(t, path, body, sent)
	return sent
}

// sameOnGoogleAIStudio requires that a request for Gemini on Google Cloud has the same body on Google AI
// Studio, whose generateContent is the same but for the end user, the logs of a project, and what the
// API does not have: Gemini 3.5 Flash, two of the hosted tools and the objects of Cloud Storage.
func sameOnGoogleAIStudio(t *testing.T, path, body string, sent []byte) {
	t.Helper()
	studio := strings.Replace(body, `"model":"google-cloud-gemini-`, `"model":"google-ai-studio-gemini-`, 1)
	if studio == body || slices.ContainsFunc([]string{`-gemini-3.5-flash"`, "enterprise_web_search", "vertex_ai_search", "gs://"}, func(absent string) bool {
		return strings.Contains(body, absent)
	}) {
		return
	}
	state, err := resolveGoogleState(t, path, studio)
	if err != nil {
		t.Fatalf("Google AI Studio does not take what Google Cloud does: %v", err)
	}
	there, _ := sentToGoogle(t, state)
	var cloud, own map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(sent, &cloud), json.Unmarshal(there, &own)); err != nil {
		t.Fatal(err)
	}
	for _, fields := range []map[string]json.RawMessage{cloud, own} {
		delete(fields, "labels")
		delete(fields, "store")
	}
	want, _ := json.Marshal(cloud)
	if got, _ := json.Marshal(own); !sameJSON(t, got, want) {
		t.Fatalf("Google AI Studio gets %s, Google Cloud %s", got, want)
	}
}

// sentToGoogle prepares a resolved request and returns the body and the headers beside the
// credential that Google receives.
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
	return preparedProviderBody(t, ctx), headers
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

// geminiCall is a client's request to Gemini as the gateway ran it.
type geminiCall struct {
	state *State
	// path, headers and sent are the call that Google got.
	path    string
	headers http.Header
	sent    []byte
	// reply is a whole reply and chunks are a stream's, on the interface that the client called.
	reply  *schemas.BifrostResponse
	chunks []*schemas.BifrostStreamChunk
	// failure is Google's error, before or inside a stream.
	failure *schemas.BifrostError
}

// callGemini runs a client's request as the gateway does, against a server that answers as Google did
// in a recorded exchange.
func callGemini(t *testing.T, path, body string, recorded providerExchange) geminiCall {
	t.Helper()
	call, err := runGemini(t, path, body, answerAsGoogle(recorded))
	if err != nil {
		t.Fatalf("%s: %v", recorded.Name, err)
	}
	return call
}

// answerAsGoogle answers with a recorded reply, whole or as the events of a stream.
func answerAsGoogle(recorded providerExchange) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if recorded.Response.Events == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(recorded.Response.Status)
			_, _ = w.Write(recorded.Response.Body)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, event := range recorded.Response.Events {
			var line bytes.Buffer
			_ = json.Compact(&line, event)
			_, _ = fmt.Fprintf(w, "data: %s\r\n\r\n", line.Bytes())
		}
	}
}

// runGemini runs a client's request as the gateway does, against a server that answers for Google. It
// returns an error when the gateway refuses the reply.
func runGemini(t *testing.T, path, body string, answer http.HandlerFunc) (geminiCall, error) {
	t.Helper()
	state, err := resolveGoogleState(t, path, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatal(err)
	}
	calls := make(chan geminiCall, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		sent, _ := io.ReadAll(request.Body)
		calls <- geminiCall{state: state, path: request.URL.RequestURI(), headers: request.Header, sent: sent}
		answer(w, request)
	}))
	t.Cleanup(server.Close)
	gateway, err := newProviders(Config{GoogleAIStudioBaseURL: server.URL, AllowPrivateProviderNetwork: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCallContext(t, state)
	account := providerAccount{key: schemas.Key{Value: literalSecret("customer-key")}}
	if state.Resolution.Provider == catalog.ProviderGoogleCloud {
		account.key.Value, account.url = literalSecret(signedByGateway), server.URL
		account.signIn = func(context.Context) (signer, error) {
			return func([]byte) (map[string]string, error) {
				return map[string]string{"Authorization": "Bearer customer-token"}, nil
			}, nil
		}
	}
	setProviderAccount(ctx, account)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	request, err := state.Resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	// Gemini runs every request as Chat Completions.
	if request.RequestType != schemas.ChatCompletionStreamRequest {
		reply, failure := gateway.Call(ctx, request)
		call := <-calls
		if call.failure = failure; failure != nil {
			return call, state.Adapter.IngestResponse(state, nil, failure)
		}
		if err := state.Adapter.IngestResponse(state, reply, nil); err != nil {
			return call, err
		}
		if err := ValidateCompletedExecution(state); err != nil {
			return call, err
		}
		call.reply, err = BridgedResponse(state, reply)
		return call, err
	}
	stream, failure := gateway.Stream(ctx, request)
	call := <-calls
	if call.failure = failure; failure != nil {
		return call, state.Adapter.IngestResponse(state, nil, failure)
	}
	bridged := NewBridgedStream(state)
	take := func(chunk *schemas.BifrostStreamChunk) error {
		if err := state.Adapter.IngestChunk(state, chunk); err != nil {
			return err
		}
		if chunk.BifrostError != nil {
			call.failure = chunk.BifrostError
			return nil
		}
		if bridged == nil {
			call.chunks = append(call.chunks, chunk)
			return nil
		}
		converted, err := bridged.Convert(chunk)
		call.chunks = append(call.chunks, converted...)
		return err
	}
	var refused error
	for _, chunk := range stream.Started {
		refused = errors.Join(refused, take(chunk))
	}
	for chunk := range stream.Chunks {
		refused = errors.Join(refused, take(chunk))
	}
	if refused == nil && call.failure == nil {
		refused = ValidateCompletedExecution(state)
	}
	return call, refused
}

// responses returns the client's Responses reply, whole or from the event that ends its stream.
func (c geminiCall) responses(t *testing.T) *schemas.BifrostResponsesResponse {
	t.Helper()
	if c.reply != nil && c.reply.ResponsesResponse != nil {
		return c.reply.ResponsesResponse
	}
	if len(c.chunks) > 0 {
		if last := c.chunks[len(c.chunks)-1].BifrostResponsesStreamResponse; last != nil && last.Response != nil {
			return last.Response
		}
	}
	t.Fatalf("the client got no whole Responses reply: %+v", c.failure)
	return nil
}

// geminiCited is what a client learns from a citation: the words that it marks, their source and its
// title.
type geminiCited struct{ words, source, title string }

// cited lists the citations of a client's reply, whole or streamed, each with the words that it marks in
// the text that holds it.
func (c geminiCall) cited(t *testing.T) []geminiCited {
	t.Helper()
	var cited []geminiCited
	add := func(text string, start, end int, source, title string, quoted *string) {
		characters := []rune(text)
		if start < 0 || end < start || end > len(characters) {
			t.Fatalf("a citation of %s marks %d to %d of %q", source, start, end, text)
		}
		// The text of a citation is what the source says, which Google does not return.
		if quoted != nil {
			t.Fatalf("a citation of %s quotes %q", source, *quoted)
		}
		cited = append(cited, geminiCited{string(characters[start:end]), source, title})
	}
	if c.reply != nil && c.reply.ChatResponse != nil || len(c.chunks) > 0 && c.chunks[0].BifrostChatResponse != nil {
		var text strings.Builder
		var annotations []schemas.ChatAssistantMessageAnnotation
		if c.reply != nil {
			message := c.reply.ChatResponse.Choices[0].ChatNonStreamResponseChoice.Message
			text.WriteString(stringValue(message.Content.ContentStr))
			if message.ChatAssistantMessage != nil {
				annotations = message.ChatAssistantMessage.Annotations
			}
		}
		for _, chunk := range c.chunks {
			for _, choice := range chunk.BifrostChatResponse.Choices {
				text.WriteString(stringValue(choice.ChatStreamResponseChoice.Delta.Content))
				annotations = append(annotations, choice.ChatStreamResponseChoice.Delta.Annotations...)
			}
		}
		for _, annotation := range annotations {
			citation := annotation.URLCitation
			add(text.String(), citation.StartIndex, citation.EndIndex, *citation.URL, citation.Title, citation.Text)
		}
		return cited
	}
	for _, item := range c.responses(t).Output {
		if *item.Type != schemas.ResponsesMessageTypeMessage || item.Content == nil {
			continue
		}
		for _, block := range item.Content.ContentBlocks {
			if block.ResponsesOutputMessageContentText == nil {
				continue
			}
			for _, annotation := range block.ResponsesOutputMessageContentText.Annotations {
				add(*block.Text, *annotation.StartIndex, *annotation.EndIndex, *annotation.URL, stringValue(annotation.Title), annotation.Text)
			}
		}
	}
	return cited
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
// breakpoint turns cache writes off.
func TestGeminiSendsWhatGoogleTook(t *testing.T) {
	catalogtest.UseFallback(t)
	fields := providerCapture(t, "google-cloud/generate-content-request-fields")
	tools := providerCapture(t, "google-cloud/generate-content-tools")
	files := providerCapture(t, "google-cloud/generate-content-files")
	stream := providerCapture(t, "google-cloud/generate-content-stream")
	caching := providerCapture(t, "google-cloud/generate-content-implicit-caching")
	cacheControl := providerCapture(t, "google-cloud/generate-content-cache-control")
	trailing := providerCapture(t, "google-cloud/generate-content-trailing-model-turn")
	jsonMode := providerCapture(t, "google-cloud/generate-content-json-mode")
	invent := geminiRecordedText(t, exchange(t, fields, "gemini-3.1-flash-lite: seed 7, run 1"))
	file := func(name, question string) string {
		return `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":[` + geminiRecordedPart(t, exchange(t, files, name)) +
			`,{"type":"text","text":` + question + `}]}],"max_completion_tokens":2000,"reasoning_effort":"low"}`
	}
	linked := func(name string) string { return file(name, geminiRecordedText(t, exchange(t, files, name))) }
	// linkedOnResponses asks the question of linked on Responses, which reach Gemini through Chat
	// Completions with the URL and its file_type, or an audio file's bytes.
	linkedOnResponses := func(name string) string {
		var part struct {
			ImageURL *struct{ URL string }  `json:"image_url"`
			Audio    *struct{ Data string } `json:"input_audio"`
			File     map[string]string      `json:"file"`
		}
		if err := json.Unmarshal([]byte(geminiRecordedPart(t, exchange(t, files, name))), &part); err != nil {
			t.Fatal(err)
		}
		input := map[string]string{"type": "input_file"}
		if part.ImageURL != nil {
			input = map[string]string{"type": "input_image", "image_url": part.ImageURL.URL}
		}
		if part.Audio != nil {
			input = map[string]string{"type": "input_audio", "audio_url": "data:audio/wav;base64," + part.Audio.Data}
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
		{exchange(t, jsonMode, "gemini-3.8-flash: JSON mode"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"Name the capitals of France and Italy as JSON."}],"max_completion_tokens":2000,"reasoning_effort":"low","response_format":{"type":"json_object"}}`},
		{exchange(t, jsonMode, "gemini-3.1-flash-lite: JSON mode"), geminiResponsesPath,
			`{"model":"google-cloud-gemini-3.1-flash-lite","input":"Name the capitals of France and Italy as JSON.","max_output_tokens":2000,"reasoning":{"effort":"low","summary":"auto"},"text":{"format":{"type":"json_object"}}}`},
		{exchange(t, jsonMode, "gemini-3.8-flash: JSON mode beside a function"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"What is the weather in Paris? Look it up and answer as JSON."}],"max_completion_tokens":2000,"reasoning_effort":"low","response_format":{"type":"json_object"},` + geminiWeather + `}`},
		{exchange(t, jsonMode, "gemini-3.1-flash-lite: JSON mode beside a function"), geminiResponsesPath,
			`{"model":"google-cloud-gemini-3.1-flash-lite","input":"What is the weather in Paris? Look it up and answer as JSON.","max_output_tokens":2000,"reasoning":{"effort":"low","summary":"auto"},"text":{"format":{"type":"json_object"}},"tools":[` + geminiResponsesFunction + `]}`},
		{exchange(t, jsonMode, "gemini-3.8-flash: JSON mode after a call"), geminiChatPath,
			`{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"What is the weather in Paris? Look it up and answer as JSON."},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Paris\"}"}}]},{"role":"tool","tool_call_id":"call_1","content":"Sunny, 21 C"}],"max_completion_tokens":2000,"reasoning_effort":"low","response_format":{"type":"json_object"},` + geminiWeather + `}`},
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
		{exchange(t, files, "wav"), geminiResponsesPath, linkedOnResponses("wav")},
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

// TestGeminiGetsAnEarlierRefusalAsText: Gemini has no refusal field, so an earlier refusal reaches
// it as the text that the model wrote, on either interface, as on Claude.
func TestGeminiGetsAnEarlierRefusalAsText(t *testing.T) {
	catalogtest.UseFallback(t)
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
	catalogtest.UseFallback(t)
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
// its text part, and the calls of one Gemini model with its signature to another, of the same
// generation or not, which took them. Agent Platform refused a changed signature of either kind, so
// the gateway sends each back unchanged.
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
	moved := 0
	for _, exchanges := range []map[string]providerExchange{signatures, providerCapture(t, "google-cloud/generate-content-signatures-across-generations")} {
		for name, took := range exchanges {
			model, calls, _ := strings.Cut(name, ": the calls of ")
			from, back := strings.CutSuffix(calls, " back")
			if !back {
				continue
			}
			reply := geminiClientReply(t, strings.Replace(geminiAsk, "gemini-3.8-flash", from, 1)+`}`, exchange(t, exchanges, from+": calls at mode AUTO"))
			sent := googleBody(t, geminiChatPath, geminiCallsBack(t, model, reply.Choices[0].Message))
			if took.Response.Status != http.StatusOK || !sameJSON(t, sent, took.Request.Body) {
				t.Fatalf("%s: Agent Platform answered %d to %s, the gateway sends %s", name, took.Response.Status, took.Request.Body, sent)
			}
			moved++
		}
	}
	if moved != 8 {
		t.Fatalf("compared %d conversations that moved to another model", moved)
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
