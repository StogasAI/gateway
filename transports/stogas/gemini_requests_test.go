package stogas

import (
	"encoding/json"
	"net/http"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/tidwall/gjson"
)

// geminiRecordedRequest is a request of generateContent in the parts that a client can ask for.
type geminiRecordedRequest struct {
	Contents []struct {
		Role  string                    `json:"role"`
		Parts []geminiRecordedQuestions `json:"parts"`
	} `json:"contents"`
	SystemInstruction struct {
		Parts []geminiRecordedQuestions `json:"parts"`
	} `json:"systemInstruction"`
	Tools []struct {
		Functions []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			Parameters  json.RawMessage `json:"parametersJsonSchema"`
		} `json:"functionDeclarations"`
	} `json:"tools"`
	ToolConfig struct {
		Calling struct {
			Mode    string   `json:"mode"`
			Allowed []string `json:"allowedFunctionNames"`
		} `json:"functionCallingConfig"`
	} `json:"toolConfig"`
	Generation *struct {
		Tokens int             `json:"maxOutputTokens"`
		Schema json.RawMessage `json:"responseJsonSchema"`
	} `json:"generationConfig"`
}

type geminiRecordedQuestions struct {
	Text   string `json:"text"`
	Inline *struct {
		Data string `json:"data"`
		Type string `json:"mimeType"`
	} `json:"inlineData"`
	Linked *struct {
		URI  string `json:"fileUri"`
		Type string `json:"mimeType"`
	} `json:"fileData"`
	Resolution struct {
		Level string `json:"level"`
	} `json:"mediaResolution"`
	Call *struct {
		ID   string          `json:"id"`
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"functionCall"`
	Result *struct {
		ID       string `json:"id"`
		Response struct {
			Content string `json:"content"`
		} `json:"response"`
		Parts []geminiRecordedQuestions `json:"parts"`
	} `json:"functionResponse"`
}

// client is the part of a client's message that asks what the part asks Gemini, on Chat Completions or on
// Responses.
func (p geminiRecordedQuestions) client(chat bool) map[string]any {
	source, kind := "", ""
	if p.Inline != nil {
		source, kind = "data:"+p.Inline.Type+";base64,"+p.Inline.Data, p.Inline.Type
	}
	if p.Linked != nil {
		source, kind = p.Linked.URI, p.Linked.Type
	}
	named := strings.HasPrefix(source, "gs://") || strings.Contains(source, "/v1beta/files/")
	detail := strings.ToLower(strings.TrimPrefix(p.Resolution.Level, "MEDIA_RESOLUTION_"))
	if detail == "ultra_high" {
		detail = "original"
	}
	file := map[string]any{}
	switch {
	case source == "" && chat:
		return map[string]any{"type": "text", "text": p.Text}
	case source == "":
		return map[string]any{"type": "input_text", "text": p.Text}
	case strings.HasPrefix(kind, "image/") && !named:
		image := map[string]any{"url": source}
		if !chat {
			image = map[string]any{"type": "input_image", "image_url": source}
		}
		if detail != "" {
			image["detail"] = detail
		}
		if chat {
			return map[string]any{"type": "image_url", "image_url": image}
		}
		return image
	case strings.HasPrefix(kind, "audio/") && chat:
		return map[string]any{"type": "input_audio", "input_audio": map[string]any{"data": p.Inline.Data, "format": "wav"}}
	case strings.HasPrefix(kind, "audio/"):
		return map[string]any{"type": "input_audio", "audio_url": source}
	case named:
		file["file_id"] = source
	case p.Linked != nil:
		file["file_url"] = source
	default:
		file["filename"], file["file_data"] = "note"+map[string]string{"application/pdf": ".pdf", "text/plain": ".txt"}[kind], source
		if file["filename"] == "note" {
			file["filename"] = "note.docx"
		}
	}
	if p.Linked != nil && kind != "" && (named || path.Ext(source) == "") {
		file["file_type"] = kind
	}
	if chat {
		return map[string]any{"type": "file", "file": file}
	}
	file["type"] = "input_file"
	if detail != "" {
		file["detail"] = detail
	}
	return file
}

// geminiClientOf is the request with which a client of the interface at path asks a deployment for what a
// recorded exchange asked Gemini.
func geminiClientOf(t *testing.T, path, deployment string, recorded providerExchange) string {
	t.Helper()
	var asked geminiRecordedRequest
	if err := json.Unmarshal(recorded.Request.Body, &asked); err != nil {
		t.Fatal(err)
	}
	if asked.Contents == nil {
		var counted struct {
			Request geminiRecordedRequest `json:"generateContentRequest"`
		}
		if err := json.Unmarshal(recorded.Request.Body, &counted); err != nil {
			t.Fatal(err)
		}
		asked = counted.Request
	}
	chat := path == geminiChatPath
	content := func(parts []geminiRecordedQuestions) []any {
		var list []any
		for _, part := range parts {
			list = append(list, part.client(chat))
		}
		return list
	}
	var messages []any
	for _, part := range asked.SystemInstruction.Parts {
		messages = append(messages, map[string]any{"role": "system", "content": part.Text})
	}
	for _, turn := range asked.Contents {
		var asks []geminiRecordedQuestions
		var calls []any
		for _, part := range turn.Parts {
			switch {
			case part.Call != nil && chat:
				calls = append(calls, map[string]any{"id": part.Call.ID, "type": "function", "function": map[string]any{"name": part.Call.Name, "arguments": string(part.Call.Args)}})
			case part.Call != nil:
				calls = append(calls, map[string]any{"type": "function_call", "call_id": part.Call.ID, "name": part.Call.Name, "arguments": string(part.Call.Args)})
			case part.Result != nil:
				var output any = part.Result.Response.Content
				if len(part.Result.Parts) > 0 {
					output = content(part.Result.Parts)
				}
				if chat {
					messages = append(messages, map[string]any{"role": "tool", "tool_call_id": part.Result.ID, "content": output})
				} else {
					messages = append(messages, map[string]any{"type": "function_call_output", "call_id": part.Result.ID, "output": output})
				}
			default:
				asks = append(asks, part)
			}
		}
		switch {
		case turn.Role == "user" && len(asks) > 0:
			messages = append(messages, map[string]any{"role": "user", "content": content(asks)})
		case len(calls) > 0 && chat:
			messages = append(messages, map[string]any{"role": "assistant", "tool_calls": calls})
		case len(calls) > 0:
			messages = append(messages, calls...)
		case len(asks) > 0:
			messages = append(messages, map[string]any{"role": "assistant", "content": asks[0].Text})
		}
	}
	request := map[string]any{"model": deployment}
	var tools []any
	strict := asked.ToolConfig.Calling.Mode == "VALIDATED"
	for _, tool := range asked.Tools {
		for _, function := range tool.Functions {
			one := map[string]any{"name": function.Name, "strict": strict}
			if function.Description != "" {
				one["description"] = function.Description
			}
			if function.Parameters != nil {
				one["parameters"] = function.Parameters
			}
			if chat {
				one = map[string]any{"type": "function", "function": one}
			} else {
				one["type"] = "function"
			}
			tools = append(tools, one)
		}
	}
	if tools != nil {
		request["tools"] = tools
	}
	if asked.ToolConfig.Calling.Mode == "ANY" {
		request["tool_choice"] = "required"
	}
	tokens := 0
	if asked.Generation != nil {
		tokens = asked.Generation.Tokens
		if format := map[string]any{"name": "answer", "schema": asked.Generation.Schema}; asked.Generation.Schema != nil && chat {
			request["response_format"] = map[string]any{"type": "json_schema", "json_schema": format}
		} else if asked.Generation.Schema != nil {
			format["type"] = "json_schema"
			request["text"] = map[string]any{"format": format}
		}
	}
	if chat {
		request["messages"], request["reasoning_effort"] = messages, "low"
	} else {
		request["input"], request["reasoning"] = messages, map[string]any{"effort": "low", "summary": "auto"}
	}
	if tokens > 0 && chat {
		request["max_completion_tokens"] = tokens
	} else if tokens > 0 {
		request["max_output_tokens"] = tokens
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// TestGeminiGetsMessagesAsGoogleTookThem asks for what Google answered in its recordings, on both
// interfaces and from both of its APIs, and each body must hold what Google took: conversations that open
// with the model, answer calls in another order or use one call ID twice, files inline, by URL and by their
// name at Google, in a message and in a tool's result, how closely Gemini reads an image and a file, and
// functions that hold their calls to a schema.
func TestGeminiGetsMessagesAsGoogleTookThem(t *testing.T) {
	catalogtest.UseFallback(t)
	for capture, skipped := range map[string][]string{
		"google-cloud/generate-content-conversations":    nil,
		"google-cloud/generate-content-strict-functions": nil,
		"google-cloud/generate-content-function-media":   nil,
		"google-cloud/generate-content-storage-files":    nil,
		"google-cloud/generate-content-media-resolution": nil,
		"google-ai-studio/count-tokens-files":            {"image url called a PDF", "image url without a media type", "pdf url without an extension or a media type"},
		"google-ai-studio/count-tokens-function-media":   nil,
	} {
		for name, recorded := range providerCapture(t, capture) {
			if recorded.Response.Status != http.StatusOK || slices.Contains(skipped, name) {
				continue
			}
			for _, provider := range []string{"google-cloud", "google-ai-studio"} {
				if provider == "google-cloud" && (strings.HasPrefix(capture, "google-ai-studio") && name == "docx") ||
					provider == "google-ai-studio" && (strings.Contains(string(recorded.Request.Body), "gs://") || strings.HasSuffix(name, " first")) {
					// Agent Platform reads no Word document, and the Developer API nothing in Cloud Storage and no
					// conversation that starts with a call (TestAConversationStartsWithACall).
					continue
				}
				for _, at := range []string{geminiChatPath, geminiResponsesPath} {
					if at == geminiChatPath && strings.HasPrefix(name, "a PDF") {
						continue // A file has a detail only on Responses.
					}
					t.Run(path.Base(capture)+"/"+name+"/"+provider+at, func(t *testing.T) {
						// The model is not in what a request asks, and 3.8 Flash reads every file at one price.
						client := geminiClientOf(t, at, provider+"-gemini-3.8-flash", recorded)
						if got, want := geminiAsks(t, googleBody(t, at, client)), geminiAsks(t, recorded.Request.Body); got != want {
							t.Fatalf("a client that asks %s\nsends %s\nwhere Google took %s", client, got, want)
						}
					})
				}
			}
		}
	}
}

// TestAConversationStartsWithACall sends conversations that start with the model, as a client does that keeps only
// its last messages, to both of Google's APIs. Agent Platform takes them. The Developer API refuses a call at the
// start, and gets the turn of the user in front with which it took them.
func TestAConversationStartsWithACall(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-ai-studio/generate-content-first-turns")
	const model = "gemini-3.1-flash-lite"
	for first, status := range map[string]int{"a function call": http.StatusBadRequest, "the model's text": http.StatusOK} {
		sent := answered(t, recorded, model+": "+first+" first", status)
		took := answered(t, recorded, model+": a space and "+first, http.StatusOK)
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			for provider, want := range map[string]providerExchange{"google-cloud": sent, "google-ai-studio": took} {
				client := geminiClientOf(t, path, provider+"-"+model, sent)
				if got, want := geminiAsks(t, googleBody(t, path, client)), geminiAsks(t, want.Request.Body); got != want {
					t.Errorf("%s first on %s%s: sent %s, want %s", first, provider, path, got, want)
				}
			}
		}
	}
}

// geminiAsks is what a request asks Gemini, in one form for what Google reads alike: a turn in one content
// or in several, Google's placeholder for a signature that a client does not have, and the mode of function
// calls that is the default. What only tunes the reply is not in it.
func geminiAsks(t *testing.T, body []byte) string {
	t.Helper()
	asked := map[string]any{}
	if err := json.Unmarshal(body, &asked); err != nil {
		t.Fatal(err)
	}
	if counted, ok := asked["generateContentRequest"].(map[string]any); ok {
		asked = counted
	}
	var turns []any
	for _, content := range asked["contents"].([]any) {
		turn := content.(map[string]any)
		parts := turn["parts"].([]any)
		for _, part := range parts {
			if part := part.(map[string]any); part["thoughtSignature"] == "skip_thought_signature_validator" {
				delete(part, "thoughtSignature")
			}
		}
		if last := len(turns) - 1; last >= 0 && turns[last].(map[string]any)["role"] == turn["role"] {
			before := turns[last].(map[string]any)
			before["parts"] = append(before["parts"].([]any), parts...)
			continue
		}
		turns = append(turns, turn)
	}
	kept := map[string]any{"contents": turns, "tools": asked["tools"], "systemInstruction": asked["systemInstruction"]}
	if config := asked["toolConfig"]; config != nil && encodeJSON(t, config) != `{"functionCallingConfig":{"mode":"AUTO"}}` {
		kept["toolConfig"] = config
	}
	return encodeJSON(t, kept)
}

// TestGeminiReadsFilesThatGoogleHolds sends the name of a file at Google as its URI: the name or the URI
// that the Files API of Google AI Studio gave it, or that of an object in Cloud Storage, which Agent
// Platform reads only with a type. The type is the client's, or else that of the name's extension. Only a
// model that reads audio and video at the price of text takes one, because nothing but Google knows what is
// in the file.
func TestGeminiReadsFilesThatGoogleHolds(t *testing.T) {
	catalogtest.UseFallback(t)
	const uploaded = `"fileUri":"https://generativelanguage.googleapis.com/v1beta/files/abc-123"`
	for _, test := range []struct{ provider, chat, responses, want string }{
		{"google-ai-studio", `{"type":"file","file":{"file_id":"files/abc-123"}}`, `{"type":"input_file","file_id":"files/abc-123"}`, `{"fileData":{` + uploaded + `}}`},
		{"google-ai-studio", `{"type":"file","file":{"file_id":"https://generativelanguage.googleapis.com/v1beta/files/abc-123"}}`, `{"type":"input_file","file_id":"https://generativelanguage.googleapis.com/v1beta/files/abc-123"}`, `{"fileData":{` + uploaded + `}}`},
		{"google-ai-studio", `{"type":"file","file":{"file_id":"files/abc-123","file_type":"video/mp4"}}`, `{"type":"input_file","file_id":"files/abc-123","file_type":"video/mp4"}`, `{"fileData":{` + uploaded + `,"mimeType":"video/mp4"}}`},
		{"google-ai-studio", "", `{"type":"input_image","file_id":"files/abc-123","detail":"low"}`, `{"fileData":{` + uploaded + `},"mediaResolution":{"level":"MEDIA_RESOLUTION_LOW"}}`},
		{"google-cloud", `{"type":"file","file":{"file_id":"gs://bucket/a.pdf"}}`, `{"type":"input_file","file_id":"gs://bucket/a.pdf"}`, `{"fileData":{"fileUri":"gs://bucket/a.pdf","mimeType":"application/pdf"}}`},
		{"google-cloud", `{"type":"file","file":{"file_id":"gs://bucket/a","file_type":"image/png"}}`, `{"type":"input_file","file_id":"gs://bucket/a","file_type":"image/png"}`, `{"fileData":{"fileUri":"gs://bucket/a","mimeType":"image/png"}}`},
		{"google-cloud", "", `{"type":"input_image","file_id":"gs://bucket/a.png"}`, `{"fileData":{"fileUri":"gs://bucket/a.png","mimeType":"image/png"}}`},
		{"google-cloud", `{"type":"file","file":{"file_id":"gs://bucket/a.json"}}`, `{"type":"input_file","file_id":"gs://bucket/a.json"}`, `{"fileData":{"fileUri":"gs://bucket/a.json","mimeType":"text/plain"}}`},
		// Google says what is missing.
		{"google-cloud", `{"type":"file","file":{"file_id":"gs://bucket/a"}}`, `{"type":"input_file","file_id":"gs://bucket/a"}`, `{"fileData":{"fileUri":"gs://bucket/a"}}`},
	} {
		for at, part := range map[string]string{geminiChatPath: test.chat, geminiResponsesPath: test.responses} {
			if part == "" {
				continue
			}
			t.Run(test.provider+at+part, func(t *testing.T) {
				places, err := geminiFileParts(t, at, test.provider+"-gemini-3.8-flash", part)
				if err != nil {
					t.Fatal(err)
				}
				for place, got := range places {
					if !sameJSON(t, []byte(got.Raw), []byte(test.want)) {
						t.Errorf("%s holds %s", place, got.Raw)
					}
				}
			})
		}
	}
	for name, test := range map[string]struct{ deployment, id string }{
		"a file at OpenAI":                        {"google-ai-studio-gemini-3.8-flash", "file-abc123"},
		"an object for the Developer API":         {"google-ai-studio-gemini-3.8-flash", "gs://bucket/a.pdf"},
		"an uploaded file for Agent Platform":     {"google-cloud-gemini-3.8-flash", "files/abc-123"},
		"another address of the Developer API":    {"google-ai-studio-gemini-3.8-flash", "https://generativelanguage.googleapis.com/v1/files/abc-123"},
		"a model with a price of its own (Files)": {"google-ai-studio-gemini-3.1-flash-lite", "files/abc-123"},
		"a model with a price of its own (GCS)":   {"google-cloud-gemini-3.1-flash-lite", "gs://bucket/a.pdf"},
	} {
		t.Run(name, func(t *testing.T) {
			for at, body := range map[string]string{
				geminiChatPath:      `{"model":"` + test.deployment + `","messages":[{"role":"user","content":[{"type":"file","file":{"file_id":"` + test.id + `"}}]}]}`,
				geminiResponsesPath: `{"model":"` + test.deployment + `","input":[{"role":"user","content":[{"type":"input_file","file_id":"` + test.id + `"}]}]}`,
			} {
				if _, err := resolveGoogleState(t, at, body); err == nil || !strings.Contains(err.Error(), "file IDs are not supported by any deployment that this request can use") {
					t.Errorf("%s: %v", at, err)
				}
			}
		})
	}
}

// geminiFileParts returns the part that Google gets for a client's file part, in a user's message and in a
// tool's result, or the refusal of the request that holds both.
func geminiFileParts(t *testing.T, path, deployment, part string) (map[string]gjson.Result, error) {
	t.Helper()
	body := `"messages":[{"role":"user","content":[` + part + `]},` +
		`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"open","arguments":"{}"}}]},` +
		`{"role":"tool","tool_call_id":"call_1","content":[` + part + `]}],"tools":[{"type":"function","function":{"name":"open"}}]`
	if path == geminiResponsesPath {
		body = `"input":[{"role":"user","content":[` + part + `]},` +
			`{"type":"function_call","call_id":"call_1","name":"open","arguments":"{}"},` +
			`{"type":"function_call_output","call_id":"call_1","output":[` + part + `]}],"tools":[{"type":"function","name":"open"}]`
	}
	state, err := resolveGoogleState(t, path, `{"model":"`+deployment+`",`+body+`}`)
	if err != nil {
		return nil, err
	}
	sent, _ := sentToGoogle(t, state)
	places := map[string]gjson.Result{
		"a message":       gjson.GetBytes(sent, "contents.0.parts.0"),
		"a tool's result": gjson.GetBytes(sent, "contents.@reverse.0.parts.0.functionResponse.parts.0"),
	}
	for place, got := range places {
		if !got.Exists() {
			t.Fatalf("%s holds no file: %s", place, sent)
		}
	}
	return places, nil
}

// TestGeminiGetsEachFileUnderItsType sends a file under the type that it states, or else that of its URL or
// name. Core calls an inline file without a type a PDF, as which Google finds no pages in any other, and
// Google refuses a file that is only binary, or answers without having read it (capture
// google-ai-studio/count-tokens-file-types). Agent Platform reads a text file as text/plain and no Office
// file.
func TestGeminiGetsEachFileUnderItsType(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		word    = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
		binary  = `"file_data":"data:application/octet-stream;base64,`
		mp4     = "AAAAEGZ0eXBtcDQyAAAAAA=="
		pdf     = "JVBERi0xLjcK"
		docx    = "UEsDBBQABgAIAHdvcmQvZG9jdW1lbnQueG1s"
		csv     = "YSxiCjEsMgo="
		refused = ""
	)
	for name, test := range map[string]struct{ file, studio, cloud string }{
		"a video":                               {`"file_data":"data:video/mp4;base64,` + mp4 + `"`, "video/mp4", "video/mp4"},
		"a video by its name":                   {`"filename":"talk.MP4","file_data":"` + mp4 + `"`, "video/mp4", "video/mp4"},
		"a binary video by its name":            {`"filename":"talk.mov",` + binary + mp4 + `"`, "video/quicktime", "video/quicktime"},
		"a video with a file type":              {`"file_type":"video/webm","file_data":"GkXfow=="`, "video/webm", "video/webm"},
		"audio":                                 {`"file_data":"data:audio/mpeg;base64,SUQzBAAA"`, "audio/mpeg", "audio/mpeg"},
		"audio by its name":                     {`"filename":"talk.m4a","file_data":"` + mp4 + `"`, "audio/mp4", "audio/mp4"},
		"an image":                              {`"file_data":"data:image/webp;base64,UklGRg=="`, "image/webp", "image/webp"},
		"an image by its name":                  {`"filename":"sky.jpg","file_data":"/9j/4A=="`, "image/jpeg", "image/jpeg"},
		"a PDF":                                 {`"filename":"a.bin","file_data":"data:application/pdf;base64,` + pdf + `"`, "application/pdf", "application/pdf"},
		"a PDF by its name":                     {`"filename":"a.pdf","file_data":"` + pdf + `"`, "application/pdf", "application/pdf"},
		"a binary PDF by its name":              {`"filename":"a.pdf",` + binary + pdf + `"`, "application/pdf", "application/pdf"},
		"a Word file":                           {`"file_data":"data:` + word + `;base64,` + docx + `"`, word, refused},
		"a Word file by its name":               {`"filename":"a.docx","file_data":"` + docx + `"`, word, refused},
		"a binary Word file":                    {`"filename":"a.docx",` + binary + docx + `"`, word, refused},
		"a table by its name":                   {`"filename":"a.csv","file_data":"` + csv + `"`, "text/csv", "text/plain"},
		"a binary table by its name":            {`"filename":"a.csv",` + binary + csv + `"`, "text/csv", "text/plain"},
		"a table of a type":                     {`"file_data":"data:text/csv;charset=utf-8;base64,` + csv + `"`, "text/csv", "text/plain"},
		"source code":                           {`"filename":"main.go","file_data":"` + csv + `"`, "text/plain", "text/plain"},
		"text without a name":                   {`"file_data":"` + csv + `"`, "text/plain", "text/plain"},
		"a URL":                                 {`"file_url":"https://example.com/talk.wmv"`, "video/x-ms-wmv", "video/x-ms-wmv"},
		"a signed URL":                          {`"file_url":"https://example.com/a.docx?signature=a.pdf"`, word, refused},
		"a table at a URL":                      {`"file_url":"https://example.com/a.csv"`, "text/csv", "text/plain"},
		"a URL whose file type is text":         {`"file_url":"https://example.com/a","file_type":"application/json"`, "application/json", "text/plain"},
		"a URL of an archive":                   {`"file_url":"https://example.com/a.zip","file_type":"application/zip"`, refused, refused},
		"a binary URL that its extension tells": {`"file_url":"https://example.com/a.pdf","file_type":"application/octet-stream"`, "application/pdf", "application/pdf"},
		"JSON with a file type":                 {`"file_type":"application/json","file_data":"e30="`, "application/json", "text/plain"},
		"a page of a site":                      {`"file_url":"https://example.com"`, "none", "none"},
		"a URL with a file type":                {`"file_url":"https://example.com/a.txt","file_type":"video/mp4"`, "video/mp4", "video/mp4"},
		"a URL that a name tells":               {`"file_url":"https://example.com/files/3","filename":"talk.mp4"`, "video/mp4", "video/mp4"},
		"a URL that tells nothing":              {`"file_url":"https://example.com/files/3"`, "none", "none"},
		"a video of YouTube":                    {`"file_url":"https://www.youtube.com/watch?v=a"`, "video/mp4", "video/mp4"},
		"a file that tells nothing":             {`"filename":"a.bin",` + binary + `AAEC"`, refused, refused},
		"an archive":                            {`"file_data":"data:application/zip;base64,UEsDBA=="`, refused, refused},
		"a type of binary Office files":         {`"filename":"a.xls","file_data":"0M8R4KGxGuE="`, "application/vnd.ms-excel", refused},
	} {
		for deployment, want := range map[string]string{"google-ai-studio-gemini-3.8-flash": test.studio, "google-cloud-gemini-3.8-flash": test.cloud} {
			for path, part := range map[string]string{geminiChatPath: `{"type":"file","file":{` + test.file + `}}`, geminiResponsesPath: `{"type":"input_file",` + test.file + `}`} {
				t.Run(name+" for "+deployment+path, func(t *testing.T) {
					places, err := geminiFileParts(t, path, deployment, part)
					if want == refused {
						if err == nil || !strings.Contains(err.Error(), "is not supported by any deployment that this request can use") {
							t.Fatalf("not refused: %v, %v", places, err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					for place, got := range places {
						held := got.Get("inlineData.data").String() + got.Get("fileData.fileUri").String()
						mediaType := got.Get("inlineData.mimeType").String() + got.Get("fileData.mimeType").String()
						if held == "" || !strings.Contains(test.file, held) || mediaType != want && (mediaType != "" || want != "none") {
							t.Errorf("%s holds %s", place, got.Raw)
						}
					}
				})
			}
		}
	}
	for _, deployment := range []string{"google-ai-studio-gemini-3.8-flash", "google-cloud-gemini-3.8-flash"} {
		state, err := resolveGoogleState(t, geminiChatPath, `{"model":"`+deployment+`","messages":[{"role":"user","content":"hi"}]}`)
		if err != nil {
			t.Fatal(err)
		}
		formats := state.Resolution.Deployment.DocumentFormats
		if len(formats.Extensions) == 0 {
			t.Errorf("%s reads no files", deployment)
		}
		for _, extension := range formats.Extensions {
			if named := inputfiles.FileMediaType("", "", "a"+extension); !slices.Contains(formats.MediaTypes, named) {
				t.Errorf("%s reads no %q, which is the type of %s", deployment, named, extension)
			}
		}
	}
}

// TestGeminiGetsFilesAsGoogleReadThem sends each recorded file from a client that states the recorded type.
// What Google read reaches it so again, a table on Agent Platform as the text that it also read, and a type
// that Google refused never leaves the gateway. A client that calls another file a PDF hears it from Google.
func TestGeminiGetsFilesAsGoogleReadThem(t *testing.T) {
	catalogtest.UseFallback(t)
	for deployment, capture := range map[string]string{
		"google-ai-studio-gemini-3.8-flash": "google-ai-studio/count-tokens-file-types",
		"google-cloud-gemini-3.8-flash":     "google-cloud/generate-content-file-types",
	} {
		read, refused := 0, 0
		for name, recorded := range providerCapture(t, capture) {
			if strings.HasSuffix(name, "called a PDF") {
				continue
			}
			asked := gjson.GetBytes(recorded.Request.Body, "contents.0.parts.0")
			if strings.HasSuffix(name, "in a result") {
				asked = gjson.GetBytes(recorded.Request.Body, "contents.2.parts.0.functionResponse.parts.0")
			}
			data, uri := asked.Get("inlineData.data").String(), asked.Get("fileData.fileUri").String()
			mediaType := asked.Get("inlineData.mimeType").String() + asked.Get("fileData.mimeType").String()
			file := map[string]string{"file_data": data}
			switch {
			case strings.HasPrefix(uri, "gs://"):
				file = map[string]string{"file_id": uri}
			case uri != "":
				file = map[string]string{"file_url": uri}
			}
			if mediaType != "" {
				file["file_type"] = mediaType
			}
			places, err := geminiFileParts(t, geminiChatPath, deployment, `{"type":"file","file":`+encodeJSON(t, file)+`}`)
			if recorded.Response.Status != http.StatusOK {
				refused++
				if sent := places["a message"]; err == nil && sent.Get("*.mimeType").String() == mediaType {
					t.Errorf("%s: %s reaches Google, which refused it", deployment, name)
				}
				continue
			}
			read++
			if err != nil {
				t.Errorf("%s: %s, which Google read, is refused: %v", deployment, name, err)
				continue
			}
			want := asked.Raw
			if deployment == "google-cloud-gemini-3.8-flash" {
				want = strings.Replace(want, "text/csv", "text/plain", 1)
			}
			for place, got := range places {
				if !sameJSON(t, []byte(got.Raw), []byte(want)) {
					t.Errorf("%s: %s in %s became %.200s", deployment, name, place, got.Raw)
				}
			}
		}
		if read < 28 || refused < 3 {
			t.Errorf("%s: the capture holds %d files that Google read and %d that it refused", deployment, read, refused)
		}
	}
}

// TestGeminiGetsVideoParts sends the video part of either interface as the part that both of Google's APIs read
// as a video, inline or behind a link to YouTube (capture google-cloud/generate-content-video), and refuses one
// that holds no video or stands where the model reads only text.
func TestGeminiGetsVideoParts(t *testing.T) {
	catalogtest.UseFallback(t)
	videoParts := func(url string) map[string]string {
		return map[string]string{
			geminiChatPath:      `{"type":"video_url","video_url":{"url":"` + url + `"}}`,
			geminiResponsesPath: `{"type":"input_video","video_url":"` + url + `"}`,
		}
	}
	captures := providerCapture(t, "google-cloud/generate-content-video")
	if len(captures) != 4 {
		t.Fatalf("the capture holds %d requests", len(captures))
	}
	for name, recorded := range captures {
		want := gjson.GetBytes(recorded.Request.Body, "contents.0.parts.0")
		if !want.Exists() {
			want = gjson.GetBytes(recorded.Request.Body, "generateContentRequest.contents.0.parts.0")
		}
		url := want.Get("fileData.fileUri").String()
		if inline := want.Get("inlineData"); inline.Exists() {
			url = "data:" + inline.Get("mimeType").String() + ";base64," + inline.Get("data").String()
		}
		for path, part := range videoParts(url) {
			for _, deployment := range []string{"google-ai-studio-gemini-3.8-flash", "google-cloud-gemini-3.8-flash"} {
				places, err := geminiFileParts(t, path, deployment, part)
				if err != nil {
					t.Fatalf("%s for %s on %s: %v", name, deployment, path, err)
				}
				for place, got := range places {
					if !sameJSON(t, []byte(got.Raw), []byte(want.Raw)) {
						t.Errorf("%s in %s for %s on %s became %.200s", name, place, deployment, path, got.Raw)
					}
				}
			}
		}
	}
	for url, reason := range map[string]string{
		"gs://bucket/a.mp4":         "requires an HTTP(S) URL or base64 data URL",
		"https:a.mp4":               "requires an HTTP(S) URL or base64 data URL",
		"data:text/plain,hello":     "inline data URLs must use base64",
		"data:;base64,AAAA":         "inline data URL has an invalid media type",
		"data:video/mp4;base64,A":   "has invalid base64",
		"data:audio/zip;base64,UEs": "has invalid base64",
	} {
		for path, part := range videoParts(url) {
			at := map[string]string{geminiChatPath: "messages[0].content[0]", geminiResponsesPath: "input[0].content[0]"}[path]
			if _, err := geminiFileParts(t, path, "google-ai-studio-gemini-3.8-flash", part); err == nil || !strings.Contains(err.Error(), at+" "+reason) {
				t.Errorf("%s on %s: %v", url, path, err)
			}
		}
	}
	parts := videoParts("https://example.com/a.mp4")
	for _, test := range []struct{ body, want string }{
		{`"messages":[{"role":"system","content":[` + parts[geminiChatPath] + `]},{"role":"user","content":"hi"}]`, "messages[0].content[0] attachments require a user message or a tool result"},
		{`"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[` + parts[geminiChatPath] + `]},{"role":"user","content":"hi"}]`, "messages[1].content[0] attachments require a user message or a tool result"},
		{`"messages":[{"role":"user","content":[` + parts[geminiResponsesPath] + `]}]`, "messages[0].content[0].type must be text, image_url, input_audio, file or video_url"},
		{`"input":[{"role":"developer","content":[` + parts[geminiResponsesPath] + `]},{"role":"user","content":"hi"}]`, "input[0].content[0].type: Chat Completions deployments do not support input_video parts in system messages"},
		{`"input":[{"role":"user","content":"hi"},{"role":"assistant","content":[` + parts[geminiResponsesPath] + `]},{"role":"user","content":"hi"}]`, "input[1].content[0].type: Chat Completions deployments do not support input_video parts in assistant messages"},
		{`"input":[{"role":"user","content":[` + parts[geminiChatPath] + `]}]`, "input[0].content[0].type: Chat Completions deployments do not support video_url parts in user messages"},
	} {
		path := geminiChatPath
		if strings.HasPrefix(test.body, `"input"`) {
			path = geminiResponsesPath
		}
		if err := requestCheckError(t, path, `{"model":"google-ai-studio-gemini-3.8-flash",`+test.body+`}`); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", test.body, err)
		}
	}
}

// TestGeminiHoldsWhatAFileIs holds an image in a file as an image, and the model's whole input for a video,
// in whichever part it comes, because nothing bounds the tokens of one.
func TestGeminiHoldsWhatAFileIs(t *testing.T) {
	catalogtest.UseFallback(t)
	held := func(parts string) (int, int) {
		tokens, state := heldInputTokens(t, `{"model":"google-cloud-gemini-3.8-flash","input":[{"role":"user","content":[{"type":"input_text","text":"hi"}`+parts+`]}]}`)
		return int(tokens), state.Resolution.Deployment.MaxInputTokens
	}
	text, whole := held("")
	image, _ := held(`,{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}`)
	if image < text+catalog.ImageHoldTokens || image >= whole {
		t.Fatalf("an image holds %d of %d tokens, and the text %d", image, whole, text)
	}
	for name, test := range map[string]struct {
		part string
		want int
	}{
		"an image in a file":             {`{"type":"input_file","file_data":"data:image/png;base64,iVBORw0KGgo="}`, image},
		"an image by its name":           {`{"type":"input_file","filename":"a.png","file_data":"iVBORw0KGgo="}`, image},
		"a video in a file":              {`{"type":"input_file","file_data":"data:video/mp4;base64,AAAAEGZ0eXBtcDQyAAAAAA=="}`, whole},
		"a video by its name":            {`{"type":"input_file","filename":"a.mp4","file_data":"AAAAEGZ0eXBtcDQyAAAAAA=="}`, whole},
		"a video part":                   {`{"type":"input_video","video_url":"data:video/mp4;base64,AAAAEGZ0eXBtcDQyAAAAAA=="}`, whole},
		"a linked video":                 {`{"type":"input_video","video_url":"https://www.youtube.com/watch?v=a"}`, whole},
		"a video that an image declares": {`{"type":"input_image","image_url":"data:video/mp4;base64,AAAAEGZ0eXBtcDQyAAAAAA=="}`, whole},
	} {
		if tokens, _ := held(`,` + test.part); tokens != test.want {
			t.Errorf("%s holds %d tokens, want %d", name, tokens, test.want)
		}
	}
}

// TestGeminiGetsWhatClientsSay sends messages that OpenAI takes in a form that Gemini takes too, such as
// several turns of the user in a row (capture google-cloud/generate-content-later-system-message).
func TestGeminiGetsWhatClientsSay(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		png     = `iVBORw0KGgo=`
		image   = `{"type":"image_url","image_url":{"url":"data:image/png;base64,` + png + `"}}`
		inline  = `{"inlineData":{"data":"` + png + `","mimeType":"image/png"}}`
		calls   = `{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"open","arguments":"{}"}}]}`
		called  = `{"type":"function_call","call_id":"call_1","name":"open","arguments":"{}"}`
		hi      = `{"parts":[{"text":"hi"}],"role":"user"}`
		space   = `{"parts":[{"text":" "}],"role":"user"}`
		opened  = `{"parts":[{"functionCall":{"args":{},"id":"call_1","name":"open"},"thoughtSignature":"skip_thought_signature_validator"}],"role":"model"}`
		tools   = `,"tools":[{"type":"function","function":{"name":"open"}}]`
		results = `,"tools":[{"type":"function","name":"open"}]`
	)
	result := func(response, parts string) string {
		if parts != "" {
			parts = `,"parts":[` + parts + `]`
		}
		return `[` + hi + `,` + opened + `,{"parts":[{"functionResponse":{"id":"call_1","name":"open","response":` + response + parts + `}}],"role":"user"}]`
	}
	chatResult := func(content string) string {
		return `"messages":[{"role":"user","content":"hi"},` + calls + `,{"role":"tool","tool_call_id":"call_1","content":` + content + `}]` + tools
	}
	output := func(content string) string {
		return `"input":[{"role":"user","content":"hi"},` + called + `,{"type":"function_call_output","call_id":"call_1","output":` + content + `}]` + results
	}
	for _, test := range []struct{ name, client, contents, system string }{
		{"a system message alone", `"messages":[{"role":"system","content":"Say OK."}]`, `[{"parts":[{"text":"Say OK."}],"role":"user"}]`, ``},
		{"a developer message alone", `"input":[{"role":"developer","content":"Say OK."}]`, `[{"parts":[{"text":"Say OK."}],"role":"user"}]`, ``},
		{"several system messages alone", `"messages":[{"role":"system","content":"Be brief."},{"role":"developer","content":"Say OK."}]`, `[{"parts":[{"text":"Say OK."}],"role":"user"}]`, `{"parts":[{"text":"Be brief."}]}`},
		{"instructions beside a system message", `"instructions":"Be brief.","input":[{"role":"system","content":"Say OK."}]`, `[{"parts":[{"text":"Say OK."}],"role":"user"}]`, `{"parts":[{"text":"Be brief."}]}`},
		{"a system message after a user's", `"messages":[{"role":"user","content":"hi"},{"role":"system","content":"Be brief."}]`, `[` + hi + `,{"parts":[{"text":"<system-reminder>\nBe brief.\n</system-reminder>\n"}],"role":"user"}]`, ``},
		{"user messages in a row", `"messages":[{"role":"user","content":"hi"},{"role":"user","content":"hi"}]`, `[` + hi + `,` + hi + `]`, ``},
		{"a user's message after a result", `"messages":[{"role":"user","content":"hi"},` + calls + `,{"role":"tool","tool_call_id":"call_1","content":"sky"},{"role":"user","content":"hi"}]` + tools,
			`[` + hi + `,` + opened + `,{"parts":[{"functionResponse":{"id":"call_1","name":"open","response":{"content":"sky"}}}],"role":"user"},` + hi + `]`, ``},

		// A result reaches Gemini as the text that the client sent, with its files beside it.
		{"a result", chatResult(`"sky"`), result(`{"content":"sky"}`, ""), ``},
		{"an empty result", chatResult(`""`), result(`{}`, ""), ``},
		{"a result that is JSON", chatResult(`"{\"$ref\":\"a\",\"n\":1.0}"`), result(`{"content":"{\"$ref\":\"a\",\"n\":1.0}"}`, ""), ``},
		{"a result that is a list", output(`"[1,2]"`), result(`{"content":"[1,2]"}`, ""), ``},
		{"a result of text and an image", chatResult(`[{"type":"text","text":"sky"},` + image + `]`), result(`{"content":"sky"}`, inline), ``},
		{"a result of an image alone", chatResult(`[` + image + `]`), result(`{}`, inline), ``},
		{"a result of images", output(`[{"type":"input_image","image_url":"data:image/png;base64,` + png + `","detail":"high"},{"type":"input_text","text":"sky"},{"type":"input_image","image_url":"data:image/png;base64,` + png + `"}]`),
			result(`{"content":"sky"}`, `{"inlineData":{"data":"`+png+`","mimeType":"image/png"},"mediaResolution":{"level":"MEDIA_RESOLUTION_HIGH"}},`+inline), ``},
		{"an image whose detail is Gemini's to choose", `"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + png + `","detail":"auto"}}]}]`, `[{"parts":[` + inline + `],"role":"user"}]`, ``},

		// An empty text says nothing, and core writes a part for it that Google refuses. A user's message
		// that says nothing at all still takes its turn (TestGeminiGetsASpaceForAnEmptyMessage).
		{"an empty text beside another", `"messages":[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"text","text":""}]}]`, `[` + hi + `]`, ``},
		{"an empty text beside an image", `"input":[{"role":"user","content":[{"type":"input_text","text":""},{"type":"input_image","image_url":"data:image/png;base64,` + png + `"}]}]`, `[{"parts":[` + inline + `],"role":"user"}]`, ``},
		{"empty texts alone", `"messages":[{"role":"user","content":[{"type":"text","text":""},{"type":"text","text":""}]}]`, `[` + space + `]`, ``},
		{"empty input texts alone", `"input":[{"role":"user","content":[{"type":"input_text","text":""}]}]`, `[` + space + `]`, ``},
		{"an empty message of the model", `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":""},{"role":"user","content":"hi"}]`, `[` + hi + `,` + hi + `]`, ``},
		{"an empty output of the model", `"input":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"output_text","text":""}]},{"role":"user","content":"hi"}]`, `[` + hi + `,` + hi + `]`, ``},
		{"an empty text of the model beside another", `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"text","text":""},{"type":"text","text":"hi"}]},{"role":"user","content":"hi"}]`, `[` + hi + `,{"parts":[{"text":"hi"}],"role":"model"},` + hi + `]`, ``},
		{"an empty text beside a call", strings.Replace(chatResult(`[{"type":"text","text":""},{"type":"text","text":"sky"}]`), `"assistant",`, `"assistant","content":[{"type":"text","text":""}],`, 1), result(`{"content":"sky"}`, ""), ``},
		{"an empty system message", `"messages":[{"role":"system","content":""},{"role":"user","content":"hi"}]`, `[` + hi + `]`, ``},
		{"an empty system message beside another", `"input":[{"role":"system","content":[{"type":"input_text","text":""},{"type":"input_text","text":"Be brief."}]},{"role":"developer","content":""},{"role":"user","content":"hi"}]`, `[` + hi + `]`, `{"parts":[{"text":"Be brief."}]}`},
		{"an empty system message alone", `"messages":[{"role":"system","content":""}]`, `[` + space + `]`, ``},
		{"empty instructions", `"instructions":"","input":"hi"`, `[` + hi + `]`, ``},
	} {
		for _, provider := range []string{"google-cloud", "google-ai-studio"} {
			t.Run(test.name+"/"+provider, func(t *testing.T) {
				at := geminiChatPath
				if strings.Contains(test.client, `"input":`) {
					at = geminiResponsesPath
				}
				sent := googleBody(t, at, `{"model":"`+provider+`-gemini-3.8-flash",`+test.client+`}`)
				if got := gjson.GetBytes(sent, "contents").Raw; !sameJSON(t, []byte(got), []byte(test.contents)) {
					t.Errorf("contents %s, want %s", got, test.contents)
				}
				system := gjson.GetBytes(sent, "systemInstruction").Raw
				if (system == "") != (test.system == "") || system != "" && !sameJSON(t, []byte(system), []byte(test.system)) {
					t.Errorf("system instruction %s, want %s", system, test.system)
				}
			})
		}
	}
	for name, client := range map[string]string{
		"a message": `"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,&&&&"}}]}]`,
		"a result":  chatResult(`[{"type":"image_url","image_url":{"url":"data:image/png;base64,&&&&"}}]`),
	} {
		t.Run("data that is not base64 in "+name, func(t *testing.T) {
			state, err := resolveGoogleState(t, geminiChatPath, `{"model":"google-ai-studio-gemini-3.8-flash",`+client+`}`)
			if err != nil {
				if !strings.Contains(err.Error(), "base64") {
					t.Fatal(err)
				}
				return
			}
			t.Fatalf("the gateway took the request for %s", state.Resolution.Deployment.ID)
		})
	}
}

// TestGeminiGetsASpaceForAnEmptyMessage sends a space for a user's message that says nothing, alone and at
// the end of a conversation, as Google took it. It refused both conversations with an empty text there.
func TestGeminiGetsASpaceForAnEmptyMessage(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/generate-content-empty-text")
	for empty, space := range map[string]string{"an empty text alone": "a space alone", "an empty turn of the user at the end": "a space at the end"} {
		refused, took := exchange(t, recorded, empty), exchange(t, recorded, space)
		if refused.Response.Status != http.StatusBadRequest || took.Response.Status != http.StatusOK {
			t.Fatalf("Google answered %d to %s and %d to %s", refused.Response.Status, empty, took.Response.Status, space)
		}
		for _, provider := range []string{"google-cloud", "google-ai-studio"} {
			for _, at := range []string{geminiChatPath, geminiResponsesPath} {
				client := geminiClientOf(t, at, provider+"-gemini-3.8-flash", refused)
				if got, want := geminiAsks(t, googleBody(t, at, client)), geminiAsks(t, took.Request.Body); got != want {
					t.Errorf("%s, %s: a client that asks %s\nsends %s\nwhere Google took %s", provider, at, client, got, want)
				}
			}
		}
	}
}

// TestGeminiCallsFunctionsByTheirNames gives Gemini a function whose name starts with a digit or a hyphen
// under the name that Google took, in the tools, in the choice of one and in an earlier call and its result.
// The client gets a call of the function under its own name, whole and streamed, on both interfaces.
func TestGeminiCallsFunctionsByTheirNames(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/tool-name-first-character")
	for api, deployment := range map[string]string{"gemini on Agent Platform: ": "google-cloud-gemini-3.1-flash-lite", "gemini on the Developer API: ": "google-ai-studio-gemini-4-hydrogen"} {
		for _, name := range []string{"21st_weather", "-weather"} {
			refused, took := exchange(t, recorded, api+name), exchange(t, recorded, api+"_"+name)
			if refused.Response.Status != http.StatusBadRequest || took.Response.Status != http.StatusOK {
				t.Fatalf("Google answered %d to %s and %d to _%s", refused.Response.Status, name, took.Response.Status, name)
			}
			for _, at := range []string{geminiChatPath, geminiResponsesPath} {
				client := geminiClientOf(t, at, deployment, refused)
				if got, want := geminiAsks(t, googleBody(t, at, client)), geminiAsks(t, took.Request.Body); got != want {
					t.Errorf("%s, %s: sent %s, Google took %s", deployment, at, got, want)
				}
				if strings.HasPrefix(deployment, "google-ai-studio") {
					continue // The Developer API only counted the request.
				}
				whole := callGemini(t, at, client, took)
				streamed, err := runGemini(t, at, strings.Replace(client, `{`, `{"stream":true,`, 1), geminiEvents(encodeJSON(t, took.Response.Body)))
				if err != nil {
					t.Fatal(err)
				}
				for kind, call := range map[string]geminiCall{"whole": whole, "streamed": streamed} {
					if called := call.view(nil); !strings.HasPrefix(called, name+"{") {
						t.Errorf("%s, %s: the client gets %s, want a call of %s", at, kind, called, name)
					}
				}
			}
		}
		took := exchange(t, recorded, api+"an earlier call")
		if took.Response.Status != http.StatusOK {
			t.Fatalf("Google answered %d to an earlier call", took.Response.Status)
		}
		for at, choice := range map[string]string{
			geminiChatPath:      `"tool_choice":{"type":"function","function":{"name":"21st_weather"}}`,
			geminiResponsesPath: `"tool_choice":{"type":"function","name":"21st_weather"}`,
		} {
			client := strings.NewReplacer("_21st_weather", "21st_weather", `"tool_choice":"required"`, choice).Replace(geminiClientOf(t, at, deployment, took))
			if got, want := geminiAsks(t, googleBody(t, at, client)), geminiAsks(t, took.Request.Body); got != want {
				t.Errorf("%s, %s: a client that asks %s\nsends %s\nwhere Google took %s", deployment, at, client, got, want)
			}
		}
	}
}

// TestNoTwoFunctionsOfARequestShareAName gives each name that clients use one of its own at Google, which
// starts with a letter or an underscore, and finds the client's name of it again.
func TestNoTwoFunctionsOfARequestShareAName(t *testing.T) {
	sent := map[string]string{}
	for name, want := range map[string]string{
		"open": "open", "_open": "_open", "__open": "__open", "_": "_", "a1": "a1", "_a1": "_a1", "a-b": "a-b",
		"1open": "_1open", "_1open": "__1open", "__1open": "___1open", "-": "_-", "_-": "__-", "9": "_9", "7-zip": "_7-zip",
	} {
		got := geminiFunctionName(name)
		if got != want || clientFunctionName(got) != name {
			t.Errorf("%s goes as %s, want %s, and comes back as %s", name, got, want, clientFunctionName(got))
		}
		if other, taken := sent[got]; taken {
			t.Errorf("%s and %s both go as %s", name, other, got)
		}
		sent[got] = name
	}
}

// TestGeminiGetsTheChoiceOfFunctions gives Gemini each choice that a client can make among its functions,
// as the mode and the names of Google's function calling. Gemini has no list of allowed functions at mode
// AUTO, so a client that allows some of its functions sends the model those alone.
func TestGeminiGetsTheChoiceOfFunctions(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat      = `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"open"}},{"type":"function","function":{"name":"close"}}]`
		responses = `"input":"hi","tools":[{"type":"function","name":"open","strict":false},{"type":"function","name":"close","strict":false}]`
		// One strict function holds the calls of all to their schemas.
		strict = `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"open"}},` +
			`{"type":"function","function":{"name":"close","strict":true,"parameters":{"type":"object","properties":{},"additionalProperties":false}}}]`
	)
	for _, test := range []struct {
		client, functions, config string
	}{
		{chat, "open close", ``},
		{chat + `,"tool_choice":"auto"`, "open close", `{"mode":"AUTO"}`},
		{chat + `,"tool_choice":"required"`, "open close", `{"mode":"ANY"}`},
		{chat + `,"tool_choice":{"type":"function","function":{"name":"close"}}`, "open close", `{"mode":"ANY","allowedFunctionNames":["close"]}`},
		{chat + `,"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{"name":"close"}}]}}`, "close", `{"mode":"AUTO"}`},
		{chat + `,"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"close"}},{"type":"function","function":{"name":"open"}}]}}`,
			"open close", `{"mode":"ANY"}`},
		{strict, "open close", `{"mode":"VALIDATED"}`},
		{strict + `,"tool_choice":"auto"`, "open close", `{"mode":"VALIDATED"}`},
		{strict + `,"tool_choice":"required"`, "open close", `{"mode":"ANY"}`},
		{responses, "open close", ``},
		{responses + `,"tool_choice":"auto"`, "open close", `{"mode":"AUTO"}`},
		{responses + `,"tool_choice":"required"`, "open close", `{"mode":"ANY"}`},
		{responses + `,"tool_choice":{"type":"function","name":"close"}`, "open close", `{"mode":"ANY","allowedFunctionNames":["close"]}`},
		{responses + `,"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"close"}]}`, "close", `{"mode":"AUTO"}`},
		{responses + `,"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"close"}]}`, "close", `{"mode":"ANY"}`},
		{responses + `,"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"close"},{"type":"function","name":"open"}]}`, "open close", `{"mode":"ANY"}`},
	} {
		for _, provider := range []string{"google-cloud", "google-ai-studio"} {
			at := geminiChatPath
			if strings.Contains(test.client, `"input":`) {
				at = geminiResponsesPath
			}
			sent := googleBody(t, at, `{"model":"`+provider+`-gemini-3.8-flash",`+test.client+`}`)
			var functions []string
			for _, name := range gjson.GetBytes(sent, "tools.0.functionDeclarations.#.name").Array() {
				functions = append(functions, name.String())
			}
			config := gjson.GetBytes(sent, "toolConfig.functionCallingConfig").Raw
			if strings.Join(functions, " ") != test.functions || (config == "") != (test.config == "") || config != "" && !sameJSON(t, []byte(config), []byte(test.config)) {
				t.Errorf("%s, %s: sent %s, want the functions %s with %s", provider, test.client, sent, test.functions, test.config)
			}
		}
	}
}

// TestGeminiGetsSamplingFieldsThatItReads sends each sampling field, at its lowest value too, to the models
// that read it, and leaves it out for those that ignore or refuse it (TestGeminiStatesWhatGoogleTook).
func TestGeminiGetsSamplingFieldsThatItReads(t *testing.T) {
	catalogtest.UseFallback(t)
	for model, want := range map[string]string{
		"google-cloud-gemini-3.1-flash-lite":     `{"temperature":0,"topP":0,"seed":0,"frequencyPenalty":0,"presencePenalty":0}`,
		"google-ai-studio-gemini-3.1-flash-lite": `{"temperature":0,"topP":0,"seed":0}`,
		"google-ai-studio-gemini-3.8-flash":      `{"seed":0}`,
		"google-ai-studio-gemini-4-hydrogen":     `{}`,
		"google-ai-studio-gemini-helium":         `{}`,
	} {
		sent := googleBody(t, geminiChatPath, `{"model":"`+model+`","messages":[{"role":"user","content":"hi"}],"temperature":0,"top_p":0,"top_k":1,"seed":0,"frequency_penalty":0,"presence_penalty":0}`)
		var generation map[string]json.RawMessage
		if err := json.Unmarshal([]byte(gjson.GetBytes(sent, "generationConfig").Raw), &generation); err != nil {
			t.Fatal(err)
		}
		delete(generation, "thinkingConfig")
		if got, _ := json.Marshal(generation); !sameJSON(t, got, []byte(want)) {
			t.Errorf("%s gets %s, want %s", model, got, want)
		}
	}
	// Google's seed has 32 bits, so a longer one goes as its lower half.
	for seed, want := range map[string]string{"7": "7", "-5": "-5", "2147483647": "2147483647", "2147483648": "-2147483648", "123456789012": "-1097262572"} {
		sent := googleBody(t, geminiChatPath, `{"model":"google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"hi"}],"seed":`+seed+`}`)
		if got := gjson.GetBytes(sent, "generationConfig.seed").Raw; got != want {
			t.Errorf("the seed %s goes as %s, want %s", seed, got, want)
		}
	}
}
