package stogas

import (
	"encoding/json"
	"net/http"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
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
		Tokens int `json:"maxOutputTokens"`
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
// with the model or answer calls in another order, files inline, by URL and by their name at Google, in a
// message and in a tool's result, how closely Gemini reads an image, and functions that hold their calls to
// a schema.
func TestGeminiGetsMessagesAsGoogleTookThem(t *testing.T) {
	catalogtest.UseFallback(t)
	for capture, skipped := range map[string][]string{
		"google-cloud/generate-content-conversations":    {"one call ID in two turns"}, // A client's calls have IDs of their own.
		"google-cloud/generate-content-strict-functions": nil,
		"google-cloud/generate-content-function-media":   nil,
		"google-cloud/generate-content-storage-files":    nil,
		"google-cloud/generate-content-media-resolution": {"a PDF at low", "a PDF at high"}, // OpenAI has no detail for a file.
		"google-ai-studio/count-tokens-files":            {"image url called a PDF", "image url without a media type", "pdf url without an extension or a media type"},
		"google-ai-studio/count-tokens-function-media":   nil,
	} {
		for name, recorded := range providerCapture(t, capture) {
			if recorded.Response.Status != http.StatusOK || slices.Contains(skipped, name) {
				continue
			}
			for _, provider := range []string{"google-cloud", "google-ai-studio"} {
				if provider == "google-cloud" && (strings.HasPrefix(capture, "google-ai-studio") && name == "docx") ||
					provider == "google-ai-studio" && strings.Contains(string(recorded.Request.Body), "gs://") {
					continue // Agent Platform reads no Word document, and the Developer API nothing in Cloud Storage.
				}
				for _, at := range []string{geminiChatPath, geminiResponsesPath} {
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
		// Google says what is missing.
		{"google-cloud", `{"type":"file","file":{"file_id":"gs://bucket/a"}}`, `{"type":"input_file","file_id":"gs://bucket/a"}`, `{"fileData":{"fileUri":"gs://bucket/a"}}`},
	} {
		for at, part := range map[string]string{geminiChatPath: test.chat, geminiResponsesPath: test.responses} {
			if part == "" {
				continue
			}
			t.Run(test.provider+at+part, func(t *testing.T) {
				call, result := `{"role":"user","content":[`+part+`]}`, `{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"open","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":[`+part+`]}`
				field, tools := `"messages"`, `"tools":[{"type":"function","function":{"name":"open"}}]`
				if at == geminiResponsesPath {
					result = `{"type":"function_call","call_id":"call_1","name":"open","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[` + part + `]}`
					field, tools = `"input"`, `"tools":[{"type":"function","name":"open"}]`
				}
				body := googleBody(t, at, `{"model":"`+test.provider+`-gemini-3.8-flash",`+field+`:[`+call+`,`+result+`],`+tools+`}`)
				for place, where := range map[string]string{"a message": "contents.0.parts.0", "a tool's result": "contents.@reverse.0.parts.0.functionResponse.parts.0"} {
					if got := gjson.GetBytes(body, where).Raw; got == "" || !sameJSON(t, []byte(got), []byte(test.want)) {
						t.Errorf("%s holds %s", place, got)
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

// TestGeminiGetsTheChoiceOfFunctions gives Gemini each choice that a client can make among its functions,
// as the mode and the names of Google's function calling. Gemini has no list of allowed functions at mode
// AUTO, so a client that allows some of its functions sends the model those alone.
func TestGeminiGetsTheChoiceOfFunctions(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat      = `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"open"}},{"type":"function","function":{"name":"close"}}]`
		responses = `"input":"hi","tools":[{"type":"function","name":"open","strict":false},{"type":"function","name":"close","strict":false}]`
	)
	for _, test := range []struct {
		client, functions, config string
	}{
		{chat, "open close", ``},
		{chat + `,"tool_choice":"auto"`, "open close", `{"mode":"AUTO"}`},
		{chat + `,"tool_choice":"required"`, "open close", `{"mode":"ANY"}`},
		{chat + `,"tool_choice":{"type":"function","function":{"name":"close"}}`, "open close", `{"mode":"ANY","allowedFunctionNames":["close"]}`},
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
		"google-ai-studio-gemini-3.1-flash-lite": `{"temperature":0,"topP":0,"seed":0,"frequencyPenalty":0,"presencePenalty":0}`,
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
}
