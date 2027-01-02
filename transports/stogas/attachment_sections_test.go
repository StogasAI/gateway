package stogas

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
)

// sentFile is a file of a request: inline with its type, or a link or a file ID, of which only the class can show.
type sentFile struct {
	// part is how the API writes it, and content what of it reaches a provider.
	part, content string
	mediaType     string // "" for a link and for a file ID.
	class         string // "" where nothing shows one.
	// extracted says that text extraction makes a text of it, which then holds the word Crane.
	extracted bool
}

// filePlace is a place where a client can write a file.
type filePlace struct {
	path, deployment string
	// body holds the file at %s, and name is how an error calls the place.
	body, name string
	files      map[string]sentFile
}

// Every file meets the same checks in every place that can hold one and in every interface: text checks refuse what
// they cannot read, a list of media types says which files pass, text extraction comes before both, a file ID needs the
// customer's own account, and a service or an export learns the size and the hash of an inline file instead of its
// bytes. What passes reaches the provider.
func TestEveryFileMeetsEverySection(t *testing.T) {
	catalogtest.UseFallback(t)
	sample := func(name string) string {
		data, err := os.ReadFile("inputfiles/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(data)
	}
	const (
		png                 = "iVBORw0KGgoAAAANSUhEUg=="
		mp4                 = "AAAAEGZ0eXBtcDQyAAAAAA=="
		gpt, claude, gemini = "openai-gpt-5.6-sol", "anthropic-claude-haiku-5-5", "google-cloud-gemini-3.8-flash"
		chat, responses     = "/v1/chat/completions", "/v1/responses"
		messages            = "/v1/messages"
		word                = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	)
	pdf, docx, wav, text := sample("pdf/invoice.pdf"), sample("office/report.docx"), sample("audio/mulaw.wav"), base64.StdEncoding.EncodeToString([]byte("Crane"))
	inline := func(format, mediaType, data string, extracted bool) sentFile {
		class, _, _ := strings.Cut(mediaType, "/")
		return sentFile{fmt.Sprintf(format, "data:"+mediaType+";base64,"+data), data, mediaType, class, extracted}
	}
	source := func(part, mediaType, data string, extracted bool) sentFile {
		file := inline("%s", mediaType, data, extracted)
		file.part = fmt.Sprintf(`{"type":"%s","source":{"type":"base64","media_type":"%s","data":"%s"}}`, part, mediaType, data)
		return file
	}
	const link, id = "https://example.com/a", "file-customer-owned"
	chatFiles := map[string]sentFile{
		"image":      inline(`{"type":"image_url","image_url":{"url":"%s"}}`, "image/png", png, false),
		"image link": {part: `{"type":"image_url","image_url":{"url":"` + link + `"}}`, content: link, class: "image"},
		"PDF":        inline(`{"type":"file","file":{"filename":"a.pdf","file_data":"%s"}}`, "application/pdf", pdf, true),
		"file ID":    {part: `{"type":"file","file":{"file_id":"` + id + `"}}`, content: id},
	}
	geminiFiles := map[string]sentFile{
		"audio":      {part: `{"type":"input_audio","input_audio":{"data":"` + wav + `","format":"wav"}}`, content: wav, mediaType: "audio/wav", class: "audio"},
		"video":      inline(`{"type":"file","file":{"file_data":"%s"}}`, "video/mp4", mp4, false),
		"video link": {part: `{"type":"video_url","video_url":{"url":"https://www.youtube.com/watch?v=a"}}`, content: "https://www.youtube.com/watch?v=a"},
	}
	imageFiles := map[string]sentFile{
		"image":      inline(`"image_url":"%s"`, "image/png", png, false),
		"image link": {part: `"image_url":"` + link + `"`, content: link, class: "image"},
		"image ID":   {part: `"file_id":"` + id + `"`, content: id, class: "image"},
	}
	responsesFiles := map[string]sentFile{
		"PDF":       inline(`{"type":"input_file","filename":"a.pdf","file_data":"%s"}`, "application/pdf", pdf, true),
		"Word":      inline(`{"type":"input_file","filename":"a.docx","file_data":"%s"}`, word, docx, true),
		"text":      inline(`{"type":"input_file","filename":"a.txt","file_data":"%s"}`, "text/plain", text, true),
		"file link": {part: `{"type":"input_file","file_url":"` + link + `"}`, content: link},
		"file ID":   {part: `{"type":"input_file","file_id":"` + id + `"}`, content: id},
	}
	for name, file := range imageFiles {
		file.part = `{"type":"input_image",` + file.part + `}`
		responsesFiles[name] = file
	}
	documents := map[string]sentFile{
		"PDF":      source("document", "application/pdf", pdf, true),
		"file ID":  {part: `{"type":"document","source":{"type":"file","file_id":"` + id + `"}}`, content: id},
		"PDF link": {part: `{"type":"document","source":{"type":"url","url":"` + link + `"}}`, content: link},
	}
	messagesFiles := map[string]sentFile{
		"image":      source("image", "image/png", png, false),
		"image link": {part: `{"type":"image","source":{"type":"url","url":"` + link + `"}}`, content: link, class: "image"},
		"image ID":   {part: `{"type":"image","source":{"type":"file","file_id":"` + id + `"}}`, content: id, class: "image"},
		"text":       {part: `{"type":"document","source":{"type":"text","media_type":"text/plain","data":"Crane"}}`, content: text, mediaType: "text/plain", class: "text", extracted: true},
	}
	for name, file := range documents {
		messagesFiles[name] = file
	}
	const (
		chatTool      = `"messages":[{"role":"user","content":"x"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":[{"type":"text","text":"a"},%s]}]`
		responsesTool = `"input":[{"role":"user","content":"x"},{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"a"},%s]}]`
		messagesTool  = `"max_tokens":9,"messages":[{"role":"user","content":"x"},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"look","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"a"},%s]}]}],"tools":[{"name":"look","input_schema":{"type":"object"}}]`
		fetched       = `"max_tokens":9,"messages":[{"role":"user","content":"x"},{"role":"assistant","content":[{"type":"text","text":"a"},{"type":"server_tool_use","id":"srvtoolu_1","name":"web_fetch","input":{"url":"https://example.com"}},{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"web_fetch_result","url":"https://example.com","content":%s}}]},{"role":"user","content":"y"}]`
		fromServer    = `"max_tokens":9,"messages":[{"role":"user","content":"x"},{"role":"assistant","content":[{"type":"mcp_tool_use","id":"mcptoolu_1","name":"look","server_name":"s","input":{}},{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","content":[{"type":"text","text":"a"},%s]}]},{"role":"user","content":"y"}]`
		fetchedItem   = `"input":[{"role":"user","content":"x"},{"type":"web_fetch_call","id":"srvtoolu_1","status":"completed","action":{"type":"fetch","url":"https://example.com"},"web_fetch_result_type":"web_fetch_result","web_fetch_document":%s},{"role":"user","content":"y"}]`
	)
	for place, test := range map[string]filePlace{
		"a user's message on Chat Completions":       {chat, gpt, `"messages":[{"role":"user","content":[{"type":"text","text":"a"},%s]}]`, "messages[0].content[1]", chatFiles},
		"a tool's result on Chat Completions":        {chat, gpt, chatTool, "messages[2].content[1]", chatFiles},
		"a user's message to Gemini":                 {chat, gemini, `"messages":[{"role":"user","content":[{"type":"text","text":"a"},%s]}]`, "messages[0].content[1]", geminiFiles},
		"a tool's result to Gemini":                  {chat, gemini, chatTool, "messages[2].content[1]", geminiFiles},
		"a user's message on Responses":              {responses, gpt, `"input":[{"role":"user","content":[{"type":"input_text","text":"a"},%s]}]`, "input[0].content[1]", responsesFiles},
		"a tool's result on Responses":               {responses, gpt, responsesTool, "input[2].output[1]", responsesFiles},
		"a screenshot":                               {responses, gpt, `"input":[{"role":"user","content":"x"},{"type":"computer_call","call_id":"call_1","actions":[{"type":"screenshot"}]},{"type":"computer_call_output","call_id":"call_1","output":{"type":"computer_screenshot",%s}}]`, "input[2].output", imageFiles},
		"the mask of an image":                       {responses, gpt, `"input":"x","tools":[{"type":"image_generation","input_image_mask":{%s}}]`, "tools[0].input_image_mask", imageFiles},
		"a user's message on Messages":               {messages, claude, `"max_tokens":9,"messages":[{"role":"user","content":[{"type":"text","text":"a"},%s]}]`, "messages.0.content.1", messagesFiles},
		"a tool's result on Messages":                {messages, claude, messagesTool, "messages.2.content.0.content.1", messagesFiles},
		"a page that Claude fetched on Messages":     {messages, claude, fetched, "messages.1.content.2.content.content", documents},
		"a page that Claude fetched on Responses":    {responses, claude, fetchedItem, "input[1].web_fetch_document", map[string]sentFile{"PDF": documents["PDF"]}},
		"what an MCP server sent Claude on Messages": {messages, claude, fromServer, "messages.1.content.1.content.1", map[string]sentFile{"image": messagesFiles["image"]}},
	} {
		for name, file := range test.files {
			t.Run(place+"/"+name, func(t *testing.T) {
				body := []byte(`{"model":"deployment:` + test.deployment + `",` + fmt.Sprintf(test.body, file.part) + `}`)
				resolve := func(source string) (*catalog.ResolvedRequest, error) {
					return catalog.ResolveRequest(catalog.RequestInput{Path: test.path, Policy: organizationPolicy(t, source), Body: body,
						AvailableCredentials: map[string][]int{"openai": {0}, "anthropic": {0}, "google-cloud": {0}}})
				}
				check := func(source, refusal string) string {
					t.Helper()
					resolved, err := resolve(source)
					if refusal != "" {
						if err == nil || !strings.HasPrefix(catalog.PublicError(err).Message, "'"+test.name+"'"+refusal) {
							t.Errorf("%s: %v, want %q", source, err, test.name+refusal)
						}
						return ""
					}
					if err != nil {
						t.Errorf("%s: %v", source, err)
						return ""
					}
					state := testPair(resolved)
					_, state.PreparedCredential = customerOpenAICredential(t) // File IDs need one of the customer's.
					fields, _, _ := stateBody(t, state)
					return encodeJSON(t, fields)
				}
				decoded, _ := base64.StdEncoding.DecodeString(file.content)
				passes := func(source string) {
					t.Helper()
					// Claude gets a text as it is.
					if sent := check(source, ""); !strings.Contains(sent, file.content) && !(file.class == "text" && strings.Contains(sent, string(decoded))) {
						t.Errorf("%s: the provider did not get the file: %s", source, sent)
					}
				}
				passes(`{}`)
				check(`{"input":{"asciiOnly":true}}`, " is an attachment, which input.asciiOnly cannot check")
				check(`{"redaction":{"customPattern":"Crane"}}`, " is an attachment, which redaction cannot check")
				const extraction = `"textExtraction":{"pdf":"auto","office":"auto","text":"auto"}`
				if file.extracted {
					if sent := check(`{"redaction":{"customPattern":"Crane"},`+extraction+`}`, ""); strings.Contains(sent, "Crane") || strings.Contains(sent, file.content) {
						t.Errorf("a redaction missed the text of the file: %s", sent)
					}
				} else {
					check(`{"redaction":{"customPattern":"Crane"},`+extraction+`}`, " is an attachment, which redaction cannot check")
				}

				types := func(list, mediaType string) string {
					return `{"input":{"mediaTypes":{"` + list + `":["` + mediaType + `"]}}}`
				}
				const untyped = " has no media type that input.mediaTypes can check"
				wrong := " is " + file.mediaType + ", which input.mediaTypes does not allow"
				switch {
				case file.mediaType != "":
					passes(types("allow", file.mediaType))
					passes(types("allow", file.class+"/*"))
					passes(types("deny", "application/zip"))
					check(types("allow", "application/zip"), wrong)
					check(types("deny", file.mediaType), wrong)
					check(types("deny", file.class+"/*"), wrong)
				case file.class != "":
					passes(types("allow", file.class+"/*"))
					passes(types("deny", "application/*"))
					check(types("allow", file.class+"/png"), untyped)
					check(types("deny", file.class+"/png"), untyped)
					check(types("deny", file.class+"/*"), untyped)
				default:
					check(types("allow", "application/*"), untyped)
					check(types("deny", "application/zip"), untyped)
				}

				resolved, err := resolve(`{}`)
				if err != nil {
					t.Fatal(err)
				}
				if file.mediaType == "" && file.class == "" && resolved.EstimatedInputTokens() < catalog.FileHoldTokens {
					t.Errorf("a file of unknown length holds %d tokens", resolved.EstimatedInputTokens())
				}
				if err := ValidateRequest(testPair(resolved)); file.content == id && (err == nil || !strings.Contains(err.Error(), "File IDs work only with your own provider credentials")) {
					t.Errorf("a file ID passes on our own account, where it could be another customer's: %v", err)
				}
				described, err := inputfiles.Describe(resolved.RawBody(), resolved.Route != catalog.RouteChat)
				if err != nil {
					t.Fatal(err)
				}
				shown, err := json.Marshal(described)
				if err != nil {
					t.Fatal(err)
				}
				switch seen := string(shown); {
				case file.mediaType == "" && !strings.Contains(seen, file.content):
					t.Errorf("a service does not see %s: %s", file.content, seen)
				case file.mediaType != "" && (strings.Contains(seen, file.content) || !strings.Contains(seen, fmt.Sprintf(`"size":%d,"sha512":"%x"`, len(decoded), sha512.Sum512(decoded)))):
					t.Errorf("a service does not get the size and the hash of the file alone: %s", seen)
				}
			})
		}
	}
}
