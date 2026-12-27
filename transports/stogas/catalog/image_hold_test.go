package catalog

import (
	"strings"
	"testing"
)

// An image holds the standard figure, OpenAI's the figure that OpenAI's documented counts need, and
// the whole input limit beside a file, which the gateway cannot count.
func TestImagesHoldTheirModelsBound(t *testing.T) {
	image := `{"type":"image_url","image_url":{"url":"https://example.invalid/image.png"}}`
	// A megabyte of image bytes costs what any other image does.
	inline := `{"type":"image_url","image_url":{"url":"data:image/png;base64,` + strings.Repeat("AAAA", 1<<18) + `"}}`
	file := `{"type":"file","file":{"file_id":"file-1"}}`
	hold := func(t *testing.T, model string, parts ...string) (int, int) {
		t.Helper()
		body := `{"model":"` + model + `","messages":[{"role":"user","content":[{"type":"text","text":"Describe."},` + strings.Join(parts, ",") + `]}]}`
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.InputTokenLimit(), resolved.Deployment.MaxInputTokens
	}
	text := func(t *testing.T, model string) int {
		t.Helper()
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(`{"model":"` + model + `","messages":[{"role":"user","content":[{"type":"text","text":"Describe."}]}]}`)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.InputTokenLimit()
	}
	for _, test := range []struct {
		model    string
		perImage int
	}{
		{"provider:anthropic deployment:anthropic-claude-sonnet-5-5", ImageHoldTokens},
		{"provider:azure deployment:azure-claude-sonnet-5-5-v2", ImageHoldTokens},
		{"provider:google-cloud deployment:google-cloud-gemini-3.5-flash", ImageHoldTokens},
		{"provider:openai gpt-5.5", openAIImageHoldTokens},
		{"provider:azure deployment:azure-gpt-5.6-sol", openAIImageHoldTokens},
	} {
		t.Run(test.model, func(t *testing.T) {
			// A content block's framing is the same for an image as for text.
			one, limit := hold(t, test.model, image)
			two, _ := hold(t, test.model, image, inline)
			each := one - text(t, test.model)
			if each < test.perImage || each > test.perImage+16 || two-one != each || one >= limit/10 {
				t.Fatalf("one image holds %d and two hold %d over %d of text, want %d for each", one, two, text(t, test.model), test.perImage)
			}
		})
	}
	if held, limit := hold(t, "provider:anthropic deployment:anthropic-claude-sonnet-5-5", image, file); held != limit {
		t.Fatalf("an image beside a file holds %d, want the input limit %d", held, limit)
	}
}

// A tool's result is content that the client sends, so an image there holds what an image in a user
// message holds, however many bytes a tool returned, and a file there holds the whole input limit.
func TestToolResultMediaHoldsWhatAUserMessageHolds(t *testing.T) {
	large := "data:image/png;base64," + strings.Repeat("AAAA", 1<<18)
	pdf := "data:application/pdf;base64," + strings.Repeat("AAAA", 1<<18)
	held := func(t *testing.T, path, body string) (int, int) {
		t.Helper()
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: path, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.InputTokenLimit(), resolved.Deployment.MaxInputTokens
	}
	// OpenAI's Chat Completions takes only text in a tool message, so Claude serves that case.
	chat := func(result string) string {
		return `{"model":"provider:anthropic deployment:anthropic-claude-sonnet-5-5","messages":[{"role":"user","content":"Read the evidence."},` +
			`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_evidence","arguments":"{}"}}]},` +
			`{"role":"tool","tool_call_id":"call_1","content":[{"type":"text","text":"It follows."}` + result + `]}]}`
	}
	responses := func(result string) string {
		return `{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":"Read the evidence."},` +
			`{"type":"function_call","call_id":"call_1","name":"get_evidence","arguments":"{}"},` +
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"It follows."}` + result + `]}]}`
	}
	for _, test := range []struct {
		name, path  string
		body        func(string) string
		image, file string
		perImage    int
	}{
		{"Chat Completions", "/v1/chat/completions", chat, `,{"type":"image_url","image_url":{"url":"` + large + `"}}`, `,{"type":"file","file":{"filename":"evidence.pdf","file_data":"` + pdf + `"}}`, ImageHoldTokens},
		{"Responses", "/v1/responses", responses, `,{"type":"input_image","image_url":"` + large + `"}`, `,{"type":"input_file","filename":"evidence.pdf","file_data":"` + pdf + `"}`, openAIImageHoldTokens},
	} {
		t.Run(test.name, func(t *testing.T) {
			text, limit := held(t, test.path, test.body(""))
			one, _ := held(t, test.path, test.body(test.image))
			two, _ := held(t, test.path, test.body(test.image+test.image))
			if each := one - text; each < test.perImage || each > test.perImage+16 || two-one != each {
				t.Fatalf("one image in a tool result holds %d and two hold %d over %d of text, want %d for each", one, two, text, test.perImage)
			}
			if file, _ := held(t, test.path, test.body(test.file)); file != limit {
				t.Fatalf("a file in a tool result holds %d, want the input limit %d", file, limit)
			}
		})
	}
}

// Audio holds its length where the bytes state it, the longest audio that the provider takes
// where they do not, and the whole input limit where the catalog states no such length.
func TestAudioHoldsItsLength(t *testing.T) {
	// Ten seconds of 16-bit samples at 8,000 a second, behind a 44-byte header that is padded to
	// 45 bytes so that its encoding joins the samples'.
	wav := "UklGRgAAAABXQVZFZm10IBAAAAABAAEAQB8AAIA+AAACABAAZGF0YQAAAAAA" + strings.Repeat("AAAA", 160000/3)
	hold := func(t *testing.T, path, model, parts string) (int, Deployment) {
		t.Helper()
		body := `{"model":"` + model + `","messages":[{"role":"user","content":[{"type":"text","text":"Describe."}` + parts + `]}]}`
		if path == "/v1/responses" {
			body = `{"model":"` + model + `","input":[{"role":"user","content":[{"type":"input_text","text":"Describe."}` + parts + `]}]}`
		}
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: path, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.InputTokenLimit(), resolved.Deployment
	}
	const gemini, astra = "provider:google-cloud deployment:google-cloud-gemini-3.5-flash", "provider:openai gpt-5.6-sol"
	// The catalog states the longest audio of a request for a model that reads audio on OpenAI's
	// Responses route, 20 minutes.
	sol, longestSeconds := loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"], 1200
	for routeID, route := range sol.Routes {
		route.InputModalities = []string{"text", "image", "audio"}
		route.InputLimits.Audio.Seconds = &longestSeconds
		sol.Routes[routeID] = route
	}
	chat := `,{"type":"input_audio","input_audio":{"data":"` + wav + `","format":"wav"}}`
	text, _ := hold(t, "/v1/chat/completions", gemini, "")
	one, deployment := hold(t, "/v1/chat/completions", gemini, chat)
	two, _ := hold(t, "/v1/chat/completions", gemini, chat+chat)
	// Eleven seconds: the header's bytes round the ten up.
	if each := one - text; each < 11*AudioHoldTokensPerSecond || each > 11*AudioHoldTokensPerSecond+16 || two-one != each {
		t.Fatalf("one clip holds %d and two hold %d over %d of text, want %d for each", one, two, text, 11*AudioHoldTokensPerSecond)
	}
	// A clip that states no length holds the whole input where the provider's longest audio fills it.
	if held, _ := hold(t, "/v1/chat/completions", gemini, `,{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}`); held != deployment.MaxInputTokens {
		t.Fatalf("audio of no stated length holds %d, want the input limit %d", held, deployment.MaxInputTokens)
	}
	response := `,{"type":"input_audio","audio_url":"data:audio/wav;base64,` + wav + `"}`
	text, _ = hold(t, "/v1/responses", astra, "")
	one, deployment = hold(t, "/v1/responses", astra, response)
	if each := one - text; each < 11*AudioHoldTokensPerSecond || each > 11*AudioHoldTokensPerSecond+16 {
		t.Fatalf("one clip holds %d over %d of text, want %d", one, text, 11*AudioHoldTokensPerSecond)
	}
	longest := longestSeconds * AudioHoldTokensPerSecond
	if longest >= deployment.MaxInputTokens/2 {
		t.Fatalf("the longest audio holds %d of an input of %d, so the case below shows nothing", longest, deployment.MaxInputTokens)
	}
	for _, part := range []string{
		`,{"type":"input_audio","file_id":"file-1"}`,
		`,{"type":"input_audio","audio_url":"data:audio/ogg;base64,T2dnUwAC"}`,
		// The length of one clip does not bound another's.
		response + `,{"type":"input_audio","file_id":"file-1"}`,
	} {
		if held, _ := hold(t, "/v1/responses", astra, part); held < text+longest || held > text+longest+32 {
			t.Fatalf("%s holds %d, want the provider's longest audio, %d over %d of text", part[:60], held, longest, text)
		}
	}
	// A file beside the audio leaves the whole input held.
	if held, _ := hold(t, "/v1/responses", astra, response+`,{"type":"input_file","file_id":"file-1"}`); held != deployment.MaxInputTokens {
		t.Fatalf("audio beside a file holds %d, want the input limit %d", held, deployment.MaxInputTokens)
	}
}
