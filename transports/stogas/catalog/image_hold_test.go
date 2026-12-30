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

// A video that the client reads is only a name until the client returns a piece of it, whose frames hold their own figure
// and whose audio holds its length, however many bytes they have. A video that OpenAI reads is a file like any other.
func TestAVideoHoldsWhatTheModelSeesOfIt(t *testing.T) {
	deployment := loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"]
	for routeID, route := range deployment.Routes {
		route.InputModalities, route.Capabilities.VideoRead = []string{"text", "image", "audio"}, true
		deployment.Routes[routeID] = route
	}
	held := func(items string) (int, int) {
		t.Helper()
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"provider:openai gpt-5.6-sol","input":[` + items + `]}`)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.InputTokenLimit(), resolved.Deployment.MaxInputTokens
	}
	ask := func(video string) string {
		return `{"role":"user","content":[` + video + `{"type":"input_text","text":"What happens?"}]}`
	}
	read := func(output string) string {
		return ask("") + `,{"type":"video_read_call","call_id":"call_1","execution":"client","video_id":"clip","start_seconds":0,"end_seconds":2,"modalities":["frames"]},` +
			`{"type":"video_read_call_output","call_id":"call_1","execution":"client","status":"completed","output":` + output + `}`
	}
	near := func(name string, got, want int) {
		t.Helper()
		if got < want || got > want+64 {
			t.Errorf("%s holds %d tokens, want about %d", name, got, want)
		}
	}
	text, limit := held(ask(""))
	named, _ := held(ask(`{"type":"input_video_reference","execution":"client","video_id":"clip"},`))
	near("a video of the client", named, text)
	if hosted, _ := held(ask(`{"type":"input_video_reference","execution":"server","file_id":"file-1"},`)); hosted != limit {
		t.Errorf("a video that OpenAI reads holds %d tokens, want the input limit %d", hosted, limit)
	}
	// A megabyte for a frame, and two seconds of the raw samples that OpenAI returns, each of which counts as one byte.
	large := strings.Repeat("AAAA", 1<<18)
	frame := `{"timestamp_seconds":0,"image_url":"data:image/png;base64,` + large + `"}`
	audio := `"audio":{"start_seconds":0,"audio_url":"data:audio/pcm;base64,` + strings.Repeat("AAAA", 16000) + `"}`
	none, _ := held(read(`{"frames":[]}`))
	one, _ := held(read(`{"frames":[` + frame + `]}`))
	three, _ := held(read(`{"frames":[` + frame + `,` + frame + `,` + frame + `]}`))
	heard, _ := held(read(`{"frames":[],` + audio + `}`))
	near("one frame", one-none, VideoFrameHoldTokens)
	near("three frames", three-none, 3*VideoFrameHoldTokens)
	near("two seconds of audio", heard-none, 2*AudioHoldTokensPerSecond)
	if many, _ := held(read(`{"frames":[` + strings.TrimSuffix(strings.Repeat(`{"timestamp_seconds":0,"image_url":"https://example.com/a.png"},`, 2000), ",") + `]}`)); many != limit {
		t.Errorf("2,000 frames hold %d tokens, want the input limit %d", many, limit)
	}
	failed, _ := held(read(`"The clip has 12.5 seconds."`))
	if failed <= none || failed > none+64 {
		t.Errorf("a read that failed holds %d tokens, and an empty one %d", failed, none)
	}
}
