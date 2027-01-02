package catalog

import (
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"os"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// pngOf is the start of a PNG of a size, which holds everything that a reader of its size needs.
func pngOf(width, height int) string {
	header := binary.BigEndian.AppendUint32([]byte("IHDR"), uint32(width))
	header = append(binary.BigEndian.AppendUint32(header, uint32(height)), 8, 2, 0, 0, 0)
	file := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0d"), header...)
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(file, crc32.ChecksumIEEE(header)))
}

// tenSeconds is a WAV file of ten seconds of 16-bit samples at 8,000 a second, behind a 44-byte header that is padded to
// 45 bytes so that its encoding joins the samples'. The header's bytes round the ten up to eleven.
var tenSeconds = "UklGRgAAAABXQVZFZm10IBAAAAABAAEAQB8AAIA+AAACABAAZGF0YQAAAAAA" + strings.Repeat("AAAA", 160000/3)

// addedHold is what parts of a user message add to the hold of its text on a deployment, and the deployment's input limit.
// A part's own framing is the same as that of a text.
func addedHold(t *testing.T, path, model, parts string, change func(*RequestInput)) (added, limit int) {
	t.Helper()
	held := func(parts string) (int, int) {
		body := `{"model":"` + model + `","messages":[{"role":"user","content":[{"type":"text","text":"Describe."}` + parts + `]}]}`
		if path == "/v1/responses" {
			body = `{"model":"` + model + `","input":[{"role":"user","content":[{"type":"input_text","text":"Describe."}` + parts + `]}]}`
		}
		input := RequestInput{Path: path, Body: []byte(body)}
		if change != nil {
			change(&input)
		}
		resolved, err := ResolveRequest(input)
		if err != nil {
			t.Fatalf("%.300s: %v", parts, err)
		}
		return resolved.EstimatedInputTokens(), resolved.Deployment.MaxInputTokens
	}
	with, limit := held(parts)
	without, _ := held("")
	return with - without, limit
}

// near compares a hold with a count of tokens, beside which the framing of a few parts stands.
func near(t *testing.T, name string, got, want int) {
	t.Helper()
	if got < want || got > want+64 {
		t.Errorf("%s adds %d tokens, want about %d", name, got, want)
	}
}

// An image holds a token for each square of its pixels, within what the models of an author count, and one figure where
// the request does not show its size. How many bytes it has says nothing.
func TestAnImageHoldsItsPixels(t *testing.T) {
	const chat = "/v1/chat/completions"
	large := pngOf(1920, 1080) + strings.Repeat("AAAA", 1<<18)
	for _, test := range []struct {
		model string
		most  int
	}{
		{"provider:anthropic deployment:anthropic-claude-sonnet-5-5", ImageHoldTokens},
		{"provider:azure deployment:azure-claude-sonnet-5-5-v2", ImageHoldTokens},
		{"provider:google-cloud deployment:google-cloud-gemini-3.5-flash", ImageHoldTokens},
		{"provider:openai gpt-5.5", openAIImageHoldTokens},
		{"provider:azure deployment:azure-gpt-5.6-sol", openAIImageHoldTokens},
	} {
		part := func(urls ...string) (parts string) {
			for _, url := range urls {
				parts += `,{"type":"image_url","image_url":{"url":"` + url + `"}}`
			}
			return parts
		}
		for name, image := range map[string]struct {
			parts string
			want  int
		}{
			"an icon":              {part(pngOf(64, 64)), leastImageHoldTokens},
			"a screenshot":         {part(pngOf(1920, 1080)), 69 * 39},
			"a screenshot of 1 MB": {part(large), 69 * 39},
			"a photo":              {part(pngOf(4000, 3000)), min(143*108, test.most)},
			"a poster":             {part(pngOf(20000, 15000)), test.most},
			"a link":               {part("https://example.com/image.png"), ImageHoldTokens},
			"a format without one": {part("data:image/heic;base64,AAAAGGZ0eXBoZWljAAAAAG1pZjFoZWlj"), ImageHoldTokens},
			"three images":         {part(pngOf(64, 64), pngOf(1920, 1080), "https://example.com/image.png"), leastImageHoldTokens + 69*39 + ImageHoldTokens},
		} {
			if name == "a format without one" && !strings.Contains(test.model, "gemini") {
				continue
			}
			added, _ := addedHold(t, chat, test.model, image.parts, nil)
			near(t, name+" on "+test.model, added, image.want)
		}
		// Many images hold no more than the model reads.
		if added, limit := addedHold(t, chat, test.model, part(strings.Fields(strings.Repeat("https://example.com/image.png ", 200))...), nil); added > limit || added < limit-1000 {
			t.Errorf("200 images add %d to a hold of at most %d", added, limit)
		}
	}
}

// A document, a video and audio without a stated length hold one figure each, in every form that a request sends them, and
// so does a conversation that the provider keeps. What the request shows adds to it, up to what the model reads.
func TestAFileOfUnknownLengthHoldsOneFigure(t *testing.T) {
	const chat, responses = "/v1/chat/completions", "/v1/responses"
	const claude, gemini = "deployment:anthropic-claude-sonnet-5-5", "deployment:google-cloud-gemini-3.5-flash"
	const sol = "deployment:openai-gpt-5.6-sol"
	deployment := loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"]
	for routeID, route := range deployment.Routes {
		route.InputModalities, route.Capabilities.VideoRead = []string{"text", "image", "audio"}, true
		deployment.Routes[routeID] = route
	}
	pdf := "data:application/pdf;base64," + strings.Repeat("AAAA", 1<<18)
	for name, test := range map[string]struct {
		path, model, parts string
		want               int
	}{
		"a linked document":          {chat, claude, `,{"type":"file","file":{"file_url":"https://example.com/a.pdf"}}`, FileHoldTokens},
		"a PDF":                      {chat, claude, `,{"type":"file","file":{"filename":"a.pdf","file_data":"` + pdf + `"}}`, FileHoldTokens},
		"a PDF for Gemini":           {chat, gemini, `,{"type":"file","file":{"filename":"a.pdf","file_data":"` + pdf + `"}}`, FileHoldTokens},
		"a linked video":             {chat, gemini, `,{"type":"video_url","video_url":{"url":"https://example.com/a.mp4"}}`, FileHoldTokens},
		"a video":                    {chat, gemini, `,{"type":"video_url","video_url":{"url":"data:video/mp4;base64,AAAA"}}`, FileHoldTokens},
		"audio of a format":          {chat, gemini, `,{"type":"input_audio","input_audio":{"data":"T2dnUwAC","format":"ogg"}}`, FileHoldTokens},
		"a document by its ID":       {responses, sol, `,{"type":"input_file","file_id":"file-1"}`, FileHoldTokens},
		"a linked document there":    {responses, sol, `,{"type":"input_file","file_url":"https://example.com/a.pdf"}`, FileHoldTokens},
		"a document there":           {responses, sol, `,{"type":"input_file","filename":"a.pdf","file_data":"` + pdf + `"}`, FileHoldTokens},
		"audio by its ID":            {responses, sol, `,{"type":"input_audio","file_id":"file-1"}`, FileHoldTokens},
		"audio of a format there":    {responses, sol, `,{"type":"input_audio","audio_url":"data:audio/ogg;base64,T2dnUwAC"}`, FileHoldTokens},
		"a video that OpenAI reads":  {responses, sol, `,{"type":"input_video_reference","execution":"server","file_id":"file-1"}`, FileHoldTokens},
		"a video that the app reads": {responses, sol, `,{"type":"input_video_reference","execution":"client","video_id":"clip"}`, 0},
		"audio of a stated length":   {responses, sol, `,{"type":"input_audio","audio_url":"data:audio/wav;base64,` + tenSeconds + `"}`, 11 * AudioHoldTokensPerSecond},
		"two clips": {chat, gemini, strings.Repeat(`,{"type":"input_audio","input_audio":{"data":"`+tenSeconds+`","format":"wav"}}`, 2),
			2 * 11 * AudioHoldTokensPerSecond},
		"all kinds at once": {responses, sol, `,{"type":"input_file","file_id":"file-1"},{"type":"input_audio","file_id":"file-2"},` +
			`{"type":"input_audio","audio_url":"data:audio/wav;base64,` + tenSeconds + `"},{"type":"input_image","image_url":"` + pngOf(1920, 1080) + `"}`,
			2*FileHoldTokens + 11*AudioHoldTokensPerSecond + 69*39},
	} {
		added, _ := addedHold(t, test.path, test.model, test.parts, nil)
		near(t, name, added, test.want)
	}
	if added, limit := addedHold(t, responses, sol, strings.Repeat(`,{"type":"input_file","file_url":"https://example.com/a.pdf"}`, 100), nil); added > limit || added < limit-1000 {
		t.Errorf("100 documents add %d to a hold of at most %d", added, limit)
	}
	for _, field := range []string{`"previous_response_id":"resp_1",`, `"conversation":"conv_1",`} {
		added, _ := addedHold(t, responses, sol, `,{"type":"input_file","file_id":"file-1"}`, func(input *RequestInput) {
			if strings.Contains(string(input.Body), "file-1") {
				input.Body = append([]byte("{"+field), input.Body[1:]...)
			}
		})
		near(t, field+" and a document", added, 2*FileHoldTokens)
	}
}

// The figure for a file covers ten pages that each hold a picture, in a PDF and in a Word file, as every provider counted
// them, and Gemini's pages of a Word file that are blank.
func TestTheFigureForAFileCoversTenPages(t *testing.T) {
	data, err := os.ReadFile("../testdata/provider/openai/document-tokens.json")
	if err != nil {
		t.Fatal(err)
	}
	bare, files := map[string]int64{}, 0
	gjson.GetBytes(data, "exchanges").ForEach(func(_, exchange gjson.Result) bool {
		model, file, _ := strings.Cut(exchange.Get("name").String(), ": ")
		counted := exchange.Get("response.body.input_tokens").Int() + exchange.Get("response.body.totalTokens").Int()
		if file == "no file" {
			bare[model] = counted
			return true
		}
		files++
		if added := counted - bare[model]; added <= 0 || bare[model] == 0 || added > FileHoldTokens {
			t.Errorf("%s counts %d tokens for %s, and a file holds %d", model, added, file, FileHoldTokens)
		}
		return true
	})
	if files != 42 {
		t.Errorf("the capture holds %d files", files)
	}
}

// Whoever pays for a file that turns out to be large bears the risk of its size. On our own account a hold covers the whole
// input for such a file and the largest image that the model takes, and what the request shows holds the same as anywhere.
func TestAFileOnOurOwnAccountHoldsTheWholeInput(t *testing.T) {
	compiled := loadTestCatalog(t)
	for _, id := range []string{"openai-gpt-5.6-sol", "anthropic-claude-sonnet-5-5"} {
		deployment := compiled.graph.Deployments[id]
		deployment.StogasManaged = true
		compiled.graph.Deployments[id] = deployment
	}
	kind := CredentialManaged
	account := func(input *RequestInput) {
		input.CredentialKind = func(schemas.ModelProvider, int) string { return kind }
	}
	const document, link = `,{"type":"input_file","file_url":"https://example.com/a.pdf"}`, `,{"type":"input_image","image_url":"https://example.com/a.png"}`
	for _, test := range []struct {
		model string
		most  int
	}{
		{"deployment:openai-gpt-5.6-sol", openAIImageHoldTokens},
		{"deployment:anthropic-claude-sonnet-5-5", ImageHoldTokens},
	} {
		for _, kind = range []string{CredentialManaged, CredentialStored} {
			ours := kind == CredentialManaged
			added, limit := addedHold(t, "/v1/responses", test.model, document, account)
			if whole := added > limit-1000; whole != ours || !ours && added > FileHoldTokens+64 {
				t.Errorf("a document of %s adds %d of %d on the %s credential", test.model, added, limit, kind)
			}
			want := ImageHoldTokens
			if ours {
				want = test.most
			}
			added, _ = addedHold(t, "/v1/responses", test.model, link, account)
			near(t, "a linked image of "+test.model+" on the "+kind+" credential", added, want)
			added, _ = addedHold(t, "/v1/responses", test.model, `,{"type":"input_image","image_url":"`+pngOf(1920, 1080)+`"}`, account)
			near(t, "a screenshot of "+test.model+" on the "+kind+" credential", added, 69*39)
		}
	}
}

// A tool's result is content that the client sends, so an image and a file there hold what they hold in a user message,
// however many bytes a tool returned.
func TestToolResultMediaHoldsWhatAUserMessageHolds(t *testing.T) {
	image := pngOf(1920, 1080) + strings.Repeat("AAAA", 1<<18)
	pdf := "data:application/pdf;base64," + strings.Repeat("AAAA", 1<<18)
	held := func(t *testing.T, path, body string) int {
		t.Helper()
		resolved, err := ResolveRequest(RequestInput{Path: path, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.EstimatedInputTokens()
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
		path        string
		body        func(string) string
		image, file string
	}{
		{"/v1/chat/completions", chat, `,{"type":"image_url","image_url":{"url":"` + image + `"}}`, `,{"type":"file","file":{"filename":"evidence.pdf","file_data":"` + pdf + `"}}`},
		{"/v1/responses", responses, `,{"type":"input_image","image_url":"` + image + `"}`, `,{"type":"input_file","filename":"evidence.pdf","file_data":"` + pdf + `"}`},
	} {
		text := held(t, test.path, test.body(""))
		near(t, "an image in a tool result on "+test.path, held(t, test.path, test.body(test.image))-text, 69*39)
		near(t, "two images in a tool result on "+test.path, held(t, test.path, test.body(test.image+test.image))-text, 2*69*39)
		near(t, "a file in a tool result on "+test.path, held(t, test.path, test.body(test.file))-text, FileHoldTokens)
	}
}

// A video that the client reads is only a name until the client returns a piece of it, whose frames hold their pixels
// and whose audio holds its length.
func TestAVideoHoldsWhatTheModelSeesOfIt(t *testing.T) {
	deployment := loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"]
	for routeID, route := range deployment.Routes {
		route.InputModalities, route.Capabilities.VideoRead = []string{"text", "image", "audio"}, true
		deployment.Routes[routeID] = route
	}
	held := func(output string) (int, int) {
		t.Helper()
		resolved, err := ResolveRequest(RequestInput{Path: "/v1/responses", Body: []byte(`{"model":"provider:openai gpt-5.6-sol","input":[` +
			`{"role":"user","content":[{"type":"input_video_reference","execution":"client","video_id":"clip"},{"type":"input_text","text":"What happens?"}]},` +
			`{"type":"video_read_call","call_id":"call_1","execution":"client","video_id":"clip","start_seconds":0,"end_seconds":2,"modalities":["frames"]},` +
			`{"type":"video_read_call_output","call_id":"call_1","execution":"client","status":"completed","output":` + output + `}]}`)})
		if err != nil {
			t.Fatal(err)
		}
		return resolved.EstimatedInputTokens(), resolved.Deployment.MaxInputTokens
	}
	frame := func(url string) string { return `{"timestamp_seconds":0,"image_url":"` + url + `"}` }
	// Two seconds of the raw samples that OpenAI returns, each of which counts as one byte.
	audio := `"audio":{"start_seconds":0,"audio_url":"data:audio/pcm;base64,` + strings.Repeat("AAAA", 16000) + `"}`
	none, limit := held(`{"frames":[]}`)
	for name, test := range map[string]struct {
		output string
		want   int
	}{
		"a small frame":        {`{"frames":[` + frame(pngOf(768, 432)) + `]}`, leastImageHoldTokens},
		"three large frames":   {`{"frames":[` + strings.Join([]string{frame(pngOf(1920, 1080)), frame(pngOf(1920, 1080)), frame(pngOf(1920, 1080))}, ",") + `]}`, 3 * 69 * 39},
		"two seconds of audio": {`{"frames":[],` + audio + `}`, 2 * AudioHoldTokensPerSecond},
		"a read that failed":   {`"The clip has 12.5 seconds."`, 0},
	} {
		got, _ := held(test.output)
		near(t, name, got-none, test.want)
	}
	if many, _ := held(`{"frames":[` + strings.TrimSuffix(strings.Repeat(frame("https://example.com/a.png")+",", 2000), ",") + `]}`); many != limit {
		t.Errorf("2,000 frames hold %d tokens, want the input limit %d", many, limit)
	}
}
