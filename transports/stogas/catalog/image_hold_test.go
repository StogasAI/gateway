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
		{"provider:anthropic anthropic-claude-sonnet-5-5", ImageHoldTokens},
		{"provider:azure azure-claude-sonnet-5-5", ImageHoldTokens},
		{"provider:google-cloud google-cloud-gemini-3.5-flash", ImageHoldTokens},
		{"provider:openai gpt-5.5", openAIImageHoldTokens},
		{"provider:azure azure-gpt-5.6-sol", openAIImageHoldTokens},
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
	if held, limit := hold(t, "provider:anthropic anthropic-claude-sonnet-5-5", image, file); held != limit {
		t.Fatalf("an image beside a file holds %d, want the input limit %d", held, limit)
	}
}
