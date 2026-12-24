package stogas

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestGeminiWritesTheObjectsOfAClient has clients of both interfaces ask for maps and for objects whose
// properties their schemas leave open, in calls and in answers. Google gets the forms in which Gemini wrote them
// whole in the recordings, also for an earlier call, and the client reads objects.
func TestGeminiWritesTheObjectsOfAClient(t *testing.T) {
	catalogtest.UseFallback(t)
	const page = `{"title":"Plan","size":{"w":1,"h":2},"tags":["a","b \"c\""]}`
	recorded, compared := providerCapture(t, "google-cloud/generate-content-objects"), 0
	for name, asked := range recorded {
		if strings.HasSuffix(name, ", rewritten") {
			continue
		}
		took, rewritten := recorded[name+", rewritten"]
		if !rewritten {
			took = asked // Gemini writes any value of a forced call so by itself.
		}
		model, what, _ := strings.Cut(name, ": ")
		want := `save{"value":` + page + `}`
		switch {
		case strings.HasSuffix(what, ": a map"):
			want = `save{"value":{"Content-Type":"text/html","X-Trace":"7"}}`
		case strings.HasSuffix(what, ": nothing but an object"):
			want = page
		case strings.Contains(what, "an answer: "):
			want = `{"value":` + page + `}`
		}
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			t.Run(name+path, func(t *testing.T) {
				client := geminiClientOf(t, path, "google-cloud-"+model, asked)
				if took.Response.Events != nil {
					client = `{"stream":true,` + client[1:]
				}
				call := callGemini(t, path, client, took)
				if !sameJSON(t, call.sent, took.Request.Body) {
					t.Fatalf("sent %s, Google took %s", call.sent, took.Request.Body)
				}
				if got, _, _ := strings.Cut(call.view(nil), " | "); got != want {
					t.Errorf("the client reads %s, want %s", got, want)
				}
			})
			compared++
		}
	}
	if compared != 44 {
		t.Errorf("compared %d requests", compared)
	}
}

// TestAnAnswerWithObjectsComesInOnePiece streams an answer whose objects Gemini writes as texts. Only the whole
// answer tells which texts are objects, so the client gets it at its end, however the stream brings that, and an
// answer that was cut as it came. The thoughts before it come at once, and the wait for output ends with the first
// piece of the answer. What Gemini quotes stands somewhere in it.
func TestAnAnswerWithObjectsComesInOnePiece(t *testing.T) {
	catalogtest.UseFallback(t)
	const schema = `{"type":"object","properties":{"a":{"type":"object"},"b":{"type":"string"}}}`
	const first, second, third = `{"text":"{\"a\":\"{\\\"é"}`, `{"text":"\\\":1}\",\"b\":"}`, `{"text":"\"c\"}"}`
	const whole = `{"a":{"é":1},"b":"c"}`
	goes := func(parts ...string) string { return geminiEvent(geminiCandidate("", parts...)) }
	ends := func(finish string, parts ...string) string {
		return geminiEvent(geminiCandidate(finish, parts...), geminiUsage)
	}
	bare := geminiEvent(`"candidates":[{"index":0,"finishReason":"STOP"}]`, geminiUsage)
	quotes := func(event string) string {
		return strings.Replace(event, `"index":0`, `"index":0,"citationMetadata":{"citations":[{"startIndex":2,"endIndex":9,"uri":"https://example.com/a"}]}`, 1)
	}
	for name, test := range map[string]struct {
		events []string
		text   string // What the client reads, in one piece.
		chat   string // How the reply ends for a client of each interface.
		other  string
		cited  bool
	}{
		"with its last piece":         {[]string{goes(first), goes(second), ends("STOP", third)}, whole, "stop | 9+4", "completed | 9+4", false},
		"with an empty piece":         {[]string{goes(first), goes(second, third), ends("STOP", `{"text":""}`)}, whole, "stop | 9+4", "completed | 9+4", false},
		"with an event without parts": {[]string{goes(first), goes(second), goes(third), bare}, whole, "stop | 9+4", "completed | 9+4", false},
		"with one event":              {[]string{ends("STOP", first, second, third)}, whole, "stop | 9+4", "completed | 9+4", false},
		"with a quote":                {[]string{goes(first), quotes(goes(second)), goes(third), bare}, whole, "stop | 9+4", "completed | 9+4", true},
		"with a quote at the end":     {[]string{goes(first), goes(second), quotes(ends("STOP", third))}, whole, "stop | 9+4", "completed | 9+4", true},
		"at the output limit":         {[]string{goes(first), ends("MAX_TOKENS", second)}, `{"a":"{\"é\":1}","b":`, "length | 9+4", "incomplete: max_output_tokens | 9+4", false},
		"that Google withheld":        {[]string{goes(first), ends("RECITATION", second)}, `{"a":"{\"é`, "content_filter | 9+4", "incomplete: content_filter | 9+4", false},
		"without a text":              {[]string{bare}, "", "stop | 9+4", "completed | 9+4", false},
		"that is no JSON":             {[]string{goes(`{"text":"No, "}`), ends("STOP", `{"text":"{}."}`)}, "No, {}.", "stop | 9+4", "completed | 9+4", false},
		"that broke off":              {[]string{goes(first), goes(second)}, "", "connection_error", "connection_error", false},
	} {
		for path, body := range map[string]string{
			geminiChatPath:      `{"model":"google-cloud-gemini-3.8-flash","stream":true,"messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"answer","schema":` + schema + `}}}`,
			geminiResponsesPath: `{"model":"google-cloud-gemini-3.8-flash","stream":true,"input":"hi","text":{"format":{"type":"json_schema","name":"answer","schema":` + schema + `}}}`,
		} {
			t.Run(name+path, func(t *testing.T) {
				var recorded providerExchange
				recorded.Response.Status = http.StatusOK
				for _, event := range append([]string{goes(`{"text":"Hm.","thought":true}`)}, test.events...) {
					recorded.Response.Events = append(recorded.Response.Events, json.RawMessage(event))
				}
				call, err := runGemini(t, path, body, answerAsGoogle(recorded))
				want := strings.TrimPrefix(test.text+" | "+map[string]string{geminiChatPath: test.chat, geminiResponsesPath: test.other}[path], " | ")
				if got := call.view(err); got != want {
					t.Errorf("the client reads %s, want %s", got, want)
				}
				var pieces []string
				thought := -1
				for index, chunk := range call.chunks {
					if reply := chunk.BifrostChatResponse; reply != nil && len(reply.Choices) > 0 {
						delta := reply.Choices[0].ChatStreamResponseChoice.Delta
						pieces = append(pieces, stringValue(delta.Content))
						if stringValue(delta.Reasoning) != "" {
							thought = index
						}
					}
					if event := chunk.BifrostResponsesStreamResponse; event != nil {
						switch event.Type {
						case "response.output_text.delta":
							pieces = append(pieces, *event.Delta)
						case "response.reasoning_summary_text.delta":
							thought = index
						}
					}
				}
				pieces = slices.DeleteFunc(pieces, func(piece string) bool { return piece == "" })
				if len(pieces) > 1 || thought < 0 || thought > 5 {
					t.Errorf("the answer comes in the pieces %q, the thought at %d", pieces, thought)
				}
				if call.state.FirstOutputAt.IsZero() {
					t.Error("the record lacks the output that Google sent")
				}
				var cited []geminiCited
				if test.cited {
					cited = []geminiCited{{whole, "https://example.com/a", "https://example.com/a"}}
				}
				if call.failure != nil {
					return
				}
				if got := call.cited(t); !slices.Equal(got, cited) {
					t.Errorf("the reply cites %q, want %q", got, cited)
				}
			})
		}
	}
}
