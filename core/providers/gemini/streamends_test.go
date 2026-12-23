package gemini

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestChatStreamIsWholeWithItsFinishReason ends a body in each way that is not its end. A reply with a finish
// reason is whole all the same, and a body that stays open holds it for a moment only.
func TestChatStreamIsWholeWithItsFinishReason(t *testing.T) {
	t.Parallel()
	const (
		begun    = `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"Hi"}]}}],"usageMetadata":{"promptTokenCount":9,"totalTokenCount":9}}` + "\r\n\r\n"
		finished = `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":4,"totalTokenCount":13}}` + "\r\n\r\n"
	)
	for _, test := range []struct {
		name, body string
		stalls     bool
		want       string // the end of the stream, or "" for a failure
	}{
		{name: "cut before the finish reason", body: begun},
		{name: "cut after the finish reason", body: begun + finished, want: "stop"},
		{name: "open after the finish reason", body: begun + finished, stalls: true, want: "stop"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, test.body)
				w.(http.Flusher).Flush()
				if test.stalls {
					<-done
				}
				panic(http.ErrAbortHandler)
			}))
			defer server.Close()
			defer close(done)

			began := time.Now()
			stream, failure := HandleGeminiChatCompletionStream(
				schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), &fasthttp.Client{StreamResponseBody: true}, server.URL, []byte(`{}`),
				map[string]string{"Accept": "text/event-stream"}, nil, 0, false, false, schemas.Gemini, "gemini-3.8-flash",
				func(_ *schemas.BifrostContext, result *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
					return result, err
				}, nil, testNoopLogger{}, func(context.Context) {})
			require.Nil(t, failure)
			text, end := "", ""
			var usage *schemas.BifrostLLMUsage
			for chunk := range stream {
				if chunk.BifrostError != nil {
					end = ""
					continue
				}
				choice := chunk.BifrostChatResponse.Choices[0]
				if content := choice.ChatStreamResponseChoice.Delta.Content; content != nil {
					text += *content
					assert.Less(t, time.Since(began), geminiStreamTail/2, "the text waits for the end of the body")
				}
				if choice.FinishReason != nil {
					end, usage = *choice.FinishReason, chunk.BifrostChatResponse.Usage
				}
			}
			assert.Equal(t, test.want, end)
			if test.want != "" {
				assert.Equal(t, "Hi!", text)
				require.NotNil(t, usage)
				assert.Equal(t, 13, usage.TotalTokens)
			}
			if waited := time.Since(began); test.stalls {
				assert.InDelta(t, geminiStreamTail.Seconds(), waited.Seconds(), 1)
			} else {
				assert.Less(t, waited, geminiStreamTail/2)
			}
		})
	}
}
