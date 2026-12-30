package stogashttp

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
)

func TestJSONResponseBuffersClearOnlyOwnedEncodings(t *testing.T) {
	for _, mode := range []string{"json", "inference", "error"} {
		for _, borrowed := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "/owned", true: "/borrowed"}[borrowed], func(t *testing.T) {
				// The reply takes a whole part, which aliases its encoding, and an end with padding.
				message := strings.Repeat("private response ", 5_000)
				original := []byte(`{"message":"` + message + `"}`)
				var payload any = map[string]any{"message": message}
				if borrowed {
					payload = original
				}
				writer := &responseBufferRecorder{testResponseWriter: &testResponseWriter{httptest.NewRecorder()}}
				ctx := newTestRequest(t)
				ctx.writer = writer
				server := &Server{}
				switch mode {
				case "json":
					server.writeJSON(ctx, http.StatusOK, payload)
				case "inference":
					bifrostCtx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
					// A reply is always the server's own.
					server.writeInferenceJSON(ctx, bifrostCtx, stogas.NewState(testResolution(), ""), http.StatusOK, bytes.Clone(original))
				case "error":
					server.writeError(ctx, http.StatusBadRequest, payload)
				}
				if writer.Body.Len() == 0 || len(writer.buffers) == 0 {
					t.Fatal("response was not delivered")
				}
				if string(original) != `{"message":"`+message+`"}` {
					t.Fatal("response cleanup modified caller-owned bytes")
				}
				if mode != "error" && !bytes.Equal(bytes.TrimRight(writer.Body.Bytes(), " "), original) {
					t.Fatal("the response changed during delivery")
				}
				var retained []byte
				for _, buffer := range writer.buffers {
					retained = append(retained, bytes.Trim(buffer, "\x00")...)
				}
				var want []byte
				if borrowed && mode == "json" {
					want = original[:responsePartBytes]
				}
				if !bytes.Equal(retained, want) {
					t.Fatalf("the completed response retained %d bytes, want %d", len(retained), len(want))
				}
			})
		}
	}
}

// Retain aliases only as a test oracle for cleanup after the synchronous writer
// returns. The recorder separately copies the bytes delivered to the client.
type responseBufferRecorder struct {
	*testResponseWriter
	buffers [][]byte
}

func (w *responseBufferRecorder) Write(data []byte) (int, error) {
	w.buffers = append(w.buffers, data)
	return w.testResponseWriter.Write(data)
}
