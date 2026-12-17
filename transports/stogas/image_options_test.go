package stogas

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// The image options tune how OpenAI's models read images and change no price, so they are a
// preference. Only OpenAI's own Responses API takes the field: Azure refuses it by name (captures
// openai/image-context-compression and azure/image-context-compression).
func TestImageOptionsReachOnlyOpenAIResponses(t *testing.T) {
	for _, item := range []struct {
		name, model, image, want, err string
	}{
		{name: "OpenAI", model: "provider:openai gpt-5.6-luna", image: `{"context_compression":"enabled"}`, want: `{"context_compression":"enabled"}`},
		{name: "OpenAI auto", model: "provider:openai gpt-5.6-luna", image: `{"context_compression":"auto"}`, want: `{"context_compression":"auto"}`},
		{name: "OpenAI without a value", model: "provider:openai gpt-5.6-luna", image: `{}`, want: `{}`},
		{name: "Azure goes without", model: "azure-gpt-5.6-luna", image: `{"context_compression":"disabled"}`},
		{name: "Claude goes without", model: "anthropic-claude-opus-4-8", image: `{"context_compression":"disabled"}`},
		{name: "another value", model: "azure-gpt-5.6-luna", image: `{"context_compression":"lossy"}`, err: "image.context_compression must be auto, enabled or disabled"},
		{name: "another member", model: "provider:openai gpt-5.6-luna", image: `{"detail":"high"}`, err: "image supports only context_compression"},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/responses",
				Body: []byte(`{"model":"` + item.model + `","input":"hi","max_output_tokens":16,"image":` + item.image + `}`),
			})
			var state *State
			if err == nil {
				state = NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
				err = state.Adapter.ValidateRequest(state)
			}
			if item.err != "" {
				if err == nil || err.Error() != item.err || catalog.PublicError(err).StatusCode != 400 {
					t.Fatalf("expected %q, got %v", item.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			var payload map[string]json.RawMessage
			body := preparedProviderBody(t, ctx, request.ResponsesRequest)
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode prepared body: %v", err)
			}
			if got := string(payload["image"]); got != item.want {
				t.Fatalf("image = %q, want %q: %s", got, item.want, body)
			}
		})
	}
}

// A client that sends a conversation again passes on the value that the earlier reply ran with, so
// the reply keeps OpenAI's image setting, whole and streamed.
func TestRecordedRepliesKeepTheirImageSetting(t *testing.T) {
	exchanges := providerCapture(t, "openai/image-context-compression")
	for name, want := range map[string]string{
		"gpt-6-luna enabled":          "enabled",
		"gpt-6-luna disabled":         "disabled",
		"gpt-6-luna enabled streamed": "enabled",
	} {
		t.Run(name, func(t *testing.T) {
			recorded := exchange(t, exchanges, name)
			var reply *schemas.BifrostResponsesResponse
			if events := recorded.responsesStream(t); len(events) > 0 {
				reply = events[len(events)-1].Response
			} else {
				reply = recorded.responsesReply(t)
			}
			encoded, err := json.Marshal(reply.WithDefaults())
			if err != nil {
				t.Fatal(err)
			}
			var sent struct {
				Image struct {
					ContextCompression string `json:"context_compression"`
				} `json:"image"`
			}
			if err := json.Unmarshal(encoded, &sent); err != nil || sent.Image.ContextCompression != want {
				t.Fatalf("image.context_compression = %q, want %q (%v)", sent.Image.ContextCompression, want, err)
			}
		})
	}
}
