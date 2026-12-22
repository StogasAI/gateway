package anthropic

import (
	"context"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
)

var responsesRequest = &schemas.BifrostResponsesRequest{
	Provider: schemas.Anthropic, Model: "claude-haiku-5-5", Input: makeSimpleInput("hi"),
}

// A caller that asks for Claude's own events gets every one in its place, each on exactly one
// chunk: a ping and an event of an unknown type too.
func TestCarryRawEventsKeepsEachEventInItsPlace(t *testing.T) {
	body := anthropicMessageStart +
		"event: ping\n" + `data: {"type":"ping"}` + "\n\n" +
		"event: future_event\n" + `data: {"type":"future_event"}` + "\n\n" +
		anthropicTextDelta + anthropicMessageStop
	var want []string
	for line := range strings.Lines(body) {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			want = append(want, gjson.Get(data, "type").String())
		}
	}
	server := anthropicSSEServer(t, body, false)
	defer server.Close()
	provider := NewAnthropicProvider(&schemas.ProviderConfig{
		NetworkConfig: schemas.NetworkConfig{BaseURL: server.URL}, SendBackRawResponse: true,
	}, truncationTestLogger{})
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	CarryRawEvents(ctx)
	stream, bifrostErr := provider.ResponsesStream(ctx, truncationPassthroughPostHook, nil,
		schemas.Key{Value: *schemas.NewSecretVar("test-key")}, responsesRequest)
	if bifrostErr != nil {
		t.Fatal(bifrostErr.Error.Message)
	}
	var got []string
	for _, chunk := range collectTruncationChunks(t, stream) {
		if event := chunk.BifrostResponsesStreamResponse; event != nil && event.ExtraFields.RawResponse != nil {
			got = append(got, gjson.Get(event.ExtraFields.RawResponse.(string), "type").String())
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

// The usage that a stream reported before Claude's own error event is complete in the context: the
// prompt counts the tokens of the cache, as it does when the stream ends well.
func TestStreamErrorLeavesTheReportedUsageComplete(t *testing.T) {
	body := `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[],"usage":{"input_tokens":10,"cache_read_input_tokens":200,"cache_creation_input_tokens":30,"output_tokens":1}}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":null},"usage":{"output_tokens":7}}

event: error
data: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}

`
	server := anthropicSSEServer(t, body, false)
	defer server.Close()
	provider := newTruncationTestProvider(server.URL)
	key := schemas.Key{Value: *schemas.NewSecretVar("test-key")}
	for name, start := range map[string]func(*schemas.BifrostContext) (chan *schemas.BifrostStreamChunk, *schemas.BifrostError){
		"chat": func(ctx *schemas.BifrostContext) (chan *schemas.BifrostStreamChunk, *schemas.BifrostError) {
			return provider.ChatCompletionStream(ctx, truncationPassthroughPostHook, nil, key, truncationChatRequest())
		},
		"responses": func(ctx *schemas.BifrostContext) (chan *schemas.BifrostStreamChunk, *schemas.BifrostError) {
			return provider.ResponsesStream(ctx, truncationPassthroughPostHook, nil, key, responsesRequest)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			stream, bifrostErr := start(ctx)
			if bifrostErr != nil {
				t.Fatal(bifrostErr.Error.Message)
			}
			chunks := collectTruncationChunks(t, stream)
			if len(chunks) == 0 || chunks[len(chunks)-1].BifrostError == nil {
				t.Fatal("the stream ended without Claude's error")
			}
			usage, _ := ctx.Value(schemas.BifrostContextKeyStreamAccumulatedUsage).(*schemas.BifrostLLMUsage)
			if usage == nil || usage.PromptTokens != 240 || usage.CompletionTokens != 7 || usage.TotalTokens != 247 {
				t.Fatalf("usage = %+v, want 240 prompt and 7 completion tokens", usage)
			}
		})
	}
}
