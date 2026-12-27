package stogas

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A prewarm writes the prompt cache and generates nothing, so a deployment whose interface has no place for
// it would bill for a reply that nobody asked for. OpenAI's Chat Completions and Azure refuse the field by
// name, whether true or false (captures openai/prompt-cache-prewarm and azure/prompt-cache-prewarm).
func TestPromptCachePrewarmNeverRunsAsAnOrdinaryRequest(t *testing.T) {
	const refused = "prompt_cache_options.prewarm is not supported on deployment "
	const way = ". Remove it or choose another deployment."
	for _, item := range []struct {
		name, path, model, options, want, err string
	}{
		{name: "OpenAI", model: "provider:openai gpt-5.6-luna", options: `{"prewarm":true}`, want: `{"prewarm":true}`},
		{name: "OpenAI for 12 hours", model: "provider:openai gpt-5.6-luna", options: `{"ttl":"12h","prewarm":true}`, want: `{"ttl":"12h","prewarm":true}`},
		{name: "Azure, which refuses it itself", model: "deployment:azure-gpt-5.6-luna", options: `{"prewarm":true}`, want: `{"prewarm":true}`},
		{name: "a model without cache options", model: "provider:openai gpt-5.5", options: `{"prewarm":true}`, err: refused + "openai-gpt-5.5-2026-04-23" + way},
		{name: "Claude", model: "deployment:anthropic-claude-opus-4-8", options: `{"prewarm":true}`, err: refused + "anthropic-claude-opus-4-8" + way},
		// Off is the default, and Azure refuses the field by name.
		{name: "Azure without an off prewarm", model: "deployment:azure-gpt-5.6-luna", options: `{"prewarm":false}`},
		{name: "Azure keeps the other options", model: "deployment:azure-gpt-5.6-luna", options: `{"mode":"explicit","prewarm":false}`, want: `{"mode":"explicit"}`},
		{name: "OpenAI without an off prewarm", model: "provider:openai gpt-5.6-luna", options: `{"prewarm":false}`},
		{name: "not a boolean", model: "provider:openai gpt-5.6-luna", options: `{"prewarm":"yes"}`, err: "prompt_cache_options.prewarm has an invalid type or value"},
		{name: "another member", model: "provider:openai gpt-5.6-luna", options: `{"future":"resp_1"}`, err: "Unknown parameter: 'prompt_cache_options.future'."},
		{name: "Chat Completions", path: "/v1/chat/completions", model: "provider:openai gpt-5.6-luna", options: `{"prewarm":true}`, err: "Unknown parameter: 'prompt_cache_options.prewarm'."},
	} {
		t.Run(item.name, func(t *testing.T) {
			path, input := "/v1/responses", `"input":"hi","max_output_tokens":16`
			if item.path != "" {
				path, input = item.path, `"messages":[{"role":"user","content":"hi"}]`
			}
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: path,
				Body: []byte(`{"model":"` + item.model + `",` + input + `,"prompt_cache_options":` + item.options + `}`),
			})
			var state *State
			if err == nil {
				state = NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
				err = ValidateRequest(state)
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
			prewarm := item.want != "" && item.options != `{"mode":"explicit","prewarm":false}`
			// The hold covers no output for a request that generates none.
			if held := resolved.HeldOutputTokens(); (held == 0) != prewarm {
				t.Fatalf("held output tokens = %d for prewarm %t", held, prewarm)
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
			body := preparedProviderBody(t, ctx)
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode prepared body: %v", err)
			}
			if got := string(payload["prompt_cache_options"]); got != item.want {
				t.Fatalf("prompt_cache_options = %q, want %q: %s", got, item.want, body)
			}
		})
	}
}

// Core sends prompt_cache_options only for the models that it knows by name. A prewarm keeps its
// field whatever core left out.
func TestPrewarmStaysInABodyThatLostItsCacheOptions(t *testing.T) {
	for body, want := range map[string]string{
		`{"model":"gpt-9"}`: `{"model":"gpt-9","prompt_cache_options":{"prewarm":true}}`,
		`{"model":"gpt-9","prompt_cache_options":{"ttl":"12h"}}`:                `{"model":"gpt-9","prompt_cache_options":{"ttl":"12h","prewarm":true}}`,
		`{"model":"gpt-9","prompt_cache_options":{"prewarm":true,"ttl":"12h"}}`: `{"model":"gpt-9","prompt_cache_options":{"prewarm":true,"ttl":"12h"}}`,
	} {
		if got, err := keepPrewarm([]byte(body)); err != nil || string(got) != want {
			t.Errorf("keepPrewarm(%s) = %s, %v, want %s", body, got, err, want)
		}
	}
}

// A prewarm's reply holds no output and no output tokens, and its cache writes settle at the price
// of their lifetime (capture openai/prompt-cache-prewarm).
func TestRecordedPrewarmsSettleTheirCacheWrites(t *testing.T) {
	exchanges := providerCapture(t, "openai/prompt-cache-prewarm")
	for name, twelveHours := range map[string]bool{
		"prewarm":                                       false,
		"prewarm streamed for 12 hours":                 true,
		"prewarm with a required tool call":             false,
		"prewarm in explicit mode without a breakpoint": false,
	} {
		t.Run(name, func(t *testing.T) {
			recorded := exchange(t, exchanges, name)
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/responses",
				Body: []byte(`{"model":"provider:openai gpt-5.6-luna","input":"hi","prompt_cache_options":{"prewarm":true}}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			var reply *schemas.BifrostResponsesResponse
			if events := recorded.responsesStream(t); len(events) > 0 {
				reply = events[len(events)-1].Response
			} else {
				reply = recorded.responsesReply(t)
			}
			if len(reply.Output) != 0 {
				t.Fatalf("a prewarm's reply holds output: %#v", reply.Output)
			}
			setSignalsFromUsage(state, reply.Usage.ToBifrostLLMUsage())
			signals, _ := state.Signals.(*StandardSignals)
			written := reply.Usage.InputTokensDetails.CachedWriteTokens
			if signals == nil || signals.Completion != 0 || signals.Prompt != reply.Usage.InputTokens ||
				signals.CacheWrite+signals.CacheWrite12h != written || (signals.CacheWrite12h > 0) != twelveHours {
				t.Fatalf("signals = %#v, want %d input tokens with %d written", signals, reply.Usage.InputTokens, written)
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatal(err)
			}
			meter := billing.MeterCacheWriteInputTokens
			if twelveHours {
				meter = billing.MeterCacheWrite12hInputTokens
			}
			if got := meterQuantity(findMeterEstimate(state.FinalMeters, meter)); got != strconv.Itoa(written) && (written != 0 || got != "") {
				t.Errorf("%s = %q, want %d", meter, got, written)
			}
			if got := meterQuantity(findMeterEstimate(state.FinalMeters, billing.MeterOutputTokens)); got != "" && got != "0" {
				t.Errorf("output tokens = %q for a reply without output", got)
			}
		})
	}
}
