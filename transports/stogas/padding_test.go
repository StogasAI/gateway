package stogas

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func resolvedWithPolicy(t *testing.T, source string) *catalog.ResolvedRequest {
	t.Helper()
	compiled, err := policy.CompileSource([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: compiled}})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{
		AvailableCredentials: map[string][]int{"openai": {0}},
		Body:                 []byte(`{"model":"openai-gpt-5.6-sol","input":"hello"}`),
		Method:               "POST",
		Path:                 "/v1/responses",
		Policy:               config,
	})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// A padded provider body is the same JSON document in whole blocks, and the record states
// what padding added to it and to the reply.
func TestProviderBodyPaddingKeepsTheDocument(t *testing.T) {
	padded := resolvedWithPolicy(t, `{"plugins":{"padding":{"providerRequest":true}}}`)
	for length := range 2 * PaddingBlockBytes {
		document := []byte(`{"model":"m","input":"` + string(bytes.Repeat([]byte{'a'}, length)) + `"}`)
		state := &State{Pair: Pair{Resolution: padded}}
		body := padProviderBody(state, bytes.Clone(document))
		var got, want map[string]string
		if len(body)%PaddingBlockBytes != 0 || int(state.providerPaddingBytes) != len(body)-len(document) || len(body)-len(document) >= PaddingBlockBytes ||
			json.Unmarshal(body, &got) != nil || json.Unmarshal(document, &want) != nil || got["input"] != want["input"] {
			t.Fatalf("a body of %d bytes became %d with %d recorded", len(document), len(body), state.providerPaddingBytes)
		}
	}
	state := &State{Pair: Pair{Resolution: padded}}
	padProviderBody(state, []byte(`{"model":"m"}`))
	state.FinalEvent = &billing.RequestEvent{Plugins: state.pluginMetrics()}
	state.SetResponsePadding(1000)
	if got, want := state.FinalEvent.Plugins.Padding, (plugins.PaddingMetrics{ResponseBytes: 1000, ProviderRequestBytes: PaddingBlockBytes - 13}); got == nil || *got != want {
		t.Fatalf("record states %+v, want %+v", got, want)
	}
	// A stream without an interval writes its first token at once and records no delay. With
	// one, the record states how long the interval held the token after the gateway passed it on.
	state.SetFirstTokenWrite(time.Time{})
	if delay := state.FinalEvent.Plugins.Padding.FirstTokenDelayUS; delay != nil {
		t.Fatalf("a stream without an interval recorded a delay of %d µs", *delay)
	}
	state.ttftAt = time.Now()
	state.SetFirstTokenWrite(state.ttftAt.Add(120 * time.Millisecond))
	if delay := state.FinalEvent.Plugins.Padding.FirstTokenDelayUS; delay == nil || *delay != 120_000 {
		t.Fatalf("the first token's delay is %v, want 120000 µs", delay)
	}
	if delay := state.pluginMetrics().Padding.FirstTokenDelayUS; delay == nil || *delay != 120_000 {
		t.Fatalf("a record built later states a delay of %v", delay)
	}
	// Without the plugin a body is sent as it is and the record names no padding.
	plain := &State{Pair: Pair{Resolution: resolvedWithPolicy(t, `{}`)}}
	if body := padProviderBody(plain, []byte(`{"model":"m"}`)); string(body) != `{"model":"m"}` || plain.pluginMetrics().Padding != nil {
		t.Fatalf("an unpadded request sent %q and recorded %+v", body, plain.pluginMetrics().Padding)
	}
}
