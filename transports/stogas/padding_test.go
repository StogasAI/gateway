package stogas

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
)

func resolvedWithPolicy(t *testing.T, source string) *catalog.ResolvedRequest {
	t.Helper()
	config := organizationPolicy(t, source)
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{
		AvailableCredentials: map[string][]int{"openai": {0}},
		Body:                 []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hello"}`),
		Method:               "POST",
		Path:                 "/v1/responses",
		Policy:               config,
	})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// The sizes are those that a second implementation of the encrypted sessions gives.
func TestPaddedSizeGrowsInBlocksAndThenInSteps(t *testing.T) {
	for _, want := range []struct{ size, block, padded int }{
		{0, 512, 0}, {1, 512, 512}, {512, 512, 512}, {513, 512, 1_024}, {8_193, 512, 8_704}, {16_385, 512, 17_408}, {32_769, 512, 34_816},
		{1, 4_096, 4_096}, {4_097, 4_096, 8_192}, {65_516, 4_096, 65_536}, {131_073, 4_096, 135_168}, {1_048_577, 4_096, 1_081_344}, {5_000_000, 4_096, 5_111_808}, {5_000_000, 512, 5_111_808},
	} {
		if got := PaddedSize(want.size, want.block); got != want.padded {
			t.Errorf("%d bytes in blocks of %d become %d, want %d", want.size, want.block, got, want.padded)
		}
	}
	// No size grows by a block and by more than a sixteenth, and none passes a larger size's.
	last := 0
	for size := 1; size < 200<<20; size += 1 + size/997 {
		padded := PaddedSize(size, 512)
		if added := padded - size; added < 0 || added >= 512 && added*16 > size || padded < last {
			t.Fatalf("%d bytes become %d", size, padded)
		}
		last = padded
	}
}

// A padded provider body is the same JSON document, short ones all have one size, and the record
// states what padding added.
func TestProviderBodyPaddingKeepsTheDocument(t *testing.T) {
	padded := resolvedWithPolicy(t, `{"plugins":{"padding":{"providerRequest":true}}}`)
	for _, length := range []int{0, 1, 4_071, 4_072, 4_073, 4_074, 4_075, 100_000} {
		document := []byte(`{"model":"m","input":"` + string(bytes.Repeat([]byte{'a'}, length)) + `"}`)
		state := &State{Pair: Pair{Resolution: padded}}
		body := padProviderBody(state, bytes.Clone(document))
		var got, want map[string]string
		if len(body) != PaddedSize(len(document), 4_096) || int(state.providerPaddingBytes) != len(body)-len(document) ||
			json.Unmarshal(body, &got) != nil || json.Unmarshal(document, &want) != nil || got["input"] != want["input"] {
			t.Fatalf("a body of %d bytes became %d with %d recorded", len(document), len(body), state.providerPaddingBytes)
		}
	}
	state := &State{Pair: Pair{Resolution: padded}}
	padProviderBody(state, []byte(`{"model":"m"}`))
	state.FinalEvent = &billing.RequestEvent{Plugins: state.pluginMetrics()}
	if got, want := state.FinalEvent.Plugins.Padding, (plugins.PaddingMetrics{ProviderRequestBytes: 4_096 - 13}); got == nil || *got != want {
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

// Over ordinary HTTPS only a client can hide the size of its request, with spaces after the JSON,
// as the Docs say. The provider gets none of them.
func TestARequestMayEndInSpaces(t *testing.T) {
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`,
		"/v1/responses":        `{"model":"deployment:openai-gpt-5.6-sol","input":"hello"}`,
		"/v1/messages":         `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`,
	} {
		plain, _, _ := providerBody(t, path, body)
		padded, _, _ := providerBody(t, path, body+strings.Repeat(" ", 4096-len(body)))
		if len(plain) == 0 || !reflect.DeepEqual(plain, padded) {
			t.Errorf("%s with spaces reaches the provider as %s, without as %s", path, padded, plain)
		}
	}
}
