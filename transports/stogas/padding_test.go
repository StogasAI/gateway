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

// Over ordinary HTTPS only a client can hide the size of its request, with spaces after the JSON,
// as the Docs say. The provider gets none of them.
func TestARequestMayEndInSpaces(t *testing.T) {
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`,
		"/v1/responses":        `{"model":"openai-gpt-5.6-sol","input":"hello"}`,
		"/v1/messages":         `{"model":"anthropic-claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`,
	} {
		plain, _, _ := providerBody(t, path, body)
		padded, _, _ := providerBody(t, path, body+strings.Repeat(" ", 4096-len(body)))
		if len(plain) == 0 || !reflect.DeepEqual(plain, padded) {
			t.Errorf("%s with spaces reaches the provider as %s, without as %s", path, padded, plain)
		}
	}
}
