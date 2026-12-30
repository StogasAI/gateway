package stogas

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/processing"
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

// A padded provider body is the same JSON document, short ones all have one size, and none reserves
// more than it holds.
func TestEveryProviderBodyIsPaddedAndKeepsItsDocument(t *testing.T) {
	for _, length := range []int{0, 1, 4_071, 4_072, 4_073, 4_074, 4_075, 100_000} {
		document := []byte(`{"model":"m","input":"` + string(bytes.Repeat([]byte{'a'}, length)) + `"}`)
		size := PaddedSize(len(document), 4_096)
		for name, given := range map[string][]byte{"without room": slices.Clip(bytes.Clone(document)), "with room": append(make([]byte, 0, size+9), document...)} {
			body := padProviderBody(given)
			var got, want map[string]string
			if len(body) != size || cap(body) > size+9 && name == "with room" || cap(body) > size && name == "without room" ||
				json.Unmarshal(body, &got) != nil || json.Unmarshal(document, &want) != nil || got["input"] != want["input"] {
				t.Fatalf("%s, a body of %d bytes became %d of %d", name, len(document), len(body), cap(body))
			}
		}
	}
	// What a provider gets is padded on each interface, without any policy.
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`,
		"/v1/responses":        `{"model":"deployment:openai-gpt-5.6-sol","input":"hello"}`,
		"/v1/messages":         `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`,
	} {
		_, ctx, _ := providerBody(t, path, body)
		if sent := preparedProviderBody(t, ctx); len(sent) != 4_096 || !json.Valid(sent) || sent[len(sent)-1] != ' ' {
			t.Errorf("%s reaches the provider with %d bytes: %s", path, len(sent), sent)
		}
	}
}

// The record of a paced stream states how long pacing held the first token after the gateway
// passed it on.
func TestTheRecordStatesHowLongPacingHeldTheFirstToken(t *testing.T) {
	state := testState(&State{Resolution: resolvedWithPolicy(t, `{"plugins":{"pacing":{"intervalMilliseconds":200}}}`)})
	state.FinalEvent = &billing.RequestEvent{Processing: state.processingMetrics()}
	// A reply that is no stream, and one without a token, pass the zero time.
	state.SetFirstTokenWrite(time.Time{})
	if got := state.FinalEvent.Processing.Pacing; got != nil {
		t.Fatalf("without a token the record states %+v", got)
	}
	state.FirstTokenAt = time.Now()
	state.SetFirstTokenWrite(state.FirstTokenAt.Add(120 * time.Millisecond))
	for name, metrics := range map[string]processing.Metrics{"the record": state.FinalEvent.Processing, "a record built later": state.processingMetrics()} {
		if got := metrics.Pacing; got == nil || got.FirstTokenDelayUS != 120_000 {
			t.Fatalf("%s states %+v, want a delay of 120000 µs", name, got)
		}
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
