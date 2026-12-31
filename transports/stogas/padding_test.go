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
		Path:                 "/v1/responses",
		Policy:               config,
	})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

// Without blocks the rule is Padmé, so it gives the sizes that other implementations of Padmé test:
// the reference in Go (dedis/purb), mls-rs, Borg and Sequoia PGP, whose largest overhead is at 129 bytes.
func TestPaddedSizeFollowsPadme(t *testing.T) {
	want := map[int]int{
		0: 0, 1: 1, 9: 10, 10: 10, 67: 72, 74: 80, 129: 144,
		100: 104, 1_000: 1_024, 10_000: 10_240, 20_000: 20_480, 50_000: 51_200, 100_000: 100_352, 1_000_000: 1_015_808, 5_000_000: 5_111_808,
		10_000_000: 10_223_616, 20_000_000: 20_447_232, 100_000_000: 100_663_296, 1_000_000_000: 1_006_632_960,
		441_181_141: 444_596_224, 942_823_001: 956_301_312, 1_017_891_638: 1_023_410_176, 1_045_008_200: 1_056_964_608, 2_068_479_553: 2_080_374_784,
		2_096_246_256: 2_113_929_216, 2_523_113_277: 2_550_136_832, 3_011_885_937: 3_019_898_880, 3_212_797_841: 3_221_225_472, 3_886_482_937: 3_892_314_112,
	}
	for exponent := range 32 {
		want[1<<exponent] = 1 << exponent
	}
	for size, padded := range want {
		if got := PaddedSize(size, 1); got != padded {
			t.Errorf("%d bytes become %d, want %d", size, got, padded)
		}
	}
	for size := 2; size < 1<<20; size++ {
		if added := PaddedSize(size, 1) - size; added < 0 || float64(added) > 0.1163*float64(size) {
			t.Fatalf("%d bytes grow by %d", size, added)
		}
	}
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

// The policies decide about padding, and a request decides about its own stream before a policy that
// turns padding off, not before one that turns it on. No provider gets the request's field.
func TestPoliciesAndTheRequestDecideAboutPadding(t *testing.T) {
	const no, yes, nothing = `"stream_options":{"include_obfuscation":false}`, `"stream_options":{"include_obfuscation":true}`, ""
	for _, tc := range []struct {
		policy, options string
		call, reply     bool
	}{
		{`{}`, nothing, true, true},
		{`{}`, yes, true, true},
		{`{}`, no, true, false},
		{`{"padding":"off"}`, nothing, false, false},
		{`{"padding":"off"}`, yes, false, true},
		{`{"padding":"off"}`, no, false, false},
		{`{"padding":"on"}`, nothing, true, true},
		{`{"padding":"on"}`, yes, true, true},
		{`{"padding":"on"}`, no, true, true},
		{`{"rules":{"bots":{"when":"'stream' in request.params","padding":"off"}}}`, nothing, false, false},
		{`{"rules":{"bots":{"when":"!('stream' in request.params)","padding":"off"}}}`, nothing, true, true},
	} {
		for path, body := range map[string]string{
			"/v1/chat/completions": `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"stream":true`,
			"/v1/responses":        `{"model":"deployment:openai-gpt-5.6-sol","input":"hello","stream":true`,
			"/v1/messages":         `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":16,"messages":[{"role":"user","content":"hello"}],"stream":true`,
		} {
			if tc.options != nothing {
				// Anthropic's interface has no such field.
				if path == "/v1/messages" {
					continue
				}
				body += "," + tc.options
			}
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Path: path, Body: []byte(body + "}"), Policy: organizationPolicy(t, tc.policy), AvailableCredentials: map[string][]int{"openai": {0}, "anthropic": {0}}})
			if err != nil {
				t.Fatal(err)
			}
			_, ctx, _ := attemptBody(t, resolution)
			sent := preparedProviderBody(t, ctx)
			if padded := bytes.HasSuffix(sent, []byte(" ")); padded != tc.call || padded != (len(sent) == providerRequestBlock) || !json.Valid(sent) || bytes.Contains(sent, []byte("obfuscation")) {
				t.Errorf("%s under %s with %q reaches the provider with %d bytes: %.300s", path, tc.policy, tc.options, len(sent), sent)
			}
			if got := resolution.PadsReply(); got != tc.reply {
				t.Errorf("%s under %s with %q pads the reply: %t", path, tc.policy, tc.options, got)
			}
		}
	}
}

// The record of a paced stream states how long pacing held the first token after the gateway
// passed it on.
func TestTheRecordStatesHowLongPacingHeldTheFirstToken(t *testing.T) {
	state := testState(&State{Resolution: resolvedWithPolicy(t, `{"pacing":{"intervalMilliseconds":200}}`)})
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
