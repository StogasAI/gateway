package stogashttp

import (
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

func TestFinalMetadataKeepsCanonicalRequestTiming(t *testing.T) {
	ttftMS := uint32(150)
	credentialID := "0198f4cc-6c25-7000-8000-000000000001"
	event := &billing.RequestEvent{
		Performance: billing.RequestPerformance{TotalMS: 180, GatewayUS: 21000, RateLimitWaitMS: 4, TTFTMS: &ttftMS, TTFATMS: &ttftMS},
		// Provider time runs from the first call's start at 10 ms to the last call's end at 150 ms.
		ProviderAttempts: []billing.ProviderAttempt{
			{
				Provider:  "openai",
				Status:    "provider_error",
				StartMS:   10,
				LatencyMS: 30,
				Byok:      nil,
			},
			{
				Provider:  "anthropic",
				Status:    "success",
				StartMS:   60,
				LatencyMS: 90,
				TTFCMS:    new(uint32(70)),
				TTFTMS:    new(uint32(80)),
				TTFATMS:   new(uint32(85)),
				Byok:      &credentialID,
			},
		}, Usage: billing.RequestUsage{UpstreamCostUSD: "100",
			BilledCostUSD: "2"},
	}

	metadata := stogas.FinalMetadata(&stogas.State{Resolution: testResolution(), FinalEvent: event})
	timing := metadata.Performance
	if timing.TotalMS != 180 || timing.GatewayUS != 21000 || timing.RateLimitWaitMS != 4 {
		t.Fatalf("proof timing = %#v, want total=180 gateway=21000 wait=4", timing)
	}
	// The calls carry the provider time, as in the record.
	calls := metadata.ProviderAttempts
	if len(calls) != 2 || calls[0].StartMS != 10 || calls[1].StartMS+calls[1].LatencyMS != 150 || calls[0].TTFCMS != nil ||
		*calls[1].TTFCMS != 70 || *calls[1].TTFTMS != 80 || *calls[1].TTFATMS != 85 {
		t.Fatalf("proof calls = %#v", calls)
	}
	for _, at := range []*uint32{timing.TTFTMS, timing.TTFATMS} {
		if at == nil || *at != 150 {
			t.Fatalf("proof first token and answer = %v %v, want 150", timing.TTFTMS, timing.TTFATMS)
		}
	}
}

// A receipt signs one hash of the policy list that the request log carries. Verifiers
// recompute it from the scope, ID and content hash of each entry, in RFC 8785 form, and the
// request's own policy has a null ID.
func TestFinalMetadataNamesTheLoggedPolicyList(t *testing.T) {
	versions := billing.LoggedPolicyVersions{
		{Scope: "organization", ID: "org<&>", Revision: 7, SHA512: strings.Repeat("a", 128)},
		{Scope: "key", ID: "key", Revision: 1, SHA512: strings.Repeat("b", 128)},
	}
	versions = *versions.WithRequest(strings.Repeat("c", 128))
	event := &billing.RequestEvent{PolicyVersions: &versions, Usage: billing.RequestUsage{UpstreamCostUSD: "0", BilledCostUSD: "0"}}
	metadata := stogas.FinalMetadata(&stogas.State{Resolution: testResolution(), FinalEvent: event})
	want := sha512.Sum512([]byte(`[{"id":"org<&>","scope":"organization","sha512":"` + strings.Repeat("a", 128) +
		`"},{"id":"key","scope":"key","sha512":"` + strings.Repeat("b", 128) +
		`"},{"id":null,"scope":"request","sha512":"` + strings.Repeat("c", 128) + `"}]`))
	if metadata.PolicyVersionsSHA512 != hex.EncodeToString(want[:]) {
		t.Fatalf("receipt policy hash = %q", metadata.PolicyVersionsSHA512)
	}
	event.PolicyVersions = nil
	if metadata := stogas.FinalMetadata(&stogas.State{Resolution: testResolution(), FinalEvent: event}); metadata.PolicyVersionsSHA512 != "" {
		t.Fatal("a request without policies named a policy hash")
	}
}
