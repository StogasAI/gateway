package billing

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing"
)

func TestParseSignedAPIKey(t *testing.T) {
	secret := "test-token-pepper"
	keyID := "019de515-eabf-7c0e-89bd-400629a79580"
	organizationID := "019de516-7df8-71d6-80e4-3c62090d4e94"
	userID := "019de516-b10f-786f-97f8-b95c71dfe1b6"
	rawKey := testSignedAPIKey(t, secret, keyID, organizationID, userID, "", apiKeyVersion)

	claims, err := parseSignedAPIKey(rawKey, secret)
	if err != nil {
		t.Fatalf("parseSignedAPIKey returned error: %v", err)
	}
	if claims.KeyID != keyID || claims.OrganizationID != organizationID || claims.ResponsibleID != userID {
		t.Fatalf("claims = %#v", claims)
	}
	if claims.MemberFolderID != nil {
		t.Fatalf("member folder = %#v", claims)
	}
	if claims.FormatVersion != apiKeyVersion {
		t.Fatalf("FormatVersion = %d, want %d", claims.FormatVersion, apiKeyVersion)
	}

	tamperedIndex := len(apiKeyPrefix) + 10
	tamperedChar := byte('A')
	if rawKey[tamperedIndex] == tamperedChar {
		tamperedChar = 'B'
	}
	tamperedKey := rawKey[:tamperedIndex] + string(tamperedChar) + rawKey[tamperedIndex+1:]
	if _, err := parseSignedAPIKey(tamperedKey, secret); err == nil {
		t.Fatal("parseSignedAPIKey accepted a tampered key")
	}
}

// Control and the monitor compute the same fingerprints; these vectors appear
// in their tests too.
func TestAPIKeyPepperFingerprint(t *testing.T) {
	for pepper, want := range map[string]string{
		"test-pepper-0123456789abcdef0123456789":  "e3a76ccf41e688ec",
		"another-pepper-0123456789abcdef01234567": "a9353af22703edf8",
	} {
		if got := apiKeyPepperFingerprint(pepper); got != want {
			t.Fatalf("fingerprint of %q = %s, want %s", pepper, got, want)
		}
	}
	service := &Service{apiKeyPepperFingerprint: apiKeyPepperFingerprint("test-pepper-0123456789abcdef0123456789")}
	if got := service.Diagnostics().APIKeyPepperFingerprint; got != "e3a76ccf41e688ec" {
		t.Fatalf("diagnostics fingerprint = %q", got)
	}
}

func TestParseGrantSignedAPIKey(t *testing.T) {
	secret := "test-token-pepper"
	keyID := "019de515-eabf-7c0e-89bd-400629a79580"
	organizationID := "019de516-7df8-71d6-80e4-3c62090d4e94"
	userID := "019de516-b10f-786f-97f8-b95c71dfe1b6"
	memberFolderID := "019de516-c9ac-79cf-b701-4cf1b21f0a8c"
	rawKey := testSignedAPIKey(t, secret, keyID, organizationID, userID, memberFolderID, apiKeyVersion)

	claims, err := parseSignedAPIKey(rawKey, secret)
	if err != nil {
		t.Fatalf("parseSignedAPIKey returned error: %v", err)
	}
	if claims.MemberFolderID == nil || *claims.MemberFolderID != memberFolderID {
		t.Fatalf("claims = %#v", claims)
	}
}

func TestParseSignedAPIKeyRejectsWrongVersion(t *testing.T) {
	secret := "test-token-pepper"
	rawKey := testSignedAPIKey(
		t,
		secret,
		"019de515-eabf-7c0e-89bd-400629a79580",
		"019de516-7df8-71d6-80e4-3c62090d4e94",
		"019de516-b10f-786f-97f8-b95c71dfe1b6",
		"",
		apiKeyVersion+1)

	if _, err := parseSignedAPIKey(rawKey, secret); err == nil {
		t.Fatal("expected version mismatch to be rejected")
	}
}

func TestParseSignedAPIKeyRejectsZeroIssuanceEntropy(t *testing.T) {
	secret := "test-token-pepper"
	rawKey := testSignedAPIKey(
		t,
		secret,
		"019de515-eabf-7c0e-89bd-400629a79580",
		"019de516-7df8-71d6-80e4-3c62090d4e94",
		"019de516-b10f-786f-97f8-b95c71dfe1b6",
		"",
		apiKeyVersion)
	rawKey = resignTestAPIKey(t, secret, rawKey, func(payload []byte) { clear(payload[68:84]) })

	if _, err := parseSignedAPIKey(rawKey, secret); err == nil {
		t.Fatal("expected zero issuance entropy to be rejected")
	}
}

func testSignedAPIKey(t testing.TB, secret string, keyID string, organizationID string, userID string, memberFolderID string, version uint32) string {
	t.Helper()
	payload := make([]byte, apiKeyPayloadBytes)
	binary.BigEndian.PutUint32(payload[0:4], version)
	keyUUID := uuid.MustParse(keyID)
	organizationUUID := uuid.MustParse(organizationID)
	userUUID := uuid.MustParse(userID)
	copy(payload[4:20], keyUUID[:])
	copy(payload[20:36], organizationUUID[:])
	copy(payload[36:52], userUUID[:])
	if memberFolderID != "" {
		folderUUID := uuid.MustParse(memberFolderID)
		copy(payload[52:68], folderUUID[:])
	}
	for index := 68; index < apiKeyPayloadBytes; index++ {
		payload[index] = byte(index - 67)
	}
	return signTestAPIKeyPayload(secret, payload)
}

// resignTestAPIKey changes a signed key's payload and signs it again.
func resignTestAPIKey(t testing.TB, secret string, rawKey string, change func(payload []byte)) string {
	t.Helper()
	body, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(rawKey, apiKeyPrefix))
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	payload := body[:apiKeyPayloadBytes:apiKeyPayloadBytes]
	change(payload)
	return signTestAPIKeyPayload(secret, payload)
}

func signTestAPIKeyPayload(secret string, payload []byte) string {
	hasher := hmac.New(sha512.New, []byte(secret))
	_, _ = hasher.Write(payload)
	return apiKeyPrefix + base64.RawURLEncoding.EncodeToString(append(payload, hasher.Sum(nil)[:apiKeyMACBytes]...))
}

func TestParseUSDRejectsNoncanonicalOrOutOfRangeValues(t *testing.T) {
	for _, value := range []string{
		"",
		"abc",
		"-1",
		"+1",
		" 1",
		"1 ",
		"01",
		"1000000000000000000000000000001",
	} {
		t.Run(value, func(t *testing.T) {
			if _, err := ParseUSD(value); err == nil {
				t.Fatalf("ParseUSD(%q) succeeded", value)
			}
		})
	}

	for _, value := range []string{"0", "1", maximumUSD} {
		t.Run("valid_"+value, func(t *testing.T) {
			parsed, err := ParseUSD(value)
			if err != nil {
				t.Fatalf("ParseUSD(%q) returned error: %v", value, err)
			}
			if parsed.String() != value {
				t.Fatalf("ParseUSD(%q) = %s", value, parsed)
			}
		})
	}
}

func TestParseDatabaseMoneyRejectsMissingOrMalformedValues(t *testing.T) {
	if _, err := parseDatabaseMoney(nil, "authorized billed cost"); err == nil {
		t.Fatal("parseDatabaseMoney accepted a missing amount")
	}
	malformed := "invalid"
	if _, err := parseDatabaseMoney(&malformed, "authorized billed cost"); err == nil {
		t.Fatal("parseDatabaseMoney accepted a malformed amount")
	}
}

func TestEncodeRequestLogDefaultsPricing(t *testing.T) {
	payload, err := encodeRequestRow(&RequestEvent{SchemaVersion: RequestLogSchemaVersion, RequestID: "request"})
	if err != nil {
		t.Fatalf("encodeRequestRow returned error: %v", err)
	}

	decoded := map[string]any{}
	if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if _, exists := decoded["meter_quantities"]; exists {
		t.Fatal("meter_quantities must not duplicate pricing quantities")
	}
	if _, exists := decoded["hold_params_hash"]; exists {
		t.Fatal("a rejection has no hold binding")
	}
	pricing, ok := decoded["usage"].(map[string]any)["meters"].(map[string]any)
	if !ok || len(pricing) != 0 {
		t.Fatalf("pricing = %#v, want empty object", decoded["usage"].(map[string]any)["meters"])
	}
}

// Settlement checks the hold binding and removes it before storing the log.
func TestEncodeRequestLogCarriesTheHoldBinding(t *testing.T) {
	hash := strings.Repeat("a", 128)
	event := testGatewayRequestEvent()
	row, err := encodeRequestRow(&event)
	if err != nil {
		t.Fatal(err)
	}
	payload := withHoldParamsHash(row, hash)
	var wire map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &wire); err != nil {
		t.Fatal(err)
	}
	if string(wire["hold_params_hash"]) != `"`+hash+`"` || string(wire["request_id"]) != `"request-1"` {
		t.Fatalf("settlement log lost its hold binding or event fields: %s", payload)
	}
}

func TestRequestLogRejectsUnsupportedSchemaVersions(t *testing.T) {
	for _, version := range []uint8{0, 2} {
		event := testGatewayRequestEvent()
		event.SchemaVersion = version
		if _, err := encodeRequestRow(&event); err == nil {
			t.Fatalf("encoded unsupported version %d", version)
		}
	}
}

func TestNewRequestEventPreservesSettledPricingAudit(t *testing.T) {
	startedAt := time.Now().Add(-25 * time.Millisecond)
	memberFolderID := "019de515-eabf-7c0e-89bd-400629a79580"
	event := mustNewRequestEvent(t, EventInput{
		Authorization: &Authorization{AuthorizedBilledCostUSD: mustUSD("10"), MemberFolderID: &memberFolderID, RequestID: "request-1"},
		FirstTokenAt:  startedAt.Add(8 * time.Millisecond),
		RequestType:   string(schemas.ChatCompletionStreamRequest),
		Meters: EventMeters{
			"input_tokens": PricedMeter("1", "per_1m_tokens", "2000000", "2"),
		},
		Processing:       processing.Metrics{Redaction: &processing.RedactionMetrics{ItemsRedacted: 2, DurationUS: 17}},
		ProviderAttempts: []ProviderAttemptInput{{Provider: "openai", StartedAt: startedAt}},
		StartedAt:        startedAt,
	})

	if *event.Usage.Meters["input_tokens"].RateUSD != "2000000" {
		t.Fatalf("expected settled pricing audit, got %#v", event.Usage.Meters)
	}
	if event.Performance.TTFTMS == nil || *event.Performance.TTFTMS != 8 {
		t.Fatalf("expected request TTFT, got %#v", event.Performance.TTFTMS)
	}
	if event.MemberFolderID == nil || *event.MemberFolderID != memberFolderID {
		t.Fatalf("expected member folder attribution, got %#v", event.MemberFolderID)
	}
	if event.Processing.Redaction == nil ||
		event.Processing.Redaction.ItemsRedacted != 2 ||
		event.Processing.Redaction.DurationUS != 17 {
		t.Fatalf("expected processing metrics, got %#v", event.Processing)
	}
}

// A request's row says how it proved its key, and which workload identity it used.
func TestRequestEventsNameHowTheRequestProvedItsKey(t *testing.T) {
	startedAt := time.Now().Add(-25 * time.Millisecond)
	identity := "019de515-eabf-7c0e-89bd-400629a79581"
	for _, test := range []struct {
		token                    *TokenCredential
		authentication, workload string
	}{
		{nil, "secret", ""},
		{&TokenCredential{KeyID: "key", WorkloadIdentityID: identity, WorkloadIssuer: "https://gitlab.com"}, "workload", identity},
		{&TokenCredential{KeyID: "key", ActorUserID: "member", SessionID: "session"}, "dashboard", ""},
	} {
		event := mustNewRequestEvent(t, EventInput{
			Authorization: &Authorization{AuthorizedBilledCostUSD: mustUSD("10"), RequestID: "request-1"},
			RequestType:   string(schemas.ChatCompletionRequest),
			Token:         test.token,
			StartedAt:     startedAt,
		})
		raw, _ := json.Marshal(event)
		if event.Authentication != test.authentication || event.WorkloadIdentityID != test.workload ||
			!strings.Contains(string(raw), `"authentication":"`+test.authentication+`","workload_identity_id":"`+test.workload+`"`) {
			t.Errorf("%s: row %s", test.authentication, raw)
		}
	}
}

// A request that no report-only rule would have refused logs an empty list, and the request's own
// policy has no ID, as in policy_versions.
func TestRequestEventsLogReportOnlyRefusals(t *testing.T) {
	startedAt := time.Now().Add(-25 * time.Millisecond)
	input := EventInput{
		Authorization:    &Authorization{AuthorizedBilledCostUSD: mustUSD("10"), RequestID: "request-1"},
		RequestType:      string(schemas.ChatCompletionRequest),
		ProviderAttempts: []ProviderAttemptInput{{Provider: "openai", StartedAt: startedAt}},
		StartedAt:        startedAt,
	}
	for _, test := range []struct {
		refusals []ReportOnlyRule
		want     string
	}{
		{want: `"report_only_rules":[]`},
		{
			refusals: []ReportOnlyRule{
				{Scope: policy.FolderScope, ID: "019de515-eabf-7c0e-89bd-400629a79580", Rule: "eu_only", Code: "country_denied"},
				{Scope: policy.RequestScope, Rule: "trial", Code: "model_unavailable"},
			},
			want: `"report_only_rules":[{"scope":"folder","id":"019de515-eabf-7c0e-89bd-400629a79580","rule":"eu_only","code":"country_denied"},{"scope":"request","id":null,"rule":"trial","code":"model_unavailable"}]`,
		},
	} {
		input.ReportOnlyRules = test.refusals
		raw, err := json.Marshal(mustNewRequestEvent(t, input))
		if err != nil || !strings.Contains(string(raw), test.want) {
			t.Fatalf("event %s lacks %s: %v", raw, test.want, err)
		}
	}
}

func TestBilledRequestCostUsesFullManagedCostAndCeilingFeeForBYOK(t *testing.T) {
	managed := &Authorization{UpstreamByok: "stogas", ByokFeeBPS: 200}
	byok := &Authorization{UpstreamByok: "0198f4cc-6c25-8000-8000-000000000001", ByokFeeBPS: 200}
	discounted := &Authorization{UpstreamByok: byok.UpstreamByok, ByokFeeBPS: 50}
	free := &Authorization{UpstreamByok: byok.UpstreamByok}
	for _, tc := range []struct {
		name          string
		authorization *Authorization
		upstream      string
		want          string
	}{
		{name: "managed", authorization: managed, upstream: "101", want: "101"},
		{name: "BYOK zero", authorization: byok, upstream: "0", want: "0"},
		{name: "BYOK minimum nonzero", authorization: byok, upstream: "0.000000000000000000000000000000000001", want: "0.000000000000000000000000000000000001"},
		{name: "BYOK exact", authorization: byok, upstream: "100", want: "2"},
		{name: "BYOK rounds up", authorization: byok, upstream: "101", want: "2.02"},
		{name: "BYOK larger", authorization: byok, upstream: "999", want: "19.98"},
		{name: "BYOK at the organization's own fee", authorization: discounted, upstream: "51", want: "0.255"},
		{name: "BYOK own fee rounds up", authorization: discounted, upstream: "0.000000000000000000000000000000000001", want: "0.000000000000000000000000000000000001"},
		{name: "BYOK without a fee", authorization: free, upstream: "101", want: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := calculateBilledCostUSD(tc.authorization, mustUSDTest(t, tc.upstream)).String(); got != tc.want {
				t.Fatalf("calculateBilledCostUSD(%q) = %q, want %q", tc.upstream, got, tc.want)
			}
		})
	}
}

func TestNewRequestEventKeepsCacheEconomicsIndependentFromCustomerBilling(t *testing.T) {
	upstreamSavings := "90"
	for _, tc := range []struct {
		name           string
		authorization  *Authorization
		wantBilledCost string
	}{
		{
			name:           "managed",
			authorization:  &Authorization{UpstreamByok: "stogas"},
			wantBilledCost: "101",
		},
		{
			name:           "BYOK",
			authorization:  &Authorization{UpstreamByok: "0198f4cc-6c25-8000-8000-000000000001", ByokFeeBPS: 200},
			wantBilledCost: "2.02",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := mustNewRequestEvent(t, EventInput{
				UpstreamCostUSD:     "101",
				Authorization:       tc.authorization,
				CacheReadSavingsUSD: &upstreamSavings,
				ProviderAttempts:    []ProviderAttemptInput{{Provider: "openai"}},
			})
			if event.Usage.BilledCostUSD != tc.wantBilledCost ||
				event.Usage.CacheReadSavingsUSD == nil || *event.Usage.CacheReadSavingsUSD != "90" {
				t.Fatalf("unexpected cache savings projection: %#v", event)
			}
		})
	}
}

func TestNewRequestEventUsesProviderClockAndClampsItToTotal(t *testing.T) {
	now := time.Now()
	startedAt := now.Add(-100 * time.Millisecond)
	providerStartedAt := now.Add(-60 * time.Millisecond)
	providerCompletedAt := now.Add(-20 * time.Millisecond)
	event := mustNewRequestEvent(t, EventInput{
		Authorization:    &Authorization{RequestID: "request-1"},
		ClientStoppedAt:  now.Add(-55 * time.Millisecond),
		ProviderAttempts: []ProviderAttemptInput{{Provider: "openai", StartedAt: providerStartedAt, CompletedAt: providerCompletedAt}},
		StartedAt:        startedAt,
	})
	if event.Performance.TotalMS < 90 {
		t.Fatalf("total time should begin at request admission, got %dms", event.Performance.TotalMS)
	}
	providerTime := event.ProviderAttempts[0].LatencyMS
	if providerTime < 35 || providerTime > 45 || event.ProviderAttempts[0].StartMS != 40 {
		t.Fatalf("provider attempt should use the request clock, got %#v", event.ProviderAttempts[0])
	}
	if event.ClientStopMS == nil || *event.ClientStopMS < 40 || *event.ClientStopMS > 50 {
		t.Fatalf("client stop time should use the request clock, got %#v", event.ClientStopMS)
	}
	if event.ProviderAttempts[0].StartMS+providerTime > event.Performance.TotalMS {
		t.Fatalf("provider duration exceeds the request clock: %#v", event)
	}

	event = mustNewRequestEvent(t, EventInput{
		Authorization:   &Authorization{RequestID: "request-2"},
		Meters:          EventMeters{"input_text_bytes": {Quantity: "12"}},
		UpstreamCostUSD: "2",
		StartedAt:       startedAt,
	})
	if len(event.ProviderAttempts) != 0 {
		t.Fatalf("a request that never started a provider has attempts: %#v", event.ProviderAttempts)
	}
	if len(event.Usage.Meters) != 0 || event.Usage.UpstreamCostUSD != "0" || event.Usage.BilledCostUSD != "0" {
		t.Fatalf("a request that never started a provider has usage: %#v", event.Usage)
	}

	event = mustNewRequestEvent(t, EventInput{
		Authorization:   &Authorization{RequestID: "request-client-stop-clamp"},
		ClientStoppedAt: now.Add(time.Hour),
		StartedAt:       startedAt,
	})
	if event.ClientStopMS == nil || *event.ClientStopMS != event.Performance.TotalMS {
		t.Fatalf("client stop time must not exceed total time: stop=%#v total=%d", event.ClientStopMS, event.Performance.TotalMS)
	}
}

func TestNewRequestEventProjectsSequentialProviderAttempts(t *testing.T) {
	base := time.Now().UTC().Add(-time.Second)
	statusCode := 502
	response := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "provider-request"}}
	event := mustNewRequestEvent(t, EventInput{
		Authorization: &Authorization{
			ProviderKey: "openai",
			RequestID:   "request-retry",
		},
		ProviderAttempts: []ProviderAttemptInput{
			{
				Provider:    "openai",
				Byok:        ManagedUpstreamByok,
				StartedAt:   base.Add(10 * time.Millisecond),
				CompletedAt: base.Add(40 * time.Millisecond),
				Error: &schemas.BifrostError{
					StatusCode: &statusCode,
					Error:      &schemas.ErrorField{Message: "upstream unavailable"},
				},
			},
			{
				Provider:    "anthropic",
				Byok:        "0198f4cc-6c25-8000-8000-000000000001",
				StartedAt:   base.Add(55 * time.Millisecond),
				CompletedAt: base.Add(145 * time.Millisecond),
				Response:    response,
			},
		},
		RequestType:  string(schemas.ChatCompletionStreamRequest),
		StartedAt:    base,
		FirstTokenAt: base.Add(145 * time.Millisecond),
	})

	if len(event.ProviderAttempts) != 2 {
		t.Fatalf("provider attempts = %#v, want two attempts", event.ProviderAttempts)
	}
	if event.ProviderAttempts[0].StartMS != 10 || event.ProviderAttempts[0].LatencyMS != 30 ||
		event.ProviderAttempts[1].StartMS != 55 || event.ProviderAttempts[1].LatencyMS != 90 {
		t.Fatalf("provider attempt timings = %#v", event.ProviderAttempts)
	}
	if event.ProviderAttempts[0].Byok != nil || event.ProviderAttempts[1].Byok == nil ||
		*event.ProviderAttempts[1].Byok != "0198f4cc-6c25-8000-8000-000000000001" {
		t.Fatalf("provider attempt credentials = %#v", event.ProviderAttempts)
	}
	if event.ProviderAttempts[0].Status != "provider_error" || event.ProviderAttempts[1].Status != "success" {
		t.Fatalf("provider attempt statuses = %#v", event.ProviderAttempts)
	}
	if first, last := event.ProviderAttempts[0], event.ProviderAttempts[1]; last.StartMS+last.LatencyMS-first.StartMS != 135 {
		t.Fatalf("provider calls = %#v, want 135 ms from the first start to the last end", event.ProviderAttempts)
	}
	if event.Performance.TTFTMS == nil || *event.Performance.TTFTMS != 145 {
		t.Fatalf("TTFT = %#v, want 145", event.Performance.TTFTMS)
	}

	singleAttempt := mustNewRequestEvent(t, EventInput{
		Authorization:    &Authorization{ProviderKey: "openai", RequestID: "request-single"},
		ProviderAttempts: []ProviderAttemptInput{{Provider: "anthropic", StartedAt: base.Add(20 * time.Millisecond), CompletedAt: base.Add(21 * time.Millisecond)}},
		FirstTokenAt:     base.Add(7 * time.Millisecond),
		RequestType:      string(schemas.ChatCompletionStreamRequest),
		StartedAt:        base,
	})
	if len(singleAttempt.ProviderAttempts) != 1 || singleAttempt.ProviderAttempts[0].Provider != "anthropic" || singleAttempt.ProviderAttempts[0].LatencyMS != 1 {
		t.Fatalf("single observed attempt was not preserved: %#v", singleAttempt.ProviderAttempts)
	}
	if got := singleAttempt.Performance.TTFTMS; got == nil || *got != 7 {
		t.Fatalf("single observed attempt lost request TTFT: %#v", got)
	}
}

func mustNewRequestEvent(t testing.TB, input EventInput) RequestEvent {
	t.Helper()
	event, err := NewRequestEvent(input)
	if err != nil {
		t.Fatalf("NewRequestEvent returned error: %v", err)
	}
	return event
}

func TestEncodeRequestLogRejectsOversizedPayload(t *testing.T) {
	event := testGatewayRequestEvent()
	event.GatewayVersion = strings.Repeat("v", requestLogMaxEventBytes)
	if _, err := encodeRequestRow(&event); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized gateway request event error = %v, want bounded-payload rejection", err)
	}
}

// A record names the attested instance of a call by whole digests, which a reader can compare with
// the provider's evidence. A value over the bound is left out, never cut.
func TestRecordHoldsWholeAttestationDigests(t *testing.T) {
	key, measurement := sha512.Sum512([]byte("key")), sha512.Sum512([]byte("measurement"))
	facts := chutese2ee.Instance{
		ID: uuid.NewString(), EncryptionKeySHA512: hex.EncodeToString(key[:]), MeasurementSHA512: hex.EncodeToString(measurement[:]),
	}.Facts()
	if recorded := providerAttestation(facts); len(facts) != 3 || !maps.Equal(recorded, facts) {
		t.Fatalf("recorded %v of %v", recorded, facts)
	}
	facts["measurement_sha512"] += "0"
	if recorded := providerAttestation(facts); len(recorded) != 2 || recorded["measurement_sha512"] != "" {
		t.Fatalf("recorded %v of a value over the bound", recorded)
	}
}

// A log that does not fit, or that its batch's signature cannot cover, makes the gateway
// refuse new requests, so the largest log that clients and providers can cause must fit and
// sign. Every field holds its largest value. Strings are quotes, which JSON writes as two bytes each,
// where boundedTelemetryValue lets them through. A request records fewer than 25 meters with today's catalog.
func TestLargestRequestLogFitsTheLimit(t *testing.T) {
	quotes, plain := func(n int) string { return strings.Repeat(`"`, n) }, func(n int) string { return strings.Repeat("p", n) }
	policyName := strings.Repeat("p", 48)
	setting, usd, count := plain(maxParamBytes), "9"+strings.Repeat("9", money.Precision-money.Scale-1)+"."+strings.Repeat("9", money.Scale), uint32(1<<32-1)
	integer, number, flag := maxExactJSONInteger, -1.2345678901234567e-300, true
	include := make([]string, maxParamValues)
	for i := range include {
		include[i] = setting
	}
	event := RequestEvent{
		SchemaVersion: RequestLogSchemaVersion, RequestID: uuid.NewString(), CreatedAt: "2026-10-16T12:00:00.000Z", LastRequestAt: "2026-10-16T12:00:00.000Z",
		RequestCount: count, APIKeyID: uuid.NewString(),
		GatewayError:   &EventError{Code: "upstream_authentication_failed", Status: 599, Policy: PolicyName{policy.OrganizationScope, uuid.NewString()}, Rule: policyName, Limit: policyName, Each: "member"},
		MemberFolderID: new(uuid.NewString()), MemberID: uuid.NewString(), OrganizationID: uuid.NewString(), Interface: "chat_completions", Stream: true,
		RequestParams: RequestParams{
			MaxOutputTokens: &integer, ReasoningEnabled: &flag, ReasoningEffort: setting, ReasoningMaxTokens: &integer, ReasoningSummary: setting,
			ReasoningDisplay: setting, TaskBudgetTokens: &integer, Temperature: &number, TopP: &number, TopK: &integer, FrequencyPenalty: &number,
			PresencePenalty: &number, RepetitionPenalty: &number, Seed: &integer, Logprobs: &flag, TopLogprobs: &integer, Verbosity: setting,
			ResponseFormat: setting, Include: include, ToolChoice: setting, ParallelToolCalls: &flag, MaxToolCalls: &integer, Truncation: setting,
			CyberAccessProgram: "daybreak_blue", HostedTools: []string{"web_search", "web_fetch"}, ToolCount: &count, PromptCaching: "1h", ServiceTier: setting,
			ProviderState: []string{"store", "previous_response_id", "conversation", "vector_store_ids", "container", "image_generation_call"},
		},
		Authentication: "workload", WorkloadIdentityID: uuid.NewString(),
		SessionID: quotes(MaxSessionIDBytes), TraceID: strings.Repeat("f", 32), Metadata: map[string]string{},
		AppTitle: quotes(MaxMetadataValueBytes), AppURL: quotes(MaxMetadataValueBytes), UserAgent: plain(MaxUserAgentBytes),
		AgentID: quotes(MaxSessionIDBytes), ParentAgentID: quotes(MaxSessionIDBytes), AgentName: quotes(MaxSessionIDBytes),
		Transport: policy.TransportAttestedTLS, KeyExchange: policy.KeyExchangeMLKEM1024X448SNTRUP1277, ClientCountry: location.Unknown, ClientStopMS: &count, CatalogVersion: new(uint64(maxExactJSONInteger)),
		PolicyVersions: &LoggedPolicyVersions{}, NodeID: strings.Repeat("f", 64), GatewayVersion: "v" + strings.Repeat("9", 31),
		Performance: RequestPerformance{TotalMS: count, GatewayUS: count, RateLimitWaitMS: count, TTFTMS: &count, TTFATMS: &count},
		Usage:       RequestUsage{UpstreamCostUSD: usd, BilledCostUSD: usd, CacheReadSavingsUSD: &usd, CacheWriteOverheadUSD: &usd, Meters: EventMeters{}},
		Processing: processing.Metrics{TextExtraction: &processing.TextExtractionMetrics{FilesExtracted: count, DurationUS: count},
			Redaction: &processing.RedactionMetrics{ItemsRedacted: count, ResponseItemsRedacted: count, ItemsRestored: count, ItemsFlagged: count,
				ResponseItemsFlagged: count, DurationUS: count, FirstTokenDelayUS: count, ResponseDurationUS: count},
			Export: &processing.ExportMetrics{DurationUS: count},
			Classification: &processing.ClassificationMetrics{Language: &processing.LanguageMetrics{Input: "unknown", Output: "unknown"},
				HiddenCharacters: &processing.HiddenCharactersMetrics{Input: count, Output: &count}, DurationUS: count},
			Pacing:          &processing.PacingMetrics{FirstTokenDelayUS: count},
			ResponseHealing: &processing.ResponseHealingMetrics{Repaired: count, DurationUS: count},
			Screening: &processing.ScreeningMetrics{Calls: count, FailedCalls: count, DurationUS: count, FirstTokenDelayUS: count, ResponseDurationUS: count,
				LastFailure: &processing.ScreeningFailure{Reason: processing.InvalidAnswer, Status: 599}},
			Instructions: &processing.InstructionsMetrics{Bytes: count}},
		LogBatch:           &LogPosition{Sequence: count, Index: count},
		ReceiptCommitments: &ReceiptCommitments{Request: strings.Repeat("f", 128), Response: strings.Repeat("f", 128), Events: strings.Repeat("f", 128)},
	}
	// A request names at most 33 models, its first one and a list of 32.
	for range 33 {
		event.RequestedModels = append(event.RequestedModels, plain(MaxRequestedModelsBytes/33-len(`""`)))
	}
	for range MaxReportOnlyRules {
		event.ReportOnlyRules = append(event.ReportOnlyRules, ReportOnlyRule{
			Scope: policy.OrganizationScope, ID: uuid.NewString(), Rule: policyName, Code: strings.Repeat("e", outcome.MaxCodeBytes),
		})
	}
	// A request tries at most three candidates.
	for range 3 {
		event.SkippedCandidates = append(event.SkippedCandidates, SkippedCandidate{
			Deployment: strings.Repeat("d", 128), Byok: new(uuid.NewString()), EventError: *event.GatewayError,
		})
	}
	// A log lists at most customerkey.MaxRequestKeys roots, needed and missing together.
	for i := range customerkey.MaxRequestKeys {
		if i%2 == 0 {
			event.EncryptionKeyIDs = append(event.EncryptionKeyIDs, fmt.Sprintf("%0128x", i))
		} else {
			event.MissingEncryptionKeyIDs = append(event.MissingEncryptionKeyIDs, fmt.Sprintf("%0128x", i))
		}
	}
	for i := range MaxMetadataEntries {
		event.Metadata[quotes(MaxMetadataKeyBytes-2)+fmt.Sprintf("%02d", i)] = quotes(MaxMetadataValueBytes)
	}
	event.Metadata = largestPolicyMetadata(t, quotes).Record(event.Metadata)
	// The organization, the folders, the key and the request itself can have models classify it.
	for range (policy.MaxFolderSources + 3) * policy.MaxModelClassifiers {
		event.Processing.Classification.Requests = append(event.Processing.Classification.Requests, processing.ClassifierRequest{
			ID: uuid.NewString(), Error: strings.Repeat("e", outcome.MaxCodeBytes),
		})
	}
	// Every saved policy that a request can have, and the request's own, each as long as a saved one.
	for range policy.MaxSources + 1 {
		*event.PolicyVersions = append(*event.PolicyVersions, LoggedPolicyVersion{
			Scope: "credential", ID: uuid.NewString(), Revision: 1<<31 - 1, SHA512: strings.Repeat("f", 128),
		})
	}
	// Today's catalog names at most one company that a deployment shares content with, and a
	// few account options. The log allows four companies and six options of 32 bytes each.
	const companyCount, optionCount, nameBytes = 4, 6, 32
	accountOptions := make([]string, optionCount)
	for i := range accountOptions {
		accountOptions[i] = fmt.Sprintf("%0*d", nameBytes, i)
	}
	companies := make([]string, companyCount)
	for i := range companies {
		companies[i] = fmt.Sprintf("%0*d", nameBytes, i)
	}
	dataHandling, err := json.Marshal(map[string]any{
		"processingLocation": strings.Repeat("l", nameBytes), "storageLocation": strings.Repeat("l", nameBytes),
		"endToEndEncrypted": true, "retentionDays": maxExactJSONInteger, "trainingUse": true, "zeroDataRetention": true, "tee": true,
		"teeVerified": true, "isolatedPromptCache": true, "sharedWith": companies, "certifications": append(slices.Clone(policy.Certifications), "hipaa"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var droppedParams []string
	for name, canLack := range policy.RequestParams {
		if canLack {
			droppedParams = append(droppedParams, name)
		}
	}
	for range 12 {
		status := 599
		event.ProviderAttempts = append(event.ProviderAttempts, ProviderAttempt{
			CatalogChainHash: NullableString("sha512:" + strings.Repeat("f", 128)), ResolvedCatalogChainHash: NullableString("sha512:" + strings.Repeat("e", 128)),
			// The catalog's IDs have at most 128 characters.
			Deployment: NullableString(strings.Repeat("d", 128)),
			Provider:   NullableString(plain(maxProviderNameBytes)), Status: "context_length_exceeded", StatusCode: &status, ErrorCode: NullableString(strings.Repeat("e", outcome.MaxCodeBytes)),
			StartMS: count, LatencyMS: count, TTFCMS: &count, TTFTMS: &count, TTFATMS: &count,
			OutputObserved: true, ProviderRequestID: NullableString(plain(maxProviderRequestIDBytes)), ProviderResponseID: NullableString(plain(maxProviderResponseIDBytes)),
			ProviderModel: NullableString(plain(maxProviderModelBytes)), FinishReason: NullableString(plain(maxProviderReasonBytes)),
			ProviderAttestation: map[string]string{
				strings.Repeat("a", maxProviderAttestationNameBytes): strings.Repeat("f", maxProviderAttestationValueBytes), strings.Repeat("b", maxProviderAttestationNameBytes): strings.Repeat("f", maxProviderAttestationValueBytes),
				strings.Repeat("c", maxProviderAttestationNameBytes): strings.Repeat("f", maxProviderAttestationValueBytes),
			},
			DroppedParams: droppedParams, CappedParams: []string{"max_output_tokens", "reasoning_effort", "reasoning_max_tokens"},
			Byok: new(uuid.NewString()), ReservedCapacity: true, AccountOptions: accountOptions, DataHandling: dataHandling,
		})
	}
	for i := range MaxEventMeters {
		rate := strings.Repeat("r", 64)
		event.Usage.Meters[fmt.Sprintf("%064d", i)] = EventMeter{Quantity: "18446744073709551615", RateKey: &rate, RateUSD: &usd, USD: &usd}
	}
	for i := range MaxLoggedToolCalls {
		event.Performance.ToolCalls = append(event.Performance.ToolCalls, ToolCall{
			Type: "mcp_approval_request", Name: strings.Repeat("n", maxToolCallNameBytes), Namespace: strings.Repeat("c", maxToolCallNameBytes),
			Server: strings.Repeat("s", maxToolCallNameBytes), StartMS: &count, LatencyMS: &count,
			CallID: fmt.Sprintf("%0*d", maxToolCallIDBytes, i),
		})
		event.Performance.AnsweredCalls = append(event.Performance.AnsweredCalls, fmt.Sprintf("%0*d", maxToolCallIDBytes, i))
	}
	for i := range MaxLoggedTools {
		event.RequestParams.Tools = append(event.RequestParams.Tools, Tool{
			Type: strings.Repeat("t", maxToolTypeBytes), Name: fmt.Sprintf("%0*d", maxToolCallNameBytes, i), Namespace: strings.Repeat("c", maxToolCallNameBytes),
		})
	}
	if empty := emptyFields(reflect.ValueOf(event), "event"); len(empty) > 0 {
		t.Fatalf("the largest log leaves fields empty: %s", strings.Join(empty, ", "))
	}
	row, err := encodeRequestRow(&event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.LogRowLeaf([]byte(row)); err != nil {
		t.Fatalf("the largest log cannot be signed: %v", err)
	}
	stored := withHoldParamsHash(row, strings.Repeat("h", 128))
	// As Postgres writes it. Any other byte between two strings belongs to a literal.
	text, quoted := len(stored)+5*327, false
	for i := 0; i < len(stored); i++ {
		switch stored[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case ':', ',':
			if !quoted {
				text++
			}
		}
	}
	const postgresBytes = 256 * 1024
	if text > postgresBytes {
		t.Fatalf("Postgres stores the largest log as %d bytes, limit is %d", text, postgresBytes)
	}
	t.Logf("largest request log: %d of %d bytes, %d of %d in Postgres", len(stored), requestLogMaxEventBytes, text, postgresBytes)
}

// largestPolicyMetadata is what the longest line of policies gives a record, each with as many and as long
// pairs as a policy takes, none of which another one or the request sets.
func largestPolicyMetadata(t *testing.T, text func(int) string) policy.PolicyMetadata {
	t.Helper()
	source := func(scope policy.Scope, name string, pairs, keyBytes, valueBytes int) (policy.ScopedSource, error) {
		metadata := map[string]string{}
		for i := range pairs {
			own := fmt.Sprintf("%s%02d", name, i)
			metadata[text(keyBytes-len(own))+own] = text(valueBytes)
		}
		raw, err := json.Marshal(map[string]any{"metadata": metadata})
		if err != nil {
			t.Fatal(err)
		}
		compiled, err := policy.CompileSource(raw)
		return policy.ScopedSource{Scope: scope, ID: uuid.NewString(), Value: compiled}, err
	}
	const pairs, keyBytes, valueBytes = 16, 64, 128
	for _, over := range [][3]int{{pairs + 1, keyBytes, valueBytes}, {pairs, keyBytes + 1, valueBytes}, {pairs, keyBytes, valueBytes + 1}} {
		if _, err := source(policy.OrganizationScope, "o", over[0], over[1], over[2]); err == nil {
			t.Fatalf("a policy takes more metadata than the largest log is measured with: %v", over)
		}
	}
	scopes := []policy.Scope{policy.OrganizationScope}
	for range policy.MaxFolderSources {
		scopes = append(scopes, policy.FolderScope)
	}
	var chain []policy.ScopedSource
	for i, scope := range append(scopes, policy.KeyScope, policy.RequestScope) {
		entry, err := source(scope, fmt.Sprint(i), pairs, keyBytes, valueBytes)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, entry)
	}
	composed, err := policy.ComposeSources(chain)
	if err != nil {
		t.Fatal(err)
	}
	return composed.PolicyMetadata()
}

// emptyFields names the fields of a value that hold nothing, so that no field that a later change
// adds to the log stays out of the largest one.
func emptyFields(value reflect.Value, path string) []string {
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if value.IsNil() {
			return []string{path}
		}
		return emptyFields(value.Elem(), path)
	case reflect.Struct:
		var empty []string
		for i := range value.NumField() {
			if field := value.Type().Field(i); field.IsExported() {
				empty = append(empty, emptyFields(value.Field(i), path+"."+field.Name)...)
			}
		}
		return empty
	case reflect.Slice, reflect.Map:
		if value.Len() == 0 {
			return []string{path}
		}
		if value.Kind() == reflect.Slice {
			return emptyFields(value.Index(0), path+"[0]")
		}
		return nil
	}
	if value.IsZero() {
		return []string{path}
	}
	return nil
}

// Go writes a float from 2^53 up to 10^21 as an integer that no record can hold, so a client's
// sampling setting in that range would stop the gateway's signing.
func TestRequestParamsLeaveOutNumbersThatARecordCannotHold(t *testing.T) {
	huge, negative, tiny, kept := 1e20, -float64(1<<53), 1e-300, 0.7
	settings := ChatRequestParams(&schemas.ChatParameters{
		Temperature: &huge, TopP: &tiny, FrequencyPenalty: &negative, PresencePenalty: &kept,
		ExtraParams: map[string]any{"repetition_penalty": math.Inf(1)},
	})
	if settings.Temperature != nil || settings.FrequencyPenalty != nil || settings.RepetitionPenalty != nil {
		t.Fatalf("settings kept a number that a record cannot hold: %+v", settings)
	}
	if settings.TopP == nil || *settings.TopP != tiny || settings.PresencePenalty == nil || *settings.PresencePenalty != kept {
		t.Fatalf("settings lost a number that a record can hold: %+v", settings)
	}
	event := testGatewayRequestEvent()
	event.RequestParams = settings
	row, err := encodeRequestRow(&event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.LogRowLeaf([]byte(row)); err != nil {
		t.Fatalf("the log cannot be signed: %v", err)
	}
}

func TestRequestHoldExpiryOutlivesEverySupportedRoute(t *testing.T) {
	now := time.Date(2026, time.August, 25, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name            string
		requestLifetime time.Duration
		want            time.Time
	}{
		{
			name:            "Chat Completions",
			requestLifetime: GatewayRequestLifetime,
			want:            now.Add(80 * time.Minute),
		},
		{
			name:            "Responses",
			requestLifetime: GatewayRequestLifetime,
			want:            now.Add(80 * time.Minute),
		},
		{
			name: "unspecified route uses the maximum",
			want: now.Add(80 * time.Minute),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := requestHoldExpiresAt(now, tt.requestLifetime); !got.Equal(tt.want) {
				t.Fatalf("request hold expiry = %s, want %s", got, tt.want)
			}
		})
	}
}

func testAuthorization() *Authorization {
	return &Authorization{
		AuthorizedBilledCostUSD: mustUSD(ZeroChargeUSD),
		KeyID:                   "key-1",
		ProductKey:              "gpt-4o-mini",
		ProviderKey:             "openai",
		RequestID:               "request-1",
		UpstreamByok:            "stogas",
		UserID:                  "user-1",
	}
}

func testGatewayRequestEvent() RequestEvent {
	return RequestEvent{
		SchemaVersion: RequestLogSchemaVersion,
		CreatedAt:     time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		RequestID:     "request-1",
		APIKeyID:      "key-1", Usage: RequestUsage{UpstreamCostUSD: ZeroChargeUSD,
			BilledCostUSD: ZeroChargeUSD},
	}
}

func mustUSD(value string) *money.USD {
	parsed, err := money.Parse(value)
	if err != nil {
		panic("invalid big int test fixture")
	}
	return parsed
}

func mustUSDTest(t *testing.T, value string) *money.USD {
	t.Helper()
	parsed, err := money.Parse(value)
	if err != nil {
		t.Fatalf("invalid big int %q", value)
	}
	return parsed
}

func TestMetersDistinguishFreeUnpricedAndAggregateCounts(t *testing.T) {
	for name, meter := range map[string]EventMeter{
		"free":       PricedMeter("300", RatePerMillionTokens, "0", "0"),
		"unpriced":   {Quantity: "300"},
		"known zero": {Quantity: "0"},
	} {
		if _, err := ValidateMeters(EventMeters{MeterCachedInputTokens: meter}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	rate := "0"
	for name, meters := range map[string]EventMeters{
		"incomplete":             {MeterCachedInputTokens: {Quantity: "300", USD: &rate}},
		"priced aggregate":       {MeterTotalTokens: PricedMeter("300", RatePerMillionTokens, "1", "0.0003")},
		"priced estimate":        {MeterEstimatedInputTokens: PricedMeter("300", RatePerMillionTokens, "1", "0.0003")},
		"priced files":           {MeterInputFileCount: PricedMeter("1", RatePerMillionTokens, "1", "0.000001")},
		"priced file URLs":       {MeterInputFileURLCount: PricedMeter("1", RatePerMillionTokens, "1", "0.000001")},
		"priced inline files":    {MeterInputInlineFileBytes: PricedMeter("1", RatePerMillionTokens, "1", "0.000001")},
		"priced text bytes":      {MeterInputTextBytes: PricedMeter("300", RatePerMillionTokens, "1", "0.0003")},
		"priced output bytes":    {MeterOutputTextBytes: PricedMeter("300", RatePerMillionTokens, "1", "0.0003")},
		"priced reasoning bytes": {MeterReasoningTextBytes: PricedMeter("300", RatePerMillionTokens, "1", "0.0003")},
		"negative":               {MeterTotalTokens: {Quantity: "-1"}},
		"overflow":               {MeterTotalTokens: {Quantity: "18446744073709551616"}},
	} {
		if _, err := ValidateMeters(meters); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
}

func TestRequestUsagePreservesExactMetersAndProcessing(t *testing.T) {
	for _, bytes := range []string{"0", "7", "18446744073709551615"} {
		event, err := NewRequestEvent(EventInput{Meters: EventMeters{MeterInputTextBytes: {Quantity: bytes}, MeterOutputTextBytes: {Quantity: "0"}}, CacheReadSavingsUSD: new("0"), ProviderAttempts: []ProviderAttemptInput{{Provider: "openai"}}})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := encodeRequestRow(&event)
		if err != nil {
			t.Fatal(err)
		}
		var wire map[string]json.RawMessage
		if err := json.Unmarshal([]byte(payload), &wire); err != nil {
			t.Fatal(err)
		}
		if wire["content_processing"] != nil || wire["meters"] != nil || wire["catalog_chain_hash"] != nil || wire["error"] != nil {
			t.Fatal("request log contains empty processing metrics or obsolete root fields")
		}
		var usage map[string]json.RawMessage
		if err := json.Unmarshal(wire["usage"], &usage); err != nil {
			t.Fatal(err)
		}
		if usage["cache_write_overhead_usd"] != nil || string(usage["cache_read_savings_usd"]) != `"0"` {
			t.Fatal("cache costs did not distinguish unknown from measured zero")
		}
		var meters map[string]struct{ Quantity string }
		if err := json.Unmarshal(usage["meters"], &meters); err != nil {
			t.Fatal(err)
		}
		if _, present := meters[MeterReasoningTextBytes]; present || meters[MeterOutputTextBytes].Quantity != "0" ||
			meters[MeterInputTextBytes].Quantity != bytes {
			t.Fatalf("meters contain an unmeasured value or lost an exact quantity: %s", usage["meters"])
		}
	}
	event := testGatewayRequestEvent()
	event.Processing = processing.Metrics{Redaction: &processing.RedactionMetrics{}, Export: &processing.ExportMetrics{}}
	payload, err := encodeRequestRow(&event)
	if err != nil || !strings.Contains(payload, `"content_processing":{"redaction":{"items_redacted":0,"duration_us":0},"export":{"duration_us":0}}`) {
		t.Fatalf("configured processing with measured zero disappeared: %s, %v", payload, err)
	}
}
