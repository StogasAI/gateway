package billing

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
)

func keyConfigSnapshot(credentialsGeneration int, digest string) *KeyConfigSnapshot {
	return &KeyConfigSnapshot{Config: &policy.Config{},
		Digest: digest, CredentialsGeneration: credentialsGeneration,
	}
}

func TestHoldConfirmationRenewsOnlyItsSnapshotAndInvalidatesOnce(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var cache keyConfigCache
	first := cache.put("key", keyConfigSnapshot(1, strings.Repeat("a", 128)), now)
	cache.put("other", keyConfigSnapshot(1, strings.Repeat("b", 128)), now.Add(time.Second))
	checked := now.Add(keyConfigCacheTTL - time.Second)
	if cache.confirm("key", first, true, checked, checked.Add(time.Second)) {
		t.Fatal("matching confirmation requested a refresh")
	}
	// The other entry expires here, as the key's snapshot would without its confirmation.
	afterFetches := now.Add(time.Second + keyConfigCacheTTL)
	if _, ok := cache.get("key", afterFetches); !ok {
		t.Fatal("confirmed snapshot expired using its original fetch time")
	}
	if _, ok := cache.get("other", afterFetches); ok {
		t.Fatal("renewal disturbed another entry's expiry")
	}
	cache.confirm("key", first, true, checked.Add(-time.Second), checked.Add(time.Second))
	if _, ok := cache.get("key", checked.Add(keyConfigCacheTTL-time.Nanosecond)); !ok {
		t.Fatal("older confirmation shortened expiry")
	}
	if _, ok := cache.get("key", checked.Add(keyConfigCacheTTL)); ok {
		t.Fatal("network time extended the validation deadline")
	}

	// Start the invalidation cases after the preceding authority checks.
	now = checked.Add(keyConfigCacheTTL)
	checked = now.Add(time.Minute)
	first = cache.put("key", keyConfigSnapshot(1, strings.Repeat("a", 128)), now)
	var workers sync.WaitGroup
	refreshes := make(chan bool, 32)
	for range 32 {
		workers.Go(func() { refreshes <- cache.confirm("key", first, false, now, now) })
	}
	workers.Wait()
	close(refreshes)
	count := 0
	for refresh := range refreshes {
		if refresh {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("duplicate invalidations started %d refreshes", count)
	}
	newer := cache.put("key", keyConfigSnapshot(2, strings.Repeat("b", 128)), now)
	if cache.confirm("key", first, false, now, now) {
		t.Fatal("old reply evicted a new snapshot")
	}
	cache.confirm("key", first, true, checked, checked)
	if got, ok := cache.get("key", now); !ok || got != newer {
		t.Fatal("old reply changed current snapshot")
	}
	if _, ok := cache.get("key", now.Add(keyConfigCacheTTL)); ok {
		t.Fatal("old reply renewed current snapshot")
	}
	cache.close()
	if cache.confirm("key", first, false, now, now) {
		t.Fatal("closed cache started a refresh")
	}
}

func TestCredentialSnapshotsShareCiphertextWithoutLosingInFlightVersions(t *testing.T) {
	now := time.Now()
	var cache keyConfigCache
	makeSnapshot := func(generation int, ciphertext string) *KeyConfigSnapshot {
		snapshot := keyConfigSnapshot(1, strings.Repeat("a", 128))
		snapshot.CredentialsGeneration = generation
		snapshot.Credentials = map[string][]CredentialSelection{"openai": {{Mode: "stored", ID: "01900000-0000-7000-8000-000000000001", Credential: &CachedCredential{
			ID: "01900000-0000-7000-8000-000000000001", OrganizationID: "org", Provider: "openai", Kind: "stored", Enabled: true, EncryptedSecret: ciphertext,
		}}}}
		return snapshot
	}
	first := cache.put("a", makeSnapshot(1, "ciphertext-1"), now)
	second := cache.put("b", makeSnapshot(1, "ciphertext-1"), now)
	if first.Credentials["openai"][0].Credential != second.Credentials["openai"][0].Credential || len(cache.credentials) != 1 {
		t.Fatal("identical referenced credentials were duplicated")
	}
	rotated := cache.put("a", makeSnapshot(2, "ciphertext-2"), now)
	if first.Credentials["openai"][0].Credential.EncryptedSecret != "ciphertext-1" || rotated.Credentials["openai"][0].Credential.EncryptedSecret != "ciphertext-2" || len(cache.credentials) != 2 {
		t.Fatal("rotation changed an in-flight credential")
	}
	if got := cache.put("a", makeSnapshot(1, "ciphertext-1"), now); got != rotated {
		t.Fatal("delayed read rolled credentials back")
	}
	cache.remove("b")
	if len(cache.credentials) != 1 {
		t.Fatal("old credential remained cached after its final reference")
	}
	cache.remove("a")
	if cache.bytes != 0 || cache.credentials != nil {
		t.Fatal("credential eviction leaked its cache charge")
	}
	if first.Credentials["openai"][0].Credential.EncryptedSecret != "ciphertext-1" {
		t.Fatal("eviction invalidated request-owned data")
	}
}

func TestKeyConfigCacheIsBoundedExpiringAndGenerationMonotonic(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var cache keyConfigCache
	if _, ok := cache.get("missing", now); ok {
		t.Fatal("empty cache returned an entry")
	}

	newer := keyConfigSnapshot(2, strings.Repeat("b", 128))
	cache.put("key", newer, now)
	if got, ok := cache.get("key", now.Add(keyConfigCacheTTL-time.Nanosecond)); !ok || got.Config != newer.Config || got.CredentialsGeneration != newer.CredentialsGeneration || got.Digest != newer.Digest {
		t.Fatalf("cached snapshot = %#v, %t", got, ok)
	}
	cache.put("key", keyConfigSnapshot(1, strings.Repeat("a", 128)), now)
	if got, ok := cache.get("key", now); !ok || got.CredentialsGeneration != 2 {
		t.Fatalf("older generation replaced current snapshot: %#v, %t", got, ok)
	}
	if _, ok := cache.get("key", now.Add(keyConfigCacheTTL)); ok {
		t.Fatal("snapshot remained live at the exclusive TTL boundary")
	}

	for index := range 5000 {
		cache.put(
			"key-"+strings.Repeat("x", index%17)+time.Unix(int64(index), 0).String(),
			keyConfigSnapshot(1, strings.Repeat("c", 128)),
			now,
		)
	}
	if cache.bytes > keyConfigCacheBytes {
		t.Fatalf("cache retained %d bytes, limit = %d", cache.bytes, keyConfigCacheBytes)
	}

	cache.remove("not-present")
	cache.remove("")
	cache.put("", newer, now)
	cache.put("nil", nil, now)
	if _, exists := cache.entries[""]; exists {
		t.Fatal("cache retained an empty identity")
	}
	stats := cache.diagnostics()
	if stats.Entries != len(cache.entries) || stats.EstimatedBytes != cache.bytes || stats.BudgetBytes != keyConfigCacheBytes || stats.Hits != 2 || stats.Misses != 2 || stats.Expired != 1 {
		t.Fatalf("unexpected cache diagnostics: %+v", stats)
	}
}

func TestConfigDigestAndDashboardCacheIdentityAreClosed(t *testing.T) {
	for value, want := range map[string]bool{
		strings.Repeat("0", 128): true,
		strings.Repeat("a", 128): true,
		strings.Repeat("A", 128): false,
		strings.Repeat("g", 128): false,
		strings.Repeat("0", 127): false,
		strings.Repeat("0", 129): false,
		"":                       false,
	} {
		if got := validConfigDigest(value); got != want {
			t.Errorf("validConfigDigest(%q) = %t, want %t", value, got, want)
		}
	}

	first := tokenConfigCacheKey(&TokenCredential{
		ActorUserID: "actor-a",
		KeyID:       "key-a",
		SessionID:   "session-a",
	})
	for _, credential := range []*TokenCredential{
		{ActorUserID: "actor-b", KeyID: "key-a", SessionID: "session-a"},
		{ActorUserID: "actor-a", KeyID: "key-b", SessionID: "session-a"},
		{ActorUserID: "actor-a", KeyID: "key-a", SessionID: "session-b"},
	} {
		if candidate := tokenConfigCacheKey(credential); candidate == first || candidate == "" {
			t.Fatalf("dashboard cache identities collided: %q", candidate)
		}
	}
	if tokenConfigCacheKey(nil) != "" {
		t.Fatal("nil dashboard credential produced a cache identity")
	}
}

func TestEveryPolicyDetectorReachesChatAndResponsesRedaction(t *testing.T) {
	fixtures := []struct{ pattern, input, placeholder string }{
		{"email_address", "alice@corp.io", "<EMAIL_ADDRESS>"},
		{"phone_number", "+44 (20) 7123 4567", "<PHONE_NUMBER>"},
		{"social_security_number", "SSN 856-45-6789", "<US_SSN>"},
		{"credit_card_number", "card 4532015112830366", "<PAYMENT_CARD>"},
		{"ip_address", "198.51.100.24", "<IP_ADDRESS>"},
		{"api_keys_and_secrets", "Authorization: Bearer AbCdEf0123456789-_", "<CREDENTIAL>"},
		{"api_keys_and_secrets", "-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----", "<PRIVATE_KEY>"},
		{"api_keys_and_secrets", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "<JSON_WEB_TOKEN>"},
		{"api_keys_and_secrets", "postgresql://app:Sup3rSecret!@db.internal:5432/stogas", "<DATABASE_URL>"},
		{"api_keys_and_secrets", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", "<VENDOR_TOKEN>"},
		{"bank_identifiers", "Send to GB82 WEST 1234 5698 7654 32", "<IBAN>"},
		{"bank_identifiers", "ABA routing number 021000021", "<US_ROUTING_NUMBER>"},
		{"national_identifiers", "ITIN 900-70-0001", "<US_ITIN>"},
		{"national_identifiers", "National Insurance AB 12 34 56 C", "<UK_NATIONAL_INSURANCE_NUMBER>"},
		{"national_identifiers", "Canadian SIN 130 692 544", "<CA_SOCIAL_INSURANCE_NUMBER>"},
		{"national_identifiers", "TFN 123 456 782", "<AU_TAX_FILE_NUMBER>"},
		{"national_identifiers", "ABN 51 824 753 556", "<AU_BUSINESS_NUMBER>"},
		{"national_identifiers", "ACN 004 085 616", "<AU_COMPANY_NUMBER>"},
		{"national_identifiers", "Aadhaar 9999 9999 0019", "<IN_AADHAAR_NUMBER>"},
		{"national_identifiers", "CPF 529.982.247-25", "<BR_CPF>"},
		{"national_identifiers", "CNPJ 04.252.011/0001-10", "<BR_CNPJ>"},
		{"national_identifiers", "DNI 12345678Z", "<ES_NATIONAL_ID>"},
		{"national_identifiers", "Codice fiscale RSSMRA85T10A562S", "<IT_FISCAL_CODE>"},
		{"national_identifiers", "PESEL 44051401458", "<PL_PESEL>"},
		{"national_identifiers", "RRN 900101-1234568", "<KR_RESIDENT_NUMBER>"},
		{"national_identifiers", "HETU 131052-308T", "<FI_PERSONAL_ID>"},
		{"national_identifiers", "Thai national ID 1-2345-67890-12-1", "<TH_NATIONAL_ID>"},
		{"national_identifiers", "NRIC S1234567D", "<SG_NATIONAL_ID>"},
		{"national_identifiers", "Chinese resident ID 11010519491231002X", "<CN_RESIDENT_ID>"},
		{"national_identifiers", "Israeli ID 123456782", "<IL_NATIONAL_ID>"},
		{"national_identifiers", "South African ID 8001015009087", "<ZA_NATIONAL_ID>"},
		{"national_identifiers", "TCKN 10000000146", "<TR_NATIONAL_ID>"},
		{"national_identifiers", "Steuer-ID 12345678903", "<DE_TAX_ID>"},
		{"national_identifiers", "Personnummer 871220-2384", "<SE_PERSONAL_ID>"},
		{"national_identifiers", "Korean BRN 104-86-56659", "<KR_BUSINESS_REGISTRATION_NUMBER>"},
		{"national_identifiers", "Partita IVA 01333550323", "<IT_VAT_NUMBER>"},
		{"national_identifiers", "NIMC NIN 12345678902", "<NG_NATIONAL_ID>"},
		{"national_identifiers", "RVNR 15070649C103", "<DE_SOCIAL_SECURITY_NUMBER>"},
		{"health_identifiers", "NHS number 943 476 5919", "<UK_NHS_NUMBER>"},
		{"health_identifiers", "Medicare 2123 45670 1", "<AU_MEDICARE_NUMBER>"},
		{"health_identifiers", "NPI 1234567893", "<US_NPI>"},
		{"health_identifiers", "Medicare MBI 1EG4-TE5-MK73", "<US_MEDICARE_ID>"},
		{"health_identifiers", "KVNR A123456780", "<DE_HEALTH_INSURANCE_ID>"},
		{"hidden_characters", "Summarize this.\U000E0049\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065", "<HIDDEN_CHARACTERS>"},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.pattern, func(t *testing.T) {
			for _, enabled := range []bool{true, false} {
				settings := map[string]any{}
				if enabled {
					settings["presets"] = []string{fixture.pattern}
				}
				encoded, err := json.Marshal(map[string]any{"redaction": settings})
				if err != nil {
					t.Fatal(err)
				}
				source, err := policy.CompileSource(encoded)
				if err != nil {
					t.Fatal(err)
				}
				parsed := source.Config
				compiled, err := policy.CompileRedaction(parsed)
				if err != nil {
					t.Fatal(err)
				}
				for _, surface := range []redaction.Surface{redaction.SurfaceChat, redaction.SurfaceResponses} {
					key := "input"
					var value any = fixture.input
					if surface == redaction.SurfaceChat {
						key = "messages"
						value = []map[string]string{{"role": "user", "content": fixture.input}}
					}
					original, err := json.Marshal(value)
					if err != nil {
						t.Fatal(err)
					}
					raw := map[string]json.RawMessage{key: original}
					if err := redaction.NewWithPolicy(compiled).RedactRequestFields(raw, surface, nil); err != nil {
						t.Fatal(err)
					}
					var content string
					if surface == redaction.SurfaceChat {
						var messages []struct {
							Content string `json:"content"`
						}
						if err := json.Unmarshal(raw[key], &messages); err != nil {
							t.Fatal(err)
						}
						content = messages[0].Content
					} else if err := json.Unmarshal(raw[key], &content); err != nil {
						t.Fatal(err)
					}
					if enabled && !strings.Contains(content, fixture.placeholder) {
						t.Fatalf("missing selected detector: %s", raw[key])
					}
					if !enabled && string(raw[key]) != string(original) {
						t.Fatalf("disabled detector changed input: %s", raw[key])
					}
				}
			}
		})
	}
}

func TestKeyConfigurationRedactionRequiresExplicitSelections(t *testing.T) {
	tests := []struct {
		name       string
		config     *policy.Config
		wantIP     bool
		wantCustom bool
		wantEmail  bool
	}{
		{name: "omitted section"},
		{name: "disabled built-ins", config: &policy.Config{Processing: &policy.Processing{Redaction: &redactionconfig.Config{Presets: []string{}}}}},
		{name: "custom only", config: &policy.Config{Processing: &policy.Processing{Redaction: &redactionconfig.Config{Presets: []string{}, CustomPatterns: []string{`EMP-[0-9]{6}`}}}}, wantCustom: true},
		{
			name: "IP and custom selection",
			config: &policy.Config{Processing: &policy.Processing{Redaction: &redactionconfig.Config{
				CustomPatterns: []string{`EMP-[0-9]{6}`},
				Presets:        []string{"ip_address"},
			}}},
			wantIP:     true,
			wantCustom: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			compiled, err := policy.CompileRedaction(test.config)
			if err != nil {
				t.Fatal(err)
			}
			raw := map[string]json.RawMessage{
				"messages": json.RawMessage(`[{"role":"user","content":"alice@corp.dev 192.0.2.1 EMP-123456"}]`),
			}
			redactor := redaction.NewWithPolicy(compiled)
			if err := redactor.RedactRequestFields(raw, redaction.SurfaceChat, nil); err != nil {
				t.Fatal(err)
			}
			result := string(raw["messages"])
			if got := strings.Contains(result, "<EMAIL_ADDRESS>"); got != test.wantEmail || strings.Contains(result, "alice@corp.dev") == test.wantEmail {
				t.Fatalf("email redaction = %t, want %t: %s", got, test.wantEmail, result)
			}
			if got := !strings.Contains(result, "192.0.2.1"); got != test.wantIP {
				t.Fatalf("IP redaction = %t, want %t: %s", got, test.wantIP, result)
			}
			if got := !strings.Contains(result, "EMP-123456"); got != test.wantCustom {
				t.Fatalf("custom redaction = %t, want %t: %s", got, test.wantCustom, result)
			}
		})
	}

	for _, patterns := range [][]string{{"unknown"}, {"a*"}, {"<EMAIL_ADDRESS>"}} {
		config := &policy.Config{Processing: &policy.Processing{Redaction: &redactionconfig.Config{}}}
		if patterns[0] == "unknown" {
			config.Processing.Redaction.Presets = patterns
		} else {
			config.Processing.Redaction.CustomPatterns = patterns
		}
		if _, err := policy.CompileRedaction(config); err == nil {
			t.Fatalf("invalid configured patterns were accepted: %q", patterns)
		}
	}
}

func TestOnDemandSourcesAndPIIMatchersShareAcrossDistinctKeys(t *testing.T) {
	var cache keyConfigCache
	now := time.Now()
	literals := make([]string, 1000)
	for i := range literals {
		literals[i] = fmt.Sprintf("ORGANIZATION_SECRET_%04d", i)
	}
	parent, _ := json.Marshal(map[string]any{"redaction": map[string]any{"literals": []map[string]any{{"values": literals}}}})
	var first *KeyConfigSnapshot
	for i := range 1000 {
		key, _ := json.Marshal(map[string]any{"routing": map[string]any{"filter": fmt.Sprintf("deployment.contextWindowTokens >= %d", i)}})
		sources, err := cache.acquireSources([]json.RawMessage{parent, json.RawMessage("null"), key})
		if err != nil {
			t.Fatal(err)
		}
		var values []policy.ScopedSource
		for j, s := range sources {
			if s != nil {
				values = append(values, policy.ScopedSource{Scope: []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.KeyScope}[j], Value: s.value})
			}
		}
		digest := policy.ChainDigest(values)
		config, err := cache.composeSources(values, digest)
		if err != nil {
			t.Fatal(err)
		}
		snapshot := cache.put(fmt.Sprint(i), &KeyConfigSnapshot{Config: config, Digest: digest, sourceRefs: sources, cacheBytes: 16 << 10, CredentialsGeneration: 1}, now)
		cache.releaseSources(sources)
		if first == nil {
			first = snapshot
		} else if first.sourceRefs[0] != snapshot.sourceRefs[0] || first.matchers[0] != snapshot.matchers[0] || first.Config.ProcessingSources[0] != snapshot.Config.ProcessingSources[0] {
			t.Fatal("large parent was duplicated")
		}
	}
	if len(cache.sources) != 1001 || len(cache.plans) != 1 || cache.bytes > 32<<20 {
		t.Fatalf("unexpected cache amplification: sources=%d plans=%d bytes=%d", len(cache.sources), len(cache.plans), cache.bytes)
	}
	t.Logf("1000 distinct keys + shared 1000-literal parent: %d estimated cache bytes", cache.bytes)
	p, err := first.RedactionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	cache.close()
	if cache.bytes != 0 || len(cache.sources) != 0 {
		t.Fatalf("cache leaked %d bytes", cache.bytes)
	}
	if p == nil || first.sourceRefs[0].value.Config.Processing == nil {
		t.Fatal("eviction invalidated in-flight pointers")
	}
}

func TestPlaintextSourcesShareAcrossOrganizationsWithoutSharingAuthority(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	first, err := cache.acquireSource([]byte(`{"redaction":{"literals":[{"values":["SharedDictionary"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	second, err := cache.acquireSource([]byte(`{ "redaction": { "literals": [{ "values": ["SharedDictionary"] }] } }`))
	if err != nil {
		t.Fatal(err)
	}
	if first != second || len(cache.sources) != 1 {
		t.Fatal("equal plaintext content was duplicated across organizations")
	}
	cache.releaseSources([]*sharedPolicySource{first})
	if second.value.Config.Processing == nil || second.refs != 1 {
		t.Fatal("one organization removed another's shared source")
	}
	cache.releaseSources([]*sharedPolicySource{second})
	if cache.bytes != 0 || len(cache.sources) != 0 {
		t.Fatal("final source reference leaked cached content")
	}
}

func TestSiblingKeyPinsReuseConfirmedSourcesAcrossEviction(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	claims := &APIKeyClaims{OrganizationID: "org", KeyID: "first", ResponsibleID: "user"}
	versions := &PolicyVersions{{Scope: policy.OrganizationScope, ID: "org", Revision: 7}, {Scope: policy.KeyScope, ID: "first", Revision: 1}}
	sources, err := cache.acquireSources([]json.RawMessage{
		json.RawMessage(`{"input":{"asciiOnly":true}}`), json.RawMessage(`null`), json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	values := []policy.ScopedSource{{Scope: policy.OrganizationScope, Value: sources[0].value}, {Scope: policy.KeyScope, Value: sources[2].value}}
	config, err := policy.ComposeSources(values)
	if err != nil {
		t.Fatal(err)
	}
	digest := policy.ChainDigest(values)
	cache.put("first", &KeyConfigSnapshot{Versions: versions, Config: config, Digest: digest, sourceRefs: []*sharedPolicySource{sources[0], sources[2]}, Claims: claims, CredentialsGeneration: 1}, time.Now())
	cache.releaseSources(sources)
	sibling := *claims
	sibling.KeyID = "second"
	pins := cache.pinSourcesForClaims(&sibling, nil)
	if pins.known["organization:org"] != 7 || pins.known["key:first"] != 0 {
		t.Fatal("sibling hints include the wrong source identity")
	}
	cache.remove("first")
	reused, err := cache.acquireSourceDelta([]policySourceRecord{{Scope: policy.OrganizationScope, ID: "org", Revision: 7}, {Scope: policy.KeyScope, ID: "second", Revision: 1, Source: json.RawMessage(`null`)}}, pins)
	if err != nil {
		t.Fatal(err)
	}
	if reused[0] != sources[0] || policy.ChainDigest([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: reused[0].value}, {Scope: policy.KeyScope, Value: reused[1].value}}) != digest {
		t.Fatal("source delta changed the inherited restrictions")
	}
	cache.releaseSources(pins.sources)
	cache.releaseSources(reused)
	if cache.bytes != 0 || len(cache.sourceOwners) != 0 {
		t.Fatal("source pins or owner indexes leaked after eviction")
	}
}

// Almost every organization shares the source of an empty policy. What a key keeps in memory must not
// depend on how many others do, and nothing may stay of those that the cache has let go of.
func TestOrganizationsWithEqualPoliciesCostEachOtherNothing(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	now := time.Now()
	arrive := func(organization string) *KeyConfigSnapshot {
		empty := json.RawMessage(`null`)
		settings := cacheKeySettings(t, &cache, organization, organization, 1, empty, map[string][]json.RawMessage{"openai": {empty}}, now)
		if _, err := settings.PolicyForCredential("openai", 0, nil, now); err != nil {
			t.Fatal(err)
		}
		return settings
	}
	first := arrive("first")
	alone, cached, policies := partsBytes(first), cache.bytes, len(cache.sourceOwners)
	const others = 2000
	for i := range others {
		arrive(fmt.Sprintf("organization %d", i))
	}
	first.parts = nil
	if beside := partsBytes(first); beside != alone || len(cache.entries) != 1+others || len(cache.sources) != 1 {
		t.Fatalf("a key keeps %d bytes alone and %d beside %d organizations with %d policies", alone, beside, len(cache.entries)-1, len(cache.sources))
	}
	for i := range others {
		cache.remove(fmt.Sprintf("organization %d", i))
	}
	if cache.bytes != cached || len(cache.sourceOwners) != policies {
		t.Fatalf("organizations that left keep %d bytes and %d policies", cache.bytes-cached, len(cache.sourceOwners)-policies)
	}
}

// Keys come, change and go in any order, and an older answer can arrive after a newer one. After each step
// the index holds exactly the policies that cached settings apply, each with the source of its newest
// revision, and every source has the references that the settings, the index and the pins hold.
func TestTheIndexOfPoliciesFollowsTheCachedKeys(t *testing.T) {
	document := func(revision int) json.RawMessage {
		return []json.RawMessage{
			json.RawMessage(`{}`), json.RawMessage(`{"input":{"asciiOnly":true}}`), json.RawMessage(`{"redaction":{"literals":[{"values":["SECRET"]}]}}`),
		}[revision%3]
	}
	for seed := range uint64(20) {
		random := rand.New(rand.NewPCG(seed, 0))
		var cache keyConfigCache
		var pins []policySourcePins
		now, revisions := time.Now(), map[string]int{}
		check := func(step int) {
			t.Helper()
			holders, newest, references := map[policySourceOwner]int{}, map[policySourceOwner]int{}, map[*sharedPolicySource]int{}
			for _, element := range cache.entries {
				settings := element.Value.(keyConfigCacheEntry).snapshot
				for _, applied := range append(slices.Collect(maps.Values(settings.credentialPolicies)), &settings.PolicySnapshot) {
					for i, version := range *applied.Versions {
						owner := policySourceOwner{settings.Claims.OrganizationID, version.identity()}
						holders[owner]++
						newest[owner] = max(newest[owner], version.Revision)
						references[applied.sourceRefs[i]]++
					}
				}
			}
			for owner, indexed := range cache.sourceOwners {
				if indexed.holders != holders[owner] || indexed.revision < newest[owner] {
					t.Fatalf("seed %d, step %d: %v has %d holders and revision %d, want %d and at least %d", seed, step, owner, indexed.holders, indexed.revision, holders[owner], newest[owner])
				}
				if !strings.HasPrefix(owner.identity, "key:") && string(indexed.source.raw) != string(document(indexed.revision)) {
					t.Fatalf("seed %d, step %d: revision %d of %v is %s", seed, step, indexed.revision, owner, indexed.source.raw)
				}
				references[indexed.source]++
			}
			for _, pinned := range pins {
				for _, source := range pinned.sources {
					references[source]++
				}
			}
			if len(cache.sourceOwners) != len(holders) || len(cache.sources) != len(references) {
				t.Fatalf("seed %d, step %d: %d policies and %d sources, want %d and %d", seed, step, len(cache.sourceOwners), len(cache.sources), len(holders), len(references))
			}
			for source, count := range references {
				if source.refs != count {
					t.Fatalf("seed %d, step %d: a source has %d references, want %d", seed, step, source.refs, count)
				}
			}
		}
		for step := range 150 {
			now = now.Add(time.Second)
			organization := fmt.Sprint("organization ", random.IntN(3))
			key := fmt.Sprint(organization, " key ", random.IntN(3))
			switch random.IntN(6) {
			case 0:
				cache.remove(key)
			case 1:
				pins = append(pins, cache.pinSourcesForClaims(&APIKeyClaims{OrganizationID: organization, KeyID: key}, nil))
			case 2:
				if len(pins) > 0 {
					cache.releaseSources(pins[0].sources)
					pins = pins[1:]
				}
			default:
				revisions[organization] += random.IntN(2)
				revision := 1 + max(0, revisions[organization]-random.IntN(3))
				source := document(revision)
				settings := cacheKeySettings(t, &cache, organization, key, revision, source, map[string][]json.RawMessage{"openai": {source, source}}, now)
				for credential := range random.IntN(3) {
					if _, err := settings.PolicyForCredential("openai", credential, nil, now); err != nil {
						t.Fatal(err)
					}
				}
			}
			check(step)
		}
		for _, pinned := range pins {
			cache.releaseSources(pinned.sources)
		}
		cache.close()
		if cache.bytes != 0 || len(cache.sources) != 0 || len(cache.sourceOwners) != 0 {
			t.Fatalf("seed %d: left %d bytes, %d sources and %d policies", seed, cache.bytes, len(cache.sources), len(cache.sourceOwners))
		}
	}
}

func TestSourceDeltaRequiresPinnedIdentityAndRevision(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	record := policySourceRecord{Scope: policy.OrganizationScope, ID: "org", Revision: 2}
	for _, pins := range []policySourcePins{
		{},
		{known: map[string]int{"organization:org": 2}},
		{known: map[string]int{"organization:foreign": 2}},
	} {
		if sources, err := cache.acquireSourceDelta([]policySourceRecord{record}, pins); err == nil || sources != nil {
			t.Fatal("unresolved cached source became an empty policy")
		}
	}
	source, err := cache.acquireSource([]byte(`{"input":{"asciiOnly":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	pins := policySourcePins{known: map[string]int{"organization:org": 1}, byID: map[string]*sharedPolicySource{"organization:org": source}}
	if _, err := cache.acquireSourceDelta([]policySourceRecord{record}, pins); err == nil {
		t.Fatal("stale pinned revision accepted")
	}
	// A newly empty source must replace the old requirements, never reuse them.
	record.Source = json.RawMessage(`null`)
	refs, err := cache.acquireSourceDelta([]policySourceRecord{record}, pins)
	if err != nil || len(refs) != 1 || refs[0].value.Config.Input != nil {
		t.Fatalf("explicit empty source was not applied: %v", err)
	}
	cache.releaseSources(refs)
	if _, err := cache.acquireSourceDelta([]policySourceRecord{record, record}, pins); err == nil {
		t.Fatal("duplicate source identity accepted")
	}
	cache.releaseSources([]*sharedPolicySource{source})
	if cache.bytes != 0 || len(cache.sources) != 0 {
		t.Fatal("failed deltas leaked source references")
	}
}

// waitHere waits for the database where the caller stands.
func waitHere(wait func() error) error { return wait() }

// A key whose settings are not cached waits for the database without its request's place, and its
// policies compile in a place of its organization, once for every request that waits. Cached settings
// need neither, and a place that the organization does not get in time refuses the waiting requests
// without a cached failure.
func TestColdSettingsWaitWithoutAPlaceAndCompileInOne(t *testing.T) {
	settings := fakeRow{result: "ok", waitMS: -1, columns: map[string]string{
		"key_id": "key", "credentials_generation": "1",
		"key_claims":     `{"keyId":"key","organizationId":"org","responsibleId":"user"}`,
		"policy_sources": `[{"scope":"organization","id":"org","revision":1,"source":{"input":{"asciiOnly":true}}},{"scope":"key","id":"key","revision":1,"source":null}]`,
	}}
	var mu sync.Mutex
	var steps []string
	step := func(name string) {
		mu.Lock()
		defer mu.Unlock()
		steps = append(steps, name)
	}
	answered := make(chan struct{})
	service := scriptedService(t, 1, func(fakeStatement) ([]fakeRow, *pgproto3.ErrorResponse) {
		step("query")
		<-answered
		return []fakeRow{settings}, nil
	})
	refuse := true
	service.ShareCPU(func(organization string, do func()) error {
		step("place of " + organization)
		if refuse {
			return RateLimited(time.Second)
		}
		do()
		return nil
	})
	claims := &APIKeyClaims{KeyID: "key", OrganizationID: "org", ResponsibleID: "user"}
	request := func() (*KeyConfigSnapshot, error) {
		return service.ConfigForAPIKey(context.Background(), "secret", claims, nil, false, func(wait func() error) error {
			step("leave")
			defer step("return")
			return wait()
		})
	}
	close(answered)
	if snapshot, err := request(); snapshot != nil || !errors.Is(err, ErrRateLimit) {
		t.Fatalf("a compilation without a place: %v", err)
	}
	if want := []string{"leave", "query", "place of org", "return"}; !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
	refuse, steps, answered = false, nil, make(chan struct{})
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if snapshot, err := request(); err != nil || snapshot.Config.Input == nil || !snapshot.Config.Input.ASCIIOnly {
				t.Errorf("settings %+v: %v", snapshot, err)
			}
		})
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(steps) == 9
	})
	close(answered)
	group.Wait()
	slices.Sort(steps)
	if want := append(append(slices.Repeat([]string{"leave"}, 8), "place of org", "query"), slices.Repeat([]string{"return"}, 8)...); !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
	steps = nil
	if _, err := request(); err != nil || len(steps) != 0 {
		t.Fatalf("cached settings took %q: %v", steps, err)
	}
}

// Requests plan with settings of up to two minutes, since their holds compare them, while a refusal
// and a dry run ask for recent ones: one read answers every such request of the next seconds, and a
// save shows as other settings.
func TestSettingsWithoutAHoldAreRecent(t *testing.T) {
	revision, reads := "1", 0
	service := scriptedService(t, 1, func(fakeStatement) ([]fakeRow, *pgproto3.ErrorResponse) {
		reads++
		return []fakeRow{{result: "ok", waitMS: -1, columns: map[string]string{
			"key_id": "key", "credentials_generation": "1",
			"key_claims":     `{"keyId":"key","organizationId":"org","responsibleId":"user"}`,
			"policy_sources": `[{"scope":"organization","id":"org","revision":1,"source":null},{"scope":"key","id":"key","revision":` + revision + `,"source":null}]`,
		}}}, nil
	})
	claims := &APIKeyClaims{KeyID: "key", OrganizationID: "org", ResponsibleID: "user"}
	settings := func(recent bool) *KeyConfigSnapshot {
		t.Helper()
		snapshot, err := service.ConfigForAPIKey(context.Background(), "secret", claims, nil, recent, waitHere)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	age := func(by time.Duration) {
		service.keyConfigs.mu.Lock()
		defer service.keyConfigs.mu.Unlock()
		for _, element := range service.keyConfigs.entries {
			entry := element.Value.(keyConfigCacheEntry)
			entry.expiresAt = entry.expiresAt.Add(-by)
			element.Value = entry
		}
	}
	first := settings(false)
	if settings(true) != first || reads != 1 {
		t.Fatalf("settings of this moment were read %d times", reads)
	}
	age(recentKeyConfig)
	if settings(false) != first || reads != 1 {
		t.Fatalf("a request that asks for a hold read the settings %d times", reads)
	}
	if again := settings(true); !again.SameSettings(first) || reads != 2 {
		t.Fatalf("settings that nobody changed differ after %d reads", reads)
	}
	settings(true)
	revision = "2"
	age(recentKeyConfig)
	changed := settings(true)
	if reads != 3 || changed.SameSettings(first) || settings(false) != changed || reads != 3 {
		t.Fatalf("a save did not show after %d reads", reads)
	}
	age(keyConfigCacheTTL)
	if settings(false); reads != 4 {
		t.Fatalf("settings outlived two minutes: %d reads", reads)
	}
	var none *KeyConfigSnapshot
	if first.SameSettings(none) || none.SameSettings(first) || (&KeyConfigSnapshot{CredentialsGeneration: 1}).SameSettings(first) {
		t.Fatal("settings equal those of a key without any")
	}
}

// A key that PostgreSQL refuses loses the settings that it had, so that no later request plans with
// them and answers for its model or policy instead of for the key. The key works again at once.
func TestStoppedKeyLosesItsSettings(t *testing.T) {
	claims := `{"keyId":"key","organizationId":"org","responsibleId":"user"}`
	working := fakeRow{result: "ok", waitMS: -1, columns: map[string]string{
		"key_id": "key", "credentials_generation": "7", "key_claims": claims,
		"policy_sources": `[{"scope":"organization","id":"org","revision":1,"source":{"input":{"asciiOnly":true}}},{"scope":"key","id":"key","revision":1,"source":null}]`,
	}}
	for name, stop := range map[string]struct {
		row  fakeRow
		want error
	}{
		"disabled": {fakeRow{result: "key_disabled", waitMS: -1, columns: map[string]string{"key_id": "key", "key_claims": claims}}, ErrAPIKeyDisabled},
		"expired":  {fakeRow{result: "key_expired", waitMS: -1, columns: map[string]string{"key_id": "key", "key_claims": claims}}, ErrAPIKeyExpired},
		"replaced": {fakeRow{result: "key_secret_rotated", waitMS: -1}, ErrAPIKeyOldSecret},
		"deleted":  {fakeRow{result: "unknown_key", waitMS: -1}, ErrInvalidAPIKey},
	} {
		t.Run(name, func(t *testing.T) {
			row := working
			service := scriptedService(t, 1, func(fakeStatement) ([]fakeRow, *pgproto3.ErrorResponse) { return []fakeRow{row}, nil })
			settings := func(recent bool) (*KeyConfigSnapshot, error) {
				return service.ConfigForAPIKey(context.Background(), "secret", &APIKeyClaims{KeyID: "key", OrganizationID: "org", ResponsibleID: "user"}, nil, recent, waitHere)
			}
			before, err := settings(false)
			if err != nil {
				t.Fatal(err)
			}
			row = stop.row
			service.keyConfigs.mu.Lock()
			for _, element := range service.keyConfigs.entries {
				entry := element.Value.(keyConfigCacheEntry)
				entry.expiresAt = entry.expiresAt.Add(-recentKeyConfig)
				element.Value = entry
			}
			service.keyConfigs.mu.Unlock()
			if cached, err := settings(false); cached != before || err != nil {
				t.Fatalf("a request that asks for a hold read the settings again: %v", err)
			}
			// The first asks because a refusal needs recent settings, and the second as any request does.
			for _, recent := range []bool{true, false} {
				if stopped, err := settings(recent); !errors.Is(err, stop.want) || stopped != nil && stopped.Versions != nil {
					t.Fatalf("the stopped key answered %+v: %v", stopped, err)
				}
			}
			if stats := service.keyConfigs.diagnostics(); len(service.keyConfigs.sources) != 0 || stats.EstimatedBytes > 2*keyConfigEntryBytes {
				t.Fatalf("the stopped key holds the memory of its settings: %+v", stats)
			}
			row = working
			if again, err := settings(false); err != nil || !again.SameSettings(before) {
				t.Fatalf("the key that works again answered %+v: %v", again, err)
			}
		})
	}
}

// A key with a policy that does not compile keeps the failure in its cache entry, with the sources that
// compiled, so its retries reach neither PostgreSQL nor the compiler, and a sibling key reuses the
// organization's policy.
func TestFailedChainAnswersFromCacheAndSharesItsCompiledSources(t *testing.T) {
	s := &Service{}
	defer s.keyConfigs.close()
	claims := &APIKeyClaims{OrganizationID: "org", KeyID: "first", ResponsibleID: "user"}
	generation := 1
	row := keyConfigRow{Claims: claims, CredentialsGeneration: &generation, Sources: []policySourceRecord{
		{Scope: policy.OrganizationScope, ID: "org", Revision: 3, Source: json.RawMessage(`{"input":{"asciiOnly":true}}`)},
		{Scope: policy.KeyScope, ID: "first", Revision: 1, Source: json.RawMessage(`{"removedField":true}`)},
	}}
	failed, err := s.composeKeyConfig(row, policySourcePins{})
	// The caller did not write the policy, so the failure is not theirs.
	if !errors.Is(err, ErrPolicyUnsupported) || errors.Is(err, policy.ErrInvalidConfig) || failed == nil || len(failed.sourceRefs) != 2 || failed.sourceRefs[0] == nil || failed.sourceRefs[1] != nil {
		t.Fatalf("failed chain: %v", err)
	}
	s.keyConfigs.put("api:first", failed, time.Now())
	s.keyConfigs.releaseSources(failed.sourceRefs)
	// Without a database, a lookup that missed the cache would fail as unavailable.
	if snapshot, err := s.cachedOrFetchKeyConfig(context.Background(), "api:first", nil, nil, "first", nil, claims, false, waitHere); !snapshot.SameSettings(failed) || !errors.Is(err, ErrPolicyUnsupported) {
		t.Fatalf("retry was not answered from the cache: %v", err)
	}
	sibling := *claims
	sibling.KeyID = "second"
	pins := s.keyConfigs.pinSourcesForClaims(&sibling, nil)
	if pins.known["organization:org"] != 3 || pins.byID["organization:org"] != failed.sourceRefs[0] {
		t.Fatal("a sibling key would compile the organization's policy again")
	}
	s.keyConfigs.releaseSources(pins.sources)
	s.keyConfigs.remove("api:first")
	if s.keyConfigs.bytes != 0 || len(s.keyConfigs.sources) != 0 || len(s.keyConfigs.sourceOwners) != 0 {
		t.Fatal("the failed entry leaked its sources")
	}
}

func TestDelayedSourceRefreshCannotReplaceNewerParentSnapshot(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	old := time.Now()
	first := cache.put("key", &KeyConfigSnapshot{Digest: "old-parent", CredentialsGeneration: 1}, old)
	second := cache.put("key", &KeyConfigSnapshot{Digest: "new-parent", CredentialsGeneration: 1}, old.Add(time.Second))
	if got := cache.put("key", first, old.Add(time.Millisecond)); got != second {
		t.Fatal("a delayed refresh replaced a newer parent revision")
	}
	// A late hold reply for the prior object cannot renew the new object.
	cache.confirm("key", first, true, old.Add(2*time.Second), old.Add(3*time.Second))
	if _, fresh := cache.get("key", old.Add(keyConfigCacheTTL+1500*time.Millisecond)); fresh {
		t.Fatal("an unrelated hold extended the new snapshot")
	}
}

func TestConcurrentSourceMissesInternOnceAndCleanUpPins(t *testing.T) {
	var cache keyConfigCache
	raw := []byte(`{"redaction":{"presets":["email_address"]}}`)
	refs := make(chan *sharedPolicySource, 32)
	errs := make(chan error, 32)
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() { s, err := cache.acquireSource(raw); refs <- s; errs <- err })
	}
	workers.Wait()
	close(refs)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var held []*sharedPolicySource
	for ref := range refs {
		if len(held) > 0 && ref != held[0] {
			t.Fatal("concurrent compile duplicated source")
		}
		held = append(held, ref)
	}
	if len(cache.sources) != 1 {
		t.Fatal("source was not interned")
	}
	cache.releaseSources(held)
	if cache.bytes != 0 || len(cache.sources) != 0 {
		t.Fatal("pins leaked")
	}
	if _, err := cache.acquireSources([]json.RawMessage{raw, json.RawMessage("null"), json.RawMessage(`{"version":2}`)}); err == nil {
		t.Fatal("invalid chain accepted")
	}
	if cache.bytes != 0 || len(cache.sources) != 0 {
		t.Fatal("failed composition leaked parent")
	}
	cache.close()
	if _, err := cache.acquireSource(raw); err == nil {
		t.Fatal("closed cache accepted a source")
	}
}

// A source that redacts shares its redaction section with equal sources and keeps the other
// sections that it sets.
func TestSourceSharingRedactionKeepsItsOtherSections(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	alone, err := cache.acquireSource([]byte(`{"redaction":{"presets":["email_address"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	others, err := cache.acquireSource([]byte(`{"redaction":{"presets":["email_address"]},"classification":["language"],"promptCaching":"1h"}`))
	if err != nil {
		t.Fatal(err)
	}
	config := others.value.Config
	if !slices.Equal(config.Classification(), []string{"language"}) || config.PromptCaching() != "1h" {
		t.Fatalf("the source lost its other sections: %+v", config.Processing)
	}
	if config.Processing.Redaction != alone.value.Config.Processing.Redaction {
		t.Fatal("equal redaction sections were not shared")
	}
	cache.releaseSources([]*sharedPolicySource{alone, others})
}

// The redaction of an export destination shares its matcher with every equal redaction: that of another
// policy, of a rule, of an encrypted export, or a policy's own that reads and replaces the same. The last
// source that uses the matcher takes it out of the cache, and a request that holds it keeps it.
func TestDestinationsShareTheMatcherOfEqualRedactions(t *testing.T) {
	const org = "org"
	var cache keyConfigCache
	defer cache.close()
	root := make([]byte, 32)
	keys, err := customerkey.ParseKeys(map[string]string{"exports": base64.RawURLEncoding.EncodeToString(root)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Clear)
	const export = `{"destinations":[{"url":"https://collector.example/","redaction":{"presets":["phone_number","email_address"]}}]}`
	sealed := sealTestEnvelope(t, root, keys["exports"].ID(), org, "policy/export", export)
	acquire := func(raw string) *sharedPolicySource {
		t.Helper()
		source, err := cache.acquireSource([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return source
	}
	document, err := policy.ParseSourceDocument([]byte(`{"export":{"encrypted":` + sealed + `}}`))
	if err != nil {
		t.Fatal(err)
	}
	matcher := func(config *policy.Config) *redaction.Policy {
		t.Helper()
		compiled, err := config.Processing.Export.Destinations[0].Redaction.Matcher()
		if err != nil {
			t.Fatal(err)
		}
		return compiled
	}
	own := acquire(`{"redaction":{"presets":["email_address","phone_number"],"parts":["request","response"]}}`)
	plain := acquire(`{"redaction":{"presets":["email_address"]},"export":` + export + `}`)
	ruled := acquire(`{"rules":{"mail":{"export":` + export + `}}}`)
	encrypted, err := cache.acquireEncryptedSections(policy.EncryptedSections{Document: document, Units: document.EncryptedUnits()}, org, keys)
	if err != nil {
		t.Fatal(err)
	}
	// The second policy's own redaction reads requests alone, so it is another one.
	if len(cache.plans) != 2 {
		t.Fatalf("%d matchers for two redactions", len(cache.plans))
	}
	shared, err := own.plan.get()
	if err != nil {
		t.Fatal(err)
	}
	for name, config := range map[string]*policy.Config{"a policy": plain.value.Config, "a rule": ruled.value.Rules[0].Value.Config, "an encrypted export": encrypted.value.Config} {
		if matcher(config) != shared {
			t.Errorf("the destination of %s built a matcher of its own", name)
		}
	}
	if stats := cache.redactionDiagnostics(); stats.Builds != 1 {
		t.Fatalf("one redaction was built %d times", stats.Builds)
	}
	held := matcher(encrypted.value.Config)
	cache.releaseSources([]*sharedPolicySource{own, plain, ruled})
	if len(cache.plans) != 1 || matcher(encrypted.value.Config) != shared {
		t.Fatalf("%d matchers are left for one destination", len(cache.plans))
	}
	cache.releaseSources([]*sharedPolicySource{encrypted})
	if cache.bytes != 0 || len(cache.sources) != 0 || len(cache.plans) != 0 {
		t.Fatalf("the last source left %d bytes and %d matchers", cache.bytes, len(cache.plans))
	}
	raw := map[string]json.RawMessage{"input": json.RawMessage(`"Write to alice@corp.dev."`)}
	if err := redaction.NewWithPolicy(held).RedactRequestFields(raw, redaction.SurfaceResponses, nil); err != nil || string(raw["input"]) != `"Write to <EMAIL_ADDRESS>."` {
		t.Fatalf("a request lost its matcher: %s %v", raw["input"], err)
	}
}

func TestSourceRevisionSharesPIIAndKeepsInFlightSnapshotAfterClose(t *testing.T) {
	var cache keyConfigCache
	original, err := cache.acquireSource([]byte(`{"redaction":{"literals":[{"values":["COMPANY_SECRET"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	changed, err := cache.acquireSource([]byte(`{"limits":{"spend":{"usd":"10"}},"redaction":{"literals":[{"values":["COMPANY_SECRET"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if original == changed || original.value.Digest == changed.value.Digest || original.plan != changed.plan || original.value.Config.Processing != changed.value.Config.Processing {
		t.Fatal("a revision of another section failed to reuse the compiled redaction")
	}
	plan, err := original.plan.get()
	if err != nil {
		t.Fatal(err)
	}
	cache.close()
	if _, err := cache.acquireSource([]byte(`{"redaction":{"literals":[{"values":["COMPANY_SECRET"]}]}}`)); err == nil {
		t.Fatal("a closed cache accepted an existing pinned source")
	}
	cache.releaseSources([]*sharedPolicySource{original, changed})
	if cache.bytes != 0 || len(cache.sources) != 0 || len(cache.plans) != 0 {
		t.Fatal("retired revisions leaked cache references")
	}
	if plan == nil || original.value.Config.Processing != changed.value.Config.Processing {
		t.Fatal("closing invalidated in-flight content")
	}
}

// acquireSource compiles one saved policy.
func (c *keyConfigCache) acquireSource(raw []byte) (*sharedPolicySource, error) {
	document, err := policy.ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	return c.acquireSourceDocument(document, raw)
}

// Pins cover the short interval between source lookup and installing a key
// snapshot. The same byte budget covers pinned sources and cached key entries.
func (c *keyConfigCache) acquireSources(raw []json.RawMessage) ([]*sharedPolicySource, error) {
	if len(raw) != 3 {
		return nil, ErrGatewayUnavailable
	}
	sources := make([]*sharedPolicySource, 3)
	for i, document := range raw {
		if bytes.Equal(bytes.TrimSpace(document), []byte("null")) && i == 1 {
			continue
		}
		source, err := c.acquireSource(document)
		if err != nil {
			c.releaseSources(sources)
			return nil, err
		}
		sources[i] = source
	}
	return sources, nil
}
