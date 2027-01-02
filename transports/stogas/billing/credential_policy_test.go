package billing

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

func credentialPolicySnapshot(t testing.TB, cache *keyConfigCache, organization string, organizationPolicy json.RawMessage, credentials map[string][]json.RawMessage) *KeyConfigSnapshot {
	t.Helper()
	return cacheKeySettings(t, cache, organization, "key", 1, organizationPolicy, credentials, time.Now())
}

// cacheKeySettings caches the settings of a key as PostgreSQL sends them, with one revision for the
// policies of its organization and of its credentials.
func cacheKeySettings(t testing.TB, cache *keyConfigCache, organization, key string, revision int, organizationPolicy json.RawMessage, credentials map[string][]json.RawMessage, now time.Time) *KeyConfigSnapshot {
	t.Helper()
	records := []policySourceRecord{
		{Scope: policy.OrganizationScope, ID: organization, Revision: revision, Source: organizationPolicy},
		{Scope: policy.KeyScope, ID: key, Revision: 1, Source: json.RawMessage(`null`)},
	}
	sources, err := cache.acquireSourceDelta(records, policySourcePins{})
	if err != nil {
		t.Fatal(err)
	}
	defer cache.releaseSources(sources)
	versions := PolicyVersions{records[0].PolicyVersion, records[1].PolicyVersion}
	values := []policy.ScopedSource{{Scope: policy.OrganizationScope, Value: sources[0].value}, {Scope: policy.KeyScope, Value: sources[1].value}}
	config, err := policy.ComposeSources(values)
	if err != nil {
		t.Fatal(err)
	}
	selections := map[string][]CredentialSelection{"chutes": {{Mode: "managed"}}}
	for provider, sources := range credentials {
		for index, source := range sources {
			id := fmt.Sprintf("credential-%s-%d", provider, index)
			selections[provider] = append(selections[provider], CredentialSelection{Mode: "stored", ID: id, Credential: &CachedCredential{ID: id, OrganizationID: organization, Provider: provider, Kind: "stored", Enabled: true, EncryptedSecret: "ciphertext", Policy: credentialPolicyRecord{
				policySourceRecord: policySourceRecord{PolicyVersion: PolicyVersion{Scope: policy.CredentialScope, ID: id, Revision: revision}, Source: source}, Enabled: true,
			}}})
		}
	}

	return cache.put(key, &KeyConfigSnapshot{Config: config, Digest: policy.ChainDigest(values), Versions: &versions, sourceRefs: sources, Claims: &APIKeyClaims{OrganizationID: organization, KeyID: key}, CredentialsGeneration: 1, Credentials: selections}, now)
}

func TestCredentialPolicyCacheIsolationAndEviction(t *testing.T) {
	var cache keyConfigCache
	literal := func(text string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"redaction": map[string]any{"literals": []any{map[string]any{"values": []string{text}}}}})
		return raw
	}
	snapshot := credentialPolicySnapshot(t, &cache, "org", literal("ROOT_PRIVATE"), map[string][]json.RawMessage{"openai": {literal("OPENAI_PRIVATE")}, "azure": {literal("AZURE_PRIVATE")}})
	selected, err := snapshot.PolicyForCredential("openai", 0, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(*selected.Versions) != 3 || (*selected.Versions)[1].ID != "credential-openai-0" || snapshot.credentialPolicies["credential-azure-0"] != nil {
		t.Fatal("included an unselected credential")
	}
	plan, err := selected.RedactionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	raw := map[string]json.RawMessage{"input": json.RawMessage(`"ROOT_PRIVATE OPENAI_PRIVATE AZURE_PRIVATE"`)}
	if err := redaction.NewWithPolicy(plan).RedactRequestFields(raw, redaction.SurfaceResponses, nil); err != nil || strings.Contains(string(raw["input"]), "ROOT_PRIVATE") || strings.Contains(string(raw["input"]), "OPENAI_PRIVATE") || !strings.Contains(string(raw["input"]), "AZURE_PRIVATE") {
		t.Fatalf("wrong combined dictionary: %s %v", raw["input"], err)
	}
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() {
			value, err := snapshot.PolicyForCredential("openai", 0, nil, time.Now())
			if err != nil || value != selected {
				t.Errorf("warm combination changed: %v", err)
			}
		})
	}
	workers.Wait()
	pins := cache.pinSourcesForClaims(snapshot.Claims, snapshot)
	if pins.known["credential:credential-openai-0"] != 1 || pins.known["credential:credential-azure-0"] != 0 {
		t.Fatal("wrong credential delta hints")
	}
	cache.releaseSources(pins.sources)
	cache.remove("key")
	if cache.bytes != 0 {
		t.Fatalf("eviction retained %d bytes", cache.bytes)
	}
	// A different candidate may be prepared by an already admitted HTTP request.
	other, err := snapshot.PolicyForCredential("azure", 0, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.RedactionPolicy(); err != nil || cache.bytes != 0 || len(cache.entries) != 0 {
		t.Fatalf("detached preparation repopulated the cache: %v, %d bytes", err, cache.bytes)
	}
	if retained, err := selected.RedactionPolicy(); err != nil || retained != plan {
		t.Fatal("eviction broke in-flight dictionary")
	}
}

func TestUnusedEncryptedCredentialPolicyDoesNotRequireItsRoot(t *testing.T) {
	raw, organization, key := encryptedPolicyFixture(t)
	var cache keyConfigCache
	snapshot := credentialPolicySnapshot(t, &cache, organization, json.RawMessage(`null`), map[string][]json.RawMessage{"openai": {raw[0]}, "azure": {json.RawMessage(`null`)}})
	snapshot.EncryptionKeys = registryOf(key)
	defer cache.close()
	for _, provider := range []string{"chutes", "azure"} {
		if _, err := snapshot.PolicyForCredential(provider, 0, nil, time.Now()); err != nil {
			t.Fatalf("unused encrypted policy blocked %s: %v", provider, err)
		}
	}
	selected, err := snapshot.PolicyForCredential("openai", 0, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	active, err := selected.Config.Activate(conditionalPolicyValues{})
	if err != nil {
		t.Fatal(err)
	}
	if len(active.ActiveEncryptedSections) != 1 || selected.Config.Processing != nil || cache.planStats.Builds != 0 {
		t.Fatal("candidate enumeration opened encrypted sections")
	}
	for range 2 {
		if _, err := snapshot.ActiveProcessing(active, nil); !errors.Is(err, customerkey.ErrKey) {
			t.Fatalf("selected encrypted section bypassed its root: %v", err)
		}
		if _, err := snapshot.ActiveProcessing(active, key); err != nil {
			t.Fatal(err)
		}
	}
	if cache.planStats.Builds != 1 {
		t.Fatal("warm selected section was rebuilt")
	}
	if _, err := snapshot.PolicyForCredential("azure", 0, nil, time.Now()); err != nil {
		t.Fatal("unlock altered another candidate", err)
	}
}

func TestSameProviderCredentialPolicyIsolationAndSharing(t *testing.T) {
	var cache keyConfigCache
	snapshot := credentialPolicySnapshot(t, &cache, "org", json.RawMessage(`null`), map[string][]json.RawMessage{
		"openai": {
			json.RawMessage(`{"redaction":{"literals":[{"values":["FIRST_SECRET"]}]}}`),
			json.RawMessage(`{"redaction":{"literals":[{"values":["SECOND_SECRET"]}]}}`),
		},
	})
	defer cache.close()
	var policies [2]*PolicySnapshot
	for index := range policies {
		selected, err := snapshot.PolicyForCredential("openai", index, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		policies[index] = selected
		if (*selected.Versions)[1].ID != fmt.Sprintf("credential-openai-%d", index) {
			t.Fatal("policy revisions identify a different credential")
		}
		plan, err := selected.RedactionPolicy()
		if err != nil {
			t.Fatal(err)
		}
		raw := map[string]json.RawMessage{"input": json.RawMessage(`"FIRST_SECRET SECOND_SECRET"`)}
		if err := redaction.NewWithPolicy(plan).RedactRequestFields(raw, redaction.SurfaceResponses, nil); err != nil {
			t.Fatal(err)
		}
		remaining := "SECOND_SECRET"
		removed := "FIRST_SECRET"
		if index == 1 {
			remaining, removed = removed, remaining
		}
		if !strings.Contains(string(raw["input"]), remaining) || strings.Contains(string(raw["input"]), removed) {
			t.Fatalf("credential %d transformed another credential's literals: %s", index, raw["input"])
		}
	}
	if policies[0] == policies[1] {
		t.Fatal("different credential policies share the same combination")
	}
	copy := cache.put("other-key", snapshot, time.Now())
	for index := range policies {
		if copy.Credentials["openai"][index].Credential != snapshot.Credentials["openai"][index].Credential {
			t.Fatal("identical credential ciphertext and metadata were copied between keys")
		}
		selected, err := copy.PolicyForCredential("openai", index, nil, time.Now())
		if err != nil || selected.Config != policies[index].Config {
			t.Fatalf("credential %d did not share its immutable compiled policy: %v", index, err)
		}
	}
	cache.remove("key")
	cache.remove("other-key")
	if cache.bytes != 0 || len(cache.credentials) != 0 {
		t.Fatal("credential alternatives survived final eviction")
	}
}

// Credentials, and keys of any organization, with equal policies share one compiled configuration, so
// only their own versions name their resources. A credential that is disabled or has expired refuses
// in its own name before its policy counts.
func TestEqualPoliciesKeepTheirOwnNames(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	refuses := json.RawMessage(`{"access":{"countries":{"allow":["US"]}}}`)
	credentials := map[string][]json.RawMessage{"openai": {refuses, refuses}}
	snapshots := map[string]*KeyConfigSnapshot{}
	for _, organization := range []string{"one", "other"} {
		snapshots[organization] = cache.put(organization, credentialPolicySnapshot(t, &cache, organization, refuses, credentials), time.Now())
	}
	one, other := snapshots["one"], snapshots["other"]
	var shared *policy.Config
	for organization, snapshot := range snapshots {
		for index := range 2 {
			selected, err := snapshot.PolicyForCredential("openai", index, nil, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if shared == nil {
				shared = selected.Config
			}
			want := []string{organization, fmt.Sprintf("credential-openai-%d", index), "key"}
			var got []string
			for _, version := range *selected.Versions {
				got = append(got, version.ID)
			}
			if selected.Config != shared || !slices.Equal(got, want) {
				t.Errorf("%s with credential %d: shared %t, versions %q, want %q", organization, index, selected.Config == shared, got, want)
			}
		}
	}
	if one.Config != other.Config {
		t.Error("keys with equal policies compile twice")
	}
	now := time.Now()
	record := &one.Credentials["openai"][1].Credential.Policy
	for code, change := range map[string]func(){
		"credential_expired":  func() { record.ExpiresAt = &now },
		"credential_disabled": func() { record.Enabled, record.ExpiresAt = false, nil },
	} {
		record.Enabled = true
		change()
		var refusal *PolicyRefusal
		want := RefusedBy{Policy: PolicyName{policy.CredentialScope, "credential-openai-1"}}
		if _, err := one.PolicyForCredential("openai", 1, nil, now); !errors.As(err, &refusal) || refusal.Code != code || refusal.By != want {
			t.Errorf("%s: %+v, want %+v", code, err, want)
		}
		if _, err := one.PolicyForCredential("openai", 0, nil, now); err != nil {
			t.Errorf("%s of another credential: %v", code, err)
		}
	}
}

func TestCredentialSourcePoolRestoresOnlyValidReferences(t *testing.T) {
	source := json.RawMessage(`{"input":{"asciiOnly":true}}`)
	index := func(value int) *int { return &value }
	for _, test := range []struct {
		name  string
		index *int
		raw   json.RawMessage
		valid bool
	}{
		{"shared source", index(0), nil, true},
		{"explicit empty", nil, json.RawMessage(`null`), true},
		{"negative index", index(-1), nil, false},
		{"missing index", index(1), nil, false},
		{"two source values", index(0), json.RawMessage(`null`), false},
		{"unpinned omission", nil, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			record := &CachedCredential{Policy: credentialPolicyRecord{SourceIndex: test.index, policySourceRecord: policySourceRecord{Source: test.raw}}}
			selections := map[string][]CredentialSelection{"openai": {{Credential: record}}}
			err := restoreCredentialPolicySources(selections, policySourcePins{}, []json.RawMessage{source})
			if (err == nil) != test.valid {
				t.Fatalf("restoration: %v", err)
			}
			if test.valid && record.Policy.SourceIndex != nil {
				t.Fatal("wire index escaped restoration")
			}
			if test.valid && test.index != nil && &record.Policy.Source[0] != &source[0] {
				t.Fatal("restoration copied the shared document")
			}
		})
	}
}

// An organization may hold 10,000 credentials (ORGANIZATION_LIMITS.byokKeys), each with its own
// policy, and one key may list them all.
func TestCredentialSourcePoolRestoresEverySourceOfAFullOrganization(t *testing.T) {
	const count = 10_000
	sources := make([]json.RawMessage, count)
	selections := make([]CredentialSelection, count)
	for index := range sources {
		sources[index] = json.RawMessage(fmt.Sprintf(`{"limits":{"requests":{"perMinute":%d}}}`, index+1))
		selections[index] = CredentialSelection{Credential: &CachedCredential{Policy: credentialPolicyRecord{SourceIndex: &index}}}
	}
	if err := restoreCredentialPolicySources(map[string][]CredentialSelection{"openai": selections}, policySourcePins{}, sources); err != nil {
		t.Fatal(err)
	}
	if last := selections[count-1].Credential.Policy.Source; string(last) != string(sources[count-1]) {
		t.Fatalf("last credential policy = %s", last)
	}
}

// A release that no longer reads a field fails the requests on a credential whose policy sets it,
// and the key's other credentials keep serving.
func TestCredentialPolicyThatTheReleaseDoesNotSupport(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	snapshot := credentialPolicySnapshot(t, &cache, "org", json.RawMessage(`null`), map[string][]json.RawMessage{
		"openai": {json.RawMessage(`{"removedField":true}`), json.RawMessage(`{"input":{"removedField":true}}`), json.RawMessage(`{"input":{"asciiOnly":true}}`)},
	})
	for index := range 2 {
		_, err := snapshot.PolicyForCredential("openai", index, nil, time.Now())
		if !errors.Is(err, ErrPolicyUnsupported) || errors.Is(err, policy.ErrInvalidConfig) || ErrorStatus(err) != 503 {
			t.Errorf("credential %d: %v", index, err)
		}
	}
	if value, err := snapshot.PolicyForCredential("openai", 2, nil, time.Now()); err != nil || !value.Config.Input.ASCIIOnly {
		t.Errorf("a credential with a policy that compiles: %v", err)
	}
}

func TestDifferentCredentialIdentitiesShareOnePolicyDocument(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	const count = 128
	policies := make([]json.RawMessage, count)
	for index := range policies {
		policies[index] = json.RawMessage(`{"input":{"asciiOnly":true}}`)
	}
	snapshot := credentialPolicySnapshot(t, &cache, "org", json.RawMessage(`null`), map[string][]json.RawMessage{"openai": policies})
	first := snapshot.Credentials["openai"][0].Credential
	var workers sync.WaitGroup
	for index := range policies {
		workers.Go(func() {
			value, err := snapshot.PolicyForCredential("openai", index, nil, time.Now())
			if err != nil || value == nil || value.Config.Input == nil || !value.Config.Input.ASCIIOnly {
				t.Errorf("credential %d policy: %v", index, err)
			}
		})
	}
	workers.Wait()
	for _, selection := range snapshot.Credentials["openai"] {
		if selection.Credential.policySource != first.policySource {
			t.Fatal("equal policies retained different source documents")
		}
	}
	if len(cache.credentialSources) != 1 {
		t.Fatal("equal credential policies were not shared")
	}
	// The index of policies serves every key, so no request pays for it.
	index := int64(0)
	for owner := range cache.sourceOwners {
		index += sourceOwnerBytes(owner)
	}
	if partsBytes(snapshot)+int64(len("key"))+index != cache.bytes {
		t.Fatal("request memory accounting lost or duplicated shared credential content")
	}
	cache.remove("key")
	if cache.bytes != 0 || len(cache.credentialSources) != 0 {
		t.Fatal("shared document survived its final credential")
	}
	if partsBytes(snapshot) == 0 {
		t.Fatal("cache eviction hid memory retained by an active request")
	}
}

func partsBytes(snapshot *KeyConfigSnapshot) (bytes int64) {
	for _, part := range snapshot.Parts() {
		bytes += part.Bytes
	}
	return bytes
}

// A key keeps what Parts found, because each request asks, and measures it again once a policy
// joins the key, a dictionary is built or a request opens an encrypted section.
func TestKeyMemoryFollowsWhatTheKeyHolds(t *testing.T) {
	raw, organization, key := encryptedPolicyFixture(t)
	var cache keyConfigCache
	defer cache.close()
	literal := func(text string) json.RawMessage {
		return json.RawMessage(`{"redaction":{"literals":[{"values":["` + text + `"]}]}}`)
	}
	snapshot := credentialPolicySnapshot(t, &cache, organization, literal("ROOT_PRIVATE"), map[string][]json.RawMessage{"openai": {raw[0], literal("CREDENTIAL_PRIVATE")}})
	snapshot.EncryptionKeys = registryOf(key)
	last := int64(0)
	grew := func(step string) {
		t.Helper()
		kept := partsBytes(snapshot)
		if first, again := snapshot.Parts(), snapshot.Parts(); &first[0] != &again[0] || kept <= last {
			t.Fatalf("%s: %d bytes after %d", step, kept, last)
		}
		snapshot.parts = nil
		if measured := partsBytes(snapshot); measured != kept {
			t.Fatalf("%s: the key kept %d bytes and holds %d", step, kept, measured)
		}
		last = kept
	}
	grew("the key's settings")
	encrypted, err := snapshot.PolicyForCredential("openai", 0, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	grew("a credential's policy")
	active, err := encrypted.Config.Activate(conditionalPolicyValues{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshot.ActiveProcessing(active, key); err != nil {
		t.Fatal(err)
	}
	grew("an encrypted section")
	plain, err := snapshot.PolicyForCredential("openai", 1, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	grew("another credential's policy")
	if _, err := plain.RedactionPolicy(); err != nil {
		t.Fatal(err)
	}
	grew("a dictionary")
}

// A request pays for the matcher of its own policy, because no cache keeps one and no other request shares it.
// The policies that its organization saved add nothing to that.
func TestARequestReportsWhatItsOwnPolicyCompilesTo(t *testing.T) {
	var cache keyConfigCache
	defer cache.close()
	names := func(count int) string {
		values := make([]string, count)
		for i := range values {
			values[i] = fmt.Sprintf(`"PRIVATE_NAME_%d"`, i)
		}
		return `"redaction":{"literals":[{"values":[` + strings.Join(values, ",") + `]}]}`
	}
	snapshot := credentialPolicySnapshot(t, &cache, "org", json.RawMessage(`{`+names(100)+`,"delegation":{"requests":{"allow":["redaction","input"]}}}`), nil)
	own := func(raw string) int64 {
		t.Helper()
		config := snapshot.Config
		if raw != "" {
			request, err := policy.CompileRequest([]byte(raw), "org", nil)
			if err != nil {
				t.Fatal(err)
			}
			if config, err = policy.ApplyRequest(config, request); err != nil {
				t.Fatal(err)
			}
		}
		active, err := config.Activate(conditionalPolicyValues{})
		if err != nil {
			t.Fatal(err)
		}
		processing, err := snapshot.ActiveProcessing(active, nil)
		if err != nil {
			t.Fatal(err)
		}
		return processing.OwnBytes
	}
	if saved, unrelated := own(""), own(`{"input":{"asciiOnly":true}}`); saved != 0 || unrelated != 0 {
		t.Fatalf("saved policies cost the request %d bytes, and a policy without a redaction %d", saved, unrelated)
	}
	cached := cache.bytes
	small, large := own(`{`+names(1)+`}`), own(`{`+names(400)+`}`)
	if small <= 0 || large < 10*small || own(`{`+names(400)+`}`) != large {
		t.Fatalf("one name costs %d bytes and 400 names %d", small, large)
	}
	if cache.bytes != cached {
		t.Fatal("the cache kept the policy of a request")
	}
}

// A request's credentials can each bring a policy near the size of one
// source. They have no total, so every alternative composes.
func TestCredentialAlternativesHaveNoSharedBound(t *testing.T) {
	var alternatives []json.RawMessage
	for choice := range 3 {
		models := make([]string, 8000)
		for index := range models {
			models[index] = fmt.Sprintf("model-%d-%08d-abcdefghij", choice, index)
		}
		raw, err := json.Marshal(map[string]any{"routing": map[string]any{"nodes": map[string]any{"allow": models}}})
		if err != nil {
			t.Fatal(err)
		}
		alternatives = append(alternatives, raw)
	}
	var cache keyConfigCache
	defer cache.close()
	snapshot := credentialPolicySnapshot(t, &cache, "org", json.RawMessage(`null`), map[string][]json.RawMessage{"openai": alternatives})
	for index := range alternatives {
		if _, err := snapshot.PolicyForCredential("openai", index, nil, time.Now()); err != nil {
			t.Fatalf("alternative %d: %v", index, err)
		}
	}
}
