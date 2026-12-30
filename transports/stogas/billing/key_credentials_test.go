package billing

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCredentialSelectionRequiresTheOrganizationKey(t *testing.T) {
	const id = "01900000-0000-7000-8000-000000000001"
	key, err := customerkey.Parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if err != nil {
		t.Fatal(err)
	}
	defer key.Clear()
	wrong, _ := customerkey.Parse(strings.Repeat("A", 43))
	defer wrong.Clear()
	registered := CredentialSelection{Mode: "encrypted", ID: id, Credential: &CachedCredential{ID: id, EncryptionKeyID: key.ID()}}
	for _, tc := range []struct {
		name      string
		selection CredentialSelection
		key       customerkey.Keys
		want      error
	}{
		{"matching root", registered, customerkey.Keys{"default": key}, nil},
		{"missing root", registered, nil, customerkey.ErrKey},
		{"wrong root", registered, customerkey.Keys{"default": wrong}, customerkey.ErrKey},
		{"missing credential", CredentialSelection{Mode: "encrypted", ID: id}, customerkey.Keys{"default": key}, customerkey.ErrKey},
		{"missing assignment", CredentialSelection{Mode: "encrypted", Credential: registered.Credential}, customerkey.Keys{"default": key}, customerkey.ErrKey},
		{"managed sections can use root", CredentialSelection{Mode: "managed"}, customerkey.Keys{"default": key}, nil},
		{"stored sections can use root", CredentialSelection{Mode: "stored", ID: id}, customerkey.Keys{"default": key}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := &KeyConfigSnapshot{Config: &policy.Config{}, EncryptionKeys: map[string]string{"default": key.ID()}, Credentials: map[string][]CredentialSelection{"chutes": {tc.selection}}}
			selection, err := snapshot.credentialSelection("chutes", 0, tc.key)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err == nil && selection.ID != tc.selection.ID {
				t.Fatal("changed credential assignment")
			}
		})
	}
	// Applying the credential's policy needs no root, so planning can name a
	// missing one for the pairs it tries. A wrong root still fails at once.
	snapshot := &KeyConfigSnapshot{Config: &policy.Config{}, EncryptionKeys: map[string]string{"default": key.ID()}, Credentials: map[string][]CredentialSelection{"chutes": {registered}}}
	if _, err := snapshot.assignedSelection("chutes", 0, nil); err != nil {
		t.Fatalf("applying the policy needed the credential's root: %v", err)
	}
	if _, err := snapshot.assignedSelection("chutes", 0, customerkey.Keys{"default": wrong}); !errors.Is(err, customerkey.ErrKey) {
		t.Fatalf("applying the policy accepted a wrong root: %v", err)
	}
	var missing *customerkey.MissingError
	if _, err := snapshot.credentialSelection("chutes", 0, nil); !errors.As(err, &missing) || !slices.Equal(missing.Labels, []string{"default"}) {
		t.Fatalf("preparing without the root = %v, want it named", err)
	}
}

func TestEncryptedCredentialsKeepTheirPlaceAndNameMissingRoots(t *testing.T) {
	keys, err := customerkey.ParseKeys(map[string]string{
		"providers": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		"redaction": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Clear()
	openAIID, chutesID, strayID := "01900000-0000-7000-8000-000000000001", "01900000-0000-7000-8000-000000000002", "01900000-0000-7000-8000-000000000003"
	registry := map[string]string{"providers": keys["providers"].ID(), "redaction": keys["redaction"].ID()}
	snapshot := &KeyConfigSnapshot{
		Claims: &APIKeyClaims{OrganizationID: "org"},
		Config: &policy.Config{}, EncryptionKeys: registry,
		Credentials: map[string][]CredentialSelection{
			"openai": {
				{Mode: "encrypted", ID: openAIID, Credential: &CachedCredential{ID: openAIID, EncryptionKeyID: keys["providers"].ID(), EncryptedSecret: "invalid ciphertext"}},
				{Mode: "encrypted", ID: strayID, Credential: &CachedCredential{ID: strayID, EncryptionKeyID: strings.Repeat("a", 128)}},
			},
			"chutes":    {{Mode: "encrypted", ID: chutesID, Credential: &CachedCredential{ID: chutesID, EncryptionKeyID: keys["redaction"].ID()}}},
			"anthropic": {{Mode: "stored"}},
		},
	}
	available := snapshot.AvailableCredentials()
	if !slices.Equal(available["openai"], []int{0}) || !slices.Equal(available["chutes"], []int{0}) || !slices.Equal(available["anthropic"], []int{0}) {
		t.Fatalf("available = %v; want each credential sealed with a registered root, whatever the request sent", available)
	}
	need := append(snapshot.RequiredRoots("openai", 0, nil), snapshot.RequiredRoots("chutes", 0, nil)...)
	for _, item := range []struct {
		keys customerkey.Keys
		want []string
	}{
		{nil, []string{"providers", "redaction"}},
		{customerkey.Keys{"providers": keys["providers"]}, []string{"redaction"}},
		{keys, nil},
	} {
		err := item.keys.Missing(registry, need...)
		var missing *customerkey.MissingError
		if item.want == nil && err != nil || item.want != nil && (!errors.As(err, &missing) || !slices.Equal(missing.Labels, item.want) || !errors.Is(err, customerkey.ErrKey)) {
			t.Fatalf("Missing() with %d keys = %v, want labels %v", len(item.keys), err, item.want)
		}
	}
	if roots := snapshot.RequiredRoots("anthropic", 0, nil); len(roots) != 0 {
		t.Fatalf("a stored credential needs roots %v", roots)
	}
}

// A tag names the provider account that a customer credential reaches. It changes with the
// credential, its secret and the endpoint of an Azure resource, whose case Azure ignores. Stogas's
// own credentials have none.
func TestAccountTagFollowsTheAccountThatACredentialReaches(t *testing.T) {
	credential := func(id, secret string) CredentialSelection {
		return CredentialSelection{Mode: "stored", ID: id, Credential: &CachedCredential{ID: id, EncryptedSecret: secret}}
	}
	snapshot := &KeyConfigSnapshot{Credentials: map[string][]CredentialSelection{
		"azure": {credential("a", "sealed"), credential("b", "sealed"), credential("a", "resealed"), {Mode: "managed"}},
	}}
	const endpoint = "https://one.openai.azure.com"
	tag := snapshot.AccountTag("azure", 0, endpoint)
	if len(tag) != 16 || tag != snapshot.AccountTag("azure", 0, "https://ONE.openai.azure.com") {
		t.Fatalf("tag = %q", tag)
	}
	for name, other := range map[string]string{
		"another endpoint":   snapshot.AccountTag("azure", 0, "https://two.openai.azure.com"),
		"another credential": snapshot.AccountTag("azure", 1, endpoint),
		"another secret":     snapshot.AccountTag("azure", 2, endpoint),
	} {
		if other == "" || other == tag {
			t.Errorf("%s: tag %q, first %q", name, other, tag)
		}
	}
	for _, index := range []int{3, 4, -1} {
		if other := snapshot.AccountTag("azure", index, endpoint); other != "" {
			t.Errorf("credential %d: tag %q", index, other)
		}
	}
}

// A key that holds a credential of a provider or mode that a later release
// added keeps serving on this release, as if that credential were not assigned.
func TestCredentialsOfALaterReleaseAreLeftOut(t *testing.T) {
	claims := &APIKeyClaims{OrganizationID: "org"}
	const id = "01900000-0000-7000-8000-000000000001"
	stored := CredentialSelection{Mode: "stored", ID: id, Credential: &CachedCredential{
		ID: id, OrganizationID: "org", Provider: "openai", Kind: "stored", Enabled: true, EncryptedSecret: "ciphertext",
		Policy: credentialPolicyRecord{policySourceRecord: policySourceRecord{PolicyVersion: PolicyVersion{Scope: policy.CredentialScope, ID: id, Revision: 1}, Source: json.RawMessage(`null`)}, Enabled: true},
	}}
	credentials := knownCredentials(map[string][]CredentialSelection{
		"openai":          {{Mode: "delegated", ID: "01900000-0000-7000-8000-000000000002"}, stored},
		"anthropic":       {{Mode: "delegated"}},
		"future-provider": {{Mode: "stored", ID: "01900000-0000-7000-8000-000000000003"}},
	})
	if err := validateCredentials(claims, credentials); err != nil {
		t.Fatal(err)
	}
	if len(credentials) != 1 || len(credentials["openai"]) != 1 || credentials["openai"][0].ID != id {
		t.Fatalf("credentials = %v", credentials)
	}
	snapshot := &KeyConfigSnapshot{Claims: claims, Config: &policy.Config{}, Credentials: credentials}
	if available := snapshot.AvailableCredentials(); len(available) != 1 || !slices.Equal(available["openai"], []int{0}) {
		t.Fatalf("available = %v", available)
	}
}

// A key can select every credential that its organization may hold when an operator raises the
// limit to its maximum, and the managed choice, as the database lets it save.
func TestKeySelectsEveryCredentialThatItsOrganizationMayHold(t *testing.T) {
	claims := &APIKeyClaims{OrganizationID: "org"}
	stored := func(i int) CredentialSelection {
		id := fmt.Sprintf("01900000-0000-7000-8000-%012x", i)
		return CredentialSelection{Mode: "stored", ID: id, Credential: &CachedCredential{
			ID: id, OrganizationID: "org", Provider: "chutes", Kind: "stored", Enabled: true, EncryptedSecret: "ciphertext",
			Policy: credentialPolicyRecord{policySourceRecord: policySourceRecord{PolicyVersion: PolicyVersion{Scope: policy.CredentialScope, ID: id, Revision: 1}, Source: json.RawMessage(`null`)}, Enabled: true},
		}}
	}
	selections := []CredentialSelection{{Mode: "managed"}}
	for i := 1; i <= 10_000; i++ {
		selections = append(selections, stored(i))
	}
	if err := validateCredentials(claims, map[string][]CredentialSelection{"chutes": selections}); err != nil {
		t.Fatalf("refused %d selections: %v", len(selections), err)
	}
	if validateCredentials(claims, map[string][]CredentialSelection{"chutes": append(selections, stored(10_001))}) == nil {
		t.Fatal("accepted more selections than an organization may hold")
	}
}

func TestCredentialSnapshotRejectsConfusedScopeAndMaterial(t *testing.T) {
	claims := &APIKeyClaims{OrganizationID: "org"}
	valid := func() map[string][]CredentialSelection {
		const id = "01900000-0000-7000-8000-000000000001"
		return map[string][]CredentialSelection{"openai": {{Mode: "stored", ID: id, Credential: &CachedCredential{
			ID: id, OrganizationID: "org", Provider: "openai", Kind: "stored", Enabled: true, EncryptedSecret: "ciphertext",
			Policy: credentialPolicyRecord{policySourceRecord: policySourceRecord{PolicyVersion: PolicyVersion{Scope: policy.CredentialScope, ID: id, Revision: 1}, Source: json.RawMessage(`null`)}, Enabled: true},
		}}}}
	}
	if err := validateCredentials(claims, valid()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*CredentialSelection){
		"another organization":        func(s *CredentialSelection) { s.Credential.OrganizationID = "other" },
		"another provider":            func(s *CredentialSelection) { s.Credential.Provider = "chutes" },
		"another identifier":          func(s *CredentialSelection) { s.Credential.ID = "01900000-0000-7000-8000-000000000002" },
		"noncanonical identifier":     func(s *CredentialSelection) { s.ID = "urn:uuid:" + s.ID },
		"missing material":            func(s *CredentialSelection) { s.Credential = nil },
		"missing selected identifier": func(s *CredentialSelection) { s.ID = "" },
		"wrong kind":                  func(s *CredentialSelection) { s.Credential.Kind = "encrypted" },
		"empty ciphertext":            func(s *CredentialSelection) { s.Credential.EncryptedSecret = "" },
		"mixed secret forms":          func(s *CredentialSelection) { s.Credential.EncryptionKeyID = strings.Repeat("a", 128) },
		"unknown mode":                func(s *CredentialSelection) { s.Mode = "automatic" },
		"managed secret injection":    func(s *CredentialSelection) { s.Mode = "managed" },
		"any secret injection":        func(s *CredentialSelection) { s.Mode = "any" },
	} {
		t.Run(name, func(t *testing.T) {
			credentials := valid()
			selection := credentials["openai"][0]
			change(&selection)
			credentials["openai"][0] = selection
			if validateCredentials(claims, credentials) == nil {
				t.Fatal("accepted invalid credential snapshot")
			}
		})
	}
	if validateCredentials(nil, valid()) == nil {
		t.Fatal("accepted credentials without a caller")
	}
	if validateCredentials(claims, map[string][]CredentialSelection{"unknown": {{Mode: "any"}}}) == nil {
		t.Fatal("accepted unknown provider")
	}
	for _, provider := range []string{"openai", "anthropic", "chutes", "azure", "google-ai-studio"} {
		for _, mode := range []string{"any", "managed", "encrypted"} {
			want := mode == "managed" && provider == "chutes"
			err := validateCredentials(claims, map[string][]CredentialSelection{provider: {{Mode: mode}}})
			if (err == nil) != want {
				t.Fatalf("unassigned %s/%s accepted=%t, want %t", provider, mode, err == nil, want)
			}
		}
	}
	credentials := valid()
	selection := credentials["openai"][0]
	selection.Mode, selection.Credential.Kind = "encrypted", "encrypted"
	selection.Credential.EncryptedSecret, selection.Credential.EncryptionKeyID = "encrypted-envelope", strings.Repeat("a", 128)
	credentials["openai"][0] = selection
	if err := validateCredentials(claims, credentials); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{strings.Repeat("A", 128), strings.Repeat("a", 64)} {
		selection.Credential.EncryptionKeyID = invalid
		if validateCredentials(claims, credentials) == nil {
			t.Fatalf("accepted the key identifier %s", invalid)
		}
	}

	// AWS and Google Cloud credentials route by their target, an Azure credential names its
	// endpoint, and no other credential has a target.
	for _, test := range []struct {
		provider string
		target   *CloudTarget
		valid    bool
	}{
		{"aws", &CloudTarget{Hosting: []string{"amazon", "anthropic"}}, true},
		{"aws", &CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"us-east-1", "eu-west-1"}}, true},
		// A later form of a Region closes that Region for this release, not every request of the key.
		{"aws", &CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"moon-1"}}, true},
		{"aws", &CloudTarget{Hosting: []string{"amazon"}, Regions: slices.Repeat([]string{"us-east-1"}, 65)}, false},
		{"aws", nil, false},
		{"aws", &CloudTarget{Regions: []string{"us-east-1"}}, false},
		{"google-cloud", &CloudTarget{Hosting: []string{"google"}}, true},
		{"google-cloud", &CloudTarget{Hosting: []string{"google"}, Regions: []string{"eu"}}, true},
		{"google-cloud", &CloudTarget{Hosting: []string{"amazon", "anthropic", "google"}}, false},
		{"google-cloud", &CloudTarget{Hosting: []string{"google"}, Endpoint: "https://stogas-east.openai.azure.com"}, false},
		{"openai", &CloudTarget{Hosting: []string{"amazon"}}, false},
		{"azure", &CloudTarget{Endpoint: "https://stogas-east.openai.azure.com", StorageLocation: "US", InstantProject: "stogas"}, true},
		{"azure", &CloudTarget{Endpoint: "https://stogas-east.openai.azure.com"}, true},
		{"azure", nil, false},
		{"azure", &CloudTarget{StorageLocation: "US"}, false},
		{"azure", &CloudTarget{Endpoint: "https://stogas-east.openai.azure.com", Hosting: []string{"microsoft"}}, false},
		{"azure", &CloudTarget{Endpoint: "https://stogas-east.openai.azure.com", Regions: []string{"eastus"}}, false},
	} {
		credentials := valid()
		selection := credentials["openai"][0]
		selection.Credential.Provider, selection.Credential.Target = test.provider, test.target
		if err := validateCredentials(claims, map[string][]CredentialSelection{test.provider: {selection}}); (err == nil) != test.valid {
			t.Errorf("%s target %+v: error %v, want valid %t", test.provider, test.target, err, test.valid)
		}
	}
}

func TestCredentialBindingsRejectMalformedSnapshotsDuringDecode(t *testing.T) {
	for _, raw := range []string{`{"bindings":[}`, `{"bindings":{}}`, `{"bindings":[{"deploymentName":1}]}`} {
		var credential CachedCredential
		if json.Unmarshal([]byte(raw), &credential) == nil {
			t.Fatal("accepted malformed credential target metadata")
		}
	}
}

func TestPrepareCredentialDecryptsLocallyAndBindsTheSnapshot(t *testing.T) {
	decryptor, err := newByokDecryptor("test-master-secret-0123456789-abcdef")
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{byok: decryptor}
	const id = "0198f4cc-6c25-7000-8000-000000000001"
	snapshot := &KeyConfigSnapshot{
		Claims: &APIKeyClaims{OrganizationID: "org-test"},
		Config: &policy.Config{},
		Credentials: map[string][]CredentialSelection{"openai": {{Mode: "stored", ID: id, Credential: &CachedCredential{
			ID: id, OrganizationID: "org-test", Provider: "openai", Kind: "stored", Enabled: true,
			EncryptedSecret: "v1.AAECAwQFBgcICQoL.XPi2mGK0ozGAt6aSno3MV5agc_ect5VRipyp9lhsPZJSnkpNCflU",
		}}}},
	}
	prepared, err := service.PrepareCredential(snapshot, "openai", 0, nil)
	if err != nil || prepared == nil {
		t.Fatalf("prepare failed: %v", err)
	}
	if prepared.snapshot != snapshot || prepared.provider != "openai" || prepared.selection.ID != id || prepared.Secret != "sk-upstream-test-secret" {
		t.Fatal("prepared credential lost its secret or authority binding")
	}
	if !prepared.UsesBYOK() {
		t.Fatal("prepared customer credential cannot use provider file IDs")
	}
	prepared.Clear()
	if prepared.Secret != "" || prepared.snapshot != nil || prepared.UsesBYOK() {
		t.Fatal("request cleanup retained credential")
	}
	snapshot.Credentials["chutes"] = []CredentialSelection{{Mode: "managed"}}
	credential := snapshot.Credentials["openai"][0].Credential
	if available := snapshot.AvailableCredentials(); len(available["openai"]) != 1 || len(available["chutes"]) != 1 || len(available["azure"]) != 0 || len(available["anthropic"]) != 0 {
		t.Fatalf("configured providers: %v", available)
	}
	credential.Enabled = false
	if len(snapshot.AvailableCredentials()["openai"]) == 0 {
		t.Fatal("credential failure silently changed initial provider eligibility")
	}
	var refusal *PolicyRefusal
	if _, err := service.PrepareCredential(snapshot, "openai", 0, nil); !errors.As(err, &refusal) || refusal.Code != "credential_disabled" || refusal.By != (RefusedBy{Policy: PolicyName{policy.CredentialScope, id}}) {
		t.Fatalf("a disabled credential prepares with %+v", err)
	}
	credential.Enabled = true
	credential.EncryptedSecret = "invalid"
	if _, err := service.PrepareCredential(snapshot, "openai", 0, nil); !errors.Is(err, ErrByok) {
		t.Fatal("corrupt credential prepared")
	}
	for _, provider := range []string{"openai", "azure", "anthropic", "chutes", "google-ai-studio"} {
		delete(snapshot.Credentials, "openai")
		prepared, err := service.PrepareCredential(snapshot, provider, 0, nil)
		if provider == "chutes" {
			if err != nil || prepared.Secret != "" || prepared.UsesBYOK() {
				t.Fatal("managed credential preparation failed")
			}
		} else if !errors.Is(err, ErrByokRequired) {
			t.Fatal("missing BYOK accepted")
		}
	}
}

func balancedSnapshot(weights ...int) *KeyConfigSnapshot {
	selections := make([]CredentialSelection, len(weights))
	for i := range weights {
		selections[i] = CredentialSelection{Mode: "stored", ID: fmt.Sprintf("01900000-0000-7000-8000-%012d", i+1), Weight: &weights[i]}
	}
	return &KeyConfigSnapshot{Credentials: map[string][]CredentialSelection{"openai": selections}}
}

// A balanced list puts each credential first in the share of requests that its weight sets, and a
// credential of weight 0 never first.
func TestABalancedListDrawsTheFirstCredentialByWeight(t *testing.T) {
	snapshot := balancedSnapshot(1, 2, 0, 1)
	const draws = 40_000
	first := make([]int, 4)
	for seed := range uint64(draws) {
		order := snapshot.DrawCredentials("openai", []int{0, 1, 2, 3}, func() uint64 { return seed })
		if len(order) != 4 || order[3] != 2 {
			t.Fatalf("seed %d: order %v, want the credential of weight 0 last", seed, order)
		}
		first[order[0]]++
	}
	for index, want := range []float64{0.25, 0.5, 0, 0.25} {
		if got := float64(first[index]) / draws; got < want-0.015 || got > want+0.015 {
			t.Errorf("credential %d first in %.3f of requests, want %.2f", index, got, want)
		}
	}
}

// A list whose weights are all 0 has no share to draw, so every seed keeps its order.
func TestABalancedListOfZeroWeightsKeepsItsOrder(t *testing.T) {
	snapshot := balancedSnapshot(0, 0, 0)
	for seed := range uint64(1_000) {
		order := snapshot.DrawCredentials("openai", []int{0, 1, 2}, func() uint64 { return seed })
		if !slices.Equal(order, []int{0, 1, 2}) {
			t.Fatalf("seed %d drew %v, want the list's order", seed, order)
		}
	}
}

// Requests with one seed rank a list alike, and a credential added to it takes requests only for
// itself: every other request keeps the credential that it started with.
func TestABalancedListKeepsASeedOnItsCredential(t *testing.T) {
	before, after := balancedSnapshot(1, 1, 1), balancedSnapshot(1, 1, 1, 1)
	moved := 0
	for seed := range uint64(10_000) {
		was := before.DrawCredentials("openai", []int{0, 1, 2}, func() uint64 { return seed })
		if again := before.DrawCredentials("openai", []int{0, 1, 2}, func() uint64 { return seed }); !slices.Equal(was, again) {
			t.Fatalf("seed %d drew %v and then %v", seed, was, again)
		}
		now := after.DrawCredentials("openai", []int{0, 1, 2, 3}, func() uint64 { return seed })
		if now[0] != was[0] {
			if now[0] != 3 {
				t.Fatalf("seed %d moved from credential %d to %d", seed, was[0], now[0])
			}
			moved++
		}
	}
	if moved < 2_200 || moved > 2_800 {
		t.Fatalf("the added credential took %d of 10,000 requests, want about a quarter", moved)
	}
	// Gateways of different releases serve one key during a rollout, so the scheme stays fixed.
	if got := after.DrawCredentials("openai", []int{0, 1, 2, 3}, func() uint64 { return 1 }); !slices.Equal(got, []int{2, 1, 0, 3}) {
		t.Fatalf("seed 1 drew %v", got)
	}
}

// An ordered list keeps its order, and a balanced one draws only among the indexes it is given.
func TestOnlyABalancedListDrawsItsOrder(t *testing.T) {
	ordered := &KeyConfigSnapshot{Credentials: map[string][]CredentialSelection{"openai": {{Mode: "stored", ID: "a"}, {Mode: "stored", ID: "b"}}}}
	if got := ordered.DrawCredentials("openai", []int{1, 0}, func() uint64 { return 7 }); !slices.Equal(got, []int{1, 0}) {
		t.Fatalf("ordered list drew %v", got)
	}
	balanced := balancedSnapshot(1, 1, 1)
	for seed := range uint64(100) {
		if got := balanced.DrawCredentials("openai", []int{0, 2}, func() uint64 { return seed }); len(got) != 2 || slices.Contains(got, 1) {
			t.Fatalf("seed %d drew %v from indexes 0 and 2", seed, got)
		}
	}
}

// Two credentials share a class exactly when routing reads nothing different about them. Routing
// reads what Azure accounts hold from their holders instead.
func TestCredentialClassesSplitWhatRoutingReads(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	past, future, shared := now, now.Add(time.Hour), &sharedCredentialPolicy{}
	credential := func(number int, change func(*CredentialSelection)) CredentialSelection {
		id := fmt.Sprint("credential-", number)
		selection := CredentialSelection{Mode: "stored", ID: id, Credential: &CachedCredential{
			ID: id, EncryptedSecret: "sealed " + id, AccountOptions: []string{"zero-data-retention"},
			Target: &CloudTarget{Hosting: []string{"aws"}, Regions: []string{"us-east-1", "us-west-2"}}, policySource: shared,
		}}
		selection.Credential.Policy.Enabled = true
		change(&selection)
		return selection
	}
	same := func(*CredentialSelection) {}
	expires := func(at *time.Time) func(*CredentialSelection) {
		return func(s *CredentialSelection) { s.Credential.Policy.ExpiresAt = at }
	}
	var selections []CredentialSelection
	for number, change := range []func(*CredentialSelection){
		// The first four differ only in their secret, their deployments and the day that they expire.
		same, same, expires(&future), func(s *CredentialSelection) {
			s.Credential.Bindings = []AzureCredentialBinding{{DeploymentName: "one"}}
		},
		expires(&past),
		func(s *CredentialSelection) { s.Mode, s.ID, s.Credential = "managed", "", nil },
		func(s *CredentialSelection) { s.Mode = "encrypted" },
		func(s *CredentialSelection) { s.Mode, s.Credential.EncryptionKeyID = "encrypted", "key" },
		func(s *CredentialSelection) { s.Credential.AccountOptions = nil },
		func(s *CredentialSelection) { s.Credential.AccountOptions = []string{"claude-mythos-access"} },
		func(s *CredentialSelection) { s.Credential.Target = nil },
		func(s *CredentialSelection) { s.Credential.Target.Regions = []string{"us-east-1"} },
		func(s *CredentialSelection) { s.Credential.Target.Regions = nil },
		// The first Region that can calls the deployment, so the order counts too.
		func(s *CredentialSelection) { s.Credential.Target.Regions = []string{"us-west-2", "us-east-1"} },
		func(s *CredentialSelection) { s.Credential.Target.Hosting = []string{"aws", "anthropic"} },
		func(s *CredentialSelection) { s.Credential.Policy.Enabled = false },
		func(s *CredentialSelection) { s.Credential.policySource = &sharedCredentialPolicy{} },
	} {
		selections = append(selections, credential(number, change))
	}
	const alike = 4
	snapshot := SnapshotOf(map[string][]CredentialSelection{"openai": {selections[0]}, "aws": selections})
	seen := make(map[int]int)
	for index := range selections {
		class := snapshot.CredentialClass("aws", index, now)
		first, found := seen[class]
		if shares := index > 0 && index < alike; found != shares {
			t.Errorf("credential %d has the class of credential %d: %v, want %v", index, first, found, shares)
		}
		if !found {
			seen[class] = index
		}
	}
	// A credential leaves its class once it expires.
	if before, after := snapshot.CredentialClass("aws", 2, now), snapshot.CredentialClass("aws", 2, future); before == after ||
		after != snapshot.CredentialClass("aws", 4, now) {
		t.Errorf("classes of a credential before and after it expires: %d, %d", before, after)
	}
}
