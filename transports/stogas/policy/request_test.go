package policy

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
)

func TestSourceQueryCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/source-queries.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Filter string
		Sort   []Sort
		Valid  bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for i, item := range cases {
		_, err := CompileRouting(item.Filter, item.Sort)
		if (err == nil) != item.Valid {
			t.Fatalf("case %d: CompileRouting()=%v want valid=%v", i, err, item.Valid)
		}
	}
}

func requestParent(t *testing.T, raw string) *Config {
	t.Helper()
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, raw)}})
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func TestRequestPolicyIntersectionAndIsolation(t *testing.T) {
	parent := requestParent(t, `{"delegation":{"requests":true},"routing":{"deployments":{"allow":["provider:openai"]},"filter":"deployment.capabilities.streaming == false"},"rules":{"baseline":{"mode":"default","routing":{"sort":[{"by":"provider.id","direction":"desc"}]}}}}`)
	before, _ := json.Marshal(parent)
	child, err := applyRequestJSON(parent, []byte(`{"routing":{"filter":"provider.id == \"anthropic\"","sort":[{"by":"provider.id","direction":"asc"},{"by":"model.id","direction":"asc"}],"deployments":{"allow":["provider:anthropic"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	on := func(provider string) *Path {
		return &Path{Selection: Selection{ProviderKind: provider, ModelKind: "gpt"}}
	}
	if child.Routing.Admits(anyNames, on("openai")) || child.Routing.Admits(anyNames, on("anthropic")) {
		t.Fatal("empty intersection must deny every provider")
	}
	if len(child.Routing.Query.Filters) != 2 {
		t.Fatal("request must add an AND filter")
	}
	child, err = child.Activate(testValues{})
	if err != nil {
		t.Fatal(err)
	}
	if len(child.Routing.Query.OrderBy) != 2 || child.Routing.Query.OrderBy[0].Direction != "asc" {
		t.Fatal("child must replace the complete overridable ordering")
	}
	after, _ := json.Marshal(parent)
	if string(before) != string(after) {
		t.Fatal("request changed cached parent")
	}
	next, err := applyRequestJSON(parent, []byte(`{"routing":{"deployments":{"allow":["gpt"]}}}`))
	if err != nil || !next.Routing.Admits(anyNames, on("openai")) || next.Routing.Admits(anyNames, on("anthropic")) {
		t.Fatalf("request restriction leaked: %v", err)
	}
}

func TestRequestPolicyPermissionsAndClosedDocument(t *testing.T) {
	parent := requestParent(t, `{"delegation":{"requests":true}}`)
	filter := []byte(`{"routing":{"filter": "has(provider.id)"}}`)
	for _, allowed := range []Permission{0, permissionFilter, permissionFilter | permissionSort} {
		parent.RequestPermission = RequestPermission(allowed)
		_, err := applyRequestJSON(parent, filter)
		if (err == nil) != (allowed&permissionFilter != 0) {
			t.Fatalf("filter permission %d: %v", allowed, err)
		}
		_, err = applyRequestJSON(parent, []byte(`{"routing":{"sort":[{"by":"provider.id","direction":"asc"}]}}`))
		if (err == nil) != (allowed&permissionSort != 0) {
			t.Fatalf("sort permission %d: %v", allowed, err)
		}
	}

	if _, err := applyRequestJSON(nil, filter); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("nil parent: %v", err)
	}
	parent.RequestPermission = RequestPermission(requestPermissions)
	for _, raw := range []string{
		`null`, `{"version":1}`, `{"version":2,"routing":{"filter": "has(provider.id)"}}`,
		`{"routing":{"filter":null}}`,
		`{"routing":{"filter":""}}`, `{"routing":{"providers":{"allow":["openai"]}}}`,
		`{"routing":{"deployments":null}}`, `{"routing":{"deployments":{}}}`, `{"routing":{"deployments":{"allow":[]}}}`,
		`{"routing":{"deployments":{"allow":["gpt"],"only":["gpt"]}}}`, `{"routing":{"deployments":["gpt"]}}`,
		`{"routing":{"deployments":{"allow":["gpt"],"deny":["gpt"]}}}`, `{"routing":{"deployments":{"deny":["GPT 5"]}}}`,
		`{"routing":{"Models":{"allow":["gpt"]}}}`,
		`{"Version":1,"routing":{"filter": "has(provider.id)"}}`,
		`{"routing":{"Query":"where exists(provider.id)"}}`,
		`{"routing":{"filter": "has(provider.id)"},"plugins":{}}`,
		`{"routing":{"filter": "has(provider.id)"},"limits":{}}`,
		`{"routing":{"query":{"where":null}}}`, string(filter) + ` {}`, strings.Repeat(" ", (16<<10)+1),
	} {
		if _, err := applyRequestJSON(parent, []byte(raw)); err == nil {
			t.Fatalf("accepted invalid request: %s", raw)
		}
	}
	if _, err := applyRequestJSON(parent, []byte(`{"routing":{"deployments":{"deny":[]}}}`)); err != nil {
		t.Fatal(err)
	}
}

// A request's sort orders the ties that the saved requirements leave, ahead of
// saved defaults.
func TestRequestSortsFollowRequiredSorts(t *testing.T) {
	parent := requestParent(t, `{"delegation":{"requests":true},"routing":{"sort":[{"by":"provider.id","direction":"desc"}]},"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"random()"}]}}}}`)
	before, _ := json.Marshal(parent)
	for _, sortBy := range []string{"model.id", "blendedPrice(3, 1)"} {
		raw, _ := json.Marshal(map[string]any{"routing": map[string]any{"sort": []Sort{{By: sortBy, Direction: "desc"}}}})
		child, err := applyRequestJSON(parent, raw)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, criterion := range child.Routing.Query.OrderBy {
			got = append(got, criterion.By)
		}
		if !slices.Equal(got, []string{"provider.id", sortBy, "random()"}) || child.RequiredSorts() != 2 {
			t.Fatalf("request sort %s placed as %v, %d required", sortBy, got, child.RequiredSorts())
		}
	}
	child, err := applyRequestJSON(parent, []byte(`{"routing":{"filter":"provider.id == 'openai'","sort":[{"by":"provider.id","direction":"desc"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(child.Routing.Query.OrderBy) != 2 || child.Routing.Query.OrderBy[0].Direction != "desc" {
		t.Fatal("a repeated sort changed the ordering")
	}
	after, _ := json.Marshal(parent)
	if string(before) != string(after) {
		t.Fatal("request mutated parent")
	}
}

func FuzzSourceQuery(f *testing.F) {
	for _, seed := range []string{"provider.id == 'openai'", "!has(provider.id)", "blendedPrice(0,0) < decimal('5')", "blendedPrice(1,1,300000) < decimal('5')", "(", strings.Repeat("!", 64)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		query, err := CompileRouting(source, nil)
		if err == nil {
			_, _, _ = query.FirstFailure(testValues{})
		}
	})
}

func applyRequestJSON(parent *Config, raw []byte) (*Config, error) {
	request, err := CompileRequest(raw, "", nil)
	if err != nil {
		return nil, err
	}
	return ApplyRequest(parent, request)
}

// A caller whose saved policies do not permit encrypted request plugins must
// not make the gateway decrypt them: the denial comes first, whatever root
// the request sent.
func TestEncryptedRequestPolicyIsDecryptedOnlyAfterPermission(t *testing.T) {
	fixture, _ := loadWebcryptoFixture(t)
	config, _ := json.Marshal(map[string]any{"plugins": map[string]any{"redaction": map[string]any{"encrypted": fixture.Envelope}}})
	for name, permission := range map[string][]string{"denied": {"routing.filter"}, "permitted": {"plugins.redaction", "plugins.encrypted"}} {
		t.Run(name, func(t *testing.T) {
			parent, _ := json.Marshal(map[string]any{
				"delegation": map[string]any{"requests": map[string]any{"allow": permission}},
			})
			base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, string(parent))}})
			if err != nil {
				t.Fatal(err)
			}
			// No root: opening would fail with ErrKey.
			request, err := CompileRequest(config, fixture.OrganizationID, nil)
			if err != nil {
				t.Fatalf("compiling read the ciphertext: %v", err)
			}
			if _, err := request.CompileRedaction(); !errors.Is(err, ErrRequestPolicyDenied) {
				t.Fatalf("redaction before permission = %v, want denial", err)
			}
			_, err = ApplyRequest(base, request)
			want := ErrRequestPolicyDenied
			if name == "permitted" {
				want = customerkey.ErrKey
			}
			if !errors.Is(err, want) {
				t.Fatalf("ApplyRequest() = %v, want %v", err, want)
			}
		})
	}
}

// An encrypted request policy's readable settings hide nothing, so their
// errors keep their detail once the policy is opened.
func TestEncryptedRequestPolicyReportsReadableErrors(t *testing.T) {
	fixture, key := loadWebcryptoFixture(t)
	parent, _ := json.Marshal(map[string]any{
		"delegation": map[string]any{"requests": map[string]any{"allow": []string{"routing.retries", "plugins.redaction", "plugins.encrypted"}}},
	})
	base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, string(parent))}})
	if err != nil {
		t.Fatal(err)
	}
	for retries, want := range map[int]string{1: "", 9: "routing.retries must be an integer from 0 to 3"} {
		config, _ := json.Marshal(map[string]any{
			"routing": map[string]any{"retries": retries},
			"plugins": map[string]any{"redaction": map[string]any{"encrypted": fixture.Envelope}},
		})
		request, err := CompileRequest(config, fixture.OrganizationID, customerkey.Keys{"test": key})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ApplyRequest(base, request)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("retries %d: ApplyRequest() = %v, want %q", retries, err, want)
		}
	}
}

// An entry that names a record of another kind as a model would cover nothing, so each list of a
// request's policy refuses it, as a save does. A name in no record stays, as in a saved policy.
func TestRequestPolicyRefusesNamesOfOtherKinds(t *testing.T) {
	fixture, key := loadWebcryptoFixture(t)
	encrypted, _ := json.Marshal(map[string]any{"redaction": map[string]any{"encrypted": fixture.Envelope}})
	const group = "claude is a group, not a model. Write group:claude"
	for raw, want := range map[string]string{
		`{"routing":{"deployments":{"allow":["claude"]}}}`:                                             group,
		`{"routing":{"deployments":{"allow":["group:claude"],"deny":["gpt-5.6-sol","aws"]}}}`:          "aws is a provider, not a model. Write provider:aws",
		`{"routing":{"sort":[{"by":"model.id"},{"order":["provider:aws","aws-nova-3"]}]}}`:             "aws-nova-3 is a deployment, not a model. Write deployment:aws-nova-3",
		`{"rules":{"r":{"when":"true","routing":{"deployments":{"deny":["azure/gpt-5.6-sol"]}}}}}`:     "azure is a provider, not an author. Write provider:azure gpt-5.6-sol",
		`{"routing":{"deployments":{"deny":["claude"]}},"plugins":` + string(encrypted) + `}`:          group,
		`{"routing":{"deployments":{"allow":["opus-latest","deployment:aws-nova-3","group:claude"]}}}`: "",
		`{"routing":{"deployments":{"deny":["claude-opus-9","group:claude-opus-9"]}}}`:                 "",
		`{"routing":{"filter":"provider.id == 'aws'"}}`:                                                "",
	} {
		request, err := CompileRequest([]byte(raw), fixture.OrganizationID, customerkey.Keys{"test": key})
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		err = request.CheckNames(testCatalog)
		if want == "" && err != nil || want != "" && (err == nil || !strings.HasSuffix(err.Error(), want)) {
			t.Errorf("%.90s: %v, want %q", raw, err, want)
		}
	}
	// Without its key, an encrypted policy fails as it does everywhere else.
	request, err := CompileRequest([]byte(`{"plugins":`+string(encrypted)+`}`), fixture.OrganizationID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := request.CheckNames(testCatalog); !errors.Is(err, customerkey.ErrKey) {
		t.Errorf("without the key: %v, want %v", err, customerkey.ErrKey)
	}
}

// loadWebcryptoFixture reads the shared redaction envelope and parses the
// root that opens it.
func loadWebcryptoFixture(t *testing.T) (fixture struct {
	Root, OrganizationID string
	Envelope             customerkey.Envelope
}, key *customerkey.Key) {
	t.Helper()
	raw, err := os.ReadFile("../customerkey/testdata/webcrypto.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	key, err = customerkey.Parse(fixture.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Clear)
	return fixture, key
}
