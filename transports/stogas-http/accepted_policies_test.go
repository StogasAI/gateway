package stogashttp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func hashOf(pair string) string { return strings.Repeat(pair, 64) }

// A caller sends the header once, as up to 36 lowercase SHA-512 values that each say what they
// are, and anything else is refused instead of read as no precondition.
func TestAcceptPoliciesHeaderTakesOnlyNamedLowercaseHashes(t *testing.T) {
	first, second := hashOf("a1"), hashOf("0f")
	header := func(values ...string) http.Header {
		h := http.Header{}
		for _, value := range values {
			h.Add(acceptPoliciesHeader, value)
		}
		return h
	}
	if accepted, err := readAcceptedPolicies(header()); err != nil || accepted.chains != nil || accepted.policies != nil {
		t.Fatalf("no header = %v, %v", accepted, err)
	}
	accepted, err := readAcceptedPolicies(header("chain=" + first + " , policy=" + second + ",chain=" + second))
	if err != nil || len(accepted.chains) != 2 || accepted.chains[0] != first || accepted.chains[1] != second ||
		len(accepted.policies) != 1 || accepted.policies[0] != second {
		t.Fatalf("three members = %v, %v", accepted, err)
	}
	full := strings.TrimSuffix(strings.Repeat("policy="+first+",", maxAcceptedPolicies), ",")
	if accepted, err := readAcceptedPolicies(header(full)); err != nil || len(accepted.policies) != maxAcceptedPolicies {
		t.Fatalf("the most members = %d, %v", len(accepted.policies), err)
	}
	for name, values := range map[string][]string{
		"empty":         {""},
		"no name":       {first},
		"unknown name":  {"list=" + first},
		"name in upper": {"Chain=" + first},
		"uppercase":     {"chain=" + strings.ToUpper(first)},
		"short":         {"chain=" + first[:126]},
		"sha256":        {"policy=" + first[:64]},
		"quoted":        {`chain="` + first + `"`},
		"trailing":      {"chain=" + first + ","},
		"two fields":    {"chain=" + first, "chain=" + second},
		"too many":      {full + ",chain=" + first},
	} {
		if _, err := readAcceptedPolicies(header(values...)); err != errAcceptPoliciesHeader {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func saved(scope policy.Scope, id string, revision int, sha512 string) billing.LoggedPolicyVersion {
	return billing.LoggedPolicyVersion{PolicyVersion: billing.PolicyVersion{Scope: scope, ID: id, Revision: revision}, SHA512: sha512}
}

func refusal(t *testing.T, name string, err error, code string) catalog.APIError {
	t.Helper()
	refused, ok := err.(catalog.APIError)
	if !ok || refused.Code != code || refused.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("%s: err = %v, want %s", name, err, code)
	}
	// The next pair has policies that the caller did not accept either.
	if !stopsRequest(err) {
		t.Errorf("%s: the refusal lets the next pair run", name)
	}
	return refused
}

// A chain names every policy in order with the resource that holds it, so a pair runs only
// under exactly the policies that the caller reviewed.
func TestAcceptedChainRefusesAnyOtherPolicies(t *testing.T) {
	reviewed := billing.LoggedPolicyVersions{
		saved(policy.OrganizationScope, "organization", 3, hashOf("11")),
		saved(policy.FolderScope, "folder", 2, emptyPolicySHA512),
		saved(policy.KeyScope, "key", 1, hashOf("22")),
	}
	accepted := acceptedPolicies{chains: []string{hashOf("99"), reviewed.SHA512()}}
	if err := (acceptedPolicies{}).check(&reviewed); err != nil {
		t.Fatalf("no precondition: %v", err)
	}
	if err := accepted.check(&reviewed); err != nil {
		t.Fatalf("the reviewed chain: %v", err)
	}
	change := func(edit func(billing.LoggedPolicyVersions) billing.LoggedPolicyVersions) *billing.LoggedPolicyVersions {
		list := edit(append(billing.LoggedPolicyVersions(nil), reviewed...))
		return &list
	}
	// The database assigns revisions, so content that was saved again keeps its chain.
	resaved := change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
		list[0].Revision = 9
		return list
	})
	if err := accepted.check(resaved); err != nil {
		t.Fatalf("the same content at a later revision: %v", err)
	}
	for name, list := range map[string]*billing.LoggedPolicyVersions{
		"an edited policy": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			list[0].SHA512 = hashOf("33")
			return list
		}),
		"an emptied policy": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			list[0].SHA512 = emptyPolicySHA512
			return list
		}),
		"a policy on a resource that had none": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			list[1].SHA512 = hashOf("22")
			return list
		}),
		"an added policy": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			return append(list, saved(policy.CredentialScope, "credential", 1, hashOf("44")))
		}),
		"a removed resource": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			return append(list[:1], list[2])
		}),
		"another folder with the same content": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			list[1].ID = "other"
			return list
		}),
		"another key with the same content": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			list[2].ID = "other"
			return list
		}),
		"the same content at another scope": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			list[1].Scope = policy.GrantScope
			return list
		}),
		"policies in another order": change(func(list billing.LoggedPolicyVersions) billing.LoggedPolicyVersions {
			list[0].SHA512, list[2].SHA512 = list[2].SHA512, list[0].SHA512
			return list
		}),
		"a request policy": reviewed.WithRequest(hashOf("55")),
		"no policy":        nil,
	} {
		refused := refusal(t, name, accepted.check(list), policyChainMismatchCode)
		var actual billing.LoggedPolicyVersions
		if list != nil {
			actual = *list
		}
		if !strings.Contains(refused.Message, actual.SHA512()) {
			t.Errorf("%s: the refusal does not name the chain: %s", name, refused.Message)
		}
	}
}

// Single policies say which saved content may apply, wherever it is saved. The request's own
// policy and a resource without a policy need no name.
func TestAcceptedPoliciesRefuseAnyOtherSavedPolicy(t *testing.T) {
	organization, key, credential := hashOf("11"), hashOf("22"), hashOf("44")
	accepted := acceptedPolicies{policies: []string{organization, key}}
	list := func(entries ...billing.LoggedPolicyVersion) *billing.LoggedPolicyVersions {
		versions := billing.LoggedPolicyVersions(entries)
		return &versions
	}
	reviewed := list(
		saved(policy.OrganizationScope, "organization", 3, organization),
		saved(policy.FolderScope, "folder", 0, emptyPolicySHA512),
		saved(policy.KeyScope, "key", 1, key),
	)
	for name, versions := range map[string]*billing.LoggedPolicyVersions{
		"the reviewed policies":    reviewed,
		"with a request policy":    reviewed.WithRequest(hashOf("55")),
		"on another key":           list(saved(policy.OrganizationScope, "organization", 3, organization), saved(policy.KeyScope, "other", 7, key)),
		"without the key's policy": list(saved(policy.OrganizationScope, "organization", 3, organization), saved(policy.KeyScope, "key", 2, emptyPolicySHA512)),
		"no policy":                nil,
	} {
		if err := accepted.check(versions); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	edited, other := hashOf("33"), hashOf("66")
	for name, test := range map[string]struct {
		versions *billing.LoggedPolicyVersions
		names    []string
	}{
		"an edited policy":                      {list(saved(policy.OrganizationScope, "organization", 4, edited), saved(policy.KeyScope, "key", 1, key)), []string{edited}},
		"an added policy":                       {list(saved(policy.OrganizationScope, "organization", 3, organization), saved(policy.KeyScope, "key", 1, key), saved(policy.CredentialScope, "credential", 1, credential)), []string{credential}},
		"two other policies, one of them twice": {list(saved(policy.OrganizationScope, "organization", 4, edited), saved(policy.FolderScope, "folder", 1, other), saved(policy.KeyScope, "key", 2, edited)), []string{edited + ", " + other}},
	} {
		refused := refusal(t, name, accepted.check(test.versions), policyNotAcceptedCode)
		for _, value := range test.names {
			if !strings.Contains(refused.Message, value) {
				t.Errorf("%s: the refusal does not name %s: %s", name, value[:8], refused.Message)
			}
		}
		for _, value := range accepted.policies {
			if strings.Contains(refused.Message, value) {
				t.Errorf("%s: the refusal names an accepted policy: %s", name, refused.Message)
			}
		}
	}
}

// Each kind that the caller sent must hold, and the chain is checked first.
func TestAcceptedChainAndPoliciesMustBothHold(t *testing.T) {
	organization, key := hashOf("11"), hashOf("22")
	reviewed := billing.LoggedPolicyVersions{saved(policy.OrganizationScope, "organization", 3, organization), saved(policy.KeyScope, "key", 1, key)}
	both := acceptedPolicies{chains: []string{reviewed.SHA512()}, policies: []string{organization, key}}
	if err := both.check(&reviewed); err != nil {
		t.Fatalf("both hold: %v", err)
	}
	refusal(t, "the chain alone holds", acceptedPolicies{chains: both.chains, policies: []string{organization}}.check(&reviewed), policyNotAcceptedCode)
	refusal(t, "the policies alone hold", acceptedPolicies{chains: []string{hashOf("99")}, policies: both.policies}.check(&reviewed), policyChainMismatchCode)
	refusal(t, "neither holds", acceptedPolicies{chains: []string{hashOf("99")}, policies: []string{organization}}.check(&reviewed), policyChainMismatchCode)
}

// Control and the dashboard show this value for a resource without a policy.
func TestEmptyPolicyHashIsTheHashOfAnEmptyObject(t *testing.T) {
	const published = "27c74670adb75075fad058d5ceaf7b20c4e7786c83bae8a32f626f9782af34c9a33c2046ef60fd2a7878d378e29fec851806bbd9a67878f3a9f1cda4830763fd"
	if emptyPolicySHA512 != published {
		t.Fatalf("empty policy = %s", emptyPolicySHA512)
	}
}
