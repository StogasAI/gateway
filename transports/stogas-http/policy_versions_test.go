package stogashttp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// A caller names up to 16 lists, once, each as a lowercase SHA-512, and anything else is
// refused instead of read as no precondition.
func TestPolicyVersionsHeaderTakesOnlyWholeLowercaseHashes(t *testing.T) {
	first, second := strings.Repeat("a1", 64), strings.Repeat("0f", 64)
	header := func(values ...string) http.Header {
		h := http.Header{}
		for _, value := range values {
			h.Add(policyVersionsHeader, value)
		}
		return h
	}
	if accepted, err := acceptedPolicyVersions(header()); err != nil || accepted != nil {
		t.Fatalf("no header = %v, %v", accepted, err)
	}
	accepted, err := acceptedPolicyVersions(header(first + " , " + second))
	if err != nil || len(accepted) != 2 || accepted[0] != first || accepted[1] != second {
		t.Fatalf("two lists = %v, %v", accepted, err)
	}
	for name, values := range map[string][]string{
		"empty":      {""},
		"uppercase":  {strings.ToUpper(first)},
		"short":      {first[:126]},
		"sha256":     {first[:64]},
		"trailing":   {first + ","},
		"two fields": {first, second},
		"too many":   {strings.TrimSuffix(strings.Repeat(first+",", maxAcceptedPolicyVersions+1), ",")},
	} {
		if _, err := acceptedPolicyVersions(header(values...)); err != errPolicyVersionsHeader {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A pair runs only under a list that the caller named, and a refusal ends the request instead
// of moving it to the next pair, whose policies the caller did not accept either.
func TestPolicyVersionsRefuseAnyOtherList(t *testing.T) {
	reviewed := billing.LoggedPolicyVersions{
		{PolicyVersion: billing.PolicyVersion{Scope: policy.OrganizationScope, ID: "organization", Revision: 3}, SHA512: strings.Repeat("11", 64)},
		{PolicyVersion: billing.PolicyVersion{Scope: policy.KeyScope, ID: "key", Revision: 1}, SHA512: strings.Repeat("22", 64)},
	}
	accepted := []string{reviewed.SHA512()}
	if err := checkPolicyVersions(nil, &reviewed); err != nil {
		t.Fatalf("no precondition: %v", err)
	}
	if err := checkPolicyVersions(accepted, &reviewed); err != nil {
		t.Fatalf("the reviewed list: %v", err)
	}
	edited := append(billing.LoggedPolicyVersions(nil), reviewed...)
	edited[0].Revision, edited[0].SHA512 = 4, strings.Repeat("33", 64)
	added := append(append(billing.LoggedPolicyVersions(nil), reviewed...), billing.LoggedPolicyVersion{
		PolicyVersion: billing.PolicyVersion{Scope: policy.CredentialScope, ID: "credential", Revision: 1}, SHA512: strings.Repeat("44", 64),
	})
	removed := reviewed[:1]
	withRequest := *reviewed.WithRequest(strings.Repeat("55", 64))
	for name, list := range map[string]*billing.LoggedPolicyVersions{
		"an edited policy": &edited, "an added policy": &added, "a removed policy": &removed,
		"a request policy": &withRequest, "no policy": nil,
	} {
		err := checkPolicyVersions(accepted, list)
		refusal, ok := err.(catalog.APIError)
		if !ok || refusal.Code != policyVersionsMismatchCode || refusal.StatusCode != http.StatusPreconditionFailed {
			t.Fatalf("%s: err = %v", name, err)
		}
		var actual billing.LoggedPolicyVersions
		if list != nil {
			actual = *list
		}
		if !strings.Contains(refusal.Message, actual.SHA512()) {
			t.Errorf("%s: the refusal does not name the list: %s", name, refusal.Message)
		}
		if !stopsRequest(err) {
			t.Errorf("%s: the refusal lets the next pair run", name)
		}
	}
}
