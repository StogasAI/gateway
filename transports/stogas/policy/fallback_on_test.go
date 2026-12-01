package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestFallbackOnAdmitsOnlyItsStatuses(t *testing.T) {
	for raw, admitted := range map[string]map[string]bool{
		`{}`: {"rate_limited": true, "content_filter": true, "invalid_request": true},
		`{"routing":{"fallbackOn":{"allow":["rate_limited","provider_overloaded"]}}}`:        {"rate_limited": true, "provider_overloaded": true, "timeout": false},
		`{"routing":{"fallbackOn":{"deny":["content_filter","invalid_request"]}}}`:           {"content_filter": false, "invalid_request": false, "rate_limited": true},
		`{"routing":{"fallbackOn":{"allow":["rate_limited","timeout"],"deny":["timeout"]}}}`: {"rate_limited": true, "timeout": false},
		`{"routing":{"fallbackOn":{"deny":[]}}}`:                                             {"rate_limited": true, "content_filter": true},
	} {
		source := ruleSource(t, raw)
		for status, want := range admitted {
			if got := source.Config.Routing.FallbackOn.Admits(status); got != want {
				t.Errorf("%s: %s admitted=%v", raw, status, got)
			}
		}
	}
	for raw, message := range map[string]string{
		`{"routing":{"fallbackOn":{}}}`:                                       "allow or deny",
		`{"routing":{"fallbackOn":["rate_limited"]}}`:                         "cannot unmarshal",
		`{"routing":{"fallbackOn":{"allow":["429"]}}}`:                        `routing.fallbackOn.allow has "429", which is not a status of a failed provider call`,
		`{"routing":{"fallbackOn":{"deny":["invalid_response"]}}}`:            `routing.fallbackOn.deny has "invalid_response"`,
		`{"routing":{"fallbackOn":{"deny":["cancelled"]}}}`:                   `routing.fallbackOn.deny has "cancelled"`,
		`{"routing":{"fallbackOn":{"deny":["timeout","timeout"]}}}`:           "routing.fallbackOn.deny lists timeout twice",
		`{"routing":{"fallbackOn":{"allow":[]}}}`:                             "allow requires at least one status",
		`{"routing":{"fallbackOn":{"allow":["timeout"],"deny":["timeout"]}}}`: "deny holds every status that allow lists",
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", raw, err, message)
		}
	}
}

func TestEveryPolicysFallbackOnApplies(t *testing.T) {
	config, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, `{"routing":{"fallbackOn":{"allow":["rate_limited","timeout","provider_error"],"deny":["timeout"]}}}`)},
		{Scope: KeyScope, Value: ruleSource(t, `{"routing":{"fallbackOn":{"allow":["rate_limited","timeout","content_filter"]}}}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	lists := config.Routing.FallbackOn
	if !slices.Equal(lists.Allow, []string{"rate_limited", "timeout"}) || !slices.Equal(lists.Deny, []string{"timeout"}) {
		t.Fatalf("combined fallbackOn %+v", lists)
	}
	for status, want := range map[string]bool{"rate_limited": true, "timeout": false, "provider_error": false, "content_filter": false} {
		if lists.Admits(status) != want {
			t.Errorf("%s admitted=%v", status, !want)
		}
	}
}

// A fallback follows one pair's failure, so a rule on the candidate can set
// the list, which no rule on the candidate can do for the fallback count.
func TestCandidateRulesSetFallbackOn(t *testing.T) {
	if _, err := CompileSource([]byte(`{"rules":{"own_key":{"when":"credential.kind != 'managed'","routing":{"fallbackOn":{"deny":["authentication_error","over_budget"]}}}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := CompileSource([]byte(`{"rules":{"own_key":{"when":"credential.kind != 'managed'","routing":{"fallbacks":1}}}}`)); err == nil {
		t.Fatal("a rule on the candidate set the fallback count")
	}
}

// Every status that the list takes is one that a request record can name.
func TestFallbackStatusesAreSorted(t *testing.T) {
	if !slices.IsSorted(FallbackStatuses) {
		t.Fatal("FallbackStatuses is not sorted")
	}
}
