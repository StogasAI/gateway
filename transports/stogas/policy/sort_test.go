package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func sortCandidate(provider, model, deployment string) ruleValues {
	return ruleValues{
		"provider.id":   {Type: "string", String: provider},
		"model.id":      {Type: "string", String: model},
		"deployment.id": {Type: "string", String: deployment},
	}
}

// A list ranks candidates by position, with unlisted ones last; later criteria
// order the ties; ties that remain are reported.
func TestSortListsRankByPositionAndReportTies(t *testing.T) {
	query := ruleSource(t, `{"routing":{"sort":[{"providers":["b","a"]},{"by":"model.id"}]}}`).Config.Routing.Query
	candidates := []Values{
		sortCandidate("a", "m1", "d0"),
		sortCandidate("c", "m1", "d1"),
		sortCandidate("b", "m2", "d2"),
		sortCandidate("b", "m1", "d3"),
		sortCandidate("c", "m1", "d4"),
	}
	order, ties, err := query.Sort(candidates, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(order, []int{3, 2, 0, 1, 4}) || !slices.Equal(ties, []bool{false, false, false, false, true}) {
		t.Fatalf("order %v ties %v", order, ties)
	}
	// Without a sort every candidate ties the one before it.
	order, ties, err = (*Query)(nil).Sort(candidates[:3], nil)
	if err != nil || !slices.Equal(order, []int{0, 1, 2}) || !slices.Equal(ties, []bool{false, true, true}) {
		t.Fatalf("unsorted order %v ties %v: %v", order, ties, err)
	}
	// random() orders every deployment; candidates of one deployment tie.
	query = ruleSource(t, `{"routing":{"sort":[{"by":"random()"}]}}`).Config.Routing.Query
	order, ties, err = query.Sort([]Values{sortCandidate("a", "m", "d0"), sortCandidate("a", "m", "d1"), sortCandidate("a", "m", "d0")}, func() uint64 { return 1 })
	if err != nil {
		t.Fatal(err)
	}
	position := map[int]int{}
	for i, index := range order {
		position[index] = i
	}
	tied := 0
	for _, tie := range ties {
		if tie {
			tied++
		}
	}
	if gap := position[2] - position[0]; gap != 1 && gap != -1 || !ties[max(position[0], position[2])] || tied != 1 {
		t.Fatalf("random order %v ties %v", order, ties)
	}
}

// A list of groups ranks a model by the first listed group that holds it, whatever the order in
// which the catalog lists the model's groups.
func TestSortListsOfGroupsRankByTheFirstThatHoldsTheModel(t *testing.T) {
	query := ruleSource(t, `{"routing":{"sort":[{"groups":["claude_opus","gpt","claude"]},{"by":"model.id"}]}}`).Config.Routing.Query
	names := testNames(map[string]string{"group:claude_opus": "claude-opus"})
	candidate := func(model string, groups ...string) Values {
		return namedValues{testValues{"model.id": {Type: "string", String: model}, "model.groupIds": {Type: "string_list", Strings: groups}}, names}
	}
	order, ties, err := query.Sort([]Values{
		candidate("other"),
		candidate("sonnet", "claude", "claude-sonnet"),
		candidate("gpt", "gpt"),
		candidate("opus", "claude", "claude-opus"),
		candidate("haiku", "claude-haiku", "claude"),
		namedValues{testValues{"model.id": {Type: "string", String: "unknown groups"}}, names},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(order, []int{3, 2, 4, 1, 0, 5}) || slices.Contains(ties, true) {
		t.Fatalf("order %v ties %v", order, ties)
	}
}

func TestSortCriteriaTakeOneKind(t *testing.T) {
	for _, test := range []struct{ raw, err string }{
		{`{"routing":{"sort":[{}]}}`, "takes by or one list"},
		{`{"routing":{"sort":[{"direction":"asc"}]}}`, "takes by or one list"},
		{`{"routing":{"sort":[{"by":"","providers":["openai"]}]}}`, "takes by or one list"},
		{`{"routing":{"sort":[{"providers":["openai"],"models":["gpt"]}]}}`, "takes by or one list"},
		{`{"routing":{"sort":[{"providers":["openai"],"direction":"desc"}]}}`, "takes no direction"},
		{`{"routing":{"sort":[{"providers":[]}]}}`, "a providers list of routing.sort requires at least one ID"},
		{`{"routing":{"sort":[{"providers":["openai","openai"]}]}}`, "routing.sort providers lists openai twice"},
		{`{"routing":{"sort":[{"providers":["Open AI"]}]}}`, `routing.sort providers has "Open AI", which is not a catalog ID`},
		{`{"routing":{"sort":[{"models":["group:claude"]}]}}`, `routing.sort models has "group:claude". Write "claude" in a list of groups`},
		{`{"routing":{"sort":[{"providers":["a"]},{"providers":["b"]}]}}`, "one providers list per policy"},
		{`{"routing":{"sort":[{"deployments":["d"]},{"deployments":["e"]}]}}`, "one deployments list per policy"},
		{`{"routing":{"sort":[{"groups":["claude"]},{"groups":["gpt"]}]}}`, "one groups list per policy"},
		{`{"routing":{"sort":[{"by":"model.id"},{"by":"model.id","direction":"desc"}]}}`, "must be unique"},
		{`{"routing":{"sort":[{"deployments":["d"]},{"by":"model.id"},{"by":"provider.id"},{"by":"route.id"},{"by":"author.id"}]}}`, "no more than four"},
		{`{"routing":{"sort":[{"by":"random()"},{"providers":["a"]}]}}`, "must be the last"},
	} {
		if _, err := CompileSource([]byte(test.raw)); err == nil || !strings.Contains(err.Error(), test.err) {
			t.Errorf("%s: %v, want %q", test.raw, err, test.err)
		}
	}
	for _, raw := range []string{
		`{"routing":{"sort":[{"authors":["openai"]},{"groups":["gpt"]},{"deployments":["openai-gpt-5.5"]},{"routes":["openai"]}]}}`,
		`{"routing":{"sort":[{"deployments":["d"]},{"providers":["openai"]},{"by":"blendedPrice(3, 1)"},{"by":"random()"}]}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// Each kind of catalog ID takes allow and deny lists, which validate as access lists do and
// combine across policies: every policy's allowed IDs apply and denied IDs join.
func TestRoutingListsValidateAndCombineByKind(t *testing.T) {
	for raw, message := range map[string]string{
		`{"routing":{"providers":{}}}`:                                      "routing.providers requires allow or deny",
		`{"routing":{"models":{"allow":[]}}}`:                               "routing.models.allow requires at least one model ID",
		`{"routing":{"routes":{"deny":["Azure"]}}}`:                         `routing.routes.deny has "Azure", which is not a catalog ID`,
		`{"routing":{"authors":{"allow":["openai","openai"]}}}`:             "routing.authors.allow lists openai twice",
		`{"routing":{"deployments":{"allow":["a","b"],"deny":["b","a"]}}}`:  "routing.deployments.deny holds every deployment ID that allow lists",
		`{"routing":{"providers":{"allow":["openai"],"except":["azure"]}}}`: "unknown field",
		// A list says which kind of record it names, so a term of a request's model field could never
		// match, and a deny list would then deny nothing.
		`{"routing":{"models":{"deny":["group:claude"]}}}`:                `routing.models.deny has "group:claude". Write "claude" in a list of groups`,
		`{"routing":{"models":{"allow":["model:gpt-5.6-sol"]}}}`:          `routing.models.allow has "model:gpt-5.6-sol". Write "gpt-5.6-sol" in a list of models`,
		`{"routing":{"providers":{"allow":["provider:azure"]}}}`:          `routing.providers.allow has "provider:azure". Write "azure" in a list of providers`,
		`{"routing":{"models":{"allow":["openai/gpt-5.6-sol"]}}}`:         `routing.models.allow has "openai/gpt-5.6-sol", which is not a catalog ID`,
		`{"routing":{"models":{"allow":["provider:azure gpt-5.6-sol"]}}}`: `which is not a catalog ID`,
		`{"routing":{"groups":{"allow":["claude"],"deny":["claude"]}}}`:   "routing.groups.deny holds every group ID that allow lists",
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", raw, err, message)
		}
	}
	org := ruleSource(t, `{"routing":{"providers":{"allow":["openai","azure"],"deny":["chutes"]},"models":{"deny":["gpt-a"]}}}`)
	key := ruleSource(t, `{"routing":{"providers":{"allow":["azure","anthropic"]},"models":{"deny":["gpt-b"]}}}`)
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := json.Marshal([]*EffectiveLists{config.Routing.Providers.Effective(), config.Routing.Models.Effective()}); err != nil ||
		string(raw) != `[{"allow":[["azure","openai"],["anthropic","azure"]],"deny":["chutes"]},{"deny":["gpt-a","gpt-b"]}]` {
		t.Fatalf("combined lists %s: %v", raw, err)
	}
	for _, test := range []struct {
		model, provider string
		admitted        bool
	}{{"gpt-c", "azure", true}, {"gpt-c", "openai", false}, {"gpt-b", "azure", false}, {"gpt-a", "azure", false}} {
		if config.Routing.Admits(nil, CandidateIDs{Model: test.model, Provider: test.provider}) != test.admitted {
			t.Errorf("%s on %s admitted=%v", test.model, test.provider, !test.admitted)
		}
	}
}
