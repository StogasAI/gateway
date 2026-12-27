package policy

import (
	"slices"
	"strings"
	"testing"
)

// sortValues are the facts of a candidate on a path of testPaths, whose lists read testCatalog.
type sortValues struct {
	ruleValues
	path Path
}

func (v sortValues) PolicyContext() *Context {
	return &Context{Names: testCatalog, Records: Records{Path: v.path}}
}

func sortCandidate(provider, model, deployment string) sortValues {
	return sortValues{ruleValues{"model.id": {Type: "string", String: model}, "deployment.id": {Type: "string", String: deployment}},
		testPath("", provider, "", model, deployment)}
}

// A list ranks candidates by the first entry that holds each, with unlisted ones last; later
// criteria order the ties; ties that remain are reported.
func TestSortListsRankByPositionAndReportTies(t *testing.T) {
	query := ruleSource(t, `{"routing":{"sort":[{"order":["provider:azure","provider:openai"]},{"by":"model.id"}]}}`).Config.Routing.Query
	candidates := []Values{
		sortCandidate("openai", "m1", "d0"),
		sortCandidate("aws", "m1", "d1"),
		sortCandidate("azure", "m2", "d2"),
		sortCandidate("azure", "m1", "d3"),
		sortCandidate("aws", "m1", "d4"),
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

// An order names any kind of record, as an allow list does, and one entry can mix them. Lists that
// follow each other order the ties of the one before.
func TestSortListsTakeEveryKindOfRecord(t *testing.T) {
	deployments := func(order []int) []string {
		ids := make([]string, len(order))
		for at, index := range order {
			ids[at] = testPaths[index].Selection[DeploymentKind]
		}
		return ids
	}
	var candidates []Values
	for _, path := range testPaths {
		candidates = append(candidates, sortValues{ruleValues{"deployment.id": {Type: "string", String: path.Selection[DeploymentKind]}}, path})
	}
	for _, test := range []struct {
		sort string
		want []string
	}{
		{`[{"order":["gpt-5.6-sol","claude-sonnet-5-5"]},{"by":"deployment.id"}]`, []string{"azure-gpt-5.6-sol", "openai-gpt-5.6-sol", "aws-claude-sonnet-5-5",
			"anthropic-claude-opus-5-5", "aws-claude-opus-5-5", "aws-nova-3", "azure-r1-deepseek"}},
		// The first entry that holds a model decides, whatever the order of the model's groups.
		{`[{"order":["group:opus","author:openai","group:claude"]},{"by":"deployment.id"}]`, []string{"anthropic-claude-opus-5-5", "aws-claude-opus-5-5",
			"azure-gpt-5.6-sol", "openai-gpt-5.6-sol", "aws-claude-sonnet-5-5", "aws-nova-3", "azure-r1-deepseek"}},
		{`[{"order":["group:claude provider:bedrock","deployment:aws-nova-3"]},{"order":["provider:azure"]},{"by":"deployment.id"}]`, []string{"aws-claude-opus-5-5",
			"aws-claude-sonnet-5-5", "aws-nova-3", "azure-gpt-5.6-sol", "azure-r1-deepseek", "anthropic-claude-opus-5-5", "openai-gpt-5.6-sol"}},
		// What the catalog does not list ranks nothing.
		{`[{"order":["claude","gpt-9","provider:azure"]},{"by":"deployment.id"}]`, []string{"azure-gpt-5.6-sol", "azure-r1-deepseek",
			"anthropic-claude-opus-5-5", "aws-claude-opus-5-5", "aws-claude-sonnet-5-5", "aws-nova-3", "openai-gpt-5.6-sol"}},
	} {
		query := ruleSource(t, `{"routing":{"sort":`+test.sort+`}}`).Config.Routing.Query
		order, ties, err := query.Sort(candidates, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := deployments(order); !slices.Equal(got, test.want) || slices.Contains(ties, true) {
			t.Errorf("%s: %q, want %q, ties %v", test.sort, got, test.want, ties)
		}
	}
}

// The orders of a request's provider.order and of its service tier rank as lists do.
func TestRequestOrdersRank(t *testing.T) {
	var candidates []Values
	for _, path := range testPaths[3:6] {
		candidates = append(candidates, sortValues{ruleValues{}, path})
	}
	query := (*Query)(nil).WithSort(0, ProviderOrder([]string{"aws", "azure"}))
	if order, ties, err := query.Sort(candidates, nil); err != nil || !slices.Equal(order, []int{2, 1, 0}) || slices.Contains(ties, true) {
		t.Fatalf("provider order %v ties %v: %v", order, ties, err)
	}
	query = (*Query)(nil).WithSort(0, DeploymentsFirst(map[string]bool{"azure-gpt-5.6-sol": true, "aws-nova-3": true}))
	if order, ties, err := query.Sort(candidates, nil); err != nil || !slices.Equal(order, []int{1, 2, 0}) || !slices.Equal(ties, []bool{false, true, false}) {
		t.Fatalf("deployments first %v ties %v: %v", order, ties, err)
	}
}

func TestSortCriteriaTakeOneKind(t *testing.T) {
	for _, test := range []struct{ raw, err string }{
		{`[{}]`, "takes by or order"},
		{`[{"direction":"asc"}]`, "takes by or order"},
		{`[{"by":"","order":["provider:openai"]}]`, "takes by or order"},
		{`[{"by":"model.id","order":["provider:openai"]}]`, "takes by or order"},
		{`[{"models":["provider:openai"]}]`, "unknown field"},
		{`[{"order":["provider:openai"],"direction":"desc"}]`, "takes no direction; list the entries in the order to try"},
		{`[{"order":[]}]`, "an order of routing.sort requires at least one entry"},
		{`[{"order":["gpt-5.5","gpt-5.5"]}]`, "routing.sort order lists gpt-5.5 twice"},
		{`[{"order":["Open AI"]}]`, `routing.sort order: "Open AI" names more than one model, group or deployment`},
		{`[{"order":["openai/*"]}]`, `routing.sort order has "openai/*", but "*" is not a catalog ID`},
		{`[{"order":["auto"]}]`, `routing.sort order has "auto", but auto names no model`},
		{`[{"order":["a"]},{"order":["a"]}]`, "criteria must be unique"},
		{`[{"providers":["openai"]}]`, "unknown field"},
		{`[{"by":"model.id"},{"by":"model.id","direction":"desc"}]`, "criteria must be unique"},
		{`[{"order":["d"]},{"by":"model.id"},{"by":"provider.id"},{"by":"route.id"},{"by":"author.id"}]`, "no more than four"},
		{`[{"by":"random()"},{"order":["a"]}]`, "must be the last"},
		{`[{"by":"size(request.settings)"}]`, "routing.sort expressions must read what differs by deployment: author, model, deployment, route, provider or credential fields, or " +
			"request.droppedSettings, request.maxOutputTokens, request.reasoningEffort or request.store"},
	} {
		raw := `{"routing":{"sort":` + test.raw + `}}`
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), test.err) {
			t.Errorf("%s: %v, want %q", raw, err, test.err)
		}
	}
	for _, raw := range []string{
		`[{"order":["author:openai"]},{"order":["group:gpt"]},{"order":["openai-gpt-5.5"]},{"order":["route:openai"]}]`,
		`[{"order":["a","b"]},{"order":["b","a"]},{"by":"blendedPrice(3, 1)"},{"by":"random()"}]`,
		`[{"by":"size(request.droppedSettings)"},{"by":"request.maxOutputTokens","direction":"desc"},{"by":"request.store"}]`,
	} {
		if _, err := CompileSource([]byte(`{"routing":{"sort":` + raw + `}}`)); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
}
