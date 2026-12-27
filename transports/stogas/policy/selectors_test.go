package policy

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// anyNames reads every name as the ID of a record.
var anyNames = NewNames(func(_, name string) (string, bool) { return name, true })

func testPath(author, provider, route, model, deployment string, groups ...string) Path {
	return Path{Groups: groups, Selection: Selection{AuthorKind: author, ProviderKind: provider, RouteKind: route, ModelKind: model, DeploymentKind: deployment}}
}

// The deployments of a small catalog. R1's ID ends with its author, because another author has a
// model of that name.
var testPaths = []Path{
	testPath("anthropic", "anthropic", "anthropic-messages", "claude-opus-5-5", "anthropic-claude-opus-5-5", "claude", "claude-opus"),
	testPath("anthropic", "aws", "aws-messages", "claude-opus-5-5", "aws-claude-opus-5-5", "claude", "claude-opus"),
	testPath("anthropic", "aws", "aws-messages", "claude-sonnet-5-5", "aws-claude-sonnet-5-5", "claude", "claude-sonnet"),
	testPath("openai", "openai", "openai-responses", "gpt-5.6-sol", "openai-gpt-5.6-sol", "gpt", "gpt-5.6"),
	testPath("openai", "azure", "azure-responses", "gpt-5.6-sol", "azure-gpt-5.6-sol", "gpt", "gpt-5.6"),
	testPath("amazon", "aws", "aws-converse", "nova-3", "aws-nova-3"),
	testPath("deepseek", "azure", "azure-chat-completions", "r1-deepseek", "azure-r1-deepseek", "deepseek"),
}

// testCatalog names the records of testPaths by their IDs, and three of them by an alias.
var testCatalog = func() *Names {
	ids := map[string]string{"model:opus-latest": "claude-opus-5-5", "provider:bedrock": "aws", "group:opus": "claude-opus"}
	for _, path := range testPaths {
		for kind, id := range path.Selection {
			ids[SelectionKinds[kind]+":"+id] = id
		}
		for _, group := range path.Groups {
			ids["group:"+group] = group
		}
	}
	return testNames(ids)
}()

func TestParseSelector(t *testing.T) {
	for text, want := range map[string][]Term{
		"": {}, "  ": {}, "auto": {{Kind: "model", ID: "auto"}},
		// The catalog says whether it lists an ID, whatever characters a client sends.
		"openai/gpt-5.6*": {{Kind: "model", Author: "openai", ID: "gpt-5.6*"}},
	} {
		if terms, err := ParseSelector(text); err != nil || !slices.Equal(terms, want) {
			t.Errorf("%q: %+v, %v", text, terms, err)
		}
	}
	const kinds = "A term is a model, author/model, or author:, provider:, route:, model:, group: or deployment: followed by an ID."
	for text, want := range map[string]string{
		"family:claude":                         `Unknown term "family:claude". ` + kinds,
		"gemma4:27b":                            `Unknown term "gemma4:27b". ` + kinds,
		"group:":                                `Write "group:" as kind:ID, such as provider:azure, or author/model alone.`,
		":claude":                               `Write ":claude" as kind:ID, such as provider:azure, or author/model alone.`,
		"provider:azure:west":                   `Write "provider:azure:west" as kind:ID, such as provider:azure, or author/model alone.`,
		"model:openai/gpt-5.5":                  `Write "model:openai/gpt-5.5" as kind:ID, such as provider:azure, or author/model alone.`,
		"/gpt-5.5":                              `Write "/gpt-5.5" as author/model, such as openai/gpt-5.5, or use terms such as provider:azure gpt-5.5.`,
		"openai/":                               `Write "openai/" as author/model, such as openai/gpt-5.5, or use terms such as provider:azure gpt-5.5.`,
		"openrouter/openai/gpt-5.5":             `Write "openrouter/openai/gpt-5.5" as author/model, such as openai/gpt-5.5, or use terms such as provider:azure gpt-5.5.`,
		"gpt-5.5 gpt-5.6-sol":                   `"gpt-5.5 gpt-5.6-sol" names more than one model, group or deployment.`,
		"group:claude claude-opus-5-5":          `"group:claude claude-opus-5-5" names more than one model, group or deployment.`,
		"provider:aws provider:azure":           `"provider:aws provider:azure" names more than one provider.`,
		"route:a route:b":                       `"route:a route:b" names more than one route.`,
		"author:openai openai/gpt-5.5":          `"author:openai openai/gpt-5.5" names more than one author.`,
		strings.Repeat("a", maxSelectorBytes+1): "Name what to select in at most 1024 bytes.",
	} {
		if terms, err := ParseSelector(text); err == nil || err.Error() != want {
			t.Errorf("%.60q: %+v, %v, want %q", text, terms, err, want)
		}
	}
}

//go:embed testdata/selectors.json
var selectorCases []byte

// Every reader of selectors agrees with these cases, whose entries without terms no list takes.
func TestListsTakeSelectors(t *testing.T) {
	var cases []struct {
		Entry string
		Terms []Term
	}
	if err := json.Unmarshal(selectorCases, &cases); err != nil {
		t.Fatal(err)
	}
	for _, test := range cases {
		config, err := json.Marshal(map[string]any{"routing": map[string]any{"deployments": map[string]any{"allow": []string{test.Entry}}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CompileSource(config); (err == nil) != (test.Terms != nil) {
			t.Errorf("%.60q: %v, want terms %+v", test.Entry, err, test.Terms)
		}
		if terms, err := ParseSelector(test.Entry); test.Terms != nil && (err != nil || !slices.Equal(terms, test.Terms)) {
			t.Errorf("%.60q: %+v, %v, want %+v", test.Entry, terms, err, test.Terms)
		}
	}
}

// A list takes any kind of record, and each record stands for every deployment under it. Every
// policy's allow list applies, and what one denies is denied.
func TestListsHoldEveryDeploymentUnderWhatTheyName(t *testing.T) {
	const opus, opusAWS, sonnet, sol, solAzure, nova, r1 = "anthropic-claude-opus-5-5", "aws-claude-opus-5-5", "aws-claude-sonnet-5-5",
		"openai-gpt-5.6-sol", "azure-gpt-5.6-sol", "aws-nova-3", "azure-r1-deepseek"
	everything := []string{opus, opusAWS, sonnet, sol, solAzure, nova, r1}
	for _, test := range []struct {
		// organization and key are the routing.deployments of two policies.
		organization, key string
		admitted          []string
	}{
		{`{"deny":[]}`, `{"deny":[]}`, everything},
		{`{"allow":["author:anthropic"]}`, "", []string{opus, opusAWS, sonnet}},
		{`{"allow":["provider:aws"]}`, "", []string{opusAWS, sonnet, nova}},
		{`{"allow":["route:azure-responses"]}`, "", []string{solAzure}},
		{`{"allow":["group:claude"]}`, "", []string{opus, opusAWS, sonnet}},
		{`{"allow":["group:claude-opus"]}`, "", []string{opus, opusAWS}},
		{`{"allow":["claude-opus-5-5"]}`, "", []string{opus, opusAWS}},
		{`{"allow":["model:claude-opus-5-5"]}`, "", []string{opus, opusAWS}},
		{`{"allow":["anthropic/claude-opus-5-5"]}`, "", []string{opus, opusAWS}},
		// A name without a kind is a model, so a deployment needs its kind.
		{`{"allow":["aws-claude-opus-5-5"]}`, "", nil},
		{`{"allow":["deployment:aws-claude-opus-5-5"]}`, "", []string{opusAWS}},
		{`{"allow":["opus-latest","deepseek/r1"]}`, "", []string{opus, opusAWS, r1}},
		// The terms of one entry narrow it, and the entries of a list join.
		{`{"allow":["group:claude provider:aws"]}`, "", []string{opusAWS, sonnet}},
		{`{"allow":["group:claude provider:bedrock","provider:azure gpt-5.6-sol","author:amazon"]}`, "", []string{opusAWS, sonnet, solAzure, nova}},
		{`{"allow":["author:openai provider:azure route:azure-responses gpt-5.6-sol"]}`, "", []string{solAzure}},
		{`{"allow":["openai/claude-opus-5-5","provider:openai group:claude"]}`, "", nil},
		// What a list denies stays denied, however it is allowed.
		{`{"deny":["group:claude"]}`, "", []string{sol, solAzure, nova, r1}},
		{`{"deny":["group:claude provider:aws"]}`, "", []string{opus, sol, solAzure, nova, r1}},
		{`{"allow":["group:claude","aws-claude-opus-5-5"],"deny":["group:opus"]}`, "", []string{sonnet}},
		{`{"allow":["group:claude","group:gpt"]}`, `{"deny":["provider:aws"]}`, []string{opus, sol, solAzure}},
		// A deployment must be in every policy's allow list, by whichever record each names.
		{`{"allow":["group:claude"]}`, `{"allow":["provider:aws"]}`, []string{opusAWS, sonnet}},
		{`{"allow":["group:claude"]}`, `{"allow":["group:claude-sonnet","group:gpt"]}`, []string{sonnet}},
		{`{"allow":["opus-latest"]}`, `{"allow":["claude-opus-5-5"]}`, []string{opus, opusAWS}},
		{`{"allow":["group:claude"]}`, `{"allow":["group:gpt"]}`, nil},
		// A name that the catalog does not list selects nothing, and a group needs its kind.
		{`{"allow":["claude-2030"]}`, "", nil},
		{`{"allow":["claude"]}`, "", nil},
		{`{"allow":["claude-2030","nova-3"],"deny":["group:claude-2030","provider:aws claude-2030"]}`, "", []string{nova}},
	} {
		var sources []ScopedSource
		for _, policy := range []struct {
			scope Scope
			lists string
		}{{OrganizationScope, test.organization}, {KeyScope, test.key}} {
			if policy.lists != "" {
				sources = append(sources, ScopedSource{Scope: policy.scope, Value: ruleSource(t, `{"routing":{"deployments":`+policy.lists+`}}`)})
			}
		}
		config, err := ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		var admitted []string
		for _, path := range testPaths {
			admits := config.Routing.Admits(testCatalog, &path)
			if admits {
				admitted = append(admitted, path.Selection[DeploymentKind])
			}
			// The first policy that leaves a deployment out is named.
			first := slices.IndexFunc(sources, func(source ScopedSource) bool { return !source.Value.Config.Routing.Admits(testCatalog, &path) })
			if origin, refused := config.DeploymentsOrigin(testCatalog, &path); refused == admits || refused && origin.Source != first {
				t.Errorf("%s with %s: %s left out by %+v, want policy %d", test.organization, test.key, path.Selection[DeploymentKind], origin, first)
			}
		}
		if !slices.Equal(admitted, test.admitted) {
			t.Errorf("%s with %s: admitted %q, want %q", test.organization, test.key, admitted, test.admitted)
		}
	}
}

// A policy outlives a catalog, so each catalog reads the names of a list anew.
func TestListsReadNamesByTheCatalogInUse(t *testing.T) {
	config := ruleSource(t, `{"routing":{"deployments":{"allow":["opus-latest"]}}}`).Config
	next := testNames(map[string]string{"model:opus-latest": "claude-opus-6"})
	current := testPaths[0]
	later := testPath("anthropic", "anthropic", "anthropic-messages", "claude-opus-6", "anthropic-claude-opus-6", "claude", "claude-opus")
	for _, test := range []struct {
		name           string
		names          *Names
		current, later bool
	}{
		{"current catalog", testCatalog, true, false}, {"next catalog", next, false, true},
		{"current catalog again", testCatalog, true, false}, {"no catalog", nil, false, false},
	} {
		if got, gotLater := config.Routing.Admits(test.names, &current), config.Routing.Admits(test.names, &later); got != test.current || gotLater != test.later {
			t.Errorf("%s: admitted %v and %v", test.name, got, gotLater)
		}
	}
}

// A list answers as reading its entries one by one does, whatever kinds they mix.
func TestListsFindTheFirstEntryThatSelects(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 41))
	id := func(kind string) string { return fmt.Sprint(kind, "-", rng.IntN(4)) }
	entry := func() string {
		terms := []string{}
		for _, kind := range []string{"author", "provider", "route"} {
			if rng.IntN(4) == 0 {
				terms = append(terms, kind+":"+id(kind))
			}
		}
		if kind := []string{"model", "group", "deployment", ""}[rng.IntN(4)]; kind != "" {
			terms = append(terms, kind+":"+id(kind))
		}
		rng.Shuffle(len(terms), func(i, j int) { terms[i], terms[j] = terms[j], terms[i] })
		return strings.Join(terms, " ")
	}
	selects := func(entry string, path *Path) bool {
		return !slices.ContainsFunc(strings.Fields(entry), func(term string) bool {
			kind, id, _ := strings.Cut(term, ":")
			return id != path.Selection[slices.Index(SelectionKinds[:], kind)] && (kind != "group" || !slices.Contains(path.Groups, id))
		})
	}
	found := 0
	for range 3000 {
		entries := make([]string, 0, 12)
		for range 1 + rng.IntN(12) {
			if next := entry(); next != "" {
				entries = append(entries, next)
			}
		}
		list := &Selectors{entries: entries}
		for range 8 {
			path := testPath(id("author"), id("provider"), id("route"), id("model"), id("deployment"))
			for range rng.IntN(3) {
				path.Groups = append(path.Groups, id("group"))
			}
			want := slices.IndexFunc(entries, func(entry string) bool { return selects(entry, &path) })
			at, holds := list.Find(anyNames, &path)
			if holds != (want >= 0) || holds && at != want {
				t.Fatalf("%q finds %+v at %d, %v, want %d", entries, path, at, holds, want)
			}
			if holds {
				found++
			}
		}
	}
	if found < 5000 {
		t.Fatalf("only %d of 24000 paths were in their list", found)
	}
}

func TestDeploymentListsValidate(t *testing.T) {
	long := strings.Repeat("a", 129)
	for lists, message := range map[string]string{
		`{}`:                                        "routing.deployments requires allow or deny",
		`{"allow":[]}`:                              "routing.deployments.allow requires at least one entry",
		`{"allow":[""]}`:                            "routing.deployments.allow has an empty entry",
		`{"deny":["  "]}`:                           "routing.deployments.deny has an empty entry",
		`{"allow":["Auto"]}`:                        `routing.deployments.allow has "Auto", but auto names no model`,
		`{"deny":["provider:aws auto"]}`:            `routing.deployments.deny has "provider:aws auto", but auto names no model`,
		`{"allow":["openai/*"]}`:                    `routing.deployments.allow has "openai/*", but "*" is not a catalog ID. To take all of an author, a provider or a group, name it, such as author:openai`,
		`{"allow":["*"]}`:                           `routing.deployments.allow has "*", but "*" is not a catalog ID`,
		`{"deny":["` + long + `"]}`:                 "is not a catalog ID",
		`{"deny":["claude,gpt"]}`:                   `routing.deployments.deny has "claude,gpt", but "claude,gpt" is not a catalog ID`,
		`{"allow":["family:claude"]}`:               `routing.deployments.allow: Unknown term "family:claude". A term is a model, author/model, or author:, provider:, route:, model:, group: or deployment: followed by an ID`,
		`{"allow":["gpt-5.5 gpt-5.6"]}`:             `routing.deployments.allow: "gpt-5.5 gpt-5.6" names more than one model, group or deployment`,
		`{"allow":["group:claude","group:claude"]}`: "routing.deployments.allow lists group:claude twice",
		`{"allow":["group:claude","gpt-5.5"],"deny":["gpt-5.5","group:claude"]}`: "routing.deployments.deny holds every entry that allow lists",
		`{"allow":["gpt-5.5"],"except":["group:claude"]}`:                        "unknown field",
		`{"allow":"group:claude"}`:                                               "string",
	} {
		if _, err := CompileSource([]byte(`{"routing":{"deployments":` + lists + `}}`)); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", lists, err, message)
		}
	}
	for _, lists := range []string{
		`{"deny":[]}`, `{"allow":["gpt-5.5"],"deny":[]}`, `{"allow":["gpt-5.5"],"deny":["provider:azure gpt-5.5"]}`,
		// Whether two names stand for one record is for the catalog of each request.
		`{"allow":["gpt-5.5","GPT-5-5"]}`, `{"allow":["a-model-that-no-catalog-lists-yet"]}`,
	} {
		if _, err := CompileSource([]byte(`{"routing":{"deployments":` + lists + `}}`)); err != nil {
			t.Errorf("%s: %v", lists, err)
		}
	}
}

// The combined view keeps each policy's allow list, since a deployment must be in every one, and
// joins what they deny.
func TestEffectiveDeployments(t *testing.T) {
	for _, test := range []struct {
		policies []string
		want     string
	}{
		{nil, `{}`},
		{[]string{`{"deny":[]}`}, `{}`},
		{[]string{`{"allow":["provider:openai","provider:azure"],"deny":["gpt-a"]}`, `{"allow":["provider:azure","group:claude"],"deny":["gpt-b","gpt-a"]}`},
			`{"allow":[["provider:azure","provider:openai"],["group:claude","provider:azure"]],"deny":["gpt-a","gpt-b"]}`},
		// A list that holds all of another one says nothing more.
		{[]string{`{"allow":["a","b","c"]}`, `{"allow":["b"]}`, `{"allow":["b"]}`}, `{"allow":[["b"]]}`},
	} {
		var lists []*DeploymentLists
		for _, policy := range test.policies {
			lists = append(lists, ruleSource(t, `{"routing":{"deployments":`+policy+`}}`).Config.Routing.Deployments...)
		}
		if raw, err := json.Marshal(effectiveDeployments(lists)); err != nil || string(raw) != test.want {
			t.Errorf("%q: %s, %v, want %s", test.policies, raw, err, test.want)
		}
	}
}

// A credential states its models as a policy does.
func TestCredentialDeploymentLists(t *testing.T) {
	read := func(raw string) *DeploymentLists {
		var lists *DeploymentLists
		if err := json.Unmarshal([]byte(raw), &lists); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return lists
	}
	if every := read(`null`); !every.Valid() || every.Key() != "" || !every.Admits(testCatalog, &testPaths[0]) {
		t.Error("a credential without model access must serve every model")
	}
	if read(`{}`).Valid() {
		t.Error("an access without a list must not be valid")
	}
	only, except := read(`{"allow":["group:claude","nova-3"]}`), read(`{"deny":["group:opus"]}`)
	for index, path := range testPaths {
		if got, want := only.Admits(testCatalog, &path), index < 3 || index == 5; got != want {
			t.Errorf("only: %s served = %v", path.Selection[DeploymentKind], got)
		}
		if got, want := except.Admits(testCatalog, &path), index > 1; got != want {
			t.Errorf("except: %s served = %v", path.Selection[DeploymentKind], got)
		}
	}
	if !only.Valid() || !except.Valid() || only.Key() == except.Key() || only.Key() != read(`{"allow":["group:claude","nova-3"]}`).Key() {
		t.Error("credentials have one key exactly where they state the same access")
	}
}
