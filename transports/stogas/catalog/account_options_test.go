package catalog

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestAccountOptionsSetFactsBeforeToolsJoin(t *testing.T) {
	loadTestCatalog(t)
	days := func(value int) *int { return &value }
	keeps := func(value int) Stated[int] { return Stated[int]{Set: true, Value: &value} }
	yes, no := true, false
	zeroRetention := AccountOption{ID: "zero-data-retention", Routes: []string{"responses"},
		DataHandling: AccountOptionDataHandling{StorageLocation: "none", RetentionDays: keeps(0), ZeroDataRetention: &yes}}
	agreement := AccountOption{ID: "business-associate-agreement", Routes: []string{"responses"}, Grants: []string{"hipaa"}}
	deployment := Deployment{
		DataHandling: DataHandling{ProcessingLocation: "US", StorageLocation: "US", RetentionDays: days(30), TrainingUse: &no,
			Certifications: []string{"soc2-type2", "hipaa-eligible"}},
		Locations:      activeState().places,
		AccountOptions: []AccountOption{zeroRetention, agreement},
		HostedTools: map[HostedTool]HostedToolOffer{
			HostedToolWebSearch: {DataHandling: HostedToolDataHandling{RetentionDays: Stated[int]{Set: true, Value: days(30)}}},
			HostedToolWebFetch:  {DataHandling: HostedToolDataHandling{Certifications: []string{"soc2-type2"}}},
		},
	}
	held := []string{"business-associate-agreement", "zero-data-retention", "another-provider-option"}
	if got := deployment.AppliedOptions(held); !slices.Equal(got, []string{held[1], held[0]}) {
		t.Fatalf("applied options %v, want the deployment's two in the provider's order", got)
	}
	// Two options of one group are two values of one setting, which no account has, whether or not
	// both reach the deployment.
	retention := "data-retention"
	monitoring := AccountOption{ID: "modified-abuse-monitoring", Group: &retention, Routes: []string{"responses"},
		DataHandling: AccountOptionDataHandling{RetentionDays: keeps(0)}}
	grouping := zeroRetention
	grouping.Group = &retention
	providers := map[string]compiledProvider{"openai": {AccountOptions: []AccountOption{grouping, monitoring, agreement}}}
	groupOptions(providers)
	both := append(slices.Clone(held), "modified-abuse-monitoring")
	for _, reaching := range [][]AccountOption{{grouping, monitoring, agreement}, {grouping, agreement}} {
		grouped := deployment
		grouped.AccountOptions, grouped.optionGroups = reaching, providers["openai"].optionGroups
		if got := grouped.AppliedOptions(both); !slices.Equal(got, []string{held[0]}) {
			t.Fatalf("applied options %v, want neither option of the group that the credential states twice", got)
		}
		if got := grouped.AppliedOptions(held); !slices.Equal(got, []string{held[1], held[0]}) {
			t.Fatalf("applied options %v, want the one stated option of the group", got)
		}
	}
	alone := deployment.effectiveDataHandling(held, contentUse{})
	if alone.StorageLocation != "none" || *alone.RetentionDays != 0 || !alone.ZeroDataRetention ||
		!slices.Equal(alone.Certifications, []string{"soc2-type2", "hipaa-eligible", "hipaa"}) {
		t.Fatalf("held options: %+v", alone)
	}
	// A tool joins after the options, so an option never hides what a tool keeps.
	search := deployment.effectiveDataHandling(held, contentUse{tools: []HostedTool{HostedToolWebSearch}})
	if *search.RetentionDays != 30 || search.ZeroDataRetention || !slices.Contains(search.Certifications, "hipaa") {
		t.Fatalf("held options with web search: %+v", search)
	}
	// A tool that the agreement leaves out removes the entry that the grant needs.
	if fetch := deployment.effectiveDataHandling(held, contentUse{tools: []HostedTool{HostedToolWebFetch}}); !slices.Equal(fetch.Certifications, []string{"soc2-type2"}) {
		t.Fatalf("held options with web fetch: %v", fetch.Certifications)
	}
	if got := deployment.effectiveDataHandling(nil, contentUse{}); got.ZeroDataRetention || *got.RetentionDays != 30 || len(got.Certifications) != 2 {
		t.Fatalf("no options changed the facts: %+v", got)
	}
	if *deployment.DataHandling.RetentionDays != 30 || len(deployment.DataHandling.Certifications) != 2 {
		t.Fatal("the options changed the deployment's own facts")
	}
	// Each fact that an option states takes the place of the deployment's. A list of recipients can
	// name a company, as Google's program names Anthropic, or be empty, as an agreement that ends
	// the sharing is, and certifications can narrow.
	program := AccountOption{ID: "cyber-verification-program", Routes: []string{"messages"},
		DataHandling: AccountOptionDataHandling{StorageLocation: "unknown", RetentionDays: keeps(30), ZeroDataRetention: &no,
			SharedWith: []string{"anthropic"}, Certifications: []string{}}}
	private := AccountOption{ID: "legacy-zero-data-retention", Routes: []string{"messages"},
		DataHandling: AccountOptionDataHandling{StorageLocation: "none", RetentionDays: keeps(0), ZeroDataRetention: &yes, SharedWith: []string{}}}
	kept := Deployment{DataHandling: DataHandling{StorageLocation: "none", RetentionDays: days(0), TrainingUse: &no, ZeroDataRetention: true,
		SharedWith: []string{}, Certifications: []string{"soc2-type2", "hipaa-eligible"}}, AccountOptions: []AccountOption{program, agreement}}
	enrolled := kept.effectiveDataHandling([]string{program.ID, agreement.ID}, contentUse{})
	if !slices.Equal(enrolled.SharedWith, []string{"anthropic"}) || *enrolled.RetentionDays != 30 || enrolled.StorageLocation != "unknown" ||
		enrolled.ZeroDataRetention || len(enrolled.Certifications) != 0 {
		t.Fatalf("a program that shares content and leaves the provider's certifications: %+v", enrolled)
	}
	shared := Deployment{DataHandling: DataHandling{StorageLocation: "unknown", RetentionDays: days(30), TrainingUse: &no,
		SharedWith: []string{"anthropic"}, Certifications: []string{}}, AccountOptions: []AccountOption{private}}
	ended := shared.effectiveDataHandling([]string{private.ID}, contentUse{})
	if ended.SharedWith == nil || len(ended.SharedWith) != 0 || *ended.RetentionDays != 0 || !ended.ZeroDataRetention {
		t.Fatalf("an agreement that ends the sharing: %+v", ended)
	}
	if got := shared.effectiveDataHandling(nil, contentUse{}); !slices.Equal(got.SharedWith, []string{"anthropic"}) || *got.RetentionDays != 30 {
		t.Fatalf("the option changed the facts of an account without it: %+v", got)
	}
	// Under a tier that lets the provider train on content, as Google's Contributor Tier does, the
	// provider names no end for what it keeps.
	var contributor AccountOption
	if err := json.Unmarshal([]byte(`{"id":"contributor-tier","dataHandling":{"storageLocation":"unknown","retentionDays":null,"trainingUse":true}}`), &contributor); err != nil {
		t.Fatal(err)
	}
	paid := Deployment{DataHandling: DataHandling{StorageLocation: "world", RetentionDays: days(55), TrainingUse: &no, SharedWith: []string{},
		Certifications: []string{}}, AccountOptions: []AccountOption{contributor}}
	if got := paid.effectiveDataHandling([]string{contributor.ID}, contentUse{}); got.RetentionDays != nil || !*got.TrainingUse || got.StorageLocation != "unknown" {
		t.Fatalf("a tier under which the provider names no retention: %+v", got)
	}
	if got := paid.effectiveDataHandling(nil, contentUse{}); *got.RetentionDays != 55 || *got.TrainingUse {
		t.Fatalf("an account outside that tier: %+v", got)
	}
	// The company that runs the model receives every request already, so naming it adds nothing, as
	// for Claude that Anthropic runs for Google Cloud.
	hosted := Deployment{Hosting: "anthropic", DataHandling: DataHandling{StorageLocation: "US", SharedWith: []string{}, Certifications: []string{}},
		AccountOptions: []AccountOption{program}}
	if got := hosted.effectiveDataHandling([]string{program.ID}, contentUse{}); len(got.SharedWith) != 0 || *got.RetentionDays != 30 {
		t.Fatalf("an option that shares content with the hosting: %+v", got)
	}
}

// Each option that a deployment requires opens it, as each of Anthropic's verification programs
// opens Claude Mythos, so a credential that holds none is refused with all of their names.
func TestADeploymentOpensToEachOptionThatItRequires(t *testing.T) {
	deployment := Deployment{RequiredAccountOptions: []string{"cyber-verification-program", "life-sciences-verification-program"},
		AccountOptions: []AccountOption{{ID: "cyber-verification-program", Name: "Cyber Verification Program"},
			{ID: "life-sciences-verification-program", Name: "Life Sciences Verification Program"}}}
	for _, held := range [][]string{
		{"cyber-verification-program"},
		{"life-sciences-verification-program"},
		{"cyber-verification-program", "life-sciences-verification-program"},
	} {
		if ids, names := deployment.missingOptions(held); len(ids) != 0 || len(names) != 0 {
			t.Fatalf("a credential with %v misses %v", held, ids)
		}
	}
	ids, names := deployment.missingOptions([]string{"zero-data-retention"})
	if !slices.Equal(ids, deployment.RequiredAccountOptions) || !slices.Equal(names, []string{"Cyber Verification Program", "Life Sciences Verification Program"}) {
		t.Fatalf("a credential without either misses %v named %v", ids, names)
	}
}

// A sort that reads a fact which an account option sets ranks the credentials of one deployment,
// and the credential list orders only those that the sort leaves equal.
func TestSortRanksCredentialsOfOneDeploymentBeforeTheirListOrder(t *testing.T) {
	loadTestCatalog(t)
	held := [][]string{nil, {"zero-data-retention"}, nil}
	order := func(document string) []int {
		t.Helper()
		source, err := policy.CompileSource([]byte(document))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		plan := planPairs(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
			CredentialOptions: func(_ schemas.ModelProvider, index int, _ Deployment) []string { return held[index] }},
			RouteResponses, "deployment:openai-gpt-5.6-sol", "")
		if plan.Err != nil {
			t.Fatal(plan.Err)
		}
		var got []int
		for _, pair := range plan.Pairs {
			got = append(got, pair.Credential)
		}
		return got
	}
	if got := order(`{"routing":{"fallbacks":2}}`); !slices.Equal(got, []int{0, 1, 2}) {
		t.Fatalf("list order %v", got)
	}
	if got := order(`{"routing":{"fallbacks":2,"sort":[{"by":"deployment.dataHandling.retentionDays"}]}}`); !slices.Equal(got, []int{1, 0, 2}) {
		t.Fatalf("sorted order %v", got)
	}
}

// A deployment keeps its credentials by what a sort can rank them on. Three credentials that
// differ in their options do not use up the request's pairs for a fourth that a sort ranks first.
func TestASortReachesACredentialBehindThreeWithOtherOptions(t *testing.T) {
	loadTestCatalog(t)
	held := [][]string{nil, {"data-sharing"}, {"daybreak-cyber-access"}, {"zero-data-retention"}}
	source, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":2,"sort":[{"by":"deployment.dataHandling.retentionDays"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	plan := planPairs(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1, 2, 3}},
		CredentialOptions: func(_ schemas.ModelProvider, index int, _ Deployment) []string { return held[index] }},
		RouteResponses, "deployment:openai-gpt-5.6-sol", "")
	if plan.Err != nil {
		t.Fatal(plan.Err)
	}
	// The other three differ in no fact that the sort reads, so they follow in the order of the list, as far as the
	// request can reach.
	if got, want := describePairs(plan.Pairs), []string{"openai-gpt-5.6-sol#3", "openai-gpt-5.6-sol#0", "openai-gpt-5.6-sol#1"}; !slices.Equal(got, want) {
		t.Fatalf("pairs %v, want %v", got, want)
	}
}

func TestDeploymentsListOptionsThatTheGatewayCanApply(t *testing.T) {
	days := func(value int) *int { return &value }
	keeps := func(value int) Stated[int] { return Stated[int]{Set: true, Value: &value} }
	yes, no := true, false
	provider := compiledProvider{AccountOptions: []AccountOption{
		{ID: "zero-data-retention", Routes: []string{"messages"},
			DataHandling: AccountOptionDataHandling{StorageLocation: "none", RetentionDays: keeps(0), ZeroDataRetention: &yes}},
		{ID: "business-associate-agreement", Routes: []string{"messages", "batch"}, Grants: []string{"hipaa"}},
		{ID: "cyber-verification-program", Routes: []string{"messages"}, DataHandling: AccountOptionDataHandling{RetentionDays: keeps(60)}},
		{ID: "cyber-verification-program", Routes: []string{"batch"}},
		{ID: "batch-access", Routes: []string{"batch"}},
	}}
	if err := validateAccountOptions("anthropic", provider); err != nil {
		t.Fatal(err)
	}
	// Each entry of an option has what the option changes on its own routes.
	for route, states := range map[string]bool{"messages": true, "batch": false} {
		options := provider.optionsNamed([]string{"cyber-verification-program"}, route)
		if len(options) != 1 || options[0].DataHandling.RetentionDays.Set != states {
			t.Fatalf("the program on %s: %+v", route, options)
		}
	}
	deployment := func(options ...string) *compiledDeployment {
		return &compiledDeployment{AccountOptions: options, Hosting: "anthropic", Routes: map[string]compiledDeploymentRoute{"messages": {}},
			DataHandling: DataHandling{StorageLocation: "US", RetentionDays: days(30), TrainingUse: &no, Certifications: []string{}}}
	}
	onBoth := func(options ...string) *compiledDeployment {
		held := deployment(options...)
		held.Routes["batch"] = compiledDeploymentRoute{}
		return held
	}
	unknownTraining := deployment("zero-data-retention")
	unknownTraining.DataHandling.TrainingUse = nil
	for _, test := range []struct {
		name       string
		deployment *compiledDeployment
		required   []string
		valid      bool
	}{
		{name: "both options", deployment: deployment("zero-data-retention", "business-associate-agreement"), valid: true},
		{name: "a required option that reaches the deployment", deployment: deployment("zero-data-retention"), required: []string{"zero-data-retention"}, valid: true},
		{name: "a required option that does not reach the deployment", deployment: deployment("zero-data-retention"), required: []string{"business-associate-agreement"}},
		{name: "no option", deployment: deployment(), valid: true},
		{name: "an option with an entry for each route", deployment: deployment("cyber-verification-program"), valid: true},
		{name: "an option that covers both of the deployment's routes", deployment: onBoth("business-associate-agreement"), valid: true},
		{name: "an option that covers one of the deployment's two routes", deployment: onBoth("zero-data-retention")},
		{name: "an option of another route", deployment: deployment("batch-access")},
		{name: "another provider's option", deployment: deployment("modified-abuse-monitoring")},
		{name: "out of the provider's order", deployment: deployment("business-associate-agreement", "zero-data-retention")},
		{name: "an option listed twice", deployment: deployment("zero-data-retention", "zero-data-retention")},
		{name: "zero data retention with unknown training use", deployment: unknownTraining},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.deployment.RequiredAccountOptions = test.required
			err := validateReachingOptions("deployment", test.deployment, provider)
			if (err == nil) != test.valid {
				t.Fatalf("valid %t, want %t: %v", err == nil, test.valid, err)
			}
		})
	}
}

// An option can have an entry for each set of routes, and no more than one entry answers for a route.
func TestEntriesOfOneOptionCoverSeparateRoutes(t *testing.T) {
	group := "data-retention"
	entry := func(name string, group *string, routes ...string) AccountOption {
		return AccountOption{ID: "cyber-verification-program", Name: name, Group: group, Routes: routes}
	}
	for _, test := range []struct {
		name    string
		options []AccountOption
		valid   bool
	}{
		{name: "separate routes", options: []AccountOption{entry("Program", nil, "messages"), entry("Program", nil, "batch")}, valid: true},
		{name: "one route twice", options: []AccountOption{entry("Program", nil, "messages"), entry("Program", nil, "batch", "messages")}},
		{name: "another name", options: []AccountOption{entry("Program", nil, "messages"), entry("Other", nil, "batch")}},
		{name: "another group", options: []AccountOption{entry("Program", nil, "messages"), entry("Program", &group, "batch")}},
		{name: "an ID that no policy can name", options: []AccountOption{{ID: "Not an ID", Routes: []string{"messages"}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateAccountOptions("google-cloud", compiledProvider{AccountOptions: test.options}); (err == nil) != test.valid {
				t.Fatalf("valid %t, want %t: %v", err == nil, test.valid, err)
			}
		})
	}
}

func TestRoutingAndPoliciesReadEachCredentialsAccountOptions(t *testing.T) {
	loadTestCatalog(t)
	compile := func(filter string) *policy.Config {
		t.Helper()
		document, _ := json.Marshal(map[string]any{"routing": map[string]any{"fallbacks": 2, "filter": filter}})
		source, err := policy.CompileSource(document)
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	// Three credentials of one provider: the first holds one option, the second holds none, and
	// the third holds two that together end zero data retention.
	held := map[string][][]string{
		"openai": {
			{"zero-data-retention"},
			nil,
			{"data-sharing", "zero-data-retention"},
		},
		"anthropic": {{"business-associate-agreement"}, nil},
	}
	input := func(config *policy.Config) RequestInput {
		return RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1, 2}, "anthropic": {0, 1}},
			CredentialOptions: func(provider schemas.ModelProvider, index int, _ Deployment) []string {
				return held[string(provider)][index]
			}}
	}
	for _, test := range []struct {
		name, filter, model string
		tools               []string
		want                []int
	}{
		{name: "no requirement", filter: "true", model: "deployment:openai-gpt-5.6-sol", want: []int{0, 1, 2}},
		{name: "the facts that an option sets", filter: "deployment.dataHandling.zeroDataRetention && deployment.dataHandling.retentionDays == 0",
			model: "deployment:openai-gpt-5.6-sol", want: []int{0}},
		{name: "an option that makes a fact worse", filter: "deployment.dataHandling.trainingUse == false", model: "deployment:openai-gpt-5.6-sol", want: []int{0, 1}},
		{name: "a held option", filter: "'zero-data-retention' in credential.accountOptions", model: "deployment:openai-gpt-5.6-sol", want: []int{0, 2}},
		{name: "a granted certification", filter: "'hipaa' in deployment.dataHandling.certifications", model: "deployment:anthropic-claude-sonnet-5-5", want: []int{0}},
		// Anthropic's agreement leaves web fetch out, so a request that can call it loses the grant.
		{name: "a grant that a tool blocks", filter: "'hipaa' in deployment.dataHandling.certifications", model: "deployment:anthropic-claude-sonnet-5-5",
			tools: []string{"web_fetch"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := planPairs(input(compile(test.filter)), RouteResponses, test.model, toolsOf(test.tools...))
			var got []int
			for _, pair := range plan.Pairs {
				got = append(got, pair.Credential)
			}
			slices.Sort(got)
			if !slices.Equal(got, test.want) {
				t.Fatalf("credentials %v (%v), want %v", got, plan.Err, test.want)
			}
		})
	}

	// The pair that a request takes carries its credential's options to the log and the policies.
	request := input(compile("deployment.dataHandling.zeroDataRetention"))
	request.Body, request.Path = []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hi"}`), "/v1/responses"
	resolved, err := ResolveRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.CredentialIndex != 0 || !slices.Equal(resolved.AccountOptions(), held["openai"][0]) || !resolved.EffectiveDataHandling().ZeroDataRetention ||
		resolved.Deployment.DataHandling.ZeroDataRetention {
		t.Fatalf("credential %d with options %v and facts %+v", resolved.CredentialIndex, resolved.AccountOptions(), resolved.EffectiveDataHandling())
	}
}
