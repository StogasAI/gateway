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
	yes, no := true, false
	zeroRetention := AccountOption{ID: "zero-data-retention", Routes: []string{"responses"},
		DataHandling: AccountOptionDataHandling{StorageLocation: "none", RetentionDays: days(0), ZeroDataRetention: &yes}}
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
	held := []HeldOption{{ID: "business-associate-agreement", Declared: true}, {ID: "zero-data-retention"}, {ID: "another-provider-option"}}
	if got := deployment.AppliedOptions(held); !slices.Equal(got, []HeldOption{held[1], held[0]}) {
		t.Fatalf("applied options %v, want the deployment's two in the provider's order", got)
	}
	// Two options of one group are two values of one setting, which no account has.
	retention := "data-retention"
	grouped := deployment
	grouped.AccountOptions = []AccountOption{zeroRetention, {ID: "modified-abuse-monitoring", Group: &retention, Routes: []string{"responses"},
		DataHandling: AccountOptionDataHandling{TrainingUse: &no}}, agreement}
	grouped.AccountOptions[0].Group = &retention
	both := append(slices.Clone(held), HeldOption{ID: "modified-abuse-monitoring", Declared: true})
	if got := grouped.AppliedOptions(both); !slices.Equal(got, []HeldOption{held[0]}) {
		t.Fatalf("applied options %v, want neither option of the group that the credential states twice", got)
	}
	if got := grouped.AppliedOptions(held); !slices.Equal(got, []HeldOption{held[1], held[0]}) {
		t.Fatalf("applied options %v, want the one stated option of the group", got)
	}
	alone := deployment.EffectiveDataHandling(held, nil, false, false)
	if alone.StorageLocation != "none" || *alone.RetentionDays != 0 || !alone.ZeroDataRetention ||
		!slices.Equal(alone.Certifications, []string{"soc2-type2", "hipaa-eligible", "hipaa"}) {
		t.Fatalf("held options: %+v", alone)
	}
	// A tool joins after the options, so an option never hides what a tool keeps.
	search := deployment.EffectiveDataHandling(held, []HostedTool{HostedToolWebSearch}, false, false)
	if *search.RetentionDays != 30 || search.ZeroDataRetention || !slices.Contains(search.Certifications, "hipaa") {
		t.Fatalf("held options with web search: %+v", search)
	}
	// A tool that the agreement leaves out removes the entry that the grant needs.
	if fetch := deployment.EffectiveDataHandling(held, []HostedTool{HostedToolWebFetch}, false, false); !slices.Equal(fetch.Certifications, []string{"soc2-type2"}) {
		t.Fatalf("held options with web fetch: %v", fetch.Certifications)
	}
	if got := deployment.EffectiveDataHandling(nil, nil, false, false); got.ZeroDataRetention || *got.RetentionDays != 30 || len(got.Certifications) != 2 {
		t.Fatalf("no options changed the facts: %+v", got)
	}
	if *deployment.DataHandling.RetentionDays != 30 || len(deployment.DataHandling.Certifications) != 2 {
		t.Fatal("the options changed the deployment's own facts")
	}
	// An option that shares content adds its companies to the deployment's, once each and in order.
	program := AccountOption{ID: "cyber-verification-program", Routes: []string{"messages"},
		DataHandling: AccountOptionDataHandling{RetentionDays: days(30), SharedWith: []string{"anthropic"}}}
	shared := Deployment{DataHandling: DataHandling{StorageLocation: "unknown", SharedWith: []string{"google", "anthropic"}, Certifications: []string{}},
		AccountOptions: []AccountOption{program}}
	enrolled := shared.EffectiveDataHandling([]HeldOption{{ID: program.ID, Declared: true}}, nil, false, false)
	if !slices.Equal(enrolled.SharedWith, []string{"anthropic", "google"}) || *enrolled.RetentionDays != 30 {
		t.Fatalf("an option that shares content: %+v", enrolled)
	}
	if got := shared.EffectiveDataHandling(nil, nil, false, false); !slices.Equal(got.SharedWith, []string{"google", "anthropic"}) || got.RetentionDays != nil {
		t.Fatalf("the option changed the facts of an account without it: %+v", got)
	}
	// The company that runs the model receives every request already, so sharing with it adds
	// nothing, as for Mythos that Anthropic runs for Google Cloud.
	hosted := Deployment{Hosting: "anthropic", DataHandling: DataHandling{StorageLocation: "US", SharedWith: []string{}, Certifications: []string{}},
		AccountOptions: []AccountOption{program}}
	if got := hosted.EffectiveDataHandling([]HeldOption{{ID: program.ID}}, nil, false, false); len(got.SharedWith) != 0 || *got.RetentionDays != 30 {
		t.Fatalf("an option that shares content with the hosting: %+v", got)
	}
}

// Each option that a deployment requires opens it, as each of Anthropic's verification programs
// opens Claude Mythos, so a credential that holds none is refused with all of their names.
func TestADeploymentOpensToEachOptionThatItRequires(t *testing.T) {
	deployment := Deployment{RequiredAccountOptions: []string{"cyber-verification-program", "life-sciences-verification-program"},
		AccountOptions: []AccountOption{{ID: "cyber-verification-program", Name: "Cyber Verification Program"},
			{ID: "life-sciences-verification-program", Name: "Life Sciences Verification Program"}}}
	for _, held := range [][]HeldOption{
		{{ID: "cyber-verification-program"}},
		{{ID: "life-sciences-verification-program", Declared: true}},
		{{ID: "cyber-verification-program"}, {ID: "life-sciences-verification-program"}},
	} {
		if ids, names := deployment.missingOptions(held); len(ids) != 0 || len(names) != 0 {
			t.Fatalf("a credential with %v misses %v", held, ids)
		}
	}
	ids, names := deployment.missingOptions([]HeldOption{{ID: "zero-data-retention"}})
	if !slices.Equal(ids, deployment.RequiredAccountOptions) || !slices.Equal(names, []string{"Cyber Verification Program", "Life Sciences Verification Program"}) {
		t.Fatalf("a credential without either misses %v named %v", ids, names)
	}
}

// A sort that reads a fact which an account option sets ranks the credentials of one deployment,
// and the credential list orders only those that the sort leaves equal.
func TestSortRanksCredentialsOfOneDeploymentBeforeTheirListOrder(t *testing.T) {
	loadTestCatalog(t)
	held := [][]HeldOption{nil, {{ID: "zero-data-retention", Declared: true}}, nil}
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
		simulation := SimulateRouting(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
			CredentialOptions: func(_ schemas.ModelProvider, index int, _ Deployment) []HeldOption { return held[index] }},
			RouteResponses, "openai-gpt-5.6-sol", "", "", nil, nil)
		if simulation.Err != nil {
			t.Fatal(simulation.Err)
		}
		var got []int
		for _, pair := range simulation.Pairs {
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
	held := [][]HeldOption{nil, {{ID: "data-sharing"}}, {{ID: "data-sharing", Declared: true}}, {{ID: "zero-data-retention", Declared: true}}}
	source, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":2,"sort":[{"by":"deployment.dataHandling.retentionDays"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	simulation := SimulateRouting(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1, 2, 3}},
		CredentialOptions: func(_ schemas.ModelProvider, index int, _ Deployment) []HeldOption { return held[index] }},
		RouteResponses, "openai-gpt-5.6-sol", "", "", nil, nil)
	if simulation.Err != nil {
		t.Fatal(simulation.Err)
	}
	if len(simulation.Pairs) != 4 || simulation.Pairs[0].Credential != 3 {
		t.Fatalf("pairs %+v, want four with the credential that keeps nothing first", simulation.Pairs)
	}
}

func TestRouteRecordsListOptionsThatTheGatewayCanApply(t *testing.T) {
	days := func(value int) *int { return &value }
	yes, no := true, false
	provider := compiledProvider{AccountOptions: []AccountOption{
		{ID: "zero-data-retention", Routes: []string{"messages"},
			DataHandling: AccountOptionDataHandling{StorageLocation: "none", RetentionDays: days(0), ZeroDataRetention: &yes}},
		{ID: "business-associate-agreement", Routes: []string{"messages", "batch"}, Grants: []string{"hipaa"}},
	}}
	record := func(options ...string) compiledDeploymentRoute {
		return compiledDeploymentRoute{AccountOptions: options,
			DataHandling: DataHandling{StorageLocation: "US", RetentionDays: days(30), TrainingUse: &no, Certifications: []string{}}}
	}
	unknownTraining := record("zero-data-retention")
	unknownTraining.DataHandling.TrainingUse = nil
	for _, test := range []struct {
		name     string
		record   compiledDeploymentRoute
		required []string
		valid    bool
	}{
		{name: "both options", record: record("zero-data-retention", "business-associate-agreement"), valid: true},
		{name: "a required option that reaches the record", record: record("zero-data-retention"), required: []string{"zero-data-retention"}, valid: true},
		{name: "a required option that does not reach the record", record: record("zero-data-retention"), required: []string{"business-associate-agreement"}},
		{name: "no option", record: record(), valid: true},
		{name: "another provider's option", record: record("modified-abuse-monitoring")},
		{name: "out of the provider's order", record: record("business-associate-agreement", "zero-data-retention")},
		{name: "an option listed twice", record: record("zero-data-retention", "zero-data-retention")},
		{name: "zero data retention with unknown training use", record: unknownTraining},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateReachingOptions("record", test.required, test.record, provider, "anthropic")
			if (err == nil) != test.valid {
				t.Fatalf("valid %t, want %t: %v", err == nil, test.valid, err)
			}
		})
	}
}

func TestRoutingAndPoliciesReadEachCredentialsAccountOptions(t *testing.T) {
	loadTestCatalog(t)
	compile := func(filter string) *policy.Config {
		t.Helper()
		document, _ := json.Marshal(map[string]any{"routing": map[string]string{"filter": filter}})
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
	// Three credentials of one provider: the provider reported the first one's option, the second
	// holds none, and the third's owner declared two that together end zero data retention.
	held := map[string][][]HeldOption{
		"openai": {
			{{ID: "zero-data-retention"}},
			nil,
			{{ID: "data-sharing", Declared: true}, {ID: "zero-data-retention", Declared: true}},
		},
		"anthropic": {{{ID: "business-associate-agreement", Declared: true}}, nil},
	}
	input := func(config *policy.Config) RequestInput {
		return RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1, 2}, "anthropic": {0, 1}},
			CredentialOptions: func(provider schemas.ModelProvider, index int, _ Deployment) []HeldOption {
				return held[string(provider)][index]
			}}
	}
	for _, test := range []struct {
		name, filter, model string
		tools               []string
		want                []int
	}{
		{name: "no requirement", filter: "true", model: "openai-gpt-5.6-sol", want: []int{0, 1, 2}},
		{name: "the facts that an option sets", filter: "deployment.dataHandling.zeroDataRetention && deployment.dataHandling.retentionDays == 0",
			model: "openai-gpt-5.6-sol", want: []int{0}},
		{name: "an option that makes a fact worse", filter: "deployment.dataHandling.trainingUse == false", model: "openai-gpt-5.6-sol", want: []int{0, 1}},
		{name: "a held option", filter: "'zero-data-retention' in credential.accountOptions", model: "openai-gpt-5.6-sol", want: []int{0, 2}},
		{name: "an option that the provider reported",
			filter: "'zero-data-retention' in credential.accountOptions && !('zero-data-retention' in credential.declaredAccountOptions)",
			model:  "openai-gpt-5.6-sol", want: []int{0}},
		{name: "a granted certification", filter: "'hipaa' in deployment.dataHandling.certifications", model: "anthropic-claude-sonnet-5-5", want: []int{0}},
		// Anthropic's agreement leaves web fetch out, so a request that can call it loses the grant.
		{name: "a grant that a tool blocks", filter: "'hipaa' in deployment.dataHandling.certifications", model: "anthropic-claude-sonnet-5-5",
			tools: []string{"web_fetch"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			simulation := SimulateRouting(input(compile(test.filter)), RouteResponses, test.model, "", "", test.tools, nil)
			var got []int
			for _, pair := range simulation.Pairs {
				got = append(got, pair.Credential)
			}
			slices.Sort(got)
			if !slices.Equal(got, test.want) {
				t.Fatalf("credentials %v (%v), want %v", got, simulation.Err, test.want)
			}
		})
	}

	// The pair that a request takes carries its credential's options to the log and the policies.
	request := input(compile("deployment.dataHandling.zeroDataRetention"))
	request.Body, request.Method, request.Path = []byte(`{"model":"openai-gpt-5.6-sol","input":"hi"}`), "POST", "/v1/responses"
	resolved, err := ResolveRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.CredentialIndex != 0 || !slices.Equal(resolved.AccountOptions(), held["openai"][0]) || !resolved.EffectiveDataHandling().ZeroDataRetention ||
		resolved.Deployment.DataHandling.ZeroDataRetention {
		t.Fatalf("credential %d with options %v and facts %+v", resolved.CredentialIndex, resolved.AccountOptions(), resolved.EffectiveDataHandling())
	}
}
