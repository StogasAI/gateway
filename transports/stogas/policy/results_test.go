package policy

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cel.dev/cel-go/common/types"
)

// candidateValues are the facts of one candidate, which counts how often an expression reads each.
type candidateValues struct {
	ruleValues
	context Context
	reads   map[string]int
}

func (v *candidateValues) PolicyContext() *Context { return &v.context }
func (v *candidateValues) PolicyValue(path string) (Value, bool) {
	v.reads[path]++
	return v.ruleValues.PolicyValue(path)
}

func testRecords(model, deployment, route, account string) Records {
	return Records{Path: Path{Selection: Selection{ModelKind: model, DeploymentKind: deployment, RouteKind: route}}, Account: account}
}

// resultFacts are facts of each kind of record and of a request whose client has 200 tools.
func resultFacts() ruleValues {
	tools := make([]string, 200)
	for i := range tools {
		tools[i] = "read_" + strconv.Itoa(i)
	}
	text := func(value string) Value { return Value{Type: "string", String: value} }
	return ruleValues{
		"author.id": text("anthropic"), "model.id": text("claude"), "deployment.id": text("claude-1"), "route.id": text("anthropic-us"),
		"provider.id": text("anthropic"), "credential.kind": text("stored"), "request.interface": text("responses"),
		"deployment.contextWindowTokens": {Type: "integer", Integer: big.NewInt(200_000)},
		"request.clientTools":            {Type: "string_list", Strings: tools}, "request.store": {Type: "boolean", Boolean: true},
		"request.settings": {Type: "string_list", Strings: []string{"model", "seed"}}, "request.droppedSettings": {Type: "string_list", Strings: []string{"seed"}},
		"request.unknownFields": {Type: "string_list", Strings: []string{"messages.priority"}},
	}
}

// An expression runs again only for a candidate of another record that it reads: within a request
// when it reads the request too, and within a catalog when it does not.
func TestAnExpressionRunsOnceForTheRecordsThatItReads(t *testing.T) {
	first := testRecords("model", "deployment", "route", "account")
	others := map[string]Records{
		"nothing":    first,
		"deployment": testRecords("model", "other", "route", "account"),
		"route":      testRecords("model", "deployment", "other", "account"),
		"account":    testRecords("model", "deployment", "route", "other"),
		"model":      testRecords("other", "another", "route", "account"),
	}
	for _, test := range []struct {
		source  string
		again   []string
		request bool
	}{
		{`model.id == 'claude'`, []string{"model"}, false},
		{`author.id != 'openai'`, []string{"model"}, false},
		{`provider.id == 'anthropic'`, []string{"route"}, false},
		{`route.id == 'anthropic-us'`, []string{"route"}, false},
		{`credential.kind == 'stored'`, []string{"account"}, false},
		{`provider.id == 'anthropic' && model.id == 'claude'`, []string{"model", "route"}, false},
		// What a deployment does with the request's content, and so its facts, can differ by both.
		{`deployment.id == 'claude-1'`, []string{"account", "deployment", "model", "route"}, false},
		{`request.interface == 'responses'`, nil, true},
		{`request.interface == 'responses' && model.id == 'claude'`, []string{"model"}, true},
		{`request.interface == 'responses' && provider.id == 'anthropic'`, []string{"route"}, true},
		{`request.interface == 'responses' && deployment.id == 'claude-1'`, []string{"account", "deployment", "model", "route"}, true},
		// A deployment that keeps nothing for a container reads request.store as false.
		{`request.store`, []string{"account", "deployment", "model", "route"}, true},
		{`'seed' in request.settings`, nil, true},
		{`'messages.priority' in request.unknownFields`, nil, true},
		{`'seed' in request.droppedSettings`, []string{"account", "deployment", "model", "route"}, true},
	} {
		expression, err := CompileCEL(test.source)
		if err != nil {
			t.Fatal(err)
		}
		for name, records := range others {
			budget, results := NewCELBudget(), NewCatalogResults()
			run := func(budget *CELBudget, records Records) int {
				values := &candidateValues{resultFacts(), Context{Budget: budget, Results: results, Records: records}, map[string]int{}}
				if known, matched, _, err := expression.Evaluate(values); err != nil || !known || !matched {
					t.Fatalf("%s: known=%v matched=%v err=%v", test.source, known, matched, err)
				}
				return len(values.reads)
			}
			if run(budget, first) == 0 {
				t.Fatalf("%s gave a result before it ran", test.source)
			}
			if again := run(budget, records) > 0; again != slices.Contains(test.again, name) {
				t.Errorf("%s: a candidate that differs by its %s runs it again: %v", test.source, name, again)
			}
			if again := run(NewCELBudget(), first) > 0; again != test.request {
				t.Errorf("%s: another request runs it again: %v", test.source, again)
			}
		}
	}
}

// Policies share what an expression gave within a request, whatever its spelling. They do not share
// what a catalog holds, because the time that a request takes would tell an organization what the
// policies of another say.
func TestPoliciesShareResultsOnlyWithinARequest(t *testing.T) {
	for _, test := range []struct {
		sources [2]string
		shared  bool
	}{
		{[2]string{`request.clientTools.exists(tool, tool == 'read_7') && provider.id=='anthropic'`, `request.clientTools.exists(tool, tool == "read_7") && (provider.id == "anthropic")`}, true},
		{[2]string{`provider.id=='anthropic'`, `provider.id == "anthropic"`}, false},
	} {
		budget, results := NewCELBudget(), NewCatalogResults()
		var costs [2]uint64
		for i, source := range test.sources {
			expression, err := CompileCEL(source)
			if err != nil {
				t.Fatal(err)
			}
			values := &candidateValues{resultFacts(), Context{Budget: budget, Results: results, Records: testRecords("model", "deployment", "route", "")}, map[string]int{}}
			_, matched, cost, err := expression.Evaluate(values)
			if err != nil || !matched {
				t.Fatalf("%s: matched=%v err=%v", source, matched, err)
			}
			if ran := len(values.reads) > 0; ran != (i == 0 || !test.shared) {
				t.Errorf("policy %d ran %s: %v", i, source, ran)
			}
			costs[i] = cost
		}
		if test.shared && costs[1] != 1 || !test.shared && costs[0] != costs[1] {
			t.Errorf("%s cost %d and then %d", test.sources[0], costs[0], costs[1])
		}
	}
}

// The part of an expression that reads only the request runs once for the request, however many
// deployments the request reaches and expressions hold it. An expression that reads the candidate
// inside a loop over the request has no such part.
func TestPartsThatReadOnlyTheRequestRunOnce(t *testing.T) {
	const deployments = 50
	for _, test := range []struct {
		source string
		// runs is how often the expressions read the tools for all deployments.
		runs int
	}{
		{`provider.id == 'anthropic' && request.clientTools.exists(tool, tool == 'read_199')`, 1},
		{`deployment.contextWindowTokens > size(request.clientTools.filter(tool, tool.startsWith('read_1'))) * 1000`, 1},
		{`size(request.clientTools) > 100 && deployment.contextWindowTokens > 0 || request.clientTools == ['a']`, 1},
		{`request.clientTools.exists(tool, tool == 'read_199') ? deployment.contextWindowTokens > 0 : false`, 1},
		{`request.clientTools.all(tool, tool != deployment.id)`, deployments},
		{`request.clientTools.exists(tool, tool.matches('^read_199$')) && deployment.contextWindowTokens > 0`, 1},
	} {
		// The second policy holds the same part in another expression.
		other := `!(` + test.source + `) || deployment.id != 'x'`
		budget, runs := NewCELBudget(), 0
		var highest, total uint64
		for _, source := range []string{test.source, other} {
			expression, err := CompileCEL(source)
			if err != nil {
				t.Fatal(err)
			}
			for deployment := range deployments {
				values := &candidateValues{resultFacts(), Context{Budget: budget, Records: testRecords("model", strconv.Itoa(deployment), "", "")}, map[string]int{}}
				known, matched, cost, err := expression.Evaluate(values)
				if err != nil || !known || !matched {
					t.Fatalf("%s: known=%v matched=%v err=%v", source, known, matched, err)
				}
				runs += values.reads["request.clientTools"]
				highest, total = max(highest, cost), total+cost
			}
			if test.runs > 1 {
				break
			}
		}
		if runs != test.runs || test.runs == 1 && total > 2*highest+2*deployments*20 {
			t.Errorf("%s read the tools %d times and cost %d in all, %d at most", test.source, runs, total, highest)
		}
	}
}

// What a request finds must not depend on what other requests or candidates left: a result that is
// held equals a new evaluation, for values, for facts that are missing and for errors, and costs a
// policy's allowance the same.
func TestHeldResultsEqualNewEvaluations(t *testing.T) {
	facts := resultFacts()
	delete(facts, "deployment.contextWindowTokens")
	for _, source := range []string{
		`model.id == 'claude'`, `model.id != 'claude'`, `deployment.contextWindowTokens > 5`,
		`deployment.contextWindowTokens > 5 || provider.id == 'anthropic'`, `has(deployment.contextWindowTokens)`,
		`deployment.contextWindowTokens > 5 && request.interface == 'responses'`,
		`request.estimatedTextTokens > 5 && provider.id == 'anthropic'`,
		`request.estimatedTextTokens > 5 || provider.id == 'anthropic'`,
		`!has(request.estimatedTextTokens) && provider.id == 'anthropic'`,
		`int(request.interface) == 1 || provider.id == 'x'`, `int(request.interface) == 1 || provider.id == 'anthropic'`,
		`int(model.id) == 1`,
	} {
		expression, err := CompileCEL(source)
		if err != nil {
			t.Fatal(err)
		}
		records := testRecords("model", "deployment", "route", "")
		fresh := &candidateValues{facts, Context{Records: records}, map[string]int{}}
		want, cost, wantErr := expression.evaluate(fresh)
		results := NewCatalogResults()
		for request := range 2 {
			budget := NewCELBudget()
			for candidate := range 3 {
				values := &candidateValues{facts, Context{Budget: budget, Results: results, Records: records}, map[string]int{}}
				got, _, err := expression.evaluate(values)
				if fmt.Sprint(err) != fmt.Sprint(wantErr) || wantErr == nil && types.IsUnknown(got) != types.IsUnknown(want) || wantErr == nil && !types.IsUnknown(want) && got.Equal(want) != types.True {
					t.Errorf("%s, request %d, candidate %d: %v %v, want %v %v", source, request, candidate, got, err, want, wantErr)
				}
			}
			if charged := budget.policy(expression.work).candidate; charged != cost {
				t.Errorf("%s: request %d charged its policy %d, want %d", source, request, charged, cost)
			}
		}
	}
}

// A filter reads a model alone first, without the request's facts (Query.Refuses). What it gives then
// is no answer for the model's deployments, whose own evaluation reads the request.
func TestAModelAloneDecidesForNoCandidateWhatTheRequestDecides(t *testing.T) {
	facts, model := resultFacts(), ruleValues{}
	for path, value := range facts {
		if strings.HasPrefix(path, "model.") || strings.HasPrefix(path, "author.") {
			model[path] = value
		}
	}
	for source, want := range map[string]bool{
		`request.interface == 'responses' && model.id == 'claude'`:                                        true,
		`author.id == 'anthropic' && request.interface == 'responses'`:                                    true,
		`request.interface == 'chat_completions' || request.store && model.id == 'claude'`:                true,
		`!(request.store && model.id == 'claude')`:                                                        false,
		`request.clientTools.exists(tool, tool == 'read_7') && model.id == 'claude'`:                      true,
		`request.interface == 'responses' && (author.id == 'openai' || 'read_7' in request.clientTools)`:  true,
		`request.interface == 'chat_completions' && (author.id == 'anthropic' || model.id == 'claude')`:   false,
		`request.interface == 'responses' && model.id == 'claude' && deployment.contextWindowTokens > 5`:  true,
		`request.interface == 'responses' && author.id == 'anthropic' && credential.kind == 'managed'`:    false,
		`model.id == 'claude' && (request.interface == 'responses' ? request.store : !request.store)`:     true,
		`request.interface == 'responses' && model.id == 'claude' && provider.id in ['anthropic', 'aws']`: true,
	} {
		expression, err := CompileCEL(source)
		if err != nil {
			t.Fatal(err)
		}
		context := Context{Budget: NewCELBudget(), Results: NewCatalogResults(), Records: testRecords("model", "", "", "")}
		if known, _, _, err := expression.Evaluate(&candidateValues{model, context, map[string]int{}}); err != nil || known {
			t.Errorf("%s decides for a model alone: %v", source, err)
		}
		context.Records = testRecords("model", "deployment", "route", "account")
		for range 2 {
			if known, matches, _, err := expression.Evaluate(&candidateValues{facts, context, map[string]int{}}); err != nil || !known || matches != want {
				t.Errorf("%s gives a candidate %t %t %v, want %t", source, known, matches, err, want)
			}
		}
	}
}

// A policy's allowance bounds what its expressions cost for one candidate. It meets the limit at the
// first candidate or never, whatever number of deployments and credentials the request reaches.
func TestAnAllowanceDoesNotDependOnTheNumberOfCandidates(t *testing.T) {
	facts := resultFacts()
	for _, test := range []struct {
		modalities int
		stops      bool
	}{{MaxPolicyCELCost / 20, false}, {MaxPolicyCELCost, true}} {
		// Both expressions read the candidate, so they run for each.
		source := ruleSource(t, `{"rules":{
			"first":{"when":"deployment.inputModalities.exists(m, m == deployment.id)","input":{"asciiOnly":true}},
			"second":{"when":"deployment.inputModalities.exists(m, m == provider.id)","input":{"asciiOnly":true}}}}`)
		facts["deployment.inputModalities"] = Value{Type: "string_list", Strings: make([]string, test.modalities)}
		budget := NewCELBudget()
		for candidate := range 30 {
			for _, rule := range source.Rules {
				values := &candidateValues{facts, Context{Budget: budget, Records: testRecords("model", strconv.Itoa(candidate), "", "")}, map[string]int{}}
				_, _, _, err := rule.When.Evaluate(values)
				if (err != nil) != test.stops || err != nil && !errors.Is(err, ErrPolicyWorkLimit) {
					t.Fatalf("%d modalities, candidate %d, rule %s: %v", test.modalities, candidate, rule.Name, err)
				}
			}
		}
		if !test.stops && budget.total < 2*MaxPolicyCELCost {
			t.Fatalf("the candidates cost only %d in all", budget.total)
		}
	}
}

// Candidates that match the same rules share the settings that these combine to.
func TestCandidatesThatMatchTheSameRulesShareTheirSettings(t *testing.T) {
	source := ruleSource(t, `{"rules":{
		"anthropic":{"when":"provider.id == 'anthropic'","input":{"asciiOnly":true}},
		"always":{"access":{"transports":{"deny":["attested_tls"]}}},
		"other":{"when":"provider.id != 'anthropic'","plugins":{"redaction":{"presets":["email_address"]}}}}}`)
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	budget := NewCELBudget()
	activate := func(provider string, budget *CELBudget) *Config {
		facts := resultFacts()
		facts["provider.id"] = Value{Type: "string", String: provider}
		active, err := config.Activate(&candidateValues{facts, Context{Budget: budget, Records: testRecords("model", provider, provider, "")}, map[string]int{}})
		if err != nil {
			t.Fatal(err)
		}
		if ascii := active.Input != nil && active.Input.ASCIIOnly; ascii != (provider == "anthropic") || (len(active.PluginSources) > 0) == ascii {
			t.Fatalf("%s: settings %+v", provider, active)
		}
		return active
	}
	first, second, third := activate("anthropic", budget), activate("openai", budget), activate("azure", budget)
	if first == second || second != third || activate("anthropic", budget) != first || activate("anthropic", NewCELBudget()) == first {
		t.Fatal("candidates share settings of rules that differ, or do not share those of equal rules")
	}
}

// The table of a catalog's results never grows. A result that lost its place runs again.
func TestCatalogResultsStayBounded(t *testing.T) {
	results := NewCatalogResults()
	work := new(policyWork)
	key := func(i int) resultKey { return resultKey{model: strconv.Itoa(i), policy: work} }
	held := 0
	for i := range 2 * catalogResultPlaces {
		results.store(key(i), types.Int(i), uint64(i))
	}
	for i := range 2 * catalogResultPlaces {
		if result := results.load(key(i)); result != nil {
			if result.value != types.Int(i) || result.cost != uint64(i) {
				t.Fatalf("result %d is %v", i, result)
			}
			held++
		}
	}
	if held < catalogResultPlaces/2 || held > catalogResultPlaces {
		t.Fatalf("%d of %d places hold a result", held, catalogResultPlaces)
	}
	if results.load(resultKey{model: "1", policy: new(policyWork)}) != nil {
		t.Fatal("a policy took the result of another")
	}
}

func TestRequestsShareCatalogResultsConcurrently(t *testing.T) {
	expression, err := CompileCEL(`model.id == 'claude' && has(request.time) || model.id == 'gpt'`)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := CompileCEL(`model.id in ['claude', 'gpt']`)
	if err != nil {
		t.Fatal(err)
	}
	results := NewCatalogResults()
	var wait sync.WaitGroup
	for i := range 32 {
		wait.Go(func() {
			model := []string{"claude", "gpt", "gemini", "glm"}[i%4]
			for range 50 {
				values := &candidateValues{ruleValues{"model.id": {Type: "string", String: model}}, Context{Time: time.Now(), Budget: NewCELBudget(), Results: results, Records: testRecords(model, "", "", "")}, map[string]int{}}
				for _, expression := range []*CELExpression{expression, shared} {
					if known, matched, _, err := expression.Evaluate(values); err != nil || !known || matched != (i%4 < 2) {
						t.Errorf("%s: known=%v matched=%v err=%v", model, known, matched, err)
					}
				}
			}
		})
	}
	wait.Wait()
}
