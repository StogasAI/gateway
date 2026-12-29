package policy

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// timedValues are facts of a request that arrived at a time.
type timedValues struct {
	testValues
	time time.Time
}

func (v timedValues) PolicyContext() *Context { return &Context{Time: v.time} }

func TestCELConditionsUseTypedCatalogFactsAndExactPrices(t *testing.T) {
	input, _ := DecimalValue("1.000000000000000000000000000000000001")
	output, _ := DecimalValue("2")
	values := timedValues{testValues{
		"model.id": {Type: "string", String: "model-a"},
		"deployment.pricing.input_tokens.per_mill_tokens":  input,
		"deployment.pricing.output_tokens.per_mill_tokens": output,
		"deployment.inputModalities":                       {Type: "string_list", Strings: []string{"text", "image"}},
	}, time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)}
	for _, source := range []string{
		`model.id == "model-a" && "image" in deployment.inputModalities`,
		`deployment.inputModalities.exists(m, m == "text")`,
		`deployment.pricing.input_tokens.per_mill_tokens > decimal("1")`,
		`blendedPrice(1, 1) > decimal("1.5")`,
		`request.time.getHours("UTC") == 12`,
		`request.time.getHours("-05:30") == 6 && request.time.getDayOfWeek("Asia/Tokyo") == 3`,
		`request.time >= timestamp("2026-09-30T12:00:00Z") && request.time < timestamp("2026-10-01T00:00:00+09:00")`,
		`!has(deployment.retirementDate)`,
		`has(deployment.pricing.input_tokens) && !has(deployment.reasoningMaxTokens)`,
	} {
		t.Run(source, func(t *testing.T) {
			program, err := CompileCEL(source)
			if err != nil {
				t.Fatal(err)
			}
			known, matched, cost, err := program.Evaluate(values)
			if err != nil || !known || !matched || cost == 0 {
				t.Fatalf("known=%v matched=%v cost=%d err=%v", known, matched, cost, err)
			}
		})
	}
}

func TestCELMissingFactsNeverWeakenConditions(t *testing.T) {
	for _, source := range []string{`deployment.retirementDate == "2027-01-31"`, `!(deployment.retirementDate == "2027-01-31")`} {
		program, err := CompileCEL(source)
		if err != nil {
			t.Fatal(err)
		}
		known, matched, _, err := program.Evaluate(testValues{})
		if err != nil || known || matched {
			t.Fatalf("%s: known=%v matched=%v err=%v", source, known, matched, err)
		}
	}
}

func TestCELRejectsUnknownFieldsWrongTypesAndInvalidPriceConstants(t *testing.T) {
	for _, source := range []string{
		`model.misspelled == "x"`, `model.id < 4`, `42`,
		`blendedPrice(0, 0) < decimal("1")`,
		`blendedPrice(-1, 1) < decimal("1")`,
		`blendedPrice(1, 1, -1) < decimal("1")`,
		`blendedPrice(1, 1, 9007199254740992) < decimal("1")`,
		`blendedPrice(1, 1, deployment.maxInputTokens) < decimal("1")`,
		`blendedPrice(1, 1, "per_mill_tokens") < decimal("1")`,
		`blendedPrice(1) < decimal("1")`,
		`blendedPrice(1, 1, 1, 1) < decimal("1")`,
		`decimal("NaN") > decimal("0")`, `decimal(model.id) > decimal("0")`,
		`decimal("1") < 1.0`, `decimal("1") * decimal("2") > decimal("1")`,
		`request.time.getHours("Mars/Base") == 1`, `request.time.getHours("+24:00") == 1`,
		`request.time.getHours("Local") == 1`, `request.time.getHours(model.id) == 1`,
		strings.Repeat(" ", MaxCELBytes+1),
	} {
		if _, err := CompileCEL(source); err == nil {
			t.Errorf("accepted %s", source)
		}
	}
	for _, source := range []string{
		`request.estimatedInputTokens > 10`,
		`has(request.maximumOutputTokens)`,
		`estimated_cost("per_mill_tokens") < decimal("1")`,
		`[request].all(r, r.estimatedInputTokens > 10)`,
		`dyn(request).estimatedInputTokens > 10`,
		`deployment.estimated_cost("per_mill_tokens", 10, 10) < decimal("1")`,
	} {
		if _, err := CompileCEL(source); err == nil {
			t.Errorf("accepted late facts before plugins: %s", source)
		}
	}
}

// A string that a field can never hold would make its comparison always or never match.
func TestCELRejectsStringsThatFieldsCannotHold(t *testing.T) {
	_, err := CompileCEL(`deployment.dataHandling.processingLocation == "EU"`)
	if err == nil || !strings.Contains(err.Error(), "deployment.dataHandling.processingLocation cannot be 'EU'; use 'eu'") {
		t.Fatalf("error = %v", err)
	}
	// Some parameters have another name on some interfaces, and a policy names each by one.
	const lacking = "use a parameter that a deployment can lack, such as 'seed', or the path of a field that the gateway does not know, such as 'messages.priority'"
	for source, want := range map[string]string{
		`'max_tokens' in request.params`:                             "request.params cannot be 'max_tokens'; use 'max_output_tokens'",
		`request.params.exists(p, p == 'stop')`:                      "request.params cannot be 'stop'; use 'stop_sequences'",
		`request.params.all(p, p in ['model', 'reasoning.effort'])`:  "request.params cannot be 'reasoning.effort'; use 'reasoning_effort'",
		`'messages' in request.params`:                               "request.params cannot be 'messages'; use the name of a parameter, such as 'temperature' or 'max_output_tokens'",
		`'text.verbosity' in request.droppedParams`:                  "request.droppedParams cannot be 'text.verbosity'; use 'verbosity'",
		`request.droppedParams.all(p, p in ['user', 'tool_choice'])`: "request.droppedParams cannot be 'tool_choice'; " + lacking,
		`request.droppedParams == ['stop']`:                          "request.droppedParams cannot be 'stop'; " + lacking,
		`request.droppedParams == ['messages[0].priority']`:          "request.droppedParams cannot be 'messages[0].priority'; " + lacking,
		`request.reasoningEffort == 'extreme'`:                       "request.reasoningEffort cannot be 'extreme'; use",
	} {
		if _, err := CompileCEL(source); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %s", source, err, want)
		}
	}
	for path := range fieldDomains {
		if fieldType, _ := FieldType(path); fieldType != "string" && fieldType != "string_list" {
			t.Errorf("%s has a value domain but is a %q field", path, fieldType)
		}
	}
}

// One condition on the companies covers the provider's company, the hosting and each company
// that a request is shared with.
func TestCELReadsTheCompaniesThatReceiveARequest(t *testing.T) {
	program, err := CompileCEL(`deployment.companies.all(company, company in ["amazon", "anthropic", "chutes", "google", "microsoft", "openai"])`)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		companies []string
		matches   bool
	}{
		{[]string{"anthropic"}, true},
		{[]string{"amazon", "anthropic"}, true},
		{[]string{"microsoft", "fireworks"}, false},
		{[]string{"google", "anthropic", "unknown"}, false},
		{[]string{"chutes", "unknown"}, false},
	} {
		values := testValues{"deployment.companies": {Type: "string_list", Strings: test.companies}}
		if known, matches, _, err := program.Evaluate(values); err != nil || !known || matches != test.matches {
			t.Errorf("%v: known %v, matches %v, error %v", test.companies, known, matches, err)
		}
	}
	for _, source := range []string{`deployment.hosting == provider.companyId`, `size(deployment.companies) == 1`, `"unknown" in deployment.companies`} {
		if _, err := CompileCEL(source); err != nil {
			t.Errorf("%s: %v", source, err)
		}
	}
	for _, source := range []string{`deployment.hosting == "Microsoft"`, `"fire works" in deployment.companies`, `deployment.companies.exists(c, c == "aws")`} {
		if _, err := CompileCEL(source); err == nil || !strings.Contains(err.Error(), "cannot be") {
			t.Errorf("%s: error = %v", source, err)
		}
	}
}

func BenchmarkCELConditions(b *testing.B) {
	for _, size := range []int{1, 64, 256} {
		source := strings.Repeat(`model.id == "model-a" && `, size-1) + `blendedPrice(3, 1) < decimal("2")`
		b.Run(fmt.Sprintf("compile/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := CompileCEL(source); err != nil {
					b.Fatal(err)
				}
			}
		})
		program, err := CompileCEL(source)
		if err != nil {
			b.Fatal(err)
		}
		price, _ := DecimalValue("1")
		values := testValues{"model.id": {Type: "string", String: "model-a"},
			"deployment.pricing.input_tokens.per_mill_tokens":  price,
			"deployment.pricing.output_tokens.per_mill_tokens": price}
		b.Run(fmt.Sprintf("evaluate/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				known, matches, _, err := program.Evaluate(values)
				if err != nil || !known || !matches {
					b.Fatalf("%v %v %v", known, matches, err)
				}
			}
		})
	}
}

// An expression in a request may spend what its policy has left and stops at
// the step that passes it. It is the one that used the allowance up, and no
// expression of the policy runs after it, for any candidate.
func TestAnEvaluationStopsAtWhatItsPolicyHasLeft(t *testing.T) {
	source := ruleSource(t, `{"rules":{
		"first":{"when":"'a' in request.clientTools","input":{"asciiOnly":true}},
		"second":{"when":"request.clientTools.exists(tool, tool == 'b')","input":{"asciiOnly":true}},
		"third":{"when":"'c' in request.clientTools","input":{"asciiOnly":true}}}}`)
	values := budgetRuleValues{budget: NewCELBudget(), ruleValues: ruleValues{
		"request.clientTools": {Type: "string_list", Strings: make([]string, 60_000)},
	}}
	evaluate := func(rule int) (uint64, error) {
		_, _, cost, err := source.Rules[rule].When.Evaluate(values)
		return cost, err
	}
	if cost, err := evaluate(0); err != nil || cost <= 60_000 {
		t.Fatalf("an expression within the allowance: cost %d, %v", cost, err)
	}
	spent := values.budget.policy(source.work).candidate
	cost, err := evaluate(1)
	if !errors.Is(err, ErrPolicyWorkLimit) || Unstarted(err) || cost <= MaxPolicyCELCost-spent || cost > MaxPolicyCELCost-spent+8 {
		t.Fatalf("an expression past the allowance: cost %d after %d, %v", cost, spent, err)
	}
	if cost, err := evaluate(2); !Unstarted(err) || cost != 0 {
		t.Fatalf("an expression after the allowance: cost %d, %v", cost, err)
	}
	if cost, err := evaluate(1); !Unstarted(err) || cost != 0 {
		t.Fatalf("the expression that met the limit, for the next candidate: cost %d, %v", cost, err)
	}
}

// The work of every policy counts toward the request's total, also the work of
// a policy that passed its own allowance, so the total bounds a request with
// more policies than the longest chain.
func TestWorkPastAnAllowanceCountsTowardTheRequest(t *testing.T) {
	values := budgetRuleValues{budget: NewCELBudget(), ruleValues: ruleValues{
		"request.clientTools": {Type: "string_list", Strings: make([]string, 60_000)},
	}}
	total := -1
	for policy := range MaxSources + 3 {
		source := ruleSource(t, fmt.Sprintf(`{"rules":{"rule_%d":{"when":"request.clientTools.exists(tool, tool == '%d') || provider.id == 'x'","input":{"asciiOnly":true}}}}`, policy, policy))
		_, _, cost, err := source.Rules[0].When.Evaluate(values)
		if !errors.Is(err, ErrPolicyWorkLimit) || total < 0 && !values.budget.stopped && cost <= MaxPolicyCELCost || total >= 0 && (cost != 0 || !Unstarted(err)) {
			t.Fatalf("policy %d: cost %d, %v", policy, cost, err)
		}
		if values.budget.stopped && total < 0 {
			total = policy
		}
	}
	// The step that passes an allowance counts too, so the total ends in the
	// last policy of the longest chain or in the one after it.
	if total != MaxSources && total != MaxSources+1 || values.budget.total < MaxRequestCELCost || values.budget.total > MaxRequestCELCost+8 {
		t.Fatalf("policy %d met the request's total, which is %d", total, values.budget.total)
	}
}

// A match costs the work that it does and stops at the evaluation's limit. A
// short pattern can compile to a large program, which the lengths of the text
// and the pattern do not show.
func TestAMatchCostsItsWork(t *testing.T) {
	long := testValues{"model.id": {Type: "string", String: strings.Repeat("a", 1<<20)}}
	for _, source := range []string{`model.id.matches('(?:a?){1000}b')`, `matches(model.id, '(?:a?){1000}b')`, `model.id.matches('(a|aa|aaa)*z')`} {
		program, err := CompileCEL(source)
		if err != nil {
			t.Fatal(err)
		}
		_, _, cost, err := program.Evaluate(long)
		// One step of a match runs every instruction of the pattern at most.
		if !errors.Is(err, ErrPolicyWorkLimit) || cost <= MaxPolicyCELCost || cost > MaxPolicyCELCost+MaxCELPatternInstructions/celPatternWork+2 {
			t.Errorf("%s: cost %d, %v", source, cost, err)
		}
	}
	// A pattern that reads the whole text costs at least its length, and one
	// that the first character refuses costs next to nothing.
	short := testValues{"model.id": {Type: "string", String: strings.Repeat("a", 64<<10)}}
	for _, test := range []struct {
		source     string
		want, full bool
	}{
		{`model.id.matches('^exec_')`, false, false}, {`model.id.matches('^a')`, true, false},
		{`model.id.matches('^a+$')`, true, true}, {`matches(model.id, 'b')`, false, true},
	} {
		program, err := CompileCEL(test.source)
		if err != nil {
			t.Fatal(err)
		}
		known, matched, cost, err := program.Evaluate(short)
		if err != nil || !known || matched != test.want || test.full != (cost >= 64<<10/celPatternWork) || !test.full && cost > 4 {
			t.Errorf("%s: known=%v matched=%v cost=%d err=%v", test.source, known, matched, cost, err)
		}
	}
	program, err := CompileCEL(`model.id.matches('^gpt')`)
	if err != nil {
		t.Fatal(err)
	}
	if known, matched, _, err := program.Evaluate(testValues{}); err != nil || known || matched {
		t.Fatalf("a match on a missing fact: known=%v matched=%v err=%v", known, matched, err)
	}
}

// A function that reads a whole string costs the string's length.
func TestAStringFunctionCostsItsLength(t *testing.T) {
	values := testValues{"model.id": {Type: "string", String: strings.Repeat("0", 50_000) + "5"}}
	for _, source := range []string{`size(model.id) == 50001`, `model.id.size() == 50001`, `int(model.id) == 5`, `double(model.id) == 5.0`} {
		program, err := CompileCEL(source)
		if err != nil {
			t.Fatal(err)
		}
		known, matched, cost, err := program.Evaluate(values)
		if err != nil || !known || !matched || cost < 5_000 || cost > 5_100 {
			t.Errorf("%s: known=%v matched=%v cost=%d err=%v", source, known, matched, cost, err)
		}
	}
}

// Every list field compares with an empty list, so no condition has to count, and a field that a
// deployment does not state is neither empty nor filled.
func TestEveryListComparesWithAnEmptyOne(t *testing.T) {
	for _, path := range FieldPaths() {
		if fieldType, _ := FieldType(path); fieldType != "string_list" {
			continue
		}
		for operator, wantEmpty := range map[string]bool{" == []": true, " != []": false} {
			expression, err := CompileCEL(path + operator)
			if err != nil {
				t.Errorf("%s%s: %v", path, operator, err)
				continue
			}
			for _, test := range []struct {
				values       testValues
				known, empty bool
			}{
				{testValues{path: {Type: "string_list"}}, true, true},
				{testValues{path: {Type: "string_list", Strings: []string{"a"}}}, true, false},
				{testValues{}, false, false},
			} {
				known, matched, _, err := expression.Evaluate(test.values)
				if err != nil || known != test.known || known && matched != (test.empty == wantEmpty) {
					t.Errorf("%s%s with %v: known=%v matched=%v err=%v", path, operator, test.values, known, matched, err)
				}
			}
		}
	}
}

// cel-go charges one unit to join two lists and charges a comparison of lists
// by their length, whatever they hold. An expression therefore joins no lists
// and builds none that holds lists or maps, and a pattern is a constant that
// compiles within its bound.
func TestCELRejectsWhatItsCostRulesCannotMeasure(t *testing.T) {
	for _, source := range []string{
		`size(request.clientTools + request.clientTools) > 0`,
		`request.clientTools + ['a'] == ['a']`,
		`request.clientTools.all(t, size(request.clientTools + [t]) > 0)`,
		`[request.clientTools, request.clientTools] == [request.clientTools]`,
		`request.clientTools.map(t, [t]).size() > 0`,
		`request.clientTools.map(t, {t: true}).size() > 0`,
		`size({'a': request.clientTools}) > 0`,
		`{'a': 1}['a'] == 1`,
		`model.id.matches(provider.id)`,
		`model.id.matches('a' + 'b')`,
		`model.id.matches('(')`,
		`model.id.matches('` + strings.Repeat(`[a-z]{1000}`, 5) + `')`,
	} {
		if _, err := CompileCEL(source); err == nil {
			t.Errorf("accepted %s", source)
		}
	}
	for _, source := range []string{
		`request.clientTools.map(t, t + '_x').filter(t, t.startsWith('a')).size() > 0`,
		`request.clientTools.map(t, t.startsWith('a'), t + '_x').size() > 0`,
		`request.clientTools.filter(t, t.startsWith('a')) == ['a', 'b']`,
		`request.clientTools.map(t, size(t)).exists(length, length > 64)`,
		`'a' + model.id == 'ab'`,
		`model.id.matches('^[a-z0-9_-]{1,64}$')`,
		`model.id.matches('` + strings.Repeat(`[a-z]{1000}`, 4) + `')`,
	} {
		if _, err := CompileCEL(source); err != nil {
			t.Errorf("refused %s: %v", source, err)
		}
	}
}

func TestCELProgramsAreConcurrentAndCostBounded(t *testing.T) {
	program, err := CompileCEL(`deployment.inputModalities.all(a, deployment.inputModalities.all(b, a == b))`)
	if err != nil {
		t.Fatal(err)
	}
	values := testValues{"deployment.inputModalities": {Type: "string_list", Strings: make([]string, 500)}}
	_, _, cost, err := program.Evaluate(values)
	if err == nil || cost <= MaxPolicyCELCost {
		t.Fatalf("unbounded evaluation: cost=%d err=%v", cost, err)
	}
	program, err = CompileCEL(`model.id == "expected"`)
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for i := range 32 {
		wait.Go(func() {
			text := "expected"
			if i%2 != 0 {
				text = "different"
			}
			for range 20 {
				known, matched, _, err := program.Evaluate(testValues{"model.id": {Type: "string", String: text}})
				if err != nil || !known || matched != (i%2 == 0) {
					t.Errorf("concurrent evaluation leaked values: %v %v %v", known, matched, err)
				}
			}
		})
	}
	wait.Wait()
}

// random(weight) draws once per deployment. A deployment comes first in
// proportion to its weight, and a weight below 1 or unknown sorts last.
func TestRandomSortWeighsDeploymentsAndKeepsEachTogether(t *testing.T) {
	candidate := func(id string, weight int64, known bool) Values {
		values := testValues{"deployment.id": {Type: "string", String: id}, "provider.id": {Type: "string", String: "openai"}}
		if known {
			values["deployment.contextWindowTokens"] = Value{Type: "integer", Integer: big.NewInt(weight)}
		}
		return values
	}
	// Two candidates share deployment a, as credentials with different policies do.
	candidates := []Values{
		candidate("zero", 0, true), candidate("a", 3, true), candidate("unknown", 0, false),
		candidate("b", 1, true), candidate("a", 3, true),
	}
	query, err := CompileRouting("", []Sort{{By: "provider.id"}, {By: "random(deployment.contextWindowTokens)"}})
	if err != nil {
		t.Fatal(err)
	}
	if query.OrderBy[0].Direction != "asc" || query.OrderBy[1].Direction != "" {
		t.Fatalf("directions = %q, %q", query.OrderBy[0].Direction, query.OrderBy[1].Direction)
	}
	const runs = 4000
	first := 0
	for run := range runs {
		order, _, err := query.Sort(candidates, func() uint64 { return uint64(run) })
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case order[0] == 1 && order[1] == 4 && order[2] == 3:
			first++
		case order[0] == 3 && order[1] == 1 && order[2] == 4:
		default:
			t.Fatalf("order = %v", order)
		}
		// Missing weights keep their input order at the end.
		if order[3] != 0 || order[4] != 2 {
			t.Fatalf("weights below 1 or unknown did not sort last: %v", order)
		}
	}
	// Expect 3000 of 4000; the band is about six standard deviations.
	if first < 2830 || first > 3170 {
		t.Fatalf("weight 3 of 4 came first %d of %d times", first, runs)
	}
	// One seed always gives one order, and only a random() criterion reads it.
	seven := func() uint64 { return 7 }
	once, _, _ := query.Sort(candidates, seven)
	again, _, _ := query.Sort(candidates, seven)
	if !slices.Equal(once, again) {
		t.Fatalf("seed 7 gave %v and then %v", once, again)
	}
	if _, _, err := (&Query{OrderBy: query.OrderBy[:1]}).Sort(candidates, func() uint64 { t.Fatal("a sort without random() read the seed"); return 0 }); err != nil {
		t.Fatal(err)
	}
	// Without a seed, as in a simulation, deployments follow by weight and then by ID.
	order, ties, err := query.Sort(candidates, nil)
	if err != nil || !slices.Equal(order, []int{1, 4, 3, 0, 2}) || !slices.Equal(ties, []bool{false, true, false, false, true}) {
		t.Fatalf("unseeded order %v ties %v: %v", order, ties, err)
	}
}
