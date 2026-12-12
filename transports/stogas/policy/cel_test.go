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
)

func TestCELConditionsUseTypedCatalogFactsAndExactPrices(t *testing.T) {
	input, _ := DecimalValue("1.000000000000000000000000000000000001")
	output, _ := DecimalValue("2")
	values := testValues{
		"model.id": {Type: "string", String: "model-a"},
		"deployment.pricing.input_tokens.per_mill_tokens":  input,
		"deployment.pricing.output_tokens.per_mill_tokens": output,
		"deployment.inputModalities":                       {Type: "string_list", Strings: []string{"text", "image"}},
	}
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
			known, matched, cost, err := program.Evaluate(values, time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC))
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
		known, matched, _, err := program.Evaluate(testValues{}, time.Time{})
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
		if known, matches, _, err := program.Evaluate(values, time.Time{}); err != nil || !known || matches != test.matches {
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
				known, matches, _, err := program.Evaluate(values, time.Time{})
				if err != nil || !known || !matches {
					b.Fatalf("%v %v %v", known, matches, err)
				}
			}
		})
	}
}

// An expression in a request may spend what its policy has left and stops at
// the step that passes it. The expression that met the limit keeps that
// result for every candidate, and the policy's other expressions do not run.
func TestAnEvaluationStopsAtWhatItsPolicyHasLeft(t *testing.T) {
	source := ruleSource(t, `{"rules":{
		"first":{"when":"'a' in request.clientTools","input":{"asciiOnly":true}},
		"second":{"when":"request.clientTools.exists(tool, tool == 'b')","input":{"asciiOnly":true}},
		"third":{"when":"'c' in request.clientTools","input":{"asciiOnly":true}}}}`)
	values := budgetRuleValues{budget: NewCELBudget(), ruleValues: ruleValues{
		"request.clientTools": {Type: "string_list", Strings: make([]string, 60_000)},
	}}
	evaluate := func(rule int) (uint64, error) {
		_, _, cost, err := source.Rules[rule].When.Evaluate(values, time.Time{})
		return cost, err
	}
	if cost, err := evaluate(0); err != nil || cost <= 60_000 {
		t.Fatalf("an expression within the allowance: cost %d, %v", cost, err)
	}
	spent := values.budget.spent[source.work]
	cost, err := evaluate(1)
	if !errors.Is(err, ErrPolicyWorkLimit) || Unstarted(err) || cost <= MaxPolicyCELCost-spent || cost > MaxPolicyCELCost-spent+8 {
		t.Fatalf("an expression past the allowance: cost %d after %d, %v", cost, spent, err)
	}
	if cost, err := evaluate(2); !Unstarted(err) || cost != 0 {
		t.Fatalf("an expression after the allowance: cost %d, %v", cost, err)
	}
	if cost, err := evaluate(1); !errors.Is(err, ErrPolicyWorkLimit) || Unstarted(err) || cost != 0 {
		t.Fatalf("the expression that met the limit, for the next candidate: cost %d, %v", cost, err)
	}
}

func TestCELProgramsAreConcurrentAndCostBounded(t *testing.T) {
	program, err := CompileCEL(`deployment.inputModalities.all(a, deployment.inputModalities.all(b, a == b))`)
	if err != nil {
		t.Fatal(err)
	}
	values := testValues{"deployment.inputModalities": {Type: "string_list", Strings: make([]string, 500)}}
	_, _, cost, err := program.Evaluate(values, time.Time{})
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
				known, matched, _, err := program.Evaluate(testValues{"model.id": {Type: "string", String: text}}, time.Time{})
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

// A condition that reads only what every candidate of a request reads alike
// runs once for the request and then costs one unit a candidate. One that
// reads the candidate, or request.store, which a deployment can read as false,
// runs for each.
func TestRequestWideExpressionsRunOnceForARequest(t *testing.T) {
	for _, test := range []struct {
		source string
		shared bool
	}{
		{`request.clientTools.exists(tool, tool.matches('^(run|exec)_'))`, true},
		{`request.interface == 'responses' && request.bodyBytes > 10`, true},
		{`request.estimatedTextTokens > 200000`, true},
		{`request.store`, false},
		{`request.interface == 'responses' && provider.id == 'openai'`, false},
	} {
		source := ruleSource(t, `{"rules":{"selected":{"when":`+strconv.Quote(test.source)+`,"input":{"asciiOnly":true}}}}`)
		condition := source.Rules[0].When
		if condition.shared != test.shared {
			t.Fatalf("%s: shared = %v", test.source, condition.shared)
		}
		tools := make([]string, 200)
		for i := range tools {
			tools[i] = "read_" + strconv.Itoa(i)
		}
		values := budgetRuleValues{budget: NewCELBudget(), ruleValues: ruleValues{
			"request.clientTools": {Type: "string_list", Strings: tools}, "request.interface": {Type: "string", String: "responses"},
			"request.bodyBytes": {Type: "integer", Integer: big.NewInt(64)}, "request.store": {Type: "boolean", Boolean: true},
			"request.estimatedTextTokens": {Type: "integer", Integer: big.NewInt(16)},
			"provider.id":                 {Type: "string", String: "openai"},
		}}
		_, _, first, err := condition.Evaluate(values, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		_, _, second, err := condition.Evaluate(values, time.Time{})
		if err != nil || (second == 1 && first > 1) != (test.shared && first > 1) || values.budget.spent[source.work] != first+second {
			t.Fatalf("%s: costs %d then %d, spent %d, %v", test.source, first, second, values.budget.spent[source.work], err)
		}
	}
}
