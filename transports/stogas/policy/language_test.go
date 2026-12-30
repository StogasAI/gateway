package policy

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
)

// testdata/language.json shows the whole policy language by example: every setting with its values
// and at its bounds, the kinds of rules, limits and delegation, and expressions with every function.
// Each release compiles the examples of the releases before it to the same settings, so that a saved
// policy keeps its meaning. Whatever the language gains gets an example here, and from the first
// production release on, none changes or goes away.
func TestLanguageExamplesCompileAndShowEverySettingAndFunction(t *testing.T) {
	raw, err := os.ReadFile("testdata/language.json")
	if err != nil {
		t.Fatal(err)
	}
	var language struct {
		Settings                            map[string][]json.RawMessage
		Rules, Limits, Delegation, Policies []json.RawMessage
		Filters, Sorts                      []string
	}
	if err := json.Unmarshal(raw, &language); err != nil {
		t.Fatal(err)
	}
	environment, err := celEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	var settings Permission
	functions := map[string]bool{}
	compile := func(source string) {
		t.Helper()
		document, err := ParseSourceDocument([]byte(source))
		if err != nil {
			t.Errorf("%.300s: %v", source, err)
			return
		}
		compiler := &celCompiler{prepare: true}
		compiled, err := document.compile(nil, compiler)
		if err != nil {
			t.Errorf("%.300s: %v", source, err)
			return
		}
		settings |= compiled.settings | document.EncryptedUnits()
		for _, rule := range compiled.Rules {
			settings |= rule.Value.settings
		}
		for text := range compiler.expressions {
			parsed, _ := environment.Parse(text)
			ast.PostOrderVisit(parsed.NativeRep().Expr(), ast.NewExprVisitor(func(node ast.Expr) {
				if node.Kind() == ast.CallKind {
					functions[node.AsCall().FunctionName()] = true
				}
			}))
		}
	}
	for path, values := range language.Settings {
		section, name, nested := strings.Cut(path, ".")
		for _, value := range values {
			if nested {
				value = json.RawMessage(fmt.Sprintf(`{%q:%s}`, name, value))
			}
			compile(fmt.Sprintf(`{%q:%s}`, section, value))
		}
	}
	for _, rule := range language.Rules {
		fields := strings.TrimSuffix(string(rule), "}")
		if fields != "{" {
			fields += ","
		}
		compile(`{"rules":{"r":` + fields + `"access":{"transports":{"deny":["e2ee"]}}}}}`)
	}
	for _, limit := range language.Limits {
		compile(fmt.Sprintf(`{"limits":{"cap":%s}}`, limit))
	}
	for _, delegation := range language.Delegation {
		compile(fmt.Sprintf(`{"delegation":%s}`, delegation))
	}
	for _, policy := range language.Policies {
		compile(string(policy))
	}
	for _, filter := range language.Filters {
		compile(fmt.Sprintf(`{"routing":{"filter":%q}}`, filter))
	}
	for _, sort := range language.Sorts {
		compile(fmt.Sprintf(`{"routing":{"sort":[{"by":%q}]}}`, sort))
	}
	// Limits and delegation have examples of their own, and an encrypted section sets the section.
	settings |= permissionLimits | permissionDelegation | permissionEncrypted
	for name, permission := range permissionSections {
		if permission&^settings != 0 {
			t.Errorf("no example sets all of %s", name)
		}
	}
	filters, sorts := fieldExamples()
	for _, filter := range filters {
		if !slices.Contains(language.Filters, filter) {
			t.Errorf("no example filters by %q", filter)
		}
	}
	for _, sort := range sorts {
		if !slices.Contains(language.Sorts, sort) {
			t.Errorf("no example sorts by %q", sort)
		}
	}
	// CEL declares these for its own older syntax trees, and no expression can write them.
	unwritten := []string{"in", operators.OldIn, operators.OldNotStrictlyFalse}
	for _, name := range slices.Sorted(maps.Keys(environment.Functions())) {
		if !functions[name] && !slices.Contains(unwritten, name) {
			t.Errorf("no example calls %s", name)
		}
	}
}

// fieldExamples are a comparison of every field, with each value of a field that has a closed set of
// them, and every field that a sort can read.
func fieldExamples() (filters, sorts []string) {
	quoted := regexp.MustCompile(`(?:^| )'([^']+)'`)
	for _, path := range FieldPaths() {
		kind, _ := FieldType(path)
		if _, err := CompileSource([]byte(fmt.Sprintf(`{"routing":{"sort":[{"by":%q}]}}`, path))); err == nil {
			sorts = append(sorts, path)
		}
		switch kind {
		case "boolean":
			filters = append(filters, path)
		case "integer":
			filters = append(filters, path+" > 1")
		case "decimal":
			filters = append(filters, path+" > decimal('1')")
		case "string", "string_list":
			// The hint of a field's values quotes each value of a closed set, or some of an open one.
			var values []string
			for _, match := range quoted.FindAllStringSubmatch(fieldDomains[path].hint, -1) {
				if ValidFieldValue(path, match[1]) {
					values = append(values, match[1])
				}
			}
			if values == nil {
				values = slices.DeleteFunc([]string{"a", "018f6f3d-0000-4000-8000-000000000001"}, func(value string) bool {
					return !ValidFieldValue(path, value)
				})[:1]
			}
			for _, value := range values {
				if kind == "string" {
					filters = append(filters, fmt.Sprintf("%s == '%s'", path, value))
				} else {
					filters = append(filters, fmt.Sprintf("'%s' in %s", value, path))
				}
			}
		}
	}
	return filters, sorts
}
