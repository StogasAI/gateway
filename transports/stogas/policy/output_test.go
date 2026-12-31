package policy

import (
	"errors"
	"testing"
)

// The smallest number of tokens and the lowest effort of a chain hold, each on its own, and a request above them is
// refused where any policy refuses it. A requirement replaces a default, and a rule on the deployment caps only the
// deployments that it matches.
func TestTheLowestCapOfEveryPolicyHolds(t *testing.T) {
	output := func(caps string) string { return `{"output":` + caps + `}` }
	inRule := func(rule, caps string) string { return `{"rules":{"capped":{` + rule + `,"output":` + caps + `}}}` }
	for name, tc := range map[string]struct {
		sources  []string
		tokens   int
		effort   string
		onExceed string
	}{
		"no policy caps anything": {[]string{`{}`, `{"timeouts":{"totalSeconds":30}}`}, 0, "", ""},
		"the organization":        {[]string{output(`{"maxTokens":8192,"maxReasoningEffort":"medium"}`), `{}`}, 8192, "medium", ""},
		"a key":                   {[]string{`{}`, output(`{"maxReasoningEffort":"low"}`)}, 0, "low", ""},
		"lower caps":              {[]string{output(`{"maxTokens":8192,"maxReasoningEffort":"medium"}`), output(`{"maxTokens":100,"maxReasoningEffort":"low"}`)}, 100, "low", ""},
		"higher caps":             {[]string{output(`{"maxTokens":8192,"maxReasoningEffort":"medium"}`), output(`{"maxTokens":10000000,"maxReasoningEffort":"max"}`)}, 8192, "medium", ""},
		"each on its own":         {[]string{output(`{"maxTokens":8192,"maxReasoningEffort":"high"}`), output(`{"maxTokens":9000,"maxReasoningEffort":"minimal"}`)}, 8192, "minimal", ""},
		"another one's cap stays": {[]string{output(`{"maxTokens":8192}`), output(`{"maxReasoningEffort":"xhigh"}`)}, 8192, "xhigh", ""},
		"a default":               {[]string{inRule(`"mode":"default"`, `{"maxTokens":8192,"maxReasoningEffort":"low"}`)}, 8192, "low", ""},
		"a requirement replaces":  {[]string{inRule(`"mode":"default"`, `{"maxTokens":8192,"maxReasoningEffort":"low"}`), output(`{"maxTokens":32000}`)}, 32000, "low", ""},
		"a neutral one replaces":  {[]string{inRule(`"mode":"default"`, `{"maxTokens":8192,"maxReasoningEffort":"low"}`), output(`{"maxTokens":10000000,"maxReasoningEffort":"max"}`)}, 10000000, "max", ""},
		"a rule that applies":     {[]string{inRule(`"when":"provider.id == 'openai'"`, `{"maxTokens":8192}`)}, 8192, "", ""},
		"a rule that does not":    {[]string{inRule(`"when":"provider.id == 'azure'"`, `{"maxTokens":8192}`), output(`{"maxReasoningEffort":"low"}`)}, 0, "low", ""},

		"a refusal beside its cap":  {[]string{output(`{"maxTokens":8192,"onExceed":"refuse"}`)}, 8192, "", OnExceedRefuse},
		"a refusal under a cap":     {[]string{output(`{"maxTokens":8192}`), output(`{"onExceed":"refuse"}`)}, 8192, "", OnExceedRefuse},
		"a refusal over a cap":      {[]string{output(`{"onExceed":"refuse"}`), output(`{"maxReasoningEffort":"low"}`)}, 0, "low", OnExceedRefuse},
		"no way out of a refusal":   {[]string{output(`{"maxTokens":8192,"onExceed":"refuse"}`), output(`{"onExceed":"lower"}`)}, 8192, "", OnExceedRefuse},
		"a refusal by default":      {[]string{inRule(`"mode":"default"`, `{"onExceed":"refuse"}`), output(`{"maxTokens":8192}`)}, 8192, "", OnExceedRefuse},
		"a default refusal ended":   {[]string{inRule(`"mode":"default"`, `{"maxTokens":8192,"onExceed":"refuse"}`), output(`{"onExceed":"lower"}`)}, 8192, "", OnExceedLower},
		"a refusal for a provider":  {[]string{output(`{"maxTokens":8192}`), inRule(`"when":"provider.id == 'openai'"`, `{"onExceed":"refuse"}`)}, 8192, "", OnExceedRefuse},
		"a refusal for another one": {[]string{output(`{"maxTokens":8192}`), inRule(`"when":"provider.id == 'azure'"`, `{"onExceed":"refuse"}`)}, 8192, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			entries := make([]ScopedSource, len(tc.sources))
			for i, source := range tc.sources {
				entries[i] = ScopedSource{Scope: []Scope{OrganizationScope, KeyScope}[i], Value: ruleSource(t, source)}
			}
			combined, err := ComposeSources(entries)
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
			if err != nil {
				t.Fatal(err)
			}
			got := Output{}
			if active.Output != nil {
				got = *active.Output
			}
			if got.MaxReasoningEffort != tc.effort || (got.MaxTokens == nil) != (tc.tokens == 0) || got.MaxTokens != nil && *got.MaxTokens != tc.tokens || got.OnExceed != tc.onExceed {
				t.Fatalf("caps %s, want %d tokens at effort %q and %q above them", encode(got), tc.tokens, tc.effort, tc.onExceed)
			}
		})
	}
	// Each credential's candidates run under their own caps.
	if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{}`)}, {Scope: CredentialScope, Value: ruleSource(t, output(`{"maxTokens":8192}`))}}); err != nil {
		t.Fatal(err)
	}
	const efforts = `Use "minimal" | "low" | "medium" | "high" | "xhigh" | "max"`
	for caps, reason := range map[string]string{
		`{}`:                             `: Add at least one of "maxTokens" | "maxReasoningEffort" | "onExceed"`,
		`{"maxTokens":0}`:                ".maxTokens: Use a whole number of at least 1",
		`{"maxTokens":-1}`:               ".maxTokens: Use a whole number of at least 1",
		`{"maxTokens":9007199254740992}`: ".maxTokens: Use a smaller number",
		`{"maxTokens":1.5}`:              ".maxTokens: Use a whole number",
		`{"maxTokens":"8192"}`:           ".maxTokens: Use a whole number",
		`{"maxTokens":null}`:             ".maxTokens: This is empty. Write a value, or remove it",
		`{"maxReasoningEffort":"none"}`:  ".maxReasoningEffort: " + efforts,
		`{"maxReasoningEffort":"LOW"}`:   ".maxReasoningEffort: " + efforts,
		`{"maxReasoningEffort":""}`:      ".maxReasoningEffort: This is empty. Write a value, or remove it",
		`{"onExceed":"fail"}`:            `.onExceed: Use "lower" | "refuse"`,
		`{"onExceed":""}`:                ".onExceed: This is empty. Write a value, or remove it",
		`{"max_tokens":8192}`:            `.max_tokens: Unknown setting "max_tokens". Did you mean "maxTokens"?`,
		`8192`:                           ": Use an object",
	} {
		if _, err := CompileSource([]byte(output(caps))); !errors.Is(err, ErrInvalidConfig) || err.Error() != "output"+reason {
			t.Errorf("%s: %v, want %q", caps, err, reason)
		}
	}
}

// A text stands once, the organization's first, a rule's after its own policy's, and an empty section replaces only
// defaults.
func TestInstructionsOfEveryPolicyJoin(t *testing.T) {
	const german, legal, brief = "Answer in German.", "Never give legal advice.", "Be brief."
	section := func(text string) string { return `"instructions":{"text":"` + text + `"}` }
	inRule := func(rule, section string) string { return `{"rules":{"told":{` + rule + `,` + section + `}}}` }
	for name, tc := range map[string]struct {
		sources []string
		want    string
	}{
		"no policy has any":         {[]string{`{}`, `{"promptCaching":"off"}`}, ""},
		"the organization":          {[]string{`{` + section(german) + `}`}, german},
		"three policies":            {[]string{`{` + section(german) + `}`, `{` + section(legal) + `}`, `{` + section(brief) + `}`}, german + "\n\n" + legal + "\n\n" + brief},
		"one text twice":            {[]string{`{` + section(german) + `}`, `{` + section(legal) + `}`, `{` + section(german) + `}`}, german + "\n\n" + legal},
		"an empty one":              {[]string{`{` + section(german) + `}`, `{"instructions":{}}`}, german},
		"a rule after its policy":   {[]string{`{` + section(german) + `,"rules":{"told":{"when":"provider.id == 'openai'",` + section(brief) + `}}}`, `{` + section(legal) + `}`}, german + "\n\n" + brief + "\n\n" + legal},
		"a rule that does not":      {[]string{inRule(`"when":"provider.id == 'azure'"`, section(german)), `{` + section(legal) + `}`}, legal},
		"a default":                 {[]string{inRule(`"mode":"default"`, section(german))}, german},
		"a requirement replaces":    {[]string{inRule(`"mode":"default"`, section(german)), `{` + section(legal) + `}`}, legal},
		"an empty one replaces":     {[]string{inRule(`"mode":"default"`, section(german)), `{"instructions":{}}`}, ""},
		"another section leaves it": {[]string{inRule(`"mode":"default"`, section(german)), `{"promptCaching":"off"}`}, german},
	} {
		t.Run(name, func(t *testing.T) {
			entries := make([]ScopedSource, len(tc.sources))
			for i, source := range tc.sources {
				entries[i] = ScopedSource{Scope: []Scope{OrganizationScope, FolderScope, KeyScope}[i], Value: ruleSource(t, source)}
			}
			combined, err := ComposeSources(entries)
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
			if err != nil {
				t.Fatal(err)
			}
			if got := active.Instructions(); got != tc.want {
				t.Fatalf("instructions %q, want %q", got, tc.want)
			}
		})
	}
	if got := (*Config)(nil).Instructions(); got != "" {
		t.Errorf("no configuration has instructions %q", got)
	}
	for _, instructions := range []string{`"Answer in German."`, `true`, `[]`, `null`, `{"text":""}`, `{"text":" \n\t"}`, `{"text":null}`, `{"text":["a"]}`, `{"role":"system","text":"a"}`} {
		if _, err := CompileSource([]byte(`{"instructions":` + instructions + `}`)); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: %v", instructions, err)
		}
	}
}
