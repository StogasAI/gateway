package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func dropSource(t *testing.T, value string) *Source {
	t.Helper()
	if value == "" {
		return ruleSource(t, `{"routing":{"retries":1}}`)
	}
	return ruleSource(t, `{"routing":{"dropParameters":`+value+`}}`)
}

// Each policy bounds what a deployment may leave out of a request, so a parameter must be one that all of them let go,
// and the first that does not is the policy that a refusal names.
func TestADeploymentLeavesOutWhatEveryPolicyLetsIt(t *testing.T) {
	const everything = "seed temperature top_k unknown_fields"
	for _, test := range []struct {
		organization, credential, key string
		// want is the combined value, refused what it keeps of everything, and origin the policy that keeps the first.
		want, refused string
		origin        int
	}{
		{"", "", "", "", "", -1},
		{"true", "", "", "true", "", -1},
		{"true", "", "false", "false", everything, 2},
		{"false", "true", "true", "false", everything, 0},
		{"", `{"deny":["seed"]}`, "", `{"deny":["seed"]}`, "seed", 1},
		{`{"deny":["top_k"]}`, "", `{"deny":["seed","top_k"]}`, `{"deny":["seed","top_k"]}`, "seed top_k", 0},
		{`{"allow":["top_k","seed"]}`, "", "true", `{"allow":["seed","top_k"]}`, "temperature unknown_fields", 0},
		{`{"allow":["seed","unknown_fields"]}`, "", `{"allow":["top_k","unknown_fields"]}`, `{"allow":["unknown_fields"]}`, "seed temperature top_k", 0},
		{`{"allow":["seed","top_k"]}`, `{"deny":["seed"]}`, "", `{"allow":["seed","top_k"],"deny":["seed"]}`, "seed temperature unknown_fields", 0},
		// Two policies that share no parameter leave none that a deployment may leave out.
		{`{"allow":["seed"]}`, "", `{"allow":["top_k"]}`, "false", everything, 0},
		{`{"allow":["seed"]}`, "", `{"deny":["seed"]}`, "false", everything, 0},
	} {
		config, err := ComposeSources([]ScopedSource{
			{Scope: OrganizationScope, Value: dropSource(t, test.organization)},
			{Scope: CredentialScope, Value: dropSource(t, test.credential)},
			{Scope: KeyScope, Value: dropSource(t, test.key)},
		})
		if err != nil {
			t.Fatal(err)
		}
		combined := ""
		if drops := config.DropParameters(); drops != nil {
			combined = encode(drops)
		}
		refused := config.DropParameters().Refuses(strings.Fields(everything))
		origin, found := config.DropParametersOrigin(strings.Fields(everything))
		if combined != test.want || strings.Join(refused, " ") != test.refused || found != (test.origin >= 0) || found && origin.Source != test.origin {
			t.Errorf("%+v: combined %s, refused %q, origin %+v %v", test, combined, refused, origin, found)
		}
	}
	if refused := (*Config)(nil).DropParameters().Refuses([]string{"seed"}); len(refused) > 0 {
		t.Errorf("without a policy, a deployment may not leave out %v", refused)
	}
}

func TestDropParametersNamesWhatADeploymentCanLeaveOut(t *testing.T) {
	const shape = "routing.dropParameters must be true, false, or an object with allow or deny lists of parameters"
	for value, want := range map[string]string{
		`"seed"`: shape, `1`: shape, `["seed"]`: shape, `{"allow":"seed"}`: shape, `{"only":["seed"]}`: "", `null`: "cannot be null",
		`{}`:                                 "routing.dropParameters requires allow or deny",
		`{"allow":[]}`:                       "routing.dropParameters.allow requires at least one parameter; use false to allow none",
		`{"allow":["seed"],"deny":["seed"]}`: "routing.dropParameters.deny holds every parameter that allow lists",
		`{"deny":["seed","seed"]}`:           "routing.dropParameters.deny lists seed twice",
		`{"deny":["text.verbosity"]}`:        `routing.dropParameters has "text.verbosity"; use "verbosity"`,
		// A deployment that lacks one of these does not serve the request, so nothing leaves it out.
		`{"deny":["tool_choice"]}`:        `routing.dropParameters.deny has "tool_choice", which is not a parameter that a deployment can leave out, such as 'seed' or 'unknown_fields'`,
		`{"deny":["stop"]}`:               `routing.dropParameters.deny has "stop", which is not a parameter that a deployment can leave out`,
		`{"allow":["messages.priority"]}`: `routing.dropParameters.allow has "messages.priority", which is not a parameter that a deployment can leave out`,
	} {
		_, err := CompileSource([]byte(`{"routing":{"dropParameters":` + value + `}}`))
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "json") {
			t.Errorf("%s: %v, want %s", value, err, want)
		}
	}
	names := slices.DeleteFunc(slices.Sorted(func(yield func(string) bool) {
		for name, canLack := range RequestParams {
			if canLack && !yield(name) {
				return
			}
		}
	}), func(name string) bool { return ParamOf(name) != name })
	raw, _ := json.Marshal(names)
	config := dropSource(t, `{"deny":`+string(raw)+`}`).Config
	if refused := config.DropParameters().Refuses(names); !slices.Equal(refused, names) {
		t.Errorf("a policy cannot keep %v", names)
	}
}

// A rule may read the candidate, because each deployment decides for itself what it leaves out, and a requirement
// replaces a default as for every other setting.
func TestRulesSetDropParameters(t *testing.T) {
	compose := func(sources ...string) *Config {
		t.Helper()
		chain := []ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, sources[0])}}
		for _, source := range sources[1:] {
			chain = append(chain, ScopedSource{Scope: KeyScope, Value: ruleSource(t, source)})
		}
		config, err := ComposeSources(chain)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	refuses := func(config *Config, values ruleValues) bool {
		t.Helper()
		active, err := config.Activate(values)
		if err != nil {
			t.Fatal(err)
		}
		return len(active.DropParameters().Refuses([]string{"seed"})) > 0
	}
	byModel := compose(`{"rules":{"exact":{"when":"model.id == 'gpt-5.6-sol'","routing":{"dropParameters":{"deny":["seed"]}}}}}`)
	for model, want := range map[string]bool{"gpt-5.6-sol": true, "claude-opus-5-5": false} {
		if got := refuses(byModel, ruleValues{"model.id": {Type: "string", String: model}}); got != want {
			t.Errorf("%s keeps the seed: %v", model, got)
		}
	}
	const strict = `{"rules":{"strict":{"mode":"default","routing":{"dropParameters":false}}}}`
	for key, want := range map[string]bool{`{}`: true, `{"routing":{"dropParameters":true}}`: false,
		`{"rules":{"loose":{"mode":"default","routing":{"dropParameters":{"deny":["top_k"]}}}}}`: false} {
		if got := refuses(compose(strict, key), ruleValues{}); got != want {
			t.Errorf("key %s: a deployment must keep the seed: %v", key, got)
		}
	}
}
