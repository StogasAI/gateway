package stogas

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// formsByName are the parts of a body that core writes by the family and the version in a model's name, and not by
// a fact of the catalog: the interface and the path, the models, which can start or end with a *, and the reason. A
// later version of a family gets the form of the one before it, and a model of a new family the older form.
var formsByName = []struct{ parts, models, why string }{
	{"/v1/chat/completions .thinking.type|/v1/chat/completions .thinking.budget_tokens|/v1/chat/completions .output_config|" +
		"/v1/responses .thinking.type|/v1/responses .thinking.budget_tokens|/v1/responses .output_config|" +
		"/v1/messages .thinking.type|/v1/messages .thinking.budget_tokens|/v1/messages .output_config|/v1/messages .output_config.effort",
		"claude-opus-4-5 claude-opus-4-6 claude-sonnet-4-6",
		"these three take an effort and a budget, and only the last two think adaptively; no later Claude has a budget"},
	{"/v1/messages .messages|/v1/responses .messages", "claude-*",
		"a system message in the middle of a conversation keeps its role, and another Claude reads it as text of the user"},
	{"/v1/messages .output_config|/v1/responses .output_config", "claude-*",
		"an effort in the middle of a conversation counts from there, and for another Claude in the whole reply"},
	{"/v1/chat/completions .thinking.display", "claude-*",
		"only Claude models that write progress updates take updates, and another shows no thinking"},
	{"/v1/chat/completions .thinking.type|/v1/responses .thinking.type|/v1/messages .thinking.type", "claude-sonnet-5-5",
		"no other model has a thinking type for the time between tool calls alone"},
	{"/v1/responses .reasoning.summary", "grok-*", "Bedrock refuses concise and detailed for other models"},
	{"/v1/responses .reasoning.context", "gpt-*", "GPT-5.4 and later read the reasoning of all turns"},
	{"/v1/responses .tools[].defer_loading", "gpt-*", "GPT-5.4 and later search tools, and another gets every tool at once"},
	{"/v1/chat/completions .tools[].parameters.anyOf|/v1/chat/completions .tools[].parameters.oneOf|" +
		"/v1/chat/completions .tools[].parameters.properties|/v1/chat/completions .tools[].parameters.required|" +
		"/v1/responses .tools[].parameters.anyOf|/v1/responses .tools[].parameters.properties", "gpt-*",
		"OpenAI's Responses reads a choice at the root of a schema since GPT-5, and other servers hide such a tool's arguments from the model"},
}

// requestsByName are requests beside testdata/request_fields.json whose form core chooses by a model's name.
var requestsByName = map[string]map[string]string{
	"/v1/chat/completions": {
		"a turn that ends in spaces":        `{"messages":[{"role":"user","content":[{"type":"text","text":"Pick a colour. \n"}]}]}`,
		"a temperature beside an effort":    `{"messages":[{"role":"user","content":"Pick a colour."}],"temperature":0.7,"top_p":0.85,"reasoning_effort":"high"}`,
		"a choice at the root of a schema":  `{"messages":[{"role":"user","content":"Pick."}],"tools":[{"type":"function","function":{"name":"pick","parameters":{"type":"object","anyOf":[{"properties":{"a":{"type":"string"}},"required":["a"]},{"properties":{"b":{"type":"string"}},"required":["b"]}]}}}]}`,
		"a choice beside a root's own keys": `{"messages":[{"role":"user","content":"Pick."}],"tools":[{"type":"function","function":{"name":"pick","parameters":{"type":"object","properties":{"c":{"type":"string"}},"oneOf":[{"required":["c"]}]}}}]}`,
	},
	"/v1/responses": {
		"a turn that ends in spaces":       `{"input":[{"role":"user","content":[{"type":"input_text","text":"Pick a colour. \n"}]}]}`,
		"a temperature beside an effort":   `{"input":"Pick a colour.","temperature":0.7,"top_p":0.85,"reasoning":{"effort":"high"}}`,
		"a choice at the root of a schema": `{"input":"Pick.","tools":[{"type":"function","name":"pick","parameters":{"type":"object","anyOf":[{"properties":{"a":{"type":"string"}},"required":["a"]},{"properties":{"b":{"type":"string"}},"required":["b"]}]}}]}`,
	},
	"/v1/messages": {
		"a turn that ends in spaces":       `{"max_tokens":1024,"messages":[{"role":"user","content":[{"type":"text","text":"Pick a colour. \n"}]}]}`,
		"a choice at the root of a schema": `{"max_tokens":1024,"messages":[{"role":"user","content":"Pick."}],"tools":[{"name":"pick","input_schema":{"type":"object","anyOf":[{"properties":{"a":{"type":"string"}},"required":["a"]},{"properties":{"b":{"type":"string"}},"required":["b"]}]}}]}`,
	},
}

// The catalog, and not the name of a model, decides what its provider gets, so that a model which the catalog adds
// later works on the gateways that already run. Each model on each of its routes gets every request twice, once as the
// catalog names it and once under a name that no list knows, and both bodies must be the same but for formsByName.
func TestTheNameOfAModelDecidesNothingThatTheCatalogStates(t *testing.T) {
	data, err := os.ReadFile("testdata/request_fields.json")
	if err != nil {
		t.Fatal(err)
	}
	var requests map[string]map[string]map[string]any
	decodeExactly(t, data, &requests)
	for api, named := range requestsByName {
		for name, request := range named {
			var fields map[string]any
			decodeExactly(t, []byte(request), &fields)
			requests[api][name] = fields
		}
	}

	catalogtest.UseFallback(t)
	_, files, err := catalog.Fallback()
	if err != nil {
		t.Fatal(err)
	}
	records, err := catalogtest.Records(files)
	if err != nil {
		t.Fatal(err)
	}
	deployments := map[string]string{} // by model and routes
	named, unnamed := map[string]string{}, map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(records["deployments"])) {
		var record struct {
			ModelID string                     `json:"modelId"`
			Routes  map[string]json.RawMessage `json:"routes"`
		}
		if err := json.Unmarshal(records["deployments"][id], &record); err != nil {
			t.Fatal(err)
		}
		key := record.ModelID + " " + strings.Join(slices.Sorted(maps.Keys(record.Routes)), " ")
		if deployments[key] == "" {
			deployments[key] = id
		}
		if unnamed[record.ModelID] == "" {
			name := fmt.Sprintf("model-%03d", len(unnamed))
			unnamed[record.ModelID], named[name] = name, record.ModelID
		}
	}
	// The catalog holds the facts of the model under its own name.
	schemas.SetCapabilityResolver(func(provider schemas.ModelProvider, model string) *schemas.ModelCapabilities {
		if own, ok := named[model]; ok {
			model = own
		}
		return resolveModelCapabilities(provider, model)
	})
	t.Cleanup(func() { schemas.SetCapabilityResolver(resolveModelCapabilities) })

	var mu sync.Mutex
	found, sent := map[string][]string{}, 0
	t.Run("bodies", func(t *testing.T) {
		for _, deployment := range deployments {
			t.Run(deployment, func(t *testing.T) {
				t.Parallel()
				for api, requests := range requests {
					for name, request := range requests {
						state, err := stateOf(t, api, deployment, request)
						if err != nil {
							continue
						}
						body, _, err := sentFields(t, state)
						if err != nil {
							continue
						}
						if state, err = stateOf(t, api, deployment, request); err != nil {
							t.Fatal(err)
						}
						model := state.Resolution.Deployment.ModelID
						for _, resolution := range []*catalog.ResolvedRequest{state.Resolution, state.Resolution.WireView()} {
							resolution.Deployment.ModelID, resolution.Model = unnamed[model], unnamed[model]
						}
						other, _, err := sentFields(t, state)
						if err != nil {
							t.Errorf("%s with %s under another name: %v", deployment, name, err)
							continue
						}
						changed := map[string]string{}
						differences(api, body, other, changed)
						mu.Lock()
						sent++
						for path, how := range changed {
							if !strings.HasSuffix(path, " .model") {
								found[path] = append(found[path], model+" ("+name+": "+how+")")
							}
						}
						mu.Unlock()
					}
				}
			})
		}
	})
	if sent < 10_000 {
		t.Fatalf("only %d requests were sent", sent)
	}
	used := make([]bool, len(formsByName))
	for _, path := range slices.Sorted(maps.Keys(found)) {
		slices.Sort(found[path])
		for _, at := range found[path] {
			model, _, _ := strings.Cut(at, " ")
			known := slices.IndexFunc(formsByName, func(form struct{ parts, models, why string }) bool {
				return slices.Contains(strings.Split(form.parts, "|"), path) && slices.ContainsFunc(strings.Fields(form.models), func(pattern string) bool {
					return matchesName(pattern, model)
				})
			})
			if known < 0 {
				t.Errorf("%s hangs on the name of %s", path, at)
				continue
			}
			used[known] = true
		}
	}
	for at, form := range formsByName {
		if !used[at] {
			t.Errorf("no request shows that %s hangs on a name", form.parts)
		}
	}
}

// matchesName reports whether a model's ID matches a pattern, which can start or end with a *.
func matchesName(pattern, id string) bool {
	switch {
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(id, strings.TrimSuffix(pattern, "*"))
	case strings.HasPrefix(pattern, "*"):
		return strings.HasSuffix(id, strings.TrimPrefix(pattern, "*"))
	}
	return pattern == id
}

// differences writes into out each path at which two JSON values differ, behind a prefix, and how.
func differences(prefix string, a, b any, out map[string]string) {
	var walk func(path string, a, b any)
	walk = func(path string, a, b any) {
		switch a := a.(type) {
		case map[string]any:
			if b, ok := b.(map[string]any); ok {
				for name := range a {
					if _, both := b[name]; !both {
						out[prefix+" "+path+"."+name] = "only under its own name"
						continue
					}
					walk(path+"."+name, a[name], b[name])
				}
				for name := range b {
					if _, both := a[name]; !both {
						out[prefix+" "+path+"."+name] = "only under another name"
					}
				}
				return
			}
		case []any:
			if b, ok := b.([]any); ok && len(a) == len(b) {
				for index := range a {
					walk(path+"[]", a[index], b[index])
				}
				return
			}
		}
		own, other := fmt.Sprint(a), fmt.Sprint(b)
		if own != other {
			out[prefix+" "+path] = own[:min(len(own), 80)] + " or " + other[:min(len(other), 80)]
		}
	}
	walk("", a, b)
}
