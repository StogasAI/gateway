package catalog

import (
	"reflect"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// Each credential runs a request under its own policies, so a later one gets what the client sent and nothing of what
// an earlier policy lowered or added.
func TestEachCredentialRunsUnderItsOwnCapsAndInstructions(t *testing.T) {
	loadTestCatalog(t)
	configs := make([]*policy.Config, 3)
	for i, document := range []string{
		`{"output":{"maxTokens":1000,"maxReasoningEffort":"low"},"plugins":{"instructions":{"text":"First."}},"routing":{"fallbacks":2}}`,
		`{"output":{"maxTokens":3000},"plugins":{"instructions":{"text":"Second."}},"routing":{"fallbacks":2}}`,
		`{"routing":{"fallbacks":2}}`,
	} {
		configs[i] = composedPolicy(t, document)
	}
	type call struct {
		limit                int
		effort, instructions string
		capped               []string
	}
	want := []call{
		{1000, "low", "First.", []string{"max_output_tokens", "reasoning_effort"}},
		{3000, "high", "Second.", []string{"max_output_tokens"}},
		{5000, "high", "", nil},
	}
	for route, test := range map[string]struct {
		body   string
		effort func(*ResolvedRequest) *string
	}{
		"/v1/chat/completions": {`"messages":[{"role":"user","content":"hello"}],"max_tokens":5000,"reasoning_effort":"high"`,
			func(r *ResolvedRequest) *string { return r.chat.ChatParameters.Reasoning.Effort }},
		"/v1/responses": {`"input":"hello","max_output_tokens":5000,"reasoning":{"effort":"high"}`,
			func(r *ResolvedRequest) *string { return r.responses.ResponsesParameters.Reasoning.Effort }},
	} {
		t.Run(route, func(t *testing.T) {
			body := []byte(`{"model":"deployment:openai-gpt-5.6-sol",` + test.body + `}`)
			resolved, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: route, AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
				CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
					return RequestPolicy{Config: configs[index]}, nil
				},
				CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { return nil },
			})
			var pairs []*ResolvedRequest
			for ; err == nil; resolved, err = resolved.NextPair(nil, AccountFailure) {
				pairs = append(pairs, resolved)
			}
			got := make([]call, len(pairs))
			// All of them are read at the end, so that no pair changed an earlier one.
			for i, pair := range pairs {
				got[i] = call{pair.OutputTokenLimit(), *test.effort(pair), pair.AddedInstructions(), pair.CappedParams()}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("the pairs ran as %+v instead of %+v", got, want)
			}
		})
	}
}

// A deployment that takes no system message cannot serve a policy that adds instructions, and a fallback goes to one
// that does.
func TestInstructionsNeedADeploymentWithSystemMessages(t *testing.T) {
	const without, with = "openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6"
	for _, test := range []struct {
		name, model string
		deployment  string
	}{
		{name: "a fallback takes them", deployment: with},
		{name: "no other deployment", model: `"model":"deployment:` + without + `",`},
	} {
		for route, prompt := range map[string]string{"/v1/chat/completions": `"messages":[{"role":"user","content":"hello"}]`, "/v1/responses": `"input":"hello"`} {
			t.Run(test.name+route, func(t *testing.T) {
				snap := loadTestCatalog(t)
				capabilities := snap.graph.Deployments[without].Routes["openai-responses"].Capabilities
				capabilities.SystemMessages = false
				setTestCapabilities(snap.graph.Deployments[without], capabilities)
				config := composedPolicy(t, `{"plugins":{"instructions":{"text":"Be careful."}},"routing":{"fallbacks":1}}`)
				config.Routing.Nodes = allowDeployments(without, with)
				config.Routing.Query = orderedQuery(t, "", without, with)
				var skipped []string
				resolved, err := ResolveRequest(RequestInput{Body: []byte(`{` + test.model + prompt + `}`), Method: "POST", Path: route, Policy: config,
					CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { return nil },
					PairSkipped:    func(deployment Deployment, _ error) { skipped = append(skipped, deployment.ID) },
				})
				if !slices.Equal(skipped, []string{without}) {
					t.Fatalf("the plan skipped %v", skipped)
				}
				if test.deployment != "" {
					if err != nil || resolved.Deployment.ID != test.deployment || resolved.AddedInstructions() != "Be careful." {
						t.Fatalf("the request went to %+v, %v", resolved, err)
					}
					return
				}
				refusal := PublicError(err)
				if err == nil || refusal.StatusCode != 400 || refusal.Message != "Policy adds instructions, and deployment "+without+" does not take system messages" {
					t.Fatalf("the refusal is %+v", refusal)
				}
			})
		}
	}
}
