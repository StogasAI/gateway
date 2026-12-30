package catalog

import (
	"reflect"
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
