package catalog

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// A request above the cap of one credential's policy goes to a credential whose policy takes it, before any call. The
// refusal names the cap only where no credential takes the request, and a rule that caps a deployment leaves the others.
func TestARefusingCapLeavesOnlyItsOwnPairsOut(t *testing.T) {
	loadTestCatalog(t)
	const refusing = `{"output":{"maxTokens":1000,"onExceed":"refuse"}}`
	resolve := func(limit int, documents ...string) (*ResolvedRequest, error) {
		credentials := make([]int, len(documents))
		for i := range credentials {
			credentials[i] = i
		}
		return ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", AvailableCredentials: map[string][]int{"openai": credentials},
			Body: fmt.Appendf(nil, `{"model":"deployment:openai-gpt-5.6-sol","input":"hello","max_output_tokens":%d}`, limit),
			CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
				return RequestPolicy{Config: composedPolicy(t, documents[index])}, nil
			},
			CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { return nil },
		})
	}
	for _, limit := range []int{1000, 1001} {
		resolved, err := resolve(limit, refusing, `{}`)
		if err != nil {
			t.Fatal(err)
		}
		if want := limit - 1000; resolved.CredentialIndex != want || resolved.OutputTokenLimit() != limit {
			t.Fatalf("a limit of %d ran on credential %d with %d tokens", limit, resolved.CredentialIndex, resolved.OutputTokenLimit())
		}
	}
	const message = "max_output_tokens must be at most 1000, as "
	for document, holder := range map[string]string{
		refusing: "output.maxTokens of the organization policy requires",
		`{"output":{"onExceed":"refuse"},"rules":{"sol":{"when":"model.id == 'gpt-5.6-sol'","output":{"maxTokens":1000}}}}`: `rule "sol" of the organization policy requires`,
	} {
		_, err := resolve(5000, document, document)
		if public := PublicError(err); public.Message != message+holder || public.Code != "parameter_limit_exceeded" || public.RefusedBy.Policy.Scope != policy.OrganizationScope {
			t.Fatalf("%s: the refusal is %+v", document, public)
		}
	}
	if resolved, err := resolve(5000, `{"output":{"onExceed":"refuse"},"rules":{"luna":{"when":"model.id == 'gpt-5.6-luna'","output":{"maxTokens":1000}}}}`); err != nil || resolved.OutputTokenLimit() != 5000 {
		t.Fatalf("a rule for another model: %v", err)
	}
}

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
