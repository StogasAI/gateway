package catalog

import (
	"reflect"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestAPartOutsideTheAgreementEndsHIPAA sends each part of a request that Anthropic's business associate agreement leaves
// out, on each interface that has it. The request still runs, and it goes nowhere under a policy that requires the
// agreement: https://platform.claude.com/docs/en/manage-claude/api-and-data-retention#feature-eligibility
func TestAPartOutsideTheAgreementEndsHIPAA(t *testing.T) {
	loadTestCatalog(t)
	const (
		chat, messages, responses = "/v1/chat/completions", "/v1/messages", "/v1/responses"

		say      = `"messages":[{"role":"user","content":"hi"}]`
		function = `{"name":"run","input_schema":{"type":"object"}}`
		later    = `{"type":"function","name":"run","parameters":{"type":"object"},"defer_loading":true}`
		result   = `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"run","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"Done.\"result_status\":\"running\""`
	)
	for _, test := range []struct {
		name, path, body string
		parts            []string
	}{
		{"a message", messages, say, nil},
		{"a function", messages, say + `,"tools":[` + function + `]`, nil},
		{"the wait tool", messages, say + `,"tools":[` + function + `,{"type":"wait_20261101","name":"wait"}]`, []string{"async_tools"}},
		{"a result", messages, result + `}]}],"tools":[` + function + `]`, nil},
		{"a result that names its status", messages, result + `,"status":"completed"}]}],"tools":[` + function + `]`, []string{"async_tools"}},
		{"the computer toolset", messages, say + `,"tools":[{"type":"computer_toolset_20260801"}]`, nil},
		{"the browser toolset", messages, say + `,"tools":[{"type":"browser_toolset_20260801"}]`, []string{"browser_toolset"}},
		{"no context edit", messages, say + `,"context_management":{"edits":[]}`, nil},
		{"a context edit", messages, say + `,"context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]}`, []string{"context_management"}},
		{"a compaction", messages, say + `,"context_management":{"edits":[{"type":"compact_20260112"}]}`, []string{"context_management"}},
		{"cache diagnostics", messages, say + `,"diagnostics":{"previous_message_id":"msg_1"}`, []string{"diagnostics"}},
		{"a file", messages, `"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQK"}},{"type":"text","text":"hi"}]}]`, nil},
		{"a file by its ID", messages, `"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_1"}},{"type":"text","text":"hi"}]}]`, []string{"files"}},
		{"a summary of the thinking", messages, say + `,"thinking":{"type":"adaptive","display":"summarized"}`, nil},
		{"titles of the thinking", messages, say + `,"thinking":{"type":"adaptive","display":"titles"}`, []string{"thinking_titles"}},
		{"Claude's tool search", messages, say + `,"tools":[{"type":"tool_search_tool_bm25_20251119","name":"tool_search_tool_bm25"},` +
			`{"name":"run","input_schema":{"type":"object"},"defer_loading":true}]`, []string{"tool_search"}},
		{"several parts", messages, say + `,"diagnostics":{"previous_message_id":"msg_1"},"tools":[{"type":"browser_toolset_20260801"}]`, []string{"browser_toolset", "diagnostics"}},
		{"a Responses message", responses, `"input":"hi"`, nil},
		{"an async function on Responses", responses, `"input":"hi","tools":[{"type":"function","name":"run","parameters":{"type":"object"},"async":true}]`, nil},
		{"a context edit on Responses", responses, `"input":"hi","context_management":{"edits":[{"type":"clear_thinking_20251015"}]}`, []string{"context_management"}},
		{"a tool search on Responses", responses, `"input":"hi","tools":[{"type":"tool_search"},` + later + `]`, []string{"tool_search"}},
		{"a tool search that the client runs", responses, `"input":"hi","tools":[{"type":"tool_search","execution":"client","description":"Find tools","parameters":{"type":"object"}},` + later + `]`, nil},
		{"a chat message", chat, say, nil},
		{"a context edit on Chat Completions", chat, say + `,"context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]}`, []string{"context_management"}},
	} {
		resolve := func(policy string) (*ResolvedRequest, error) {
			limit := ""
			if test.path == messages {
				limit = `,"max_tokens":1024`
			}
			input := RequestInput{Method: "POST", Path: test.path, Body: requestBody("deployment:anthropic-claude-sonnet-5-5", test.body+limit),
				AvailableCredentials: map[string][]int{"anthropic": {0}}, CredentialOptions: func(schemas.ModelProvider, int, Deployment) []string { return []string{"business-associate-agreement"} }}
			if policy != "" {
				input.Policy = composedPolicy(t, policy)
			}
			return ResolveRequest(input)
		}
		resolved, err := resolve("")
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		if got := slices.Sorted(slices.Values(resolved.tools.features)); !slices.Equal(got, test.parts) {
			t.Errorf("%s holds %v, want %v", test.name, got, test.parts)
		}
		covered := !slices.ContainsFunc(test.parts, func(part string) bool { return slices.Contains(resolved.Deployment.HIPAAExcludes, part) })
		if want := len(test.parts) == 0; covered != want && !slices.Equal(test.parts, []string{featureFiles}) {
			t.Errorf("%s: the agreement of %s covers it: %t, want %t", test.name, resolved.Deployment.ID, covered, want)
		}
		want := resolved.Deployment.DataHandling
		want.Certifications = []string{"soc2-type2", "iso-27001", "iso-42001"}
		if covered {
			want.Certifications = append(want.Certifications, hipaaEligible, "hipaa")
		}
		for facts, handling := range map[string]DataHandling{
			"the request": resolved.EffectiveDataHandling(), "the model call": resolved.InferenceDataHandling(),
			"the reply": resolved.CalledDataHandling(func(HostedTool) bool { return false }),
		} {
			if !reflect.DeepEqual(handling, want) {
				t.Errorf("%s: %s reads %+v, want %+v", test.name, facts, handling, want)
			}
		}
		for _, facts := range []string{"dataHandling", "inferenceDataHandling"} {
			if _, err := resolve(`{"routing":{"filter":"'hipaa' in deployment.` + facts + `.certifications"}}`); (err == nil) != covered {
				t.Errorf("%s under a policy that requires the agreement of %s: %v", test.name, facts, err)
			}
		}
	}
}

// TestAPartThatADeploymentGoesWithoutKeepsHIPAA: only Anthropic's own API gets cache diagnostics, so a request with them
// loses nothing where another company or service sells the model. A deployment whose agreement leaves nothing out keeps
// its certification whatever the request holds.
func TestAPartThatADeploymentGoesWithoutKeepsHIPAA(t *testing.T) {
	loadTestCatalog(t)
	resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/messages", AvailableCredentials: map[string][]int{"anthropic": {0}},
		Body: requestBody("deployment:anthropic-claude-sonnet-5-5", `"max_tokens":1024,"messages":[{"role":"user","content":"hi"}],"diagnostics":{"previous_message_id":"msg_1"}`)})
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, whole := *resolved, *resolved
	elsewhere.Provider = schemas.Azure
	whole.Deployment.HIPAAExcludes = nil
	for name, test := range map[string]struct {
		request *ResolvedRequest
		covered bool
	}{"Anthropic's API": {resolved, false}, "Azure": {&elsewhere, true}, "an agreement that leaves nothing out": {&whole, true}} {
		if slices.Contains(test.request.EffectiveDataHandling().Certifications, hipaaEligible) != test.covered {
			t.Errorf("%s: %v", name, test.request.EffectiveDataHandling().Certifications)
		}
	}
}
