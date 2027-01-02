package stogas

import (
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// A search result of the client's own reaches every Claude as the client wrote it, as does a citation of it, and any other
// model as text. It is no tool of a provider, and policies read it as any text.
func TestSearchResultsOfTheClient(t *testing.T) {
	catalogtest.UseFallback(t)
	const notes = `{"type":"search_result","source":"https://example.com/notes","title":"The result","content":[{"type":"text","text":"Crane is in \"9\"."},{"type":"text","text":"It is open."}],"citations":{"enabled":true},"cache_control":{"type":"ephemeral"}}`
	const citation = `"citations":[{"type":"search_result_location","source":"https://example.com/notes","title":"The result","cited_text":"It is open.","search_result_index":0,"start_block_index":1,"end_block_index":2}]`
	const text = `Title: The result\nSource: https://example.com/notes\nCrane is in \"9\".\nIt is open.`
	places := map[string]string{
		"a message": `"messages":[{"role":"user","content":[` + notes + `,{"type":"text","text":"Where?"}]},` +
			`{"role":"assistant","content":[{"type":"text","text":"Room 9.",` + citation + `}]},{"role":"user","content":"Thanks."}]`,
		"a tool's result": `"tools":[{"name":"look","input_schema":{"type":"object","properties":{}}}],"messages":[{"role":"user","content":"Where?"},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"look","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[` + notes + `]}]}]`,
	}
	send := func(t *testing.T, deployment, policy, fields string) (string, *State, error) {
		t.Helper()
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{Path: "/v1/messages", Policy: organizationPolicy(t, policy),
			Body:                 []byte(`{"model":"deployment:` + deployment + `","max_tokens":2048,` + fields + `}`),
			AvailableCredentials: map[string][]int{"openai": {0}, "anthropic": {0}, "google-cloud": {0}, "azure": {0}, "aws": {0}}})
		if err != nil {
			return "", nil, err
		}
		state := testPair(resolved)
		if err := ValidateRequest(state); err != nil {
			return "", nil, err
		}
		if err := state.Adapter.SanitizeRequest(state); err != nil {
			return "", nil, err
		}
		_, body, err := sentFields(t, state)
		return body, state, err
	}
	for place, fields := range places {
		t.Run(place, func(t *testing.T) {
			check := func(deployment, policy string, has []string, lacks ...string) {
				t.Helper()
				body, state, err := send(t, deployment, policy, fields)
				if err != nil {
					t.Errorf("%s under %s: %v", deployment, policy, err)
					return
				}
				for _, part := range has {
					if !strings.Contains(body, part) {
						t.Errorf("%s under %s lacks %s: %s", deployment, policy, part, body)
					}
				}
				for _, part := range lacks {
					if strings.Contains(body, part) {
						t.Errorf("%s under %s gets %s: %s", deployment, policy, part, body)
					}
				}
				if lost, hosted := state.Resolution.DroppedParams(), hostedToolsOf(state); lost != nil || hosted != "" {
					t.Errorf("%s goes without %v, and policies see %q", deployment, lost, hosted)
				}
			}
			for _, deployment := range nativeMessages {
				has := []string{notes}
				if place == "a message" {
					has = append(has, `"type":"search_result_location"`, `"search_result_index":0`, `"start_block_index":1`, `"end_block_index":2`, `"cited_text":"It is open."`)
				}
				check(deployment, `{}`, has)
			}
			for _, deployment := range messagesReaders {
				check(deployment, `{}`, []string{text}, "search_result", "as_written")
			}
			check("openai-gpt-5.6-sol", `{}`, []string{text + `","prompt_cache_breakpoint":{"mode":"explicit"}`})

			// The type of a block is no text of the client's, even where a pattern matches it.
			const hidden = `{"redaction":{"customPattern":"Crane|result"}}`
			check("anthropic-claude-haiku-5-5", hidden, []string{`"type":"search_result"`, "https://example.com/notes", "It is open."}, "Crane", "The result")
			check("openai-gpt-5.6-sol", hidden, []string{"https://example.com/notes", "It is open."}, "Crane", "The result")
			check("anthropic-claude-haiku-5-5", `{"input":{"asciiOnly":true,"mediaTypes":{"deny":["image/*"]}}}`, []string{notes})
			check("anthropic-claude-haiku-5-5", `{"screening":{"services":[{"url":"https://checks.example.com/","checks":["request"]}]}}`, []string{notes})
			if _, _, err := send(t, "anthropic-claude-haiku-5-5", `{"input":{"asciiOnly":true}}`, strings.ReplaceAll(fields, "Crane", "Kräne")); err == nil {
				t.Error("a letter beyond ASCII passes input.asciiOnly")
			}
		})
	}
}
