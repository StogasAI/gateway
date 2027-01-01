package stogas

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// textExceptions are the texts of a request that reach a provider although a check leaves them out, by the check and by
// what they are. All others are prose that a person or a model wrote.
var textExceptions = map[string]map[string]string{
	"held": {
		"settings, which a model does not read": `*.detail *.format verbosity truncation include *.summary *.generate_summary *.display *.prefix_mismatch_behavior
			image.context_compression access_programs.cyber prompt_cache_retention`,
		"IDs, which a model does not read":                     `*.id *_id user safety_identifier prompt_cache_key container fallback_credit_token* *.version`,
		"tools and servers that the request defines elsewhere": `*_reference.name *_reference.server_name tool_choice.mcp.server_label`,
		"texts that end a reply, which no provider bills":      `stop stop_sequences`,
		"a guess at the reply, billed as a part of it":         `prediction.content.content.text.text`,
		"rules for Anthropic's own check of calls, not billed": `safeguards.dangerous_tool_use.classifier_context.*`,
		"an archive that a model reads only with a tool":       `*.skills.inline.source.base64.data`,
	},
	"read": {
		"IDs":                                 `*.id *_id prompt_cache_key`,
		"names of tools, servers and formats": `*.name *_name *.server_label *.namespace *.tool_names *.tool_references *.exclude_tools`,
		"words of an API and times": `*.status *.phase *.execution *.syntax *.summary *.generate_summary *.display *.prefix_mismatch_behavior verbosity *.verbosity truncation
			access_programs.cyber image.context_compression prompt_cache_retention *error_code *abort_reason *result_type *.file_type *.media_type *retrieved_at
			*.require_approval *.response_inclusion *.search_content_types *.search_context_size`,
		"what only its provider can read":         `*encrypted_* *.redacted_thinking.data fallback_credit_token*`,
		"what opens an MCP server":                `*.authorization *.authorization_token tools.mcp.headers.*`,
		"the pieces of a text that is read whole": `*logprobs.token`,
	},
}

// Whatever a client writes reaches a provider only when the input's tokens hold it and when a redaction and a check for
// ASCII read it, in every place of a request and also in an object that calls itself a file where no file can stand.
func TestEveryTextIsHeldAndRead(t *testing.T) {
	requests := everyField(t)
	catalogtest.UseFallback(t)
	words := make([]string, 2000)
	for i := range words {
		words[i] = fmt.Sprintf("word%d", i)
	}
	long := strings.Join(words, " ")
	redacted, ascii := organizationPolicy(t, `{"redaction":{"customPattern":"zebra"}}`), organizationPolicy(t, `{"input":{"asciiOnly":true}}`)
	var mu sync.Mutex
	escaped := map[string]map[string]bool{}
	escape := func(check, field string) {
		mu.Lock()
		defer mu.Unlock()
		if escaped[check] == nil {
			escaped[check] = map[string]bool{}
		}
		escaped[check][field] = true
	}
	try := func(t *testing.T, api, deployment string, request map[string]any) {
		held := func(request map[string]any) (int, bool) {
			state, err := stateOf(t, api, deployment, request)
			if err != nil {
				return 0, false
			}
			_, body, err := sentFields(t, state)
			return state.Resolution.EstimatedInputTokens(), err == nil && strings.Contains(body, "word1999")
		}
		before, _ := held(request)
		for _, field := range requestFields(request) {
			if _, text := field.value.(string); !field.leaf || !text {
				continue
			}
			for _, form := range []func(string) any{
				func(text string) any { return text },
				func(text string) any { return map[string]any{"type": "input_file", "message": text} },
			} {
				if after, sent := held(field.with(form(long))); sent && after < before+2000 {
					escape("held", field.path)
				}
				for check, source := range map[string]*catalog.RequestInput{"zebra": {Policy: redacted}, "zébra": {Policy: ascii}} {
					raw := map[string]json.RawMessage{}
					for name, value := range field.with(form(check)) {
						raw[name] = json.RawMessage(encodeJSON(t, value))
					}
					raw["model"] = json.RawMessage(encodeJSON(t, "deployment:"+deployment))
					source.Path, source.Body = api, []byte(encodeJSON(t, raw))
					source.AvailableCredentials = map[string][]int{"openai": {0}, "anthropic": {0}, "google-cloud": {0}, "azure": {0}, "aws": {0}}
					resolved, err := catalog.ResolveRequest(*source)
					if err != nil {
						continue
					}
					state := testPair(resolved)
					if ValidateRequest(state) != nil || state.Adapter.SanitizeRequest(state) != nil {
						continue
					}
					if _, body, err := sentFields(t, state); err == nil && strings.Contains(body, check) {
						escape("read", field.path)
					}
				}
			}
		}
	}
	t.Run("requests", func(t *testing.T) {
		for api, named := range requests {
			for _, deployment := range []string{"openai-gpt-6-luna", "anthropic-claude-sonnet-5-5", "google-cloud-gemini-3.8-flash", "azure-deepseek-v4.1-flash-1017"} {
				t.Run(api+" "+deployment, func(t *testing.T) {
					t.Parallel()
					for _, name := range slices.Sorted(maps.Keys(named)) {
						if own, _ := named[name]["model"].(string); own == "" || own == deployment {
							try(t, api, deployment, named[name])
						}
					}
				})
			}
		}
	})
	for check, exceptions := range textExceptions {
		for reason, patterns := range exceptions {
			for pattern := range strings.FieldsSeq(patterns) {
				shown := false
				for field := range escaped[check] {
					if matches, _ := path.Match(pattern, field); matches {
						shown = true
						delete(escaped[check], field)
					}
				}
				if !shown {
					t.Errorf("no request shows that %s (%s) is not %s", pattern, reason, check)
				}
			}
		}
		for _, field := range slices.Sorted(maps.Keys(escaped[check])) {
			t.Errorf("%s reaches a provider and is not %s", field, check)
		}
	}
}
