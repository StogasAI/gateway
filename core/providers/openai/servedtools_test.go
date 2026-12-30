package openai

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/tidwall/gjson"
)

// ServesToolType says of each type what the body for the provider then does.
func TestServedToolsAreThoseThatABodyKeeps(t *testing.T) {
	models := map[schemas.ModelProvider]string{
		schemas.OpenAI: "gpt-6-luna", schemas.Azure: "gpt-6-luna", schemas.BedrockMantle: "openai.gpt-6-luna", schemas.Vertex: "openai/gpt-oss-120b",
	}
	served := map[schemas.ResponsesToolType]int{}
	for provider, model := range models {
		for kind, tool := range map[schemas.ResponsesToolType]string{
			schemas.ResponsesToolTypeApplyPatch:      `{"type":"apply_patch"}`,
			schemas.ResponsesToolTypeComputer:        `{"type":"computer"}`,
			schemas.ResponsesToolTypeShell:           `{"type":"shell","environment":{"type":"local"}}`,
			schemas.ResponsesToolTypeImageGeneration: `{"type":"image_generation"}`,
			schemas.ResponsesToolTypeFunction:        `{"type":"function","name":"look"}`,
		} {
			body := responsesBody(t, provider, model, `[{"role":"user","content":"Hi."}]`, `{"tools":[`+tool+`]}`)
			serves := ServesToolType(kind, provider, model)
			assert.Equal(t, serves, gjson.Get(body, "tools.0.type").String() == string(kind), "%s on %s: %s", kind, provider, body)
			if serves {
				served[kind]++
			}
		}
	}
	assert.Equal(t, map[schemas.ResponsesToolType]int{
		schemas.ResponsesToolTypeApplyPatch: 3, schemas.ResponsesToolTypeComputer: 3, schemas.ResponsesToolTypeShell: 3,
		schemas.ResponsesToolTypeImageGeneration: 2, schemas.ResponsesToolTypeFunction: 4,
	}, served)
}

// ServesAsyncTools says of each model whether the body keeps the mark of an async tool and that of its call.
func TestAsyncToolsKeepTheirMarkFromGPT6On(t *testing.T) {
	for model, serves := range map[string]bool{
		"gpt-5.4-nano": false, "gpt-5.6-luna": false, "gpt-daybreak-blue-5.6-sol": false, "gpt-oss-120b": false,
		"gpt-6-luna": true, "gpt-6-astra-healthcare": true, "gpt-6.3-astra": true, "gpt-daybreak-blue-6-luna": true, "gpt-7": true,
	} {
		body := responsesBody(t, schemas.OpenAI, model,
			`[{"role":"user","content":"Hi."},{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}","async":true}]`,
			`{"tools":[{"type":"function","name":"look","async":true}]}`)
		assert.Equal(t, serves, ServesAsyncTools(model), model)
		assert.Equal(t, serves, gjson.Get(body, "tools.0.async").Bool(), body)
		assert.Equal(t, serves, gjson.Get(body, "input.1.async").Bool(), body)
	}
}

// Claude has two kinds of tool search, which a request can hold together, and OpenAI one. A search that a client runs
// stays beside it, because its calls go to the client.
func TestOpenAIGetsOneToolSearch(t *testing.T) {
	const (
		deferred = `{"type":"function","name":"look","defer_loading":true}`
		regex    = `{"type":"tool_search_tool_regex_20251119","name":"tool_search_tool_regex"}`
		bm25     = `{"type":"tool_search_tool_bm25_20251119","name":"tool_search_tool_bm25"}`
		client   = `{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object"}}`
	)
	for tools, want := range map[string]string{
		regex + "," + deferred:              `["tool_search","function"]`,
		regex + "," + deferred + "," + bm25: `["tool_search","function"]`,
		bm25 + "," + regex + "," + deferred: `["tool_search","function"]`,
		regex + "," + bm25 + "," + client:   `["tool_search","tool_search"]`,
		deferred:                            `["function","tool_search"]`,
	} {
		body := responsesBody(t, schemas.OpenAI, "gpt-6-luna", `[{"role":"user","content":"Hi."}]`, `{"tools":[`+tools+`]}`)
		assert.JSONEq(t, want, gjson.Get(body, "tools.#.type").Raw, body)
		assert.Equal(t, "[]", gjson.Get(body, `tools.#(type=="tool_search")#.name`).Raw, body)
	}
}
