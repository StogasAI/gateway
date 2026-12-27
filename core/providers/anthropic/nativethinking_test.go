package anthropic

import (
	"encoding/json"
	"testing"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// A Messages request that KeepNativeThinking marked reaches Claude with the thinking that its client wrote,
// and with the effort that the model runs in the place of the client's. A depth that a layer in between gave
// the neutral request stays.
func TestNativeThinkingGoesBackAsWritten(t *testing.T) {
	providerUtils.SetCapabilityResolver(func(schemas.ModelProvider, string) *schemas.ModelCapabilities {
		return &schemas.ModelCapabilities{SupportsReasoningDisable: schemas.Ptr(true)}
	})
	t.Cleanup(func() { providerUtils.SetCapabilityResolver(nil) })
	nearest := func(effort string) string {
		if effort == "max" {
			return "xhigh"
		}
		return effort
	}
	type reasoning = schemas.ResponsesParametersReasoning
	for _, test := range []struct {
		name, model, asked string
		between            func(*reasoning) *reasoning
		want               string
	}{
		{"adaptive alone", "claude-opus-5-5", `{"thinking":{"type":"adaptive"}}`,
			func(*reasoning) *reasoning { return nil }, `{"thinking":{"type":"adaptive"}}`},
		{"a display that the neutral form has no word for", "claude-opus-5-5", `{"thinking":{"type":"adaptive","display":"titles"}}`,
			func(*reasoning) *reasoning { return nil }, `{"thinking":{"type":"adaptive","display":"titles"}}`},
		{"no display where upstream asks for one", "claude-opus-5-5", `{"thinking":{"type":"adaptive"},"output_config":{"effort":"low"}}`,
			nil, `{"thinking":{"type":"adaptive"},"output_config":{"effort":"low"}}`},
		{"a budget with its display", "claude-sonnet-4-6", `{"thinking":{"type":"enabled","budget_tokens":2048,"display":"omitted"}}`,
			nil, `{"thinking":{"type":"enabled","budget_tokens":2048,"display":"omitted"}}`},
		{"off at an effort that Claude refuses", "claude-opus-5", `{"thinking":{"type":"disabled"},"output_config":{"effort":"max"}}`,
			nil, `{"thinking":{"type":"disabled"},"output_config":{"effort":"xhigh"}}`},
		{"an effort alone", "claude-opus-5-5", `{"output_config":{"effort":"low"}}`, nil, `{"output_config":{"effort":"low"}}`},
		{"an effort alone that a layer in between changed", "claude-opus-5-5", `{"output_config":{"effort":"low"}}`,
			func(*reasoning) *reasoning { return &reasoning{Effort: schemas.Ptr("high")} }, `{"output_config":{"effort":"high"}}`},
		{"nothing", "claude-opus-5-5", `{}`, nil, `{}`},
		{"off for a model that always reasons", "claude-opus-5-5", `{"thinking":{"type":"disabled"}}`,
			func(*reasoning) *reasoning { return &reasoning{Effort: schemas.Ptr("low")} },
			`{"thinking":{"type":"adaptive"},"output_config":{"effort":"low"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent := &AnthropicMessageRequest{Model: test.model, MaxTokens: 4096}
			require.NoError(t, json.Unmarshal([]byte(test.asked), sent))
			hello := "Hi."
			sent.Messages = []AnthropicMessage{{Role: AnthropicMessageRoleUser, Content: AnthropicContent{ContentStr: &hello}}}
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			request := sent.ToBifrostResponsesRequest(ctx)
			request.Provider = schemas.Anthropic
			if test.between != nil {
				request.Params.Reasoning = test.between(request.Params.Reasoning)
			}
			KeepNativeThinking(ctx, nearest)
			for range 2 { // A call that is sent again keeps them too.
				body, failure := BuildAnthropicResponsesRequestBody(ctx, request, AnthropicRequestBuildConfig{Provider: schemas.Anthropic})
				require.Nil(t, failure)
				got := map[string]json.RawMessage{}
				for _, field := range []string{"thinking", "output_config"} {
					if value := gjson.GetBytes(body, field); value.Exists() {
						got[field] = json.RawMessage(value.Raw)
					}
				}
				written, err := json.Marshal(got)
				require.NoError(t, err)
				assert.JSONEq(t, test.want, string(written))
			}
		})
	}
}
