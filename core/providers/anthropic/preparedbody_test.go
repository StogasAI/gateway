package anthropic

import (
	"context"
	"testing"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// A body that the caller prepared goes out as it is, whatever the typed request says.
func TestBuildersSendAPreparedBodyUnchanged(t *testing.T) {
	const prepared = `{"model":"claude-wire","messages":[{"role":"user","content":"hi"}]}`
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	providerUtils.SetPreparedRequestBody(ctx, []byte(prepared))
	config := AnthropicRequestBuildConfig{Provider: schemas.Azure, Model: "another-model", IsStreaming: true}
	chat, chatErr := BuildAnthropicChatRequestBody(ctx, &schemas.BifrostChatRequest{Provider: schemas.Azure, Model: "request-model"}, config)
	if chatErr != nil || string(chat) != prepared {
		t.Errorf("Chat body = %s, %v", chat, chatErr)
	}
	responses, responsesErr := BuildAnthropicResponsesRequestBody(ctx, &schemas.BifrostResponsesRequest{Provider: schemas.Azure, Model: "request-model"}, config)
	if responsesErr != nil || string(responses) != prepared {
		t.Errorf("Responses body = %s, %v", responses, responsesErr)
	}
}
