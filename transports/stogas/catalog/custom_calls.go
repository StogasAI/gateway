package catalog

import (
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// A conversation can hold calls of custom tools, whose input is a text, that one of OpenAI's models made. Every
// other model gets them as core writes them for a model without custom tools: as calls of functions whose one
// argument is the text. Core would rewrite the tools themselves too, which then lose their grammars, so routing
// sends a request that declares one only to a model that keeps to it (Capabilities.CustomTools).

func (r *ResolvedRequest) readableChat(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest) *schemas.BifrostChatRequest {
	if r.Deployment.Capabilities.CustomTools {
		return request
	}
	return providerutils.RewriteChatCustomTools(ctx, r.CoreProvider(), request)
}

func (r *ResolvedRequest) readableResponses(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest) *schemas.BifrostResponsesRequest {
	if r.Deployment.Capabilities.CustomTools {
		return request
	}
	return providerutils.RewriteResponsesCustomTools(ctx, r.CoreProvider(), request)
}
