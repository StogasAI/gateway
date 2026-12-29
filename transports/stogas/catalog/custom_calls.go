package catalog

import (
	"slices"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// A client's tools work on every model that calls functions. What an interface has no form for, core writes in the
// form that it has, and undoes in the reply, so that the client sees its own tools alone:
//
//   - a custom tool, whose input is a text, becomes a function whose one argument is the text. Its grammar goes into
//     the argument's description, so the model knows it without being held to it, and the grammar is one of the
//     things that the call went without (droppedParams);
//   - the tools of a namespace become functions of their own (FlattenNamespaces);
//   - a name that the interface refuses becomes one that it takes (ToolNameLimit).
//
// The calls of earlier turns take the same forms, so a conversation can go on with another model.

// takesCustomTools says that the deployment gets the request's custom tools as the client wrote them. A Responses
// request that goes out as Chat Completions does not, because its translation knows only functions.
func (r *ResolvedRequest) takesCustomTools() bool {
	return r.Deployment.Capabilities.CustomTools && (r.Route == RouteChat || !r.Bridged())
}

func (r *ResolvedRequest) readableChat(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest) *schemas.BifrostChatRequest {
	if r.takesCustomTools() {
		return request
	}
	return providerutils.RewriteChatCustomTools(ctx, r.CoreProvider(), request, nil)
}

func (r *ResolvedRequest) readableResponses(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest) *schemas.BifrostResponsesRequest {
	if r.takesCustomTools() {
		return request
	}
	return providerutils.RewriteResponsesCustomTools(ctx, r.CoreProvider(), request, nil)
}

// ToolNameLimit is what the deployment's interface takes as the name of a tool. OpenAI's and Anthropic's take letters,
// digits, underscores and hyphens, and Google's dots and colons too. All take 128 characters, and Meta's Muse models 64
// (capture openai/tool-name-length).
func (r *ResolvedRequest) ToolNameLimit() providerutils.ToolNameLimit {
	format := schemas.OpenAI
	if r.RunsGeminiModel() {
		format = schemas.Gemini
	}
	limit := providerutils.DefaultToolNameLimit(format)
	limit.MaxLength = 128
	if r.RunsMetaModel() {
		limit.MaxLength = 64
	}
	return limit
}

// toolGrammars returns the path of the grammar of a request's custom tools, or of those in a namespace, for each place
// that holds one.
func toolGrammars(tools []byte) []string {
	var paths []string
	for _, entry := range rawjson.Items(tools) {
		tool, _ := rawjson.Object(entry)
		custom, _ := rawjson.Object(tool["custom"])
		for path, format := range map[string][]byte{"tools.format": tool["format"], "tools.custom.format": custom["format"]} {
			if object, _ := rawjson.Object(format); rawStringValue(object["type"]) == "grammar" {
				paths = append(paths, path)
			}
		}
		for _, path := range toolGrammars(tool["tools"]) {
			paths = append(paths, "tools."+path)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}
