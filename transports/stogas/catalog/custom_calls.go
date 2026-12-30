package catalog

import (
	"bytes"
	"encoding/json"
	"slices"

	"github.com/maximhq/bifrost/core/bridge"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// A client's tools work on every model that calls functions. What an interface has no form for, core writes in the
// form that it has, and undoes in the reply, so that the client sees its own tools alone:
//
//   - a custom tool, whose input is a text, becomes a function whose one argument is the text. Its grammar goes into
//     the argument's description, so the model knows it without being held to it (hasToolGrammar);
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
	if !r.takesCustomTools() {
		request = providerutils.RewriteChatCustomTools(ctx, r.CoreProvider(), request, nil)
	}
	if request != nil {
		request.Input = bridge.ChatMediaBehindResults(request.Input, r.Deployment.movesResultMedia)
	}
	return request
}

func (r *ResolvedRequest) readableResponses(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest) *schemas.BifrostResponsesRequest {
	if !r.takesCustomTools() {
		request = providerutils.RewriteResponsesCustomTools(ctx, r.CoreProvider(), request, nil)
	}
	if request != nil {
		request.Input = bridge.MediaBehindResults(request.Input, r.Deployment.movesResultMedia)
	}
	return request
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

// hasToolGrammar reports whether one of a request's custom tools, or of those in a namespace, has a grammar, which holds
// the tool's input to a form.
func hasToolGrammar(tools []byte) bool {
	return anyTool(tools, "grammar", func(tool map[string]json.RawMessage) bool {
		custom, _ := rawjson.Object(tool["custom"])
		return slices.ContainsFunc([][]byte{tool["format"], custom["format"]}, func(format []byte) bool {
			object, _ := rawjson.Object(format)
			return rawStringValue(object["type"]) == "grammar"
		})
	})
}

// anyTool reports whether has holds for one of a request's tools or of those in a namespace. Without word in them, it
// holds for none.
func anyTool(tools []byte, word string, has func(map[string]json.RawMessage) bool) bool {
	if !bytes.Contains(tools, []byte(word)) {
		return false
	}
	for _, entry := range rawjson.Items(tools) {
		if tool, _ := rawjson.Object(entry); has(tool) || anyTool(tool["tools"], word, has) {
			return true
		}
	}
	return false
}
