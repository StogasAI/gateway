package catalog

import (
	"encoding/json"
	"slices"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// reservedNamespaces are the namespaces that Bedrock keeps for tools of its own. It refuses a request
// that declares one ("User-defined namespace 'web' collides with an existing tool namespace", as
// Bifrost saw live on September 9, 2026), so core leaves its tools out and adds Amazon's web search in
// place of web. Codex declares web to a server that it takes for OpenAI.
var reservedNamespaces = []string{"web", "image_gen", "browser", "python"}

// RenameReservedNamespaces gives a Responses request for one of OpenAI's models on Bedrock each
// namespace that Bedrock keeps for itself under another name: in its tools, its earlier calls and the
// tools that a search of the client loaded. The map holds the client's own name of each, which the
// calls of the reply get back. The request that comes in stays as it is.
func (r *ResolvedRequest) RenameReservedNamespaces(request *schemas.BifrostResponsesRequest) (*schemas.BifrostResponsesRequest, map[string]string) {
	if !r.runsOpenAIOnBedrock() {
		return request, nil
	}
	used := map[string]bool{}
	if request.Params != nil {
		for _, tool := range request.Params.Tools {
			if tool.Type == schemas.ResponsesToolTypeNamespace && tool.Name != nil {
				used[*tool.Name] = true
			}
		}
	}
	for _, item := range request.Input {
		if item.ResponsesToolMessage != nil && item.ResponsesToolMessage.Namespace != nil {
			used[*item.ResponsesToolMessage.Namespace] = true
		}
		editLoadedNamespaces(item.ToolSearchOutputTools, func(name string) string {
			used[name] = true
			return name
		})
	}
	sent, own := map[string]string{}, map[string]string{}
	for _, name := range reservedNamespaces {
		if !used[name] {
			continue
		}
		other := "client_" + name
		for used[other] {
			other = "client_" + other
		}
		sent[name], own[other] = other, name
	}
	if len(sent) == 0 {
		return request, nil
	}

	renamed := *request
	if request.Params != nil {
		params := *request.Params
		params.Tools = slices.Clone(params.Tools)
		for index, tool := range params.Tools {
			if tool.Type != schemas.ResponsesToolTypeNamespace || tool.Name == nil {
				continue
			}
			if other, ok := sent[*tool.Name]; ok {
				params.Tools[index].Name = &other
			}
		}
		renamed.Params = &params
	}
	renamed.Input = slices.Clone(request.Input)
	for index, item := range renamed.Input {
		if item.ResponsesToolMessage != nil && item.ResponsesToolMessage.Namespace != nil {
			if other, ok := sent[*item.ResponsesToolMessage.Namespace]; ok {
				call := *item.ResponsesToolMessage
				call.Namespace = &other
				renamed.Input[index].ResponsesToolMessage = &call
			}
		}
		loaded, changed := editLoadedNamespaces(item.ToolSearchOutputTools, func(name string) string {
			if other, ok := sent[name]; ok {
				return other
			}
			return name
		})
		if changed {
			// Core sends the item as the bytes that it read, unless they are gone.
			item = item.WithoutPreservedBytes()
			item.ToolSearchOutputTools = loaded
			renamed.Input[index] = item
		}
	}
	return &renamed, own
}

// editLoadedNamespaces gives each namespace among the tools that a search loaded the name that edit
// returns for it, and reports whether any changed.
func editLoadedNamespaces(raw json.RawMessage, edit func(name string) string) (json.RawMessage, bool) {
	tools, err := rawjson.Array(raw)
	if err != nil {
		return raw, false
	}
	changed := false
	for index, tool := range tools {
		fields, err := rawjson.Object(tool)
		if err != nil || rawStringValue(fields["type"]) != string(schemas.ResponsesToolTypeNamespace) {
			continue
		}
		name := rawStringValue(fields["name"])
		other := edit(name)
		if other == name {
			continue
		}
		if tools[index], err = providerutils.SetJSONField(tool, "name", other); err != nil {
			return raw, false
		}
		changed = true
	}
	if !changed {
		return raw, false
	}
	edited, err := json.Marshal(tools)
	if err != nil {
		return raw, false
	}
	return edited, true
}
