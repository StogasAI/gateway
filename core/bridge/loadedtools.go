package bridge

import (
	"slices"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// WithLoadedTools returns tools with those that the client's own tool searches loaded, which the outputs in input hold.
// OpenAI's models call them from there, and another model calls only what tools declares: Claude finds a loaded tool by
// its name among the deferred ones, and a model that gets no search has to see it at once. A tool that tools declares
// itself stays as it is. Core's engine declares them in hoistClientToolSearchOutputTools.
func WithLoadedTools(tools []schemas.ResponsesTool, input []schemas.ResponsesMessage, deferred bool) ([]schemas.ResponsesTool, error) {
	merged := slices.Clone(tools)
	declared, namespaces := map[[2]string]bool{}, map[string]int{}
	// declare reports whether a tool with a name is new. A model takes the tools of the default namespace as top-level ones.
	declare := func(namespace string, tool *schemas.ResponsesTool) bool {
		if tool.Name == nil {
			return false
		}
		if namespace == providerUtils.DefaultToolNamespace {
			namespace = ""
		}
		key := [2]string{namespace, *tool.Name}
		fresh := !declared[key]
		declared[key] = true
		return fresh
	}
	for index, tool := range merged {
		if tool.ResponsesToolNamespace == nil || tool.Name == nil {
			declare("", &tool)
			continue
		}
		namespaces[*tool.Name] = index
		for _, member := range tool.ResponsesToolNamespace.Tools {
			declare(*tool.Name, &member)
		}
	}
	// load marks a loaded tool, without the schema of its output, for which only OpenAI's models have a place.
	load := func(tool schemas.ResponsesTool) schemas.ResponsesTool {
		tool.DeferLoading = nil
		if deferred {
			tool.DeferLoading = schemas.Ptr(true)
		}
		if tool.ResponsesToolFunction != nil {
			function := *tool.ResponsesToolFunction
			function.OutputSchema = nil
			tool.ResponsesToolFunction = &function
		}
		return tool
	}
	for _, item := range input {
		if item.Type == nil || *item.Type != schemas.ResponsesMessageTypeToolSearchOutput || !item.IsClientToolSearchItem() || len(item.ToolSearchOutputTools) == 0 {
			continue
		}
		var loaded []schemas.ResponsesTool
		if err := schemas.Unmarshal(item.ToolSearchOutputTools, &loaded); err != nil {
			return nil, err
		}
		for _, tool := range loaded {
			if tool.ResponsesToolNamespace == nil || tool.Name == nil {
				if declare("", &tool) {
					merged = append(merged, load(tool))
				}
				continue
			}
			var members []schemas.ResponsesTool
			for _, member := range tool.ResponsesToolNamespace.Tools {
				if declare(*tool.Name, &member) {
					members = append(members, load(member))
				}
			}
			index, known := namespaces[*tool.Name]
			switch {
			case len(members) == 0:
				continue
			case known:
				members = slices.Concat(merged[index].ResponsesToolNamespace.Tools, members)
			default:
				index = len(merged)
				namespaces[*tool.Name] = index
				tool.DeferLoading = nil
				merged = append(merged, tool)
			}
			merged[index].ResponsesToolNamespace = &schemas.ResponsesToolNamespace{Tools: members}
		}
	}
	return merged, nil
}
