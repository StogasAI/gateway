package catalog

import (
	"encoding/json"
	"slices"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

type requestPricingContext struct {
	Route               Route
	HasWebSearchOptions bool
	SearchContextSize   string
	ToolsParseFailed    bool
	RawBody             map[string]json.RawMessage
	RawTools            []map[string]json.RawMessage
	// LoadedTools are the tools that the tool_search_output items of a Responses input load.
	LoadedTools []map[string]json.RawMessage
	// ToolTypes are the types of the tools that the model may call, those of RawTools and
	// LoadedTools, with the tools of each namespace in its place.
	ToolTypes []string
}

func requestPricingContextForRaw(route Route, rawData map[string]json.RawMessage) requestPricingContext {
	pricing := requestPricingContext{Route: route, RawBody: rawData}
	if rawOptions, ok := rawData["web_search_options"]; ok {
		pricing.HasWebSearchOptions = true
		var options map[string]json.RawMessage
		if err := sonic.Unmarshal(rawOptions, &options); err == nil {
			pricing.SearchContextSize = rawjson.NormalizedStringField(options, "search_context_size")
		}
	}
	if tools := rawData["tools"]; len(tools) > 0 && !rawJSONNull(tools) {
		pricing.RawTools, pricing.ToolsParseFailed = splitTools(tools)
	}
	if route == RouteResponses {
		pricing.LoadedTools = ResponsesLoadedTools(rawData["input"])
	}
	pricing.listToolTypes()
	return pricing
}

// withoutInput is the context of the same request in memory of its own, without the input.
func (c requestPricingContext) withoutInput() requestPricingContext {
	kept := requestPricingContextForRaw(c.Route, cloneParameters(c.RawBody))
	if len(c.LoadedTools) == 0 {
		return kept
	}
	for _, tool := range c.LoadedTools {
		kept.LoadedTools = append(kept.LoadedTools, cloneFields(tool))
	}
	kept.listToolTypes()
	return kept
}

// listToolTypes names the types of the tools that the model may call.
func (c *requestPricingContext) listToolTypes() {
	c.ToolTypes = nil
	if c.Route != RouteResponses {
		for _, tool := range c.RawTools {
			if kind := rawjson.NormalizedStringField(tool, "type"); kind != "" {
				c.ToolTypes = append(c.ToolTypes, kind)
			}
		}
		return
	}
	// The model calls a namespace's tools, not the namespace.
	for _, entry := range ResponsesToolList(slices.Concat(c.RawTools, c.LoadedTools)) {
		tool := entry.Tool
		if written, unknown := toolAsWritten(tool); unknown {
			tool = written
		}
		if kind := CanonicalResponsesToolType(rawStringValue(tool["type"])); kind != "" {
			c.ToolTypes = append(c.ToolTypes, string(kind))
		}
	}
}

func (r *ResolvedRequest) HasWebSearchOptions() bool {
	return r != nil && r.pricing.HasWebSearchOptions
}

func (r *ResolvedRequest) SearchContextSize() string {
	if r == nil {
		return ""
	}
	return r.pricing.SearchContextSize
}

func (r *ResolvedRequest) ToolsParseFailed() bool {
	return r != nil && r.pricing.ToolsParseFailed
}

func (r *ResolvedRequest) RawTools() []map[string]json.RawMessage {
	if r == nil {
		return nil
	}
	return r.pricing.RawTools
}

func (r *ResolvedRequest) ToolTypes() []string {
	if r == nil {
		return nil
	}
	return r.pricing.ToolTypes
}

// CallableTools lists the tools that the model may call, with the tools of each namespace in its
// place: the request's own tools, then those that a tool search in its input loaded.
func (r *ResolvedRequest) CallableTools() []NamespacedTool {
	if r == nil {
		return nil
	}
	return ResponsesToolList(append(slices.Clip(r.pricing.RawTools), r.pricing.LoadedTools...))
}
