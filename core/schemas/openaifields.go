package schemas

// The types of fields that OpenAI's Responses API has and upstream's schema lacks.

// ResponsesImageOptions is the request-wide image configuration. The response echoes it with the
// value that the request ran with.
type ResponsesImageOptions struct {
	ContextCompression *string `json:"context_compression,omitempty"` // "auto" | "enabled" | "disabled"
}

// ResponsesToolFileSearchHybridOptions weighs embedding matches against keyword matches in a
// hybrid file search.
type ResponsesToolFileSearchHybridOptions struct {
	EmbeddingWeight *float64 `json:"embedding_weight,omitempty"`
	TextWeight      *float64 `json:"text_weight,omitempty"`
}

// ResponsesToolWebSearchImageSettings says how many image results a web search asks for and
// whether it asks for captions.
type ResponsesToolWebSearchImageSettings struct {
	MaxResults *int  `json:"max_results,omitempty"`
	Caption    *bool `json:"caption,omitempty"`
}

// ResponsesToolImageGenerationSvg selects the model that writes SVG output and its reasoning effort.
type ResponsesToolImageGenerationSvg struct {
	Model     *string                                   `json:"model,omitempty"`
	Reasoning *ResponsesToolImageGenerationSvgReasoning `json:"reasoning,omitempty"`
}

// ResponsesToolImageGenerationSvgReasoning is the reasoning effort of the model that writes SVG output.
type ResponsesToolImageGenerationSvgReasoning struct {
	Effort *string `json:"effort,omitempty"`
}

// CanonicalResponsesToolType returns the type that a declared tool of the given type has after
// decoding, so that a tool_choice entry can be matched with the tool that it names.
func CanonicalResponsesToolType(t string) ResponsesToolType {
	return normalizeResponsesToolType(ResponsesToolType(t))
}
