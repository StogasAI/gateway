package schemas

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"

	"github.com/tidwall/gjson"
)

// The types of fields that OpenAI's Responses API has and upstream's schema lacks.

// ResponsesStreamResponseTypeFileSearchCallCompleted is the event with which a file search ends.
const ResponsesStreamResponseTypeFileSearchCallCompleted ResponsesStreamResponseType = "response.file_search_call.completed"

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

// openAISearchVersion matches the types that name a version of OpenAI's own search tools. Claude's versions,
// such as web_search_20250305, write their date without lines.
var openAISearchVersion = regexp.MustCompile(`^web_search(_preview)?_\d{4}_\d{2}_\d{2}$`)

// keepOpenAIVersion keeps the version of OpenAI's search that a declared tool names, so that the request asks
// for the version that the client chose and a tool_choice that names it still finds it.
func (t *ResponsesTool) keepOpenAIVersion(declared string) {
	if openAISearchVersion.MatchString(declared) {
		t.OpenAIVersion = ResponsesToolType(declared)
	}
}

// namedType is the type that the tool has in a request.
func (t *ResponsesTool) namedType() ResponsesToolType {
	if normalizeResponsesToolType(t.OpenAIVersion) == t.Type {
		return t.OpenAIVersion
	}
	return t.Type
}

// computerActions are the types of the actions that ResponsesComputerToolCallAction describes.
var computerActions = []string{"click", "double_click", "drag", "keypress", "move", "screenshot", "scroll", "type", "wait", "zoom"}

// UnmarshalJSON keeps an action of another type as it came. ResponsesToolMessageActionStruct decodes every action
// that it does not know into this type, so that a new action of any tool keeps its fields.
func (a *ResponsesComputerToolCallAction) UnmarshalJSON(data []byte) error {
	type action ResponsesComputerToolCallAction
	if err := Unmarshal(data, (*action)(a)); err != nil {
		return err
	}
	if !slices.Contains(computerActions, a.Type) {
		a.Unknown = bytes.Clone(data)
	}
	return nil
}

// MarshalJSON writes an action that UnmarshalJSON kept as it came.
func (a ResponsesComputerToolCallAction) MarshalJSON() ([]byte, error) {
	if a.Unknown != nil {
		return a.Unknown, nil
	}
	type action ResponsesComputerToolCallAction
	return MarshalSorted(action(a))
}

// UnmarshalJSON keeps a tool of a remote MCP server as the server listed it. A model reads its schema, and a map
// holds neither the order of the names nor each digit of a large number.
func (t *ResponsesMCPTool) UnmarshalJSON(data []byte) error {
	type tool ResponsesMCPTool
	if err := Unmarshal(data, (*tool)(t)); err != nil {
		return err
	}
	t.Listed = bytes.Clone(data)
	return nil
}

// MarshalJSON writes a tool that UnmarshalJSON kept as it came.
func (t ResponsesMCPTool) MarshalJSON() ([]byte, error) {
	if t.Listed != nil {
		return t.Listed, nil
	}
	type tool ResponsesMCPTool
	return MarshalSorted(tool(t))
}

// UnmarshalJSON keeps the numbers among a found file's attributes as they came.
func (r *ResponsesFileSearchToolCallResult) UnmarshalJSON(data []byte) error {
	type result ResponsesFileSearchToolCallResult
	return unmarshalNumbers(data, (*result)(r))
}

// UnmarshalJSON keeps the numbers that a filter compares with as the client wrote them.
func (f *ResponsesToolFileSearchComparisonFilter) UnmarshalJSON(data []byte) error {
	type filter ResponsesToolFileSearchComparisonFilter
	return unmarshalNumbers(data, (*filter)(f))
}

// unmarshalNumbers decodes a value of any type without rounding: a float64 holds no whole number above 2^53.
func unmarshalNumbers(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(value)
}

// UpdatedEffort is the effort that a configuration_update item sets, from its place in the input on.
func (m *ResponsesMessage) UpdatedEffort() string {
	return gjson.GetBytes(m.rawPreserved, "reasoning.effort").String()
}

// UnmarshalJSON reads a strict of null as false, as OpenAI does (captures openai/json-schema-formats and
// openai/null-strict). A format without strict is strict, so the two must not look alike.
func (f *ResponsesTextConfigFormat) UnmarshalJSON(data []byte) error {
	type format ResponsesTextConfigFormat
	if err := Unmarshal(data, (*format)(f)); err != nil {
		return err
	}
	f.Strict = writtenStrict(data, f.Strict)
	return nil
}

// UnmarshalJSON does the same for a function, which is strict without strict where its schema allows it.
func (f *ResponsesToolFunction) UnmarshalJSON(data []byte) error {
	type function ResponsesToolFunction
	if err := Unmarshal(data, (*function)(f)); err != nil {
		return err
	}
	f.Strict = writtenStrict(data, f.Strict)
	return nil
}

func writtenStrict(data []byte, strict *bool) *bool {
	if written := gjson.GetBytes(data, "strict"); written.Exists() && written.Type == gjson.Null {
		return Ptr(false)
	}
	return strict
}
