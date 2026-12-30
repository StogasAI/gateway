package gemini

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// FileSearch is the tool with which Gemini searches file search stores.
type FileSearch struct {
	StoreNames     []string `json:"fileSearchStoreNames"`
	MetadataFilter string   `json:"metadataFilter,omitempty"`
	TopK           *int     `json:"topK,omitempty"`
}

// toFileSearch writes OpenAI's file search as Gemini's. The IDs of its vector stores are the names of Google's file
// search stores, such as fileSearchStores/handbook-1a2b, and its filter becomes a text in the language of
// https://google.aip.dev/160 (capture google-ai-studio/generate-content-file-search).
func toFileSearch(search *schemas.ResponsesToolFileSearch) (*FileSearch, error) {
	tool := &FileSearch{StoreNames: search.VectorStoreIDs, TopK: search.MaxNumResults}
	if search.Filters != nil {
		var text strings.Builder
		if err := writeFileFilter(&text, search.Filters); err != nil {
			return nil, err
		}
		tool.MetadataFilter = text.String()
	}
	return tool, nil
}

// fileComparisons are the signs of OpenAI's comparisons. One with a list compares each of its values.
var fileComparisons = map[string]string{"eq": "=", "ne": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "in": "=", "nin": "!="}

func writeFileFilter(text *strings.Builder, filter *schemas.ResponsesToolFileSearchFilter) error {
	if compound := filter.ResponsesToolFileSearchCompoundFilter; compound != nil {
		return writeJoined(text, strings.ToUpper(filter.Type), len(compound.Filters), func(index int) error {
			return writeFileFilter(text, &compound.Filters[index])
		})
	}
	comparison := filter.ResponsesToolFileSearchComparisonFilter
	compare := func(value any) error {
		written, err := fileFilterValue(value)
		text.WriteString(fileFilterKey(comparison.Key) + " " + fileComparisons[filter.Type] + " " + written)
		return err
	}
	values, listed := comparison.Value.([]any)
	if !listed || filter.Type != "in" && filter.Type != "nin" {
		return compare(comparison.Value)
	}
	word := "OR"
	if filter.Type == "nin" {
		word = "AND"
	}
	return writeJoined(text, word, len(values), func(index int) error { return compare(values[index]) })
}

// writeJoined writes count terms in parentheses with a word between them.
func writeJoined(text *strings.Builder, word string, count int, write func(index int) error) error {
	text.WriteByte('(')
	for index := range count {
		if index > 0 {
			text.WriteString(" " + word + " ")
		}
		if err := write(index); err != nil {
			return err
		}
	}
	text.WriteByte(')')
	return nil
}

// plainFileKey matches the key of a file's metadata, which Google lets hold only letters, digits, underscores and
// hyphens. A hyphen at the start would turn a comparison into its opposite.
var plainFileKey = regexp.MustCompile(`^\w[\w-]*$`)

// fileFilterKey writes a key. Google refuses a filter with a key in quotes, which any other text gets, so that it
// cannot read as another condition.
func fileFilterKey(key string) string {
	if !plainFileKey.MatchString(key) {
		return quoteFileText(key)
	}
	return key
}

// fileFilterValue writes a text in quotes, and a number or a boolean as JSON does. Google refuses the rest.
func fileFilterValue(value any) (string, error) {
	if text, ok := value.(string); ok {
		return quoteFileText(text), nil
	}
	written, err := json.Marshal(value)
	return string(written), err
}

// fileTextEscapes are the only characters that the language reads behind a backslash.
var fileTextEscapes = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func quoteFileText(text string) string { return `"` + fileTextEscapes.Replace(text) + `"` }

// file is the part of a file that a file search found, where the chunk holds one.
func (c *GroundingChunk) file() *GroundingChunkRetrievedContext {
	if c == nil || c.RetrievedContext == nil || c.RetrievedContext.FileSearchStore == "" {
		return nil
	}
	return c.RetrievedContext
}

// fileResult is such a part as a result of OpenAI's search. Its attributes are the metadata of the
// file, with the page and the image where Google states them and the metadata has no such name.
func fileResult(found *GroundingChunkRetrievedContext) schemas.ResponsesFileSearchToolCallResult {
	attributes := map[string]any{}
	if found.PageNumber > 0 {
		attributes["page_number"] = found.PageNumber
	}
	if found.MediaID != "" {
		attributes["media_id"] = found.MediaID
	}
	for _, entry := range found.CustomMetadata {
		attributes[entry.Key] = entry.value()
	}
	return schemas.ResponsesFileSearchToolCallResult{
		Attributes: &attributes, VectorStoreID: &found.FileSearchStore, Filename: &found.Title, Text: &found.Text,
	}
}

// FileMetadata is an entry of the metadata of a file in a file search store.
type FileMetadata struct {
	Key             string       `json:"key"`
	StringValue     *string      `json:"stringValue,omitempty"`
	NumericValue    *json.Number `json:"numericValue,omitempty"`
	StringListValue *struct {
		Values []string `json:"values"`
	} `json:"stringListValue,omitempty"`
}

func (m FileMetadata) value() any {
	switch {
	case m.StringValue != nil:
		return *m.StringValue
	case m.NumericValue != nil:
		return *m.NumericValue
	case m.StringListValue != nil:
		return m.StringListValue.Values
	}
	return nil
}
