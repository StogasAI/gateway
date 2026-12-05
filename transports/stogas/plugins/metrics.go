package plugins

// Metrics is the fixed, bounded plugin section written to the request log.
// Plugin code must never place source values, hashes, or text offsets here,
// only counts, durations and the closed labels of a classifier.
type Metrics struct {
	TextExtraction *TextExtractionMetrics `json:"text_extraction,omitempty"`
	Redaction      *RedactionMetrics      `json:"redaction,omitempty"`
	Export         *ExportMetrics         `json:"export,omitempty"`
	Classification *ClassificationMetrics `json:"classification,omitempty"`
	// Padding is present when a policy of the request pads or sets an interval.
	Padding *PaddingMetrics `json:"padding,omitempty"`
	// ResponseHealing is present when the gateway repaired the reply's JSON text.
	ResponseHealing *ResponseHealingMetrics `json:"response_healing,omitempty"`
}

// PaddingMetrics counts the bytes that padding added: to the reply that the gateway sent, and
// to the body of the provider call that served the request.
type PaddingMetrics struct {
	ResponseBytes        uint32 `json:"response_bytes"`
	ProviderRequestBytes uint32 `json:"provider_request_bytes"`
}

// ResponseHealingMetrics counts the texts of a reply whose JSON the gateway repaired.
type ResponseHealingMetrics struct {
	Repaired uint32 `json:"repaired"`
}

// ClassificationMetrics holds the result of each classifier that the request's policy runs.
type ClassificationMetrics struct {
	Language         *LanguageMetrics         `json:"language,omitempty"`
	HiddenCharacters *HiddenCharactersMetrics `json:"hidden_characters,omitempty"`
}

// LanguageMetrics names the language of the newest user message that holds prose and of the
// reply: a BCP 47 tag, or und when the classifier cannot tell. Each is absent without such text.
type LanguageMetrics struct {
	Input  string `json:"input,omitempty"`
	Output string `json:"output,omitempty"`
}

// HiddenCharactersMetrics counts the hidden characters of the input text and the output text.
type HiddenCharactersMetrics struct {
	Input  uint32 `json:"input"`
	Output uint32 `json:"output"`
}

type TextExtractionMetrics struct {
	FilesExtracted uint32 `json:"files_extracted"`
	DurationUS     uint32 `json:"duration_us"`
}

type ExportMetrics struct {
	DurationUS uint32 `json:"duration_us"`
}

// RedactionMetrics counts the values that redaction replaced in the request and in the
// response, the values that it put back in the response, and the matches that it recorded and
// left as they were. The duration is the request's scan, which runs before the first provider
// call.
type RedactionMetrics struct {
	ItemsRedacted         uint32 `json:"items_redacted"`
	ResponseItemsRedacted uint32 `json:"response_items_redacted,omitempty"`
	ItemsRestored         uint32 `json:"items_restored,omitempty"`
	ItemsRecorded         uint32 `json:"items_recorded,omitempty"`
	ResponseItemsRecorded uint32 `json:"response_items_recorded,omitempty"`
	DurationUS            uint32 `json:"duration_us"`
}
