package processing

import (
	"math"
	"time"
)

// Metrics is what the request log says about the processing of a request's content, with fixed members.
// The steps must never place source values, hashes, or text offsets here,
// only counts, durations and the closed labels of a classifier.
type Metrics struct {
	TextExtraction *TextExtractionMetrics `json:"text_extraction,omitempty"`
	Redaction      *RedactionMetrics      `json:"redaction,omitempty"`
	Export         *ExportMetrics         `json:"export,omitempty"`
	// Screening is present when the request asked a screening service.
	Screening      *ScreeningMetrics      `json:"screening,omitempty"`
	Classification *ClassificationMetrics `json:"classification,omitempty"`
	// Pacing is present when a policy of the request paces its stream and the stream sent a token.
	Pacing *PacingMetrics `json:"pacing,omitempty"`
	// Instructions is present when the request's policies added a text to its system prompt.
	Instructions *InstructionsMetrics `json:"instructions,omitempty"`
	// ResponseHealing is present when the gateway checked a whole reply's JSON text.
	ResponseHealing *ResponseHealingMetrics `json:"response_healing,omitempty"`
}

// InstructionsMetrics holds the length of the text that the policies added, which the record never holds itself.
type InstructionsMetrics struct {
	Bytes uint32 `json:"bytes"`
}

// PacingMetrics holds how long a paced stream held its first token before the write that sent it.
type PacingMetrics struct {
	FirstTokenDelayUS uint32 `json:"first_token_delay_us"`
}

// ResponseHealingMetrics counts the texts of a reply whose JSON the gateway repaired, and the
// time that checking and repairing the reply took.
type ResponseHealingMetrics struct {
	Repaired   uint32 `json:"repaired"`
	DurationUS uint32 `json:"duration_us"`
}

// ClassificationMetrics holds the result of each classifier that the request's policy runs, and
// the time that the classifiers took: on the input before the first provider call, and on the
// output as it arrived and once it ended.
type ClassificationMetrics struct {
	Language         *LanguageMetrics         `json:"language,omitempty"`
	HiddenCharacters *HiddenCharactersMetrics `json:"hidden_characters,omitempty"`
	DurationUS       uint32                   `json:"duration_us"`
}

// LanguageMetrics names the language of the newest user message that holds prose and of the
// reply: a BCP 47 tag, or und when the classifier cannot tell. Each is absent without such text.
type LanguageMetrics struct {
	Input  string `json:"input,omitempty"`
	Output string `json:"output,omitempty"`
}

// HiddenCharactersMetrics counts the hidden characters of the input text and the output text.
// Output is absent for a request without output text, such as one that failed before a reply, so
// a count of zero says that the output was read and held none.
type HiddenCharactersMetrics struct {
	Input  uint32  `json:"input"`
	Output *uint32 `json:"output,omitempty"`
}

type TextExtractionMetrics struct {
	FilesExtracted uint32 `json:"files_extracted"`
	DurationUS     uint32 `json:"duration_us"`
}

type ExportMetrics struct {
	DurationUS uint32 `json:"duration_us"`
}

// ScreeningMetrics counts the questions that screening services got about the request and its response, and
// those of them that got no answer, which a policy may let pass. DurationUS is how long the request waited for
// the services, ResponseDurationUS how long its complete response did, and FirstTokenDelayUS how long the first token
// of a stream did. The record names no service, because a policy may encrypt them.
type ScreeningMetrics struct {
	Asked              uint32 `json:"asked"`
	Unanswered         uint32 `json:"unanswered"`
	DurationUS         uint32 `json:"duration_us"`
	ResponseDurationUS uint32 `json:"response_duration_us,omitempty"`
	FirstTokenDelayUS  uint32 `json:"first_token_delay_us,omitempty"`
}

// RedactionMetrics counts the values that redaction replaced in the request and in the
// response, the values that it put back in the response, and the matches that it recorded and
// left as they were. DurationUS is the request's scan, which runs before the first provider
// call, and ResponseDurationUS the response's, which runs as the reply arrives. FirstTokenDelayUS is
// how long the first token of a stream waited until later text could no longer change it.
type RedactionMetrics struct {
	ItemsRedacted         uint32 `json:"items_redacted"`
	ResponseItemsRedacted uint32 `json:"response_items_redacted,omitempty"`
	ItemsRestored         uint32 `json:"items_restored,omitempty"`
	ItemsRecorded         uint32 `json:"items_recorded,omitempty"`
	ResponseItemsRecorded uint32 `json:"response_items_recorded,omitempty"`
	DurationUS            uint32 `json:"duration_us"`
	ResponseDurationUS    uint32 `json:"response_duration_us,omitempty"`
	FirstTokenDelayUS     uint32 `json:"first_token_delay_us,omitempty"`
}

// Microseconds is a duration in whole microseconds, within the range of a metric.
func Microseconds(duration time.Duration) uint32 {
	return uint32(min(max(duration.Microseconds(), 0), math.MaxUint32))
}
