package stogas

import (
	"math"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/classification"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
)

// replyClassification reads the output text for the classifiers of the pair's policy as it
// arrives, in constant memory: the language classifier samples the start of the reply, and the
// hidden characters classifier counts all output text.
type replyClassification struct {
	sample classification.Sample
	hidden classification.Hidden
	// source is the text that the last piece continued. A piece of another text starts a new
	// line of the sample and a new run of hidden characters.
	source textSource
	// counted says that the hidden characters of some output text were counted.
	counted bool
	// language is the language of the sample, once a record needed it.
	language *string
}

// timeClassification counts the time since start as the classifiers' time.
func (s *State) timeClassification(start time.Time) {
	s.Resolution.ProcessingClock().Add(processing.Classification, time.Since(start))
}

// outputLanguage classifies the sample once, when the record needs it.
func (s *State) outputLanguage() string {
	if s.classified.language == nil {
		defer s.timeClassification(time.Now())
		language := s.classified.sample.Language()
		s.classified.language = &language
	}
	return *s.classified.language
}

func (c *replyClassification) read(source textSource, text string, sample, count bool) {
	if text == "" {
		return
	}
	if source != c.source {
		c.sample.Break()
		c.hidden.Break()
		c.source = source
	}
	if sample {
		c.sample.Write(text)
	}
	if count {
		c.hidden.Write(text)
		c.counted = true
	}
}

// replyClassifiers reports which classifiers of the pair's policy read the output.
func (s *State) replyClassifiers() (language, hidden bool) {
	for _, name := range s.Resolution.Classifiers() {
		switch name {
		case policy.ClassifierLanguage:
			language = true
		case policy.ClassifierHiddenCharacters:
			hidden = true
		}
	}
	return language, hidden
}

func (s *State) classifyChatOutput(response *schemas.BifrostChatResponse) {
	language, hidden := s.replyClassifiers()
	if !language && !hidden || response == nil {
		return
	}
	defer s.timeClassification(time.Now())
	for i := range response.Choices {
		chatOutputText(&response.Choices[i], func(source textSource, text string, reply bool) {
			s.classified.read(source, text, reply && language, hidden)
		})
	}
}

func (s *State) classifyResponsesOutput(response *schemas.BifrostResponsesResponse) {
	language, hidden := s.replyClassifiers()
	if !language && !hidden || response == nil {
		return
	}
	defer s.timeClassification(time.Now())
	for i := range response.Output {
		responsesItemOutputText(i, &response.Output[i], func(source textSource, text string, reply bool) {
			s.classified.read(source, text, reply && language, hidden)
		})
	}
}

// classifyResponsesStream reads the deltas of a stream, which validation holds to every text of
// its items but a patch's path, which arrives with the call, and the text that a computer call
// types and the prompt that the model wrote for an image, which arrive when the call ends.
func (s *State) classifyResponsesStream(event *schemas.BifrostResponsesStreamResponse) {
	language, hidden := s.replyClassifiers()
	if !language && !hidden || event == nil || event.OutputIndex == nil {
		return
	}
	defer s.timeClassification(time.Now())
	index := *event.OutputIndex
	if output, reply := responsesOutputDelta(event.Type); output {
		source := textSource{kind: responsesValue, item: index}
		switch {
		case reply && event.ContentIndex != nil:
			source = textSource{kind: responsesPart, item: index, part: *event.ContentIndex}
		case event.CommandIndex != nil:
			source.part = *event.CommandIndex
		}
		s.classified.read(source, stringValue(event.Delta), reply && language, hidden)
		return
	}
	item := event.Item
	if item == nil || item.Type == nil || item.ResponsesToolMessage == nil {
		return
	}
	switch {
	case event.Type == schemas.ResponsesStreamResponseTypeOutputItemAdded:
		if call := item.ResponsesApplyPatchCall; call != nil && call.Operation != nil {
			s.classified.read(textSource{kind: responsesPath, item: index}, call.Operation.Path, false, hidden)
		}
	case event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone && *item.Type == schemas.ResponsesMessageTypeComputerCall:
		for i, action := range providerComputerActions(item.ResponsesToolMessage) {
			s.classified.read(textSource{kind: responsesValue, item: index, part: i}, stringValue(action.Text), false, hidden)
		}
	case event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone && item.ResponsesImageGenerationCall != nil:
		s.classified.read(textSource{kind: responsesValue, item: index}, stringValue(item.ResponsesImageGenerationCall.RevisedPrompt), false, hidden)
	}
}

// processingMetrics is what the request record says about the processing of the content: the pair's,
// with what the classifiers of its policy found in the input and the output, and the questions that
// screening services got for every pair. Each time is what a step took on the request, for every pair.
func (s *State) processingMetrics() processing.Metrics {
	metrics := s.ProcessingMetrics
	clock := s.Resolution.ProcessingClock()
	redactionHold, screeningHold := s.firstTokenHolds()
	if took := clock.Took(processing.TextExtraction); took > 0 || metrics.TextExtraction != nil {
		metrics.TextExtraction = &processing.TextExtractionMetrics{DurationUS: processing.Microseconds(took)}
		if extracted := s.ProcessingMetrics.TextExtraction; extracted != nil {
			metrics.TextExtraction.FilesExtracted = extracted.FilesExtracted
		}
	}
	if took := clock.Took(processing.Redaction) + clock.Took(processing.ResponseRedaction); took > 0 || metrics.Redaction != nil {
		redaction := processing.RedactionMetrics{}
		if metrics.Redaction != nil {
			redaction = *metrics.Redaction
		}
		redaction.DurationUS = processing.Microseconds(clock.Took(processing.Redaction))
		redaction.ResponseDurationUS = processing.Microseconds(clock.Took(processing.ResponseRedaction))
		redaction.FirstTokenDelayUS = processing.Microseconds(redactionHold)
		metrics.Redaction = &redaction
	}
	if metrics.Screening = s.screening.Metrics(); metrics.Screening != nil {
		metrics.Screening.DurationUS = processing.Microseconds(clock.Took(processing.Screening))
		metrics.Screening.ResponseDurationUS = processing.Microseconds(clock.Took(processing.ResponseScreening))
		if s.Resolution.ScreeningConfig.Performs(screeningconfig.CheckResponse) {
			metrics.Screening.FirstTokenDelayUS = processing.Microseconds(screeningHold)
		}
	}
	metrics.Pacing = s.pacing
	classifiers := s.Resolution.Classifiers()
	if len(classifiers) == 0 {
		return metrics
	}
	language, hidden := s.Resolution.InputClassification()
	result := &processing.ClassificationMetrics{}
	for _, name := range classifiers {
		switch name {
		case policy.ClassifierLanguage:
			result.Language = &processing.LanguageMetrics{Input: language, Output: s.outputLanguage()}
		case policy.ClassifierHiddenCharacters:
			result.HiddenCharacters = &processing.HiddenCharactersMetrics{Input: uint32(min(hidden, math.MaxUint32))}
			if s.classified.counted {
				result.HiddenCharacters.Output = new(uint32(min(s.classified.hidden.Count(), math.MaxUint32)))
			}
		}
	}
	result.DurationUS = processing.Microseconds(clock.Took(processing.Classification))
	metrics.Classification = result
	return metrics
}

// providerComputerActions returns the actions of a computer call: its list, or the one action of a
// call of the retired preview.
func providerComputerActions(tool *schemas.ResponsesToolMessage) []schemas.ResponsesComputerToolCallAction {
	if tool.ResponsesComputerToolCall != nil && len(tool.ResponsesComputerToolCall.Actions) > 0 {
		return tool.ResponsesComputerToolCall.Actions
	}
	if tool.Action != nil && tool.Action.ResponsesComputerToolCallAction != nil {
		return []schemas.ResponsesComputerToolCallAction{*tool.Action.ResponsesComputerToolCallAction}
	}
	return nil
}
