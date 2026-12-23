package gemini

import "github.com/maximhq/bifrost/core/schemas"

// chatStreamEnd follows how a Chat stream ends. ToBifrostChatCompletionStream ends it at the first
// event without candidates, even one that only reports usage, takes a finish reason only from an event
// that also reports usage, and gives a reply that Gemini could not finish as an empty one.
type chatStreamEnd struct {
	finished bool // Gemini gave the reason that ended the reply, or blocked the prompt
	ended    bool // the last chunk was converted
}

// convert returns the chunks of an event, and whether they end the stream. A finish reason ends it once
// Gemini has reported its usage too, which can follow in an event of its own. usage takes each report,
// which counts the reply so far, for a stream that breaks off, but not the one of an event that fails it.
func (s *chatStreamEnd) convert(event *GenerateContentResponse, state *GeminiStreamState, usage *schemas.BifrostLLMUsage) ([]*schemas.BifrostChatResponse, *schemas.BifrostError, bool) {
	if failure := event.MalformedOutputError(); failure != nil {
		return nil, failure, true
	}
	reported := ConvertGeminiUsageMetadataToChatUsage(event.UsageMetadata)
	if reported != nil {
		*usage = *reported
	}
	finishes := event.promptBlockError() != nil || len(event.Candidates) > 0 && event.Candidates[0].FinishReason != ""
	usageOnly := len(event.Candidates) == 0 && !finishes
	if usageOnly {
		if !s.finished || reported == nil {
			return nil, nil, false
		}
		event.Candidates = []*Candidate{{FinishReason: FinishReasonStop}}
	} else if finishes && reported == nil {
		event.UsageMetadata = &GenerateContentResponseUsageMetadata{}
	}
	chunks, failure, last := event.ToBifrostChatCompletionStream(state)
	for _, chunk := range chunks {
		if usageOnly {
			chunk.Choices = []schemas.BifrostResponseChoice{}
		}
		if reported == nil {
			chunk.Usage = nil
		}
	}
	s.finished = s.finished || finishes
	s.ended = last && reported != nil
	return chunks, failure, s.ended
}
