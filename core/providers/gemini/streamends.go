package gemini

import (
	"slices"
	"time"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// geminiStreamTail bounds how long a stream stays open without another event once Gemini has given the reason
// that ended the reply. Google closed one 16 to 102 ms after it.
const geminiStreamTail = 5 * time.Second

// chatStreamEnd follows how a Chat stream ends. Google marks no event as the last one, so a reply goes on until
// the body ends: an event can follow the one with the finish reason, to report the usage, to say what the answer
// is grounded in, or to go on with it. ToBifrostChatCompletionStream ends the stream at the first event that has a
// finish reason and usage, or no candidate, even one that only reports usage. It gives a reply that Gemini could
// not finish as an empty one, and leaves out an event without output.
type chatStreamEnd struct {
	last    *schemas.BifrostChatResponse // the chunk that ends the stream, once Gemini gave a finish reason
	stopped bool                         // Google stopped the reply or blocked the prompt, so nothing after counts
	wrote   bool                         // an event had output that the client can use
}

// convert returns the chunks of an event without the finish reason and the usage, which the last chunk of the
// stream has. An event with a candidate has at least one chunk, since the raw event can say what no delta holds.
// usage takes each report, which counts the reply so far, for a stream that breaks off, but not the one of an
// event that fails it.
func (s *chatStreamEnd) convert(event *GenerateContentResponse, state *GeminiStreamState, usage *schemas.BifrostLLMUsage) ([]*schemas.BifrostChatResponse, *schemas.BifrostError) {
	s.wrote = s.wrote || event.hasOutput()
	if failure := event.MalformedOutputError(); failure != nil && !s.wrote {
		return nil, failure
	}
	reported := ConvertGeminiUsageMetadataToChatUsage(event.UsageMetadata)
	if reported != nil {
		*usage = *reported
	} else {
		event.UsageMetadata = &GenerateContentResponseUsageMetadata{} // The converter gives no finish reason without one.
	}
	blocked := event.promptBlockError() != nil
	if s.stopped || !blocked && (len(event.Candidates) == 0 || event.Candidates[0] == nil) {
		return nil, nil
	}
	s.stopped = blocked || event.Candidates[0].FinishReason.Withholds()
	chunks, failure, _ := event.ToBifrostChatCompletionStream(state)
	if failure != nil {
		return nil, failure
	}
	if len(chunks) == 0 {
		chunks = append(chunks, providerUtils.CreateBifrostChatCompletionChunkResponse("", nil, nil, 0, "", 0))
	}
	for _, chunk := range chunks {
		if reason := chunk.Choices[0].FinishReason; reason != nil {
			s.last = providerUtils.CreateBifrostChatCompletionChunkResponse("", nil, reason, 0, chunk.Model, chunk.Created)
			s.last.ServiceTier = chunk.ServiceTier
			if reported != nil {
				*usage = *chunk.Usage // It counts the searches too.
			}
		}
		chunk.Choices[0].FinishReason, chunk.Usage, chunk.ServiceTier = nil, nil, nil
	}
	return chunks, nil
}

// unfinished reports whether Gemini could not finish the reply that ends for this reason. The client gets what the
// reply holds, such as a whole call of a function that the request does not declare, and an error where it holds
// nothing.
func (reason FinishReason) unfinished() bool {
	switch reason {
	case FinishReasonMalformedFunctionCall, FinishReasonMalformedResponse, FinishReasonUnexpectedToolCall,
		FinishReasonTooManyToolCalls, FinishReasonMissingThoughtSignature:
		return true
	}
	return false
}

// hasOutput reports whether a reply, or an event of one, holds a text, a call or media. Thoughts are no answer.
func (response *GenerateContentResponse) hasOutput() bool {
	if len(response.Candidates) == 0 || response.Candidates[0] == nil || response.Candidates[0].Content == nil {
		return false
	}
	return slices.ContainsFunc(response.Candidates[0].Content.Parts, func(part *Part) bool {
		return part != nil && (part.Text != "" && !part.Thought || part.FunctionCall != nil && part.FunctionCall.Name != "" || isInlineMediaPart(part))
	})
}

// Withholds reports whether Google stopped a reply for this reason, so that the Chat converters give nothing of the
// event that states it.
func (reason FinishReason) Withholds() bool {
	return isErrorFinishReason(reason) && !reason.unfinished()
}

// withheld reports whether the Chat converters give nothing of a reply, or of an event of one, but its end.
func (response *GenerateContentResponse) withheld() bool {
	reason := response.Candidates[0].FinishReason
	return reason.Withholds() || reason.unfinished() && !response.hasOutput()
}

// end returns the last chunk of the stream, or nil for a body that ended before the reply did.
func (s *chatStreamEnd) end(usage schemas.BifrostLLMUsage) *schemas.BifrostChatResponse {
	if s.last != nil {
		s.last.Usage = &usage
	}
	return s.last
}
