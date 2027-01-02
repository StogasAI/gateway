package stogas

import (
	"slices"

	"github.com/maximhq/bifrost/core/bridge"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/tidwall/sjson"
)

// A bridged request reaches its deployment on the other one of Chat Completions and Responses,
// whose provider replies on that interface. Its client gets the reply on the interface that it
// called, which package bridge converts. A reader of its own (replyReader.converted) then gives the converted
// reply the framing and the echo of the client's interface: the request's reader keeps what the provider
// replied, from which the gateway bills and logs.
//
// The translation to Chat Completions writes the tools of a namespace and custom tools as functions, so a converted
// call to one becomes a call of the client's own tool first.
//
// A client of Anthropic's Messages API gets the reply of another model than Claude in Claude's form, which core makes of
// the Responses reply. A stream then holds what a stream of Claude holds, each of Claude's events raw on a chunk of its
// own, so that a redaction, an export and a receipt read one form.

// BridgedResponse returns the reply that the client of a unary request gets: for a bridged
// request, the provider's reply on the client's interface, and otherwise the reply itself.
func BridgedResponse(state *State, response *schemas.BifrostResponse) (*schemas.BifrostResponse, error) {
	if !state.Resolution.Bridged() || response == nil {
		return response, nil
	}
	read := state.reply.converted()
	if state.Resolution.Route == catalog.RouteChat {
		if response.ResponsesResponse == nil {
			return nil, ErrProviderResponseMalformed
		}
		converted := bridge.ChatReply(response.ResponsesResponse)
		if err := read.readChat(converted, false); err != nil {
			return nil, err
		}
		return &schemas.BifrostResponse{ChatResponse: converted}, nil
	}
	chat := response.ChatResponse
	if chat == nil || len(chat.Choices) != 1 || chat.Choices[0].ChatNonStreamResponseChoice == nil ||
		chat.Choices[0].ChatNonStreamResponseChoice.Message == nil {
		return nil, ErrProviderResponseMalformed
	}
	gemini := state.reply.gemini
	converted := bridge.ResponsesReply(chat, gemini.StartedItems()...)
	providerutils.RestoreResponsesToolCalls(state.Resolution.ClientTools(), converted)
	if err := read.readResponses(converted); err != nil {
		return nil, err
	}
	read.bindOutput(converted.Output)
	converted.ProviderExtraFields, converted.StopDetails = gemini.ExtraFields(), gemini.Refusal(state.reply.chat.finishReason)
	return &schemas.BifrostResponse{ResponsesResponse: converted}, nil
}

// ClaudeReply is a whole reply of another model than Claude as a Messages client gets it.
func ClaudeReply(state *State, reply *schemas.BifrostResponsesResponse) *anthropicprovider.AnthropicMessageResponse {
	if reply != nil {
		named := *reply
		named.Output = slices.Clone(reply.Output)
		for index := range named.Output {
			named.Output[index] = *catalog.ReasoningWithID(&named.Output[index])
		}
		reply = &named
	}
	message := anthropicprovider.ToAnthropicResponsesResponse(state.Resolution.MessagesReplyContext(), reply)
	// Only Claude goes on in the container of an earlier reply, and only Claude's states when it expires, which clients
	// require. A stream names no other container either.
	if message.Container != nil && message.Container.ExpiresAt == nil {
		message.Container = nil
	}
	return message
}

// BridgedStream converts the stream of a request's provider into the stream of the interface that its client called.
type BridgedStream struct {
	// reply reads the provider's stream, and converted what the client gets of it.
	reply, converted *replyReader
	// toResponses converts a Chat Completions stream for a Responses client. It gives the event that
	// ends the response at the finish reason, and the stream holds that event until the provider has
	// given the usage, which it then carries.
	toResponses bridge.ResponsesStream
	// restore makes the calls of an event calls of the client's own tools, and leaves out an event that would say
	// nothing of such a call, as core does in a stream on the client's interface.
	restore  schemas.PostHookRunner
	usage    *schemas.BifrostLLMUsage
	terminal *schemas.BifrostResponsesStreamResponse
	// toChat converts a Responses stream for a Chat Completions client.
	toChat bridge.ChatStream
	// toClaude holds what core remembers of a stream that it converts for a Messages client, and is nil for any other.
	toClaude *schemas.BifrostContext
	ended    bool
}

// NewBridgedStream returns the converter of a request's stream, or nil for a client that gets the provider's own.
func NewBridgedStream(state *State) *BridgedStream {
	stream := &BridgedStream{reply: state.reply}
	if state.Resolution.Messages && !state.Resolution.RelaysClaude() {
		stream.toClaude = state.Resolution.MessagesReplyContext()
	}
	if state.Resolution.Bridged() {
		stream.converted = state.reply.converted()
		stream.restore = providerutils.WrapResponsesToolRestorePostHookRunner(
			func(_ *schemas.BifrostContext, result *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
				return result, err
			}, state.Resolution.ClientTools())
	} else if stream.toClaude == nil {
		return nil
	}
	return stream
}

// Convert returns the chunks of the client's stream that a chunk of the provider's stream, which
// the request's state took, gives.
func (s *BridgedStream) Convert(chunk *schemas.BifrostStreamChunk) ([]*schemas.BifrostStreamChunk, error) {
	// What a provider sends after the end of its reply adds nothing to it.
	if s == nil || chunk == nil || s.ended {
		return nil, nil
	}
	if s.reply.resolution.Route == catalog.RouteChat {
		return s.chatChunks(chunk.BifrostResponsesStreamResponse)
	}
	events := []*schemas.BifrostStreamChunk{chunk}
	if s.reply.resolution.Bridged() {
		var err error
		if events, err = s.responsesEvents(chunk.BifrostChatResponse); err != nil {
			return nil, err
		}
	}
	if s.toClaude == nil {
		return events, nil
	}
	return s.claudeEvents(events)
}

// claudeEvents returns the events of Claude's that Responses events become, each raw on a chunk of its own.
func (s *BridgedStream) claudeEvents(events []*schemas.BifrostStreamChunk) ([]*schemas.BifrostStreamChunk, error) {
	chunks := make([]*schemas.BifrostStreamChunk, 0, len(events))
	for _, event := range events {
		if event.BifrostResponsesStreamResponse == nil {
			return nil, ErrProviderResponseMalformed
		}
		named := *event.BifrostResponsesStreamResponse
		named.Item = catalog.ReasoningWithID(named.Item)
		for _, claude := range anthropicprovider.ToAnthropicResponsesStreamResponse(s.toClaude, &named) {
			raw, err := schemas.Marshal(claude)
			if err == nil && claude.Type == anthropicprovider.AnthropicStreamEventTypeContentBlockDelta {
				// Core writes the null stop_sequence of a message's delta on each piece of a block too. Anthropic
				// doesn't, and the message that a receipt signs has no place for it.
				raw, err = sjson.DeleteBytes(raw, "delta.stop_sequence")
			}
			if err != nil {
				return nil, err
			}
			s.ended = s.ended || claude.Type == anthropicprovider.AnthropicStreamEventTypeMessageStop
			chunk := &schemas.BifrostResponsesStreamResponse{Type: event.BifrostResponsesStreamResponse.Type}
			chunk.ExtraFields.RawResponse = string(raw)
			chunks = append(chunks, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk})
		}
	}
	return chunks, nil
}

// chatChunks returns the Chat Completions chunks of a Responses event. A chunk that carries nothing
// stays out, and the usage of the chunk that ends the reply follows it in a chunk of its own, as
// OpenAI sends them.
func (s *BridgedStream) chatChunks(event *schemas.BifrostResponsesStreamResponse) ([]*schemas.BifrostStreamChunk, error) {
	if event == nil {
		return nil, ErrProviderResponseMalformed
	}
	chunk := s.toChat.Chunk(event)
	chunks := []*schemas.BifrostChatResponse{chunk}
	switch choice := chunk.Choices[0]; {
	case choice.FinishReason != nil:
		s.ended = true
		if chunk.Usage != nil {
			usage := *chunk
			usage.Choices = []schemas.BifrostResponseChoice{}
			chunk.Usage = nil
			chunks = append(chunks, &usage)
		}
	case emptyChatChoice(choice):
		return nil, nil
	}
	converted := make([]*schemas.BifrostStreamChunk, len(chunks))
	for i, chunk := range chunks {
		if err := s.converted.readChat(chunk, true); err != nil {
			return nil, err
		}
		converted[i] = &schemas.BifrostStreamChunk{BifrostChatResponse: chunk}
	}
	return converted, nil
}

// responsesEvents returns the Responses events of a Chat Completions chunk. The chunk that
// completes the provider's stream with its usage ends the events with response.completed or
// response.incomplete.
func (s *BridgedStream) responsesEvents(chunk *schemas.BifrostChatResponse) ([]*schemas.BifrostStreamChunk, error) {
	if chunk == nil {
		return nil, ErrProviderResponseMalformed
	}
	if chunk.Usage != nil {
		s.usage = chunk.Usage
	}
	events := s.toResponses.Events(chunk, s.reply.gemini.StartedItems()...)
	for index, event := range events {
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeError:
			return nil, ErrProviderResponseMalformed
		case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete:
			if index != len(events)-1 || event.Response == nil {
				return nil, ErrProviderResponseMalformed
			}
			s.terminal, events = event, events[:index]
		}
	}
	if s.terminal != nil && s.reply.chat.finished && s.reply.chat.usageEnded {
		s.ended = true
		if s.usage != nil {
			s.terminal.Response.Usage = s.usage.ToResponsesResponseUsage()
		}
		events = append(events, s.terminal)
	}
	converted := make([]*schemas.BifrostStreamChunk, 0, len(events))
	for _, event := range events {
		if _, left := s.restore(nil, &schemas.BifrostResponse{ResponsesStreamResponse: event}, nil); left != nil {
			continue
		}
		if err := s.converted.readEvent(event); err != nil {
			return nil, err
		}
		if event == s.terminal {
			event.Response.ProviderExtraFields = s.reply.gemini.ExtraFields()
			event.Response.StopDetails = s.reply.gemini.Refusal(s.reply.chat.finishReason)
			s.converted.bindOutput(event.Response.Output)
		}
		event.Item = s.converted.bindArguments(event.Item)
		converted = append(converted, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event})
	}
	return converted, nil
}
