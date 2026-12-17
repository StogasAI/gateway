package redaction

import (
	"time"
)

// ReplyShape says what a response's JSON is, so that the walk reads the reply's content and
// leaves the protocol fields around it.
type ReplyShape uint8

const (
	// ReplyChat is a Chat Completions response.
	ReplyChat ReplyShape = iota + 1
	// ReplyChatEvent is a chunk of a Chat Completions stream whose texts ReplyText has changed.
	ReplyChatEvent
	// ReplyResponses is a Responses response.
	ReplyResponses
	// ReplyResponsesEvent is an event of a Responses stream that holds whole values, such as
	// an item or the text of a finished part.
	ReplyResponsesEvent
	// ReplyResponsesReasoningEvent is such an event of a reasoning text or summary.
	ReplyResponsesReasoningEvent
	// ReplyResponsesDelta is an event of a piece of a text that ReplyText has changed.
	ReplyResponsesDelta
	// ReplyMessages is Claude's reply to a Messages request.
	ReplyMessages
	// ReplyMessagesEvent is an event of a Messages stream whose texts ReplyText has changed.
	ReplyMessagesEvent
)

var replyContexts = map[ReplyShape]jsonValueContext{
	ReplyChat:                    jsonContextReplyChat,
	ReplyChatEvent:               jsonContextReplyChatEvent,
	ReplyResponses:               jsonContextReplyResponses,
	ReplyResponsesEvent:          jsonContextReplyEvent,
	ReplyResponsesReasoningEvent: jsonContextReplyEvent,
	ReplyResponsesDelta:          jsonContextReplyPiece,
	ReplyMessages:                jsonContextReplyMessages,
	ReplyMessagesEvent:           jsonContextReplyMessagesEvent,
}

// RedactReply returns a response with the values of the request's restoring redactions back
// and with the matches of the response's own redactions replaced. It reads the content as a
// request reads the same content in a later turn, so signed reasoning and every encrypted value
// stay as the provider wrote them, and so does generated media. Reasoning gets no value back: a
// later turn must send signed reasoning as the provider wrote it, so all of it keeps its
// placeholders. A text whose values a redaction replaces goes without its log probabilities. A
// match of a refusing redaction returns a RefusedError. reserve, when given, admits the bytes that
// the response has grown by. The source is unchanged, and the result is the source itself when
// nothing changed.
func (r *Redactor) RedactReply(source []byte, shape ReplyShape, reserve func(int) error) ([]byte, error) {
	if r == nil {
		return source, nil
	}
	context, known := replyContexts[shape]
	if !known {
		return nil, errInvalidJSON
	}
	defer r.time(reserve)()
	baseRestored := r.restored
	r.keepPlaceholders = shape == ReplyResponsesReasoningEvent
	redacted, _, err := r.redactJSONContext(source, context)
	r.keepPlaceholders = false
	if err != nil {
		r.restored = baseRestored
		return nil, err
	}
	return redacted, nil
}

// time counts the duration of one call and gives its text the growth bound.
func (r *Redactor) time(reserve func(int) error) func() {
	startedAt := time.Now()
	r.reserveExpansion = reserve
	return func() {
		r.duration += time.Since(startedAt)
		r.reserveExpansion = nil
	}
}
