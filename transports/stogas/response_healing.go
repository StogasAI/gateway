package stogas

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
)

// Response healing repairs the JSON text of a reply, as OpenRouter's plugin of the same name does
// (https://openrouter.ai/docs/guides/features/plugins/response-healing). A request turns it on
// with plugins: [{"id": "response-healing"}]. It changes a reply only when all of this holds:
// the reply is whole, not a stream; the request asks for JSON with response_format or
// text.format; the model ended the turn by itself, without a tool call or a refusal; and the text
// is not JSON as it stands. A reply that the output limit cut short stays as it is, because
// closing its brackets would present half an answer as a whole one.
//
// The repair is syntax only. It never reads the request's schema, makes no provider call and
// changes no usage, so it cannot change what a request costs or which deployment serves it.
// HealReply returns the reply with its JSON texts repaired when the request asks for it, and
// records how many it repaired and how long the check took, also when it repaired none. A repair
// changes a copy, because the record's output checks read the provider's reply as it came.
// reserve admits the bytes that the reply grows by; a text whose growth it refuses stays as it is.
func HealReply(state *State, reply *schemas.BifrostResponse, reserve func(int) error) *schemas.BifrostResponse {
	if state == nil || reply == nil || state.Resolution == nil || !state.Resolution.ResponseHealing ||
		!readStructuredOutput(state.Resolution).json {
		return reply
	}
	startedAt := time.Now()
	repaired, growth := uint32(0), 0
	repair := func(text *string) (string, bool) {
		if text == nil {
			return "", false
		}
		document, ok := repairJSON(*text)
		if !ok {
			return "", false
		}
		if grown := growth + max(0, len(document)-len(*text)); grown > growth {
			if reserve != nil && reserve(grown) != nil {
				return "", false
			}
			growth = grown
		}
		repaired++
		return document, true
	}
	healed := reply
	switch {
	case reply.ChatResponse != nil:
		for index := range reply.ChatResponse.Choices {
			document, ok := repair(chatHealedText(&reply.ChatResponse.Choices[index]))
			if !ok {
				continue
			}
			if healed == reply {
				chat := *reply.ChatResponse
				chat.Choices = slices.Clone(chat.Choices)
				copied := *reply
				copied.ChatResponse = &chat
				healed = &copied
			}
			choice := &healed.ChatResponse.Choices[index]
			ownChatContent(choice)
			*chatHealedText(choice) = document
		}
	case reply.ResponsesResponse != nil:
		if document, ok := repair(responsesHealedText(reply.ResponsesResponse)); ok {
			response := *reply.ResponsesResponse
			ownResponsesContent(&response)
			*responsesHealedText(&response) = document
			copied := *reply
			copied.ResponsesResponse = &response
			healed = &copied
		}
	}
	took := time.Since(startedAt)
	state.Resolution.PluginClock().Add(plugins.ResponseHealing, took)
	state.PluginMetrics.ResponseHealing = &plugins.ResponseHealingMetrics{Repaired: repaired, DurationUS: plugins.Microseconds(took)}
	return healed
}

// ownChatContent gives a choice its own copy of its message's content, down to each text.
func ownChatContent(choice *schemas.BifrostResponseChoice) {
	nonStream := *choice.ChatNonStreamResponseChoice
	message := *nonStream.Message
	content := *message.Content
	content.ContentStr = ownText(content.ContentStr)
	content.ContentBlocks = slices.Clone(content.ContentBlocks)
	for index := range content.ContentBlocks {
		content.ContentBlocks[index].Text = ownText(content.ContentBlocks[index].Text)
	}
	message.Content, nonStream.Message, choice.ChatNonStreamResponseChoice = &content, &message, &nonStream
}

// ownResponsesContent gives a response its own copy of its output's contents, down to each text.
func ownResponsesContent(response *schemas.BifrostResponsesResponse) {
	response.Output = slices.Clone(response.Output)
	for index := range response.Output {
		item := &response.Output[index]
		if item.Content == nil {
			continue
		}
		content := *item.Content
		content.ContentBlocks = slices.Clone(content.ContentBlocks)
		for block := range content.ContentBlocks {
			content.ContentBlocks[block].Text = ownText(content.ContentBlocks[block].Text)
		}
		item.Content = &content
	}
}

func ownText(text *string) *string {
	if text == nil {
		return nil
	}
	owned := *text
	return &owned
}

// chatHealedText is the one text of a choice that ended normally, or nil.
func chatHealedText(choice *schemas.BifrostResponseChoice) *string {
	if choice.FinishReason == nil || *choice.FinishReason != string(schemas.BifrostFinishReasonStop) ||
		choice.ChatNonStreamResponseChoice == nil || choice.Message == nil || choice.Message.Content == nil {
		return nil
	}
	message := choice.Message
	if assistant := message.ChatAssistantMessage; assistant != nil &&
		(assistant.Refusal != nil && *assistant.Refusal != "" || len(assistant.ToolCalls) > 0) {
		return nil
	}
	if message.Content.ContentStr != nil {
		return message.Content.ContentStr
	}
	var text *string
	for index := range message.Content.ContentBlocks {
		block := &message.Content.ContentBlocks[index]
		switch block.Type {
		case schemas.ChatContentBlockTypeRefusal:
			return nil
		case schemas.ChatContentBlockTypeText:
			if text != nil {
				return nil
			}
			text = block.Text
		}
	}
	return text
}

// responsesHealedText is the one output text of a response that completed without a tool call
// or a refusal, or nil. A document split over several texts has no one text to repair.
func responsesHealedText(response *schemas.BifrostResponsesResponse) *string {
	if response.Status != nil && *response.Status != schemas.ResponsesResponseStatusCompleted ||
		response.StopReason != nil && *response.StopReason != string(schemas.BifrostFinishReasonStop) {
		return nil
	}
	var text *string
	for index := range response.Output {
		item := &response.Output[index]
		if item.Type == nil {
			continue
		}
		switch *item.Type {
		case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall, schemas.ResponsesMessageTypeShellCall,
			schemas.ResponsesMessageTypeApplyPatchCall, schemas.ResponsesMessageTypeComputerCall:
			return nil
		case schemas.ResponsesMessageTypeMessage:
			if item.Content == nil {
				continue
			}
			for block := range item.Content.ContentBlocks {
				content := &item.Content.ContentBlocks[block]
				switch content.Type {
				case schemas.ResponsesOutputMessageContentTypeRefusal:
					return nil
				case schemas.ResponsesOutputMessageContentTypeText:
					if text != nil {
						return nil
					}
					text = content.Text
				}
			}
		}
	}
	return text
}

// repairJSON returns the JSON object or array that a text holds, when the text itself is not
// JSON. It takes the document out of a Markdown code block and out of the prose around it, and
// it repairs these faults of syntax: a missing closing bracket or quote at the end of the text,
// trailing and missing commas, keys without quotes or in single quotes, strings in single
// quotes, raw control characters and invalid escapes in strings, and Python's True, False and
// None. Everything else leaves the text as it is.
//
// The document starts at the first bracket of the text and is the only one in it. A repair never
// starts at a later bracket and never drops a second document, because either would return a
// part of the model's answer as the whole. A code block holds the document only when the text
// as a whole does not, so the block inside a string of a document is not taken for the answer.
func repairJSON(text string) (string, bool) {
	if len(text) > maxCheckedValueBytes || json.Valid([]byte(text)) {
		return "", false
	}
	if document, ok := repairDocument(text, len(text)); ok {
		return document, true
	}
	_, fenced, found := strings.Cut(text, "```")
	if !found {
		return "", false
	}
	// The first line of a code block names the language, unless the document starts there.
	if line, body, found := strings.Cut(fenced, "\n"); found && !strings.ContainsAny(line, "{[") {
		fenced = body
	}
	fenced, _, _ = strings.Cut(fenced, "```")
	return repairDocument(fenced, len(text))
}

// repairDocument repairs the one document of a region of a text of size bytes.
func repairDocument(region string, size int) (string, bool) {
	start := strings.IndexAny(region, "{[")
	if start < 0 {
		return "", false
	}
	repair := jsonRepair{in: region[start:], limit: 2 * size}
	if !repair.value(0) || strings.ContainsAny(repair.in[min(repair.pos, len(repair.in)):], "{[") || !json.Valid(repair.out) {
		return "", false
	}
	return string(repair.out), true
}

// jsonRepair reads one JSON value leniently and writes it as JSON.
type jsonRepair struct {
	in  string
	pos int
	out []byte
	// limit bounds the output. A repair adds quotes, brackets and escapes, so one that would
	// double the text is no repair of nearly correct JSON.
	limit int
}

func (r *jsonRepair) space() {
	for r.pos < len(r.in) {
		switch r.in[r.pos] {
		case ' ', '\t', '\n', '\r':
			r.pos++
		default:
			return
		}
	}
}

func (r *jsonRepair) value(depth int) bool {
	r.space()
	if r.pos >= len(r.in) || depth > maxCheckedValueDepth || len(r.out) > r.limit {
		return false
	}
	switch c := r.in[r.pos]; {
	case c == '{':
		return r.object(depth)
	case c == '[':
		return r.array(depth)
	case c == '"' || c == '\'':
		return r.text(c)
	case c == '-' || c >= '0' && c <= '9':
		return r.number()
	default:
		return r.literal()
	}
}

// object reads members until the closing brace or the end of the text. A member that the text
// ends inside is left out.
func (r *jsonRepair) object(depth int) bool {
	r.pos++
	r.out = append(r.out, '{')
	for first := true; ; {
		r.space()
		if r.pos >= len(r.in) {
			break
		}
		c := r.in[r.pos]
		if c == '}' {
			r.pos++
			break
		}
		if c == ',' {
			r.pos++
			continue
		}
		member := len(r.out)
		if !first {
			r.out = append(r.out, ',')
		}
		if c == '"' || c == '\'' {
			if !r.text(c) {
				return false
			}
		} else if !r.bareKey() {
			return false
		}
		r.space()
		if r.pos < len(r.in) {
			if r.in[r.pos] != ':' {
				return false
			}
			r.pos++
			r.out = append(r.out, ':')
			r.space()
		}
		if r.pos >= len(r.in) {
			r.out = r.out[:member]
			break
		}
		if !r.value(depth + 1) {
			return false
		}
		first = false
	}
	r.out = append(r.out, '}')
	return true
}

func (r *jsonRepair) array(depth int) bool {
	r.pos++
	r.out = append(r.out, '[')
	for first := true; ; {
		r.space()
		if r.pos >= len(r.in) {
			break
		}
		c := r.in[r.pos]
		if c == ']' {
			r.pos++
			break
		}
		if c == ',' {
			r.pos++
			continue
		}
		if !first {
			r.out = append(r.out, ',')
		}
		if !r.value(depth + 1) {
			return false
		}
		first = false
	}
	r.out = append(r.out, ']')
	return true
}

// bareKey reads a key without quotes: letters, digits, "_", "$" and "-".
func (r *jsonRepair) bareKey() bool {
	start := r.pos
	for r.pos < len(r.in) {
		c := r.in[r.pos]
		if c != '_' && c != '$' && c != '-' && (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			break
		}
		r.pos++
	}
	if r.pos == start {
		return false
	}
	r.out = append(append(append(r.out, '"'), r.in[start:r.pos]...), '"')
	return true
}

// text reads a string in the given quotes and writes it in double quotes. The end of the text
// closes an open string.
func (r *jsonRepair) text(quote byte) bool {
	const hex = "0123456789abcdef"
	r.pos++
	r.out = append(r.out, '"')
	for r.pos < len(r.in) {
		c := r.in[r.pos]
		r.pos++
		switch {
		case c == quote:
			r.out = append(r.out, '"')
			return true
		case c == '\\':
			if r.pos >= len(r.in) {
				continue
			}
			switch escaped := r.in[r.pos]; {
			case strings.IndexByte(`"\/bfnrt`, escaped) >= 0:
				r.out = append(r.out, '\\', escaped)
				r.pos++
			case escaped == '\'':
				r.out = append(r.out, '\'')
				r.pos++
			case escaped == 'u' && r.pos+4 < len(r.in) && hexDigits(r.in[r.pos+1:r.pos+5]):
				r.out = append(append(r.out, '\\'), r.in[r.pos:r.pos+5]...)
				r.pos += 5
			default:
				// An escape that JSON lacks keeps its backslash as text.
				r.out = append(r.out, '\\', '\\')
			}
		case c == '"':
			r.out = append(r.out, '\\', '"')
		case c == '\n':
			r.out = append(r.out, '\\', 'n')
		case c == '\r':
			r.out = append(r.out, '\\', 'r')
		case c == '\t':
			r.out = append(r.out, '\\', 't')
		case c < 0x20:
			r.out = append(r.out, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		default:
			r.out = append(r.out, c)
		}
		if len(r.out) > r.limit {
			return false
		}
	}
	r.out = append(r.out, '"')
	return true
}

func hexDigits(digits string) bool {
	for index := range len(digits) {
		c := digits[index]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// number copies a number that is JSON as it stands.
func (r *jsonRepair) number() bool {
	start := r.pos
	for r.pos < len(r.in) && strings.IndexByte("+-.0123456789eE", r.in[r.pos]) >= 0 {
		r.pos++
	}
	if !json.Valid([]byte(r.in[start:r.pos])) {
		return false
	}
	r.out = append(r.out, r.in[start:r.pos]...)
	return true
}

func (r *jsonRepair) literal() bool {
	for _, literal := range [...]struct{ read, written string }{
		{"true", "true"}, {"false", "false"}, {"null", "null"}, {"True", "true"}, {"False", "false"}, {"None", "null"},
	} {
		// Not the start of a longer word, as in nullable and True1.
		if rest := r.in[r.pos:]; strings.HasPrefix(rest, literal.read) && (len(rest) == len(literal.read) || !isJSONWordByte(rest[len(literal.read)])) {
			r.pos += len(literal.read)
			r.out = append(r.out, literal.written...)
			return true
		}
	}
	return false
}

func isJSONWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
