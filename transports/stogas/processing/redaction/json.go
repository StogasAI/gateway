package redaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"golang.org/x/net/html"
)

var (
	errInvalidJSON  = errors.New("invalid JSON in PII redaction input")
	ErrNestingLimit = errors.New("PII redaction nesting limit exceeded")
)

type Surface uint8

// ValidateASCII checks original decoded text using the same field selection as
// redaction. Protocol identifiers and opaque replay fields remain untouched.
func ValidateASCII(raw map[string]json.RawMessage, surface Surface) error {
	r := &Redactor{asciiOnly: true}
	return r.RedactRequestFields(raw, surface, nil)
}

const (
	SurfaceChat Surface = iota + 1
	SurfaceResponses
)

// The fields that every turn of a conversation repeats come before the conversation, so that their
// values keep their numbers when a later turn adds others (Restorer): the model's encrypted reasoning
// names the old ones, and the provider's cache starts with these fields. A prediction is new in every
// request.
var (
	chatTextFields      = [...]string{"tools", "response_format", "web_search_options", "context_management", "stop", "stop_sequences", "messages", "prediction"}
	responsesTextFields = [...]string{"instructions", "tools", "text", "context_management", "stop", "stop_sequences", "input", "safeguards"}
)

// jsonSpan is the source range of one value and what its walk measured of its text.
type jsonSpan struct {
	start, end int
	text       inputText
}

type jsonReplacement struct {
	start int
	end   int
	value []byte
	items uint32
	// restored counts the placeholders of the string that got their values back, and refused
	// says what a refusing redaction found in it.
	restored uint32
	refused  *RefusedError
}

// jsonValueContext says where in a request or a response a value stands, which decides what its
// keys mean.
type jsonValueContext uint8

const (
	// jsonContextGeneral reads every string but the values of protocol and opaque keys.
	jsonContextGeneral jsonValueContext = iota
	jsonContextChatMessages
	jsonContextChatMessage
	jsonContextResponsesInput
	jsonContextResponsesInputItem
	jsonContextContent
	jsonContextContentBlock
	jsonContextFile
	jsonContextResponsesTools
	jsonContextResponsesTool
	jsonContextReasoningDetails
	jsonContextReasoningDetail
	jsonContextSearchAction
	// jsonContextRunOutputs holds what a run of code printed and the files that it wrote.
	jsonContextRunOutputs
	// jsonContextProviderResults holds search results or citations, which can have values that only
	// their provider reads.
	jsonContextProviderResults
	// jsonContextWord is a value that the protocol lists, such as a status.
	jsonContextWord
	// jsonContextDocument is JSON whose keys the model or the client chose, such as the input of a
	// tool call or the default value of a schema. It is read whole, as the same JSON in a string is.
	jsonContextDocument
	// jsonContextSchema is a JSON Schema, and jsonContextSchemas an object that holds one under each
	// name that the client chose.
	jsonContextSchema
	jsonContextSchemas
	// The contexts below read a response. Only the reply's own content is text: a Chat
	// choice's message or delta, and a Responses output. The fields around them are protocol
	// values, or settings that the provider repeats from the request.
	jsonContextReplyChat
	jsonContextReplyChoices
	jsonContextReplyChoice
	// A chunk of a Chat Completions stream. The pieces of its texts have been changed already
	// (ReplyText), so the walk reads only what a chunk holds whole: citations.
	jsonContextReplyChatEvent
	jsonContextReplyEventChoices
	jsonContextReplyEventChoice
	jsonContextReplyDelta
	jsonContextReplyResponses
	// What a Responses reply holds beside OpenAI's format, and in it Google's search suggestions.
	jsonContextReplyExtraFields
	jsonContextSearchSuggestions
	jsonContextReplyEvent
	// An event that holds a piece of a text, which has been changed already.
	jsonContextReplyPiece
	// Claude's reply to a Messages request: its message, an event of its stream with what the event
	// adds, and the message's content blocks.
	jsonContextReplyMessages
	jsonContextReplyMessagesEvent
	jsonContextReplyMessagesDelta
	jsonContextMessagesContent
	jsonContextMessagesBlock
)

// RedactRequestFields changes only provider-bound text containers. Routing,
// model, sampling, cache, storage, identity, and protocol controls are never
// inspected or changed. reserveExpansion, when provided, admits cumulative
// added bytes before retaining larger replacements. A failure leaves raw intact.
func (r *Redactor) RedactRequestFields(raw map[string]json.RawMessage, surface Surface, reserveExpansion func(int) error) error {
	if r == nil {
		return nil
	}
	startedAt := time.Now()
	r.expansion, r.scratchPeak, r.reserveExpansion = 0, 0, reserveExpansion
	defer func() {
		r.duration += time.Since(startedAt)
		r.reserveExpansion = nil
		r.part = partUnknown
	}()
	var fields []string
	switch surface {
	case SurfaceChat:
		fields = chatTextFields[:]
	case SurfaceResponses:
		fields = responsesTextFields[:]
	default:
		return errInvalidJSON
	}
	type update struct {
		field string
		value json.RawMessage
	}
	if surface == SurfaceResponses && r.policy.at(partUnknown, ActionRestore) != nil {
		r.startNumbers(raw["input"])
	}
	baseItems, baseInput := r.items, r.input
	var updates []update
	for _, field := range fields {
		value, ok := raw[field]
		if !ok || len(value) == 0 || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			continue
		}
		context := jsonContextGeneral
		if surface == SurfaceChat && field == "messages" {
			context = jsonContextChatMessages
		} else if surface == SurfaceResponses && field == "input" {
			context = jsonContextResponsesInput
		} else if surface == SurfaceResponses && field == "tools" {
			context = jsonContextResponsesTools
		}
		r.part = requestFieldPart(field, value)
		redacted, changed, err := r.redactJSONContext(value, context)
		if err != nil {
			r.items = baseItems
			r.input = baseInput
			return err
		}
		if changed {
			updates = append(updates, update{field: field, value: redacted})
		}
	}
	for _, changed := range updates {
		raw[changed.field] = changed.value
	}
	return nil
}

func (r *Redactor) redactJSONContext(source []byte, context jsonValueContext) ([]byte, bool, error) {
	baseItems, baseInput := r.items, r.input
	var replacements []jsonReplacement
	position, err := r.walkJSONValue(source, skipJSONSpace(source, 0), true, &replacements, 0, context)
	if err != nil || skipJSONSpace(source, position) != len(source) {
		r.items = baseItems
		r.input = baseInput
		if err == nil {
			err = errInvalidJSON
		}
		return nil, false, err
	}
	if len(replacements) == 0 {
		return source, false, nil
	}
	// A refusal counts only once the walk has passed every marker of protected replay, as an
	// ASCII violation does.
	for _, replacement := range replacements {
		if replacement.refused != nil {
			r.items = baseItems
			r.input = baseInput
			return nil, false, replacement.refused
		}
	}
	if r.asciiOnly {
		// Object markers can appear after their text. Resolve protected replay
		// before reporting a violation, just as redaction discards replacements.
		r.items = baseItems
		r.input = baseInput
		return nil, false, ErrNonASCII
	}

	size := len(source)
	for _, replacement := range replacements {
		size += len(replacement.value) - (replacement.end - replacement.start)
	}
	out := make([]byte, 0, size)
	position = 0
	for _, replacement := range replacements {
		if replacement.start < position || replacement.end < replacement.start || replacement.end > len(source) {
			r.items = baseItems
			r.input = baseInput
			return nil, false, errInvalidJSON
		}
		out = append(out, source[position:replacement.start]...)
		out = append(out, replacement.value...)
		position = replacement.end
	}
	out = append(out, source[position:]...)
	return out, true, nil
}

func (r *Redactor) walkJSONValue(source []byte, position int, allow bool, replacements *[]jsonReplacement, depth int, context jsonValueContext) (int, error) {
	if depth > maxJSONNesting {
		return position, ErrNestingLimit
	}
	if position >= len(source) {
		return position, errInvalidJSON
	}
	switch source[position] {
	case '"':
		end, escaped, err := jsonStringEnd(source, position)
		if err != nil || !allow || context == jsonContextWord && protocolWord(source[position+1:end-1]) {
			return end, err
		}
		return end, r.redactJSONString(source, position, end, escaped, replacements)
	case '{', '[':
		if context == jsonContextDocument && allow {
			return r.redactJSONDocument(source, position, replacements, depth)
		}
		if context == jsonContextSearchSuggestions && allow {
			return r.redactSearchSuggestions(source, position, replacements, depth)
		}
		if source[position] == '[' {
			return r.walkJSONArray(source, position, allow, replacements, depth+1, context)
		}
		if context == jsonContextContent {
			// A computer's screenshot is an output of one part.
			context = jsonContextContentBlock
		}
		return r.walkJSONObject(source, position, allow, replacements, depth+1, context)
	default:
		end := jsonScalarEnd(source, position)
		if !validJSONPrimitive(source[position:end]) {
			return position, errInvalidJSON
		}
		return end, nil
	}
}

func (r *Redactor) walkJSONObject(source []byte, position int, allow bool, replacements *[]jsonReplacement, depth int, context jsonValueContext) (int, error) {
	start := position
	baseReplacements := len(*replacements)
	baseItems, baseInput, baseRestored := r.items, r.input, r.restored
	keepPlaceholders, whole := r.keepPlaceholders, r.whole
	defer func() { r.keepPlaceholders, r.whole = keepPlaceholders, whole }()
	itemType := ""
	if r.reply && (context == jsonContextResponsesInputItem || context == jsonContextContentBlock || context == jsonContextMessagesBlock) {
		// What the walk reads of an item of a reply depends on its type, which can stand after it.
		_, itemType, _ = objectRoleAndType(source, start)
		switch {
		case itemType == "reasoning", itemType == "reasoning_text", itemType == "program":
			// Reasoning gets no value back (RedactReply), and neither does a program: OpenAI goes on only with
			// the code that it wrote, and the client gets the values with the program's calls.
			r.keepPlaceholders = true
		case itemType == "mcp_call", strings.HasSuffix(itemType, "_tool_result"):
			// A hosted tool's result comes whole in a stream too.
			r.whole = true
		case context == jsonContextMessagesBlock && strings.HasSuffix(itemType, "thinking"):
			// Claude signs its thinking and refuses it changed in a later turn.
			allow = allow && r.exports
		}
	}
	replyType := itemType
	// A text with its provider's signature stays as the provider wrote it, because the provider
	// refuses it changed, and so does the reasoning text of a message that holds such a detail,
	// which the request's checks compare with it. Only the provider that signed it gets it back.
	// No provider gets the reasoning text or the summary beside encrypted reasoning (catalog's
	// KeepReadableHistory), so a request leaves them out of its checks, and a reply changes them.
	signed, encrypted := false, false
	sealedDetails := r.sealedDetails
	var reasoningTexts []jsonSpan
	// An MCP tool's connection settings reach the provider as the client sent them: its
	// credentials and server address are not prompt text, and a redacted token would fail. So do
	// the settings of a hosted container, whose network policy holds the domains that its code
	// may reach and the secrets that it sends them.
	var toolSettings []jsonSpan
	position = skipJSONSpace(source, position+1)
	if position < len(source) && source[position] == '}' {
		return position + 1, nil
	}
	for {
		if position >= len(source) || source[position] != '"' {
			return position, errInvalidJSON
		}
		keyEnd, keyEscaped, err := jsonStringEnd(source, position)
		if err != nil {
			return position, err
		}
		key := source[position+1 : keyEnd-1]
		if keyEscaped {
			key = appendDecoded(make([]byte, 0, len(key)), key)
		}
		position = skipJSONSpace(source, keyEnd)
		if position >= len(source) || source[position] != ':' {
			return position, errInvalidJSON
		}
		position = skipJSONSpace(source, position+1)
		if position >= len(source) {
			return position, errInvalidJSON
		}
		valueStart, valueInput := position, r.input
		kind := jsonKeyOther
		valueContext, read := jsonContextSchema, true
		switch context {
		case jsonContextSchema:
			valueContext, read = schemaMember(key)
		case jsonContextSchemas:
		default:
			kind = classifyJSONKey(key)
			valueContext, read = r.member(context, kind, source, start, position)
		}
		switch kind {
		case jsonKeySignature:
			if signed, err = jsonStringHasText(source, position); err != nil {
				return position, err
			}
		case jsonKeyEncryptedContent, jsonKeyData:
			if encrypted, err = jsonStringHasText(source, position); err != nil {
				return position, err
			}
			if encrypted && !r.reply && kind == jsonKeyEncryptedContent && sealedPart(source, start, context) == "encrypted_content" {
				end, _, _ := jsonStringEnd(source, position)
				r.numberApart(source[position:end])
			}
		case jsonKeyType:
			itemType = ""
			if source[position] == '"' {
				end, _, err := jsonStringEnd(source, position)
				if err != nil {
					return position, err
				}
				itemType = string(appendDecoded(nil, source[position+1:end-1]))
			}
		case jsonKeyResult:
			// A generated image is megabytes of base64.
			read = read && replyType != "image_generation_call"
		}

		inJSON, part, keeps := r.inJSON, r.part, r.keepPlaceholders
		switch {
		case kind == jsonKeyArguments:
			// A call's arguments are a JSON document in a string.
			r.inJSON = true
		case r.jsonOutput && !r.keepPlaceholders:
			// So is the text of a reply to a request that asked for JSON output, and nothing around it,
			// such as a refusal or the title of a citation.
			switch context {
			case jsonContextChatMessage:
				r.inJSON = kind == jsonKeyContent && source[position] == '"'
			case jsonContextContentBlock, jsonContextMessagesBlock, jsonContextReplyEvent:
				r.inJSON = kind == jsonKeyText
			}
		}
		if r.reply && context == jsonContextChatMessage && (kind == jsonKeyReasoning || kind == jsonKeyReasoningDetails) {
			r.keepPlaceholders = true
		}
		// The provider runs the call of a hosted tool and writes the result into the call's own
		// item, so the result is a tool result and the rest of the item is the model's.
		if context == jsonContextResponsesInputItem && (kind == jsonKeyOutput || kind == jsonKeyCallResult) ||
			context == jsonContextSearchAction && kind == jsonKeySources {
			if r.reply {
				r.whole = r.whole || kind == jsonKeyCallResult
			} else if r.part == PartAssistant {
				r.part = PartToolResults
			}
		}
		r.bare = kind == jsonKeyName && read && source[position] == '"'
		position, err = r.walkJSONValue(source, position, allow && read, replacements, depth, valueContext)
		r.inJSON, r.part, r.keepPlaceholders, r.bare = inJSON, part, keeps, false
		if err != nil {
			return position, err
		}
		span := jsonSpan{start: valueStart, end: position, text: r.input.minus(valueInput)}
		switch {
		case kind == jsonKeyLogProbs:
			r.dropLogProbs(source, span, replacements)
		case context == jsonContextResponsesTool && kind == jsonKeyToolSetting:
			toolSettings = append(toolSettings, span)
		case context == jsonContextChatMessage && kind == jsonKeyReasoning,
			context == jsonContextResponsesInputItem && kind == jsonKeySummary:
			reasoningTexts = append(reasoningTexts, span)
		}
		position = skipJSONSpace(source, position)
		if position >= len(source) {
			return position, errInvalidJSON
		}
		switch source[position] {
		case ',':
			position = skipJSONSpace(source, position+1)
		case '}':
			if r.exports {
				return position + 1, nil
			}
			if context == jsonContextChatMessage && r.sealedDetails != sealedDetails ||
				context == jsonContextResponsesInputItem && itemType == "reasoning" && encrypted && !r.reply {
				for _, text := range reasoningTexts {
					r.discardJSONReplacements(replacements, baseReplacements, text)
				}
			}
			if context == jsonContextResponsesTool && (itemType == "mcp" || itemType == "code_interpreter" || itemType == "shell") {
				for _, setting := range toolSettings {
					// A shell that the client runs lists skills that the model reads.
					if _, kind, _ := objectRoleAndType(source, setting.start); itemType == "shell" && (kind == "" || kind == "local") {
						continue
					}
					r.discardJSONReplacements(replacements, baseReplacements, setting)
				}
			}
			if context == jsonContextReasoningDetail && (signed || encrypted && !r.reply) {
				r.sealedDetails++
			}
			if signed && (context == jsonContextReasoningDetail || context == jsonContextResponsesInputItem && itemType == "reasoning") {
				r.kept = r.kept || len(*replacements) > baseReplacements
				*replacements = (*replacements)[:baseReplacements]
				r.items, r.input, r.restored = baseItems, baseInput, baseRestored
			}
			return position + 1, nil
		default:
			return position, errInvalidJSON
		}
	}
}

// member says how the walk reads the value at position of a key of the object at start: the context
// of the value, and whether its strings are text.
func (r *Redactor) member(context jsonValueContext, key jsonKeyKind, source []byte, start, position int) (jsonValueContext, bool) {
	opening := source[position]
	// The fields around a reply's content are the provider's.
	switch context {
	case jsonContextReplyPiece:
		return jsonContextGeneral, false
	case jsonContextReplyChat, jsonContextReplyChatEvent:
		if key == jsonKeyCitations {
			return jsonContextGeneral, true
		}
		if context == jsonContextReplyChatEvent {
			return jsonContextReplyEventChoices, key == jsonKeyChoices
		}
		return jsonContextReplyChoices, key == jsonKeyChoices
	// A reply's stop_sequence repeats the request's stop sequence that ended it.
	case jsonContextReplyChoice:
		return jsonContextChatMessage, key == jsonKeyMessage || key == jsonKeyStopSequence
	case jsonContextReplyEventChoice:
		return jsonContextReplyDelta, key == jsonKeyDelta || key == jsonKeyStopSequence
	case jsonContextReplyDelta:
		return jsonContextGeneral, key == jsonKeyCitations
	case jsonContextReplyResponses:
		if key == jsonKeyExtraFields {
			return jsonContextReplyExtraFields, true
		}
		return jsonContextResponsesInput, key == jsonKeyOutput || key == jsonKeyStopSequence
	case jsonContextReplyExtraFields:
		return jsonContextSearchSuggestions, key == jsonKeySearchSuggestions
	case jsonContextReplyMessages:
		if key == jsonKeyCitations {
			return jsonContextProviderResults, true
		}
		return jsonContextMessagesContent, key == jsonKeyContent || key == jsonKeyStopSequence
	case jsonContextReplyMessagesDelta:
		return jsonContextProviderResults, key == jsonKeyCitations || key == jsonKeyStopSequence
	case jsonContextReplyMessagesEvent:
		switch key {
		case jsonKeyContentBlock:
			return jsonContextMessagesBlock, true
		case jsonKeyMessage:
			return jsonContextReplyMessages, true
		case jsonKeyDelta:
			return jsonContextReplyMessagesDelta, true
		}
		return jsonContextGeneral, false
	}

	switch key {
	case jsonKeyIdentifier, jsonKeyType:
		return jsonContextGeneral, opening == '{' || opening == '['
	case jsonKeyWord:
		if opening != '{' {
			return jsonContextWord, true
		}
	case jsonKeyName:
		// The name of a Chat Completions message says who speaks, which the client writes as it
		// writes the message's text. Every other name is an identifier: a tool's has to be the same
		// in its definition, its calls and its results, and a name of a tool's message is the tool's.
		if opening == '"' && context == jsonContextChatMessage && !r.reply {
			role, _, _ := objectRoleAndType(source, start)
			return jsonContextGeneral, role != "tool" && role != "function"
		}
		return jsonContextGeneral, opening == '{' || opening == '['
	case jsonKeyOpaque, jsonKeyEncryptedContent, jsonKeySignature:
		// Only its provider reads such a value. In a request it is one only where replies hold it, and in
		// a part of a message that holds ciphertext: anywhere else, the same key is a name like any other.
		return jsonContextGeneral, opening != '"' || !r.reply && context != jsonContextReasoningDetail &&
			context != jsonContextResponsesInputItem && context != jsonContextProviderResults &&
			!(key == jsonKeyEncryptedContent && sealedPart(source, start, context) != "")
	case jsonKeyLogProbs:
		return jsonContextGeneral, false
	case jsonKeyData:
		// Text is the data of a source that says so, such as a fetched page. Other data is base64.
		_, kind, _ := objectRoleAndType(source, start)
		return jsonContextGeneral, opening != '"' || kind == "text" || !r.reply && kind != "base64" && context != jsonContextReasoningDetail
	case jsonKeyMedia:
		return jsonContextGeneral, !r.reply && context != jsonContextContentBlock && context != jsonContextFile && context != jsonContextResponsesTool
	case jsonKeyCallResult:
		if _, kind, _ := objectRoleAndType(source, start); context == jsonContextResponsesInputItem && kind == "code_interpreter_call" {
			return jsonContextRunOutputs, true
		}
	case jsonKeyURL:
		// A file that code wrote is base64, and no provider gets it back.
		return jsonContextGeneral, context != jsonContextRunOutputs || !bytes.HasPrefix(source[position:], []byte(`"data:`))
	case jsonKeySchema:
		if opening == '{' {
			return jsonContextSchema, true
		}
	case jsonKeyArguments, jsonKeyAttributes:
		return jsonContextDocument, true
	case jsonKeyAction:
		if opening == '"' {
			// What an image tool does.
			return jsonContextGeneral, false
		}
		if _, kind, _ := objectRoleAndType(source, start); context == jsonContextResponsesInputItem && kind == "web_search_call" {
			return jsonContextSearchAction, true
		}
	case jsonKeySources:
		if context == jsonContextSearchAction {
			return jsonContextProviderResults, true
		}
	case jsonKeyCitations:
		if context == jsonContextContentBlock {
			return jsonContextProviderResults, true
		}
	case jsonKeyContent:
		if context == jsonContextChatMessage || context == jsonContextResponsesInputItem {
			return jsonContextContent, true
		}
	case jsonKeyOutput:
		// A tool output in parts holds text and attachments as a message's content does.
		if context == jsonContextResponsesInputItem {
			return jsonContextContent, true
		}
	case jsonKeyFile:
		if context == jsonContextContentBlock {
			return jsonContextFile, true
		}
	case jsonKeyVideoFiles:
		if context == jsonContextContentBlock {
			return jsonContextContent, true
		}
	case jsonKeyReasoningDetails:
		if context == jsonContextChatMessage {
			return jsonContextReasoningDetails, true
		}
	case jsonKeyInput:
		if context == jsonContextMessagesBlock {
			return jsonContextDocument, true
		}
	case jsonKeyItem:
		if context == jsonContextReplyEvent {
			return jsonContextResponsesInputItem, true
		}
	case jsonKeyPart:
		if context == jsonContextReplyEvent {
			return jsonContextContentBlock, true
		}
	case jsonKeyResponse:
		if context == jsonContextReplyEvent {
			return jsonContextReplyResponses, true
		}
	}
	return jsonContextGeneral, true
}

func (r *Redactor) walkJSONArray(source []byte, position int, allow bool, replacements *[]jsonReplacement, depth int, context jsonValueContext) (int, error) {
	position = skipJSONSpace(source, position+1)
	if position < len(source) && source[position] == ']' {
		return position + 1, nil
	}
	childContext := jsonContextGeneral
	switch context {
	case jsonContextChatMessages:
		childContext = jsonContextChatMessage
	case jsonContextResponsesInput:
		childContext = jsonContextResponsesInputItem
	case jsonContextResponsesTools:
		childContext = jsonContextResponsesTool
	case jsonContextContent:
		childContext = jsonContextContentBlock
	case jsonContextReasoningDetails:
		childContext = jsonContextReasoningDetail
	case jsonContextReplyChoices:
		childContext = jsonContextReplyChoice
	case jsonContextReplyEventChoices:
		childContext = jsonContextReplyEventChoice
	case jsonContextMessagesContent:
		childContext = jsonContextMessagesBlock
	case jsonContextProviderResults, jsonContextRunOutputs, jsonContextWord, jsonContextSchema:
		childContext = context
	}
	for {
		var err error
		// Each message of a request, and each item of its input, is one part of the request.
		part := r.part
		if !r.reply && (context == jsonContextChatMessages || context == jsonContextResponsesInput) {
			r.part = partUnknown
			if !r.policy.uniform() {
				r.part = objectPart(source, position, context)
			}
		}
		position, err = r.walkJSONValue(source, position, allow, replacements, depth, childContext)
		r.part = part
		if err != nil {
			return position, err
		}
		position = skipJSONSpace(source, position)
		if position >= len(source) {
			return position, errInvalidJSON
		}
		switch source[position] {
		case ',':
			position = skipJSONSpace(source, position+1)
		case ']':
			return position + 1, nil
		default:
			return position, errInvalidJSON
		}
	}
}

// redactJSONDocument changes an object or an array whose keys the model or the client chose.
func (r *Redactor) redactJSONDocument(source []byte, start int, replacements *[]jsonReplacement, depth int) (int, error) {
	end, ok := jsonValueEnd(source, start, depth+1)
	if !ok {
		// The walk names what is wrong with it.
		if end, err := r.walkJSONValue(source, start, false, replacements, depth, jsonContextGeneral); err != nil {
			return end, err
		}
		return end, errInvalidJSON
	}
	inJSON := r.inJSON
	r.inJSON = true
	err := r.redactJSONText(source, start, end, jsonRaw, replacements)
	r.inJSON = inJSON
	return end, err
}

// redactSearchSuggestions leaves out each search suggestion that shows a value which a redaction
// replaces, because Google's terms allow its HTML only unchanged. A suggestion shows a search that the
// model wrote. A value that goes back to the client stays a placeholder in it, which is what Google
// searched for.
func (r *Redactor) redactSearchSuggestions(source []byte, start int, replacements *[]jsonReplacement, depth int) (int, error) {
	end, ok := jsonValueEnd(source, start, depth+1)
	var suggestions []string
	if !ok || json.Unmarshal(source[start:end], &suggestions) != nil {
		return end, errInvalidJSON
	}
	kept := make([]string, 0, len(suggestions))
	for _, suggestion := range suggestions {
		matches, err := r.find(shownText(suggestion))
		if err != nil {
			return end, err
		}
		if len(matches) == 0 {
			kept = append(kept, suggestion)
		}
		r.items += uint32(len(matches))
	}
	if len(kept) == len(suggestions) {
		return end, nil
	}
	value, err := json.Marshal(kept)
	*replacements = append(*replacements, jsonReplacement{start: start, end: end, value: value})
	return end, err
}

// shownText is the text that HTML shows, with a line for each piece of it.
func shownText(markup string) []byte {
	var text []byte
	hidden := false
	for tokens := html.NewTokenizer(strings.NewReader(markup)); ; {
		switch tokens.Next() {
		case html.ErrorToken:
			return text
		case html.StartTagToken:
			name, _ := tokens.TagName()
			hidden = string(name) == "style" || string(name) == "script"
		case html.EndTagToken:
			hidden = false
		case html.TextToken:
			if !hidden {
				text = append(append(text, tokens.Text()...), '\n')
			}
		}
	}
}

// dropLogProbs takes the log probabilities of a text away when a redaction replaces values in it,
// because their tokens spell the text as it was.
func (r *Redactor) dropLogProbs(source []byte, value jsonSpan, replacements *[]jsonReplacement) {
	if r.policy.at(r.part, ActionReplace) == nil && r.policy.at(r.part, ActionRestore) == nil {
		return
	}
	none := ""
	switch source[value.start] {
	case '{':
		none = "null"
	case '[':
		none = "[]"
	default:
		return
	}
	*replacements = append(*replacements, jsonReplacement{start: value.start, end: value.end, value: []byte(none)})
}

// jsonForm is how a text stands in its JSON.
type jsonForm uint8

const (
	// jsonPlain is a string without an escape, jsonEscaped one with an escape, and jsonRaw an object
	// or an array that is read as one text.
	jsonPlain jsonForm = iota
	jsonEscaped
	jsonRaw
)

func (r *Redactor) redactJSONString(source []byte, start, end int, escaped bool, replacements *[]jsonReplacement) error {
	form := jsonPlain
	if escaped {
		form = jsonEscaped
	}
	return r.redactJSONText(source, start, end, form, replacements)
}

// redactJSONText changes the text that source[start:end] stands for.
func (r *Redactor) redactJSONText(source []byte, start, end int, form jsonForm, replacements *[]jsonReplacement) error {
	encoded := source[start:end]
	text := encoded
	switch form {
	case jsonPlain:
		text = encoded[1 : len(encoded)-1]
	case jsonEscaped:
		text = appendDecoded(make([]byte, 0, len(encoded)), encoded[1:len(encoded)-1])
	case jsonRaw:
		if r.asciiOnly {
			text = viewDocument(encoded, nil).text
		}
	}
	baseItems, baseExpansion := r.items, r.expansion
	change, err := r.change(text)
	if errors.Is(err, ErrNonASCII) {
		r.items++
		*replacements = append(*replacements, jsonReplacement{start: start, end: end, items: 1})
		return nil
	}
	if refused := (*RefusedError)(nil); errors.As(err, &refused) {
		// The end of the walk reports the refusal, unless protected replay holds its text.
		r.items++
		*replacements = append(*replacements, jsonReplacement{start: start, end: end, items: 1, refused: refused})
		return nil
	}
	if err != nil {
		return err
	}
	r.measure(change.read, change.text)
	if r.asciiOnly || !change.changed() && (form != jsonEscaped || !inflated(encoded)) {
		return nil
	}
	r.restored += change.restored
	replacement := jsonReplacement{start: start, end: end, value: change.text, items: r.items - baseItems, restored: change.restored}
	switch {
	case form == jsonRaw:
	case form == jsonPlain && change.restored == 0 && !change.document:
		// The text had no escape and a placeholder needs none.
		replacement.start, replacement.end = start+1, end-1
	default:
		// Normalize escaped text once, including when no PII matched. Retaining an
		// inflated wire encoding makes every later request codec decode it again.
		// HTML escaping can expand an otherwise unchanged field sixfold merely
		// because one matched value shared a string with an escaped character.
		replacement.value = encodeJSONString(change.text)
		if !change.changed() && bytes.Equal(replacement.value, encoded) {
			return nil
		}
		// The changes of the text reserved what they added to it.
		if err := r.reserveGrowth(len(replacement.value) - len(encoded) - (r.expansion - baseExpansion)); err != nil {
			return err
		}
	}
	*replacements = append(*replacements, replacement)
	return nil
}

// inflated reports whether a JSON string can spell a character with more escapes than it needs.
func inflated(encoded []byte) bool {
	return bytes.Contains(encoded, []byte(`\u`)) || bytes.Contains(encoded, []byte(`\/`))
}

// textChange is what redaction made of one text.
type textChange struct {
	text []byte
	// read is the text as the detectors read it.
	read     []byte
	redacted bool
	restored uint32
	// document says that the text is JSON as a whole, and was read and written as such.
	document bool
}

func (c textChange) changed() bool { return c.redacted || c.restored > 0 }

// change puts the request's values back in a text of a reply, and then replaces what the redactions
// of the current part match, so that the redactions of a reply also read those values. Any text of
// a request can be a document. In a reply only the texts that inJSON and whole mark can, because a
// stream gives out the start of any other text before its end says what it is.
func (r *Redactor) change(text []byte) (change textChange, err error) {
	if !r.asciiOnly && (!r.reply || r.inJSON || r.whole) && (r.reads() || r.values != nil || r.countHidden && bytes.Contains(text, []byte(`\u`))) {
		change.document = isDocument(text)
	}
	if change.document {
		if change.text, change.restored, err = r.restoreDocument(text, 1); err == nil {
			change.text, change.read, change.redacted, err = r.redactDocument(change.text)
		}
		return change, err
	}
	if change.text, change.restored, err = r.restore(text, r.inJSON); err == nil {
		change.read = change.text
		change.text, change.redacted, err = r.redactBytes(change.text)
	}
	return change, err
}

// discardJSONReplacements leaves the text of a span as it is. first is the first replacement that
// can be in it.
func (r *Redactor) discardJSONReplacements(replacements *[]jsonReplacement, first int, span jsonSpan) {
	values := *replacements
	kept := values[:first]
	for _, replacement := range values[first:] {
		if replacement.start >= span.start && replacement.end <= span.end {
			r.items -= replacement.items
			r.restored -= replacement.restored
			r.kept = true
			continue
		}
		kept = append(kept, replacement)
	}
	*replacements = kept
	r.input = r.input.minus(span.text)
}

func jsonStringEnd(source []byte, start int) (int, bool, error) {
	if start >= len(source) || source[start] != '"' {
		return start, false, errInvalidJSON
	}
	escaped := false
	hadEscape := false
	for position := start + 1; position < len(source); position++ {
		if escaped {
			escaped = false
			switch source[position] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if position+4 >= len(source) {
					return position, hadEscape, errInvalidJSON
				}
				for _, character := range source[position+1 : position+5] {
					if !isJSONHex(character) {
						return position, hadEscape, errInvalidJSON
					}
				}
				position += 4
			default:
				return position, hadEscape, errInvalidJSON
			}
			continue
		}
		if source[position] < 0x20 {
			return position, hadEscape, errInvalidJSON
		}
		switch source[position] {
		case '\\':
			escaped = true
			hadEscape = true
		case '"':
			return position + 1, hadEscape, nil
		}
	}
	return len(source), hadEscape, errInvalidJSON
}

// jsonStringHasText reports whether the value at position is a string that is not empty.
func jsonStringHasText(source []byte, position int) (bool, error) {
	if source[position] != '"' {
		return false, nil
	}
	end, _, err := jsonStringEnd(source, position)
	return end > position+2, err
}

func isJSONHex(value byte) bool {
	return isASCIIDigit(value) || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func validJSONPrimitive(value []byte) bool {
	if bytes.Equal(value, []byte("true")) || bytes.Equal(value, []byte("false")) || bytes.Equal(value, []byte("null")) {
		return true
	}
	position := 0
	if position < len(value) && value[position] == '-' {
		position++
	}
	if position >= len(value) {
		return false
	}
	if value[position] == '0' {
		position++
		if position < len(value) && isASCIIDigit(value[position]) {
			return false
		}
	} else {
		if value[position] < '1' || value[position] > '9' {
			return false
		}
		for position < len(value) && isASCIIDigit(value[position]) {
			position++
		}
	}
	if position < len(value) && value[position] == '.' {
		position++
		fractionStart := position
		for position < len(value) && isASCIIDigit(value[position]) {
			position++
		}
		if position == fractionStart {
			return false
		}
	}
	if position < len(value) && (value[position] == 'e' || value[position] == 'E') {
		position++
		if position < len(value) && (value[position] == '+' || value[position] == '-') {
			position++
		}
		exponentStart := position
		for position < len(value) && isASCIIDigit(value[position]) {
			position++
		}
		if position == exponentStart {
			return false
		}
	}
	return position == len(value)
}

func decodeJSONString(encoded []byte) (string, error) {
	var decoded string
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return "", err
	}
	return decoded, nil
}

func skipJSONSpace(source []byte, position int) int {
	for position < len(source) {
		switch source[position] {
		case ' ', '\t', '\r', '\n':
			position++
		default:
			return position
		}
	}
	return position
}

type jsonKeyKind uint8

const (
	jsonKeyOther jsonKeyKind = iota
	// jsonKeyIdentifier is a key whose value is an identifier, jsonKeyWord one whose value is of a
	// list of the protocol, and jsonKeyOpaque one whose string only its provider reads.
	jsonKeyIdentifier
	jsonKeyWord
	jsonKeyOpaque
	jsonKeyEncryptedContent
	jsonKeyName
	jsonKeyType
	jsonKeySignature
	jsonKeyData
	jsonKeyMedia
	jsonKeyURL
	jsonKeyLogProbs
	jsonKeySchema
	jsonKeyAttributes
	jsonKeyToolSetting
	// jsonKeyVideoFiles is a key of the output of a call that read a part of a video.
	jsonKeyVideoFiles
	jsonKeyReasoning
	jsonKeyReasoningDetails
	jsonKeySummary
	jsonKeyContent
	jsonKeyOutput
	jsonKeyFile
	jsonKeyAction
	jsonKeySources
	jsonKeyArguments
	jsonKeyCallResult
	// The keys below matter only in a response.
	jsonKeyChoices
	jsonKeyMessage
	jsonKeyDelta
	jsonKeyCitations
	jsonKeyItem
	jsonKeyPart
	jsonKeyResponse
	jsonKeyResult
	jsonKeyExtraFields
	jsonKeySearchSuggestions
	// The keys below matter only in Claude's reply to a Messages request.
	jsonKeyContentBlock
	jsonKeyInput
	jsonKeyText
	jsonKeyStopSequence
)

func classifyJSONKey(key []byte) jsonKeyKind {
	switch string(key) {
	case "content":
		return jsonKeyContent
	case "text":
		return jsonKeyText
	case "type":
		return jsonKeyType
	case "name":
		return jsonKeyName
	case "output":
		return jsonKeyOutput
	case "arguments", "input_examples":
		return jsonKeyArguments
	case "reasoning", "reasoning_content":
		return jsonKeyReasoning
	case "reasoning_details":
		return jsonKeyReasoningDetails
	case "parameters", "input_schema", "output_schema", "schema":
		return jsonKeySchema
	case "file":
		return jsonKeyFile
	case "file_data", "file_url", "image_url", "input_audio", "audio_url", "input_image_mask", "images":
		return jsonKeyMedia
	case "frames", "audio":
		return jsonKeyVideoFiles
	case "url":
		return jsonKeyURL
	case "data":
		return jsonKeyData
	case "signature":
		return jsonKeySignature
	case "encrypted_content":
		return jsonKeyEncryptedContent
	case "encrypted_index", "encrypted_function_args", "code_execution_encrypted_stdout",
		"thought_signature", "thoughtSignature", "b64_json", "partial_image_b64", "obfuscation", "fingerprint":
		return jsonKeyOpaque
	case "summary":
		return jsonKeySummary
	case "action":
		return jsonKeyAction
	case "sources":
		return jsonKeySources
	case "attributes", "as_written":
		return jsonKeyAttributes
	case "outputs", "results", "error", "web_fetch_document":
		return jsonKeyCallResult
	case "logprobs":
		return jsonKeyLogProbs
	case "server_url", "connector_id", "tunnel_id", "authorization", "headers",
		"allowed_tools", "allowed_callers", "require_approval", "container", "environment":
		return jsonKeyToolSetting
	case "id", "item_id", "call_id", "caller_id", "tool_call_id", "tool_use_id", "tool_id", "file_id", "video_id", "container_id", "conversation_id",
		"request_id", "session_id", "skill_id", "previous_response_id", "prompt_cache_key", "prompt_cache_isolation_key",
		"approval_request_id", "model", "namespace", "server_label", "server_name", "tool_name", "code_execution_tool_name",
		"toolset_name", "tab_id", "download_id", "datastore", "engine":
		return jsonKeyIdentifier
	case "role", "status", "phase", "execution", "detail", "format", "syntax", "media_type", "ttl", "scope", "mode", "verbosity", "effort",
		"search_context_size", "search_content_types", "response_inclusion", "ranker", "quality", "size", "background", "complexity",
		"moderation", "output_format", "input_fidelity", "memory_limit", "version", "button", "keys", "modalities",
		"file_ids", "vector_store_ids", "exclude_tools", "clear_tool_inputs", "tool_references",
		"code_execution_result_type", "code_execution_abort_reason", "code_execution_error_code", "code_execution_container_expires_at",
		"code_execution_file_type",
		"web_fetch_result_type", "web_fetch_error_code", "web_fetch_retrieved_at":
		return jsonKeyWord
	case "choices":
		return jsonKeyChoices
	case "message":
		return jsonKeyMessage
	case "delta":
		return jsonKeyDelta
	case "annotations", "citations", "citation", "search_results", "videos", "context", "safeguard_results":
		return jsonKeyCitations
	case "item":
		return jsonKeyItem
	case "part":
		return jsonKeyPart
	case "response":
		return jsonKeyResponse
	case "result":
		return jsonKeyResult
	case "provider_extra_fields":
		return jsonKeyExtraFields
	case "search_suggestions":
		return jsonKeySearchSuggestions
	case "content_block":
		return jsonKeyContentBlock
	case "input":
		return jsonKeyInput
	case "stop_sequence":
		return jsonKeyStopSequence
	}
	return jsonKeyOther
}

// protocolWord reports whether the inside of a JSON string can be one of the values that the protocol
// lists, such as in_progress, 24h, 1024x1024 or application/pdf. Free text in the place of one is
// read like any other.
func protocolWord(value []byte) bool {
	letter := false
	for _, character := range value {
		switch {
		case isASCIILetter(character):
			letter = true
		case !isASCIIDigit(character) && bytes.IndexByte([]byte("_-.:/+"), character) < 0:
			return false
		}
	}
	return letter && len(value) <= 64
}

// schemaMember says how the walk reads the value of a key of a JSON Schema. A schema's names,
// references and constraints have to stay as they are for it to mean the same, and its examples and
// descriptions are text.
func schemaMember(key []byte) (jsonValueContext, bool) {
	switch string(key) {
	case "$ref", "$dynamicRef", "$recursiveRef", "$id", "$schema", "$anchor", "$dynamicAnchor", "$recursiveAnchor", "$vocabulary",
		"type", "format", "required", "dependentRequired", "contentEncoding", "contentMediaType", "propertyOrdering", "discriminator":
		return jsonContextGeneral, false
	case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas":
		return jsonContextSchemas, true
	case "default", "const", "enum", "example", "examples":
		return jsonContextDocument, true
	}
	return jsonContextSchema, true
}

// requestFieldPart is the part of a request that one of its top-level text fields belongs to.
// Messages and input items each say their own.
func requestFieldPart(field string, value []byte) Part {
	switch field {
	case "messages":
		return partUnknown
	case "input":
		// An input that is one string is the user's message.
		if position := skipJSONSpace(value, 0); position < len(value) && value[position] == '"' {
			return PartUser
		}
		return partUnknown
	case "instructions", "context_management", "safeguards":
		return PartSystem
	case "prediction":
		return PartUser
	}
	return PartTools
}

// sealedPart returns the type of the object at start when it is a part of a message that holds
// ciphertext as its encrypted_content: a message to an agent, or Claude's compaction, which carries a
// task budget there beside its summary.
func sealedPart(source []byte, start int, context jsonValueContext) string {
	_, kind, _ := objectRoleAndType(source, start)
	if context != jsonContextContentBlock || kind != "encrypted_content" && kind != "compaction" {
		return ""
	}
	return kind
}

// objectPart is the part of a request that a message, or an item of a Responses input, belongs
// to. An object that does not say, or says twice, is read as every part, so no redaction of
// the request passes it by.
func objectPart(source []byte, position int, context jsonValueContext) Part {
	role, itemType, ok := objectRoleAndType(source, position)
	if !ok {
		return partUnknown
	}
	if context == jsonContextResponsesInput && itemType != "" && itemType != "message" {
		// The model makes a call and the client returns its output.
		switch {
		case role != "":
			return partUnknown
		case itemType == "mcp_approval_response", itemType == "mcp_list_tools", strings.HasSuffix(itemType, "_output"):
			return PartToolResults
		case itemType == "reasoning", itemType == "compaction", itemType == "mcp_approval_request", itemType == "program", strings.HasSuffix(itemType, "_call"):
			return PartAssistant
		}
		return partUnknown
	}
	switch role {
	case "system", "developer":
		return PartSystem
	case "user":
		return PartUser
	case "assistant":
		return PartAssistant
	case "tool", "function":
		return PartToolResults
	}
	return partUnknown
}

// objectRoleAndType reads the role and the type of the object at position without walking its
// values. It fails for a value that is no object, for malformed JSON, and for an object that
// holds either key twice or with a value that is no string, since readers disagree on which of
// two keys counts.
func objectRoleAndType(source []byte, position int) (role, itemType string, ok bool) {
	if position >= len(source) || source[position] != '{' {
		return "", "", false
	}
	position = skipJSONSpace(source, position+1)
	if position < len(source) && source[position] == '}' {
		return "", "", true
	}
	seenRole, seenType := false, false
	for {
		keyEnd, keyEscaped, err := jsonStringEnd(source, position)
		if err != nil {
			return "", "", false
		}
		key := string(source[position+1 : keyEnd-1])
		if keyEscaped {
			if key, err = decodeJSONString(source[position:keyEnd]); err != nil {
				return "", "", false
			}
		}
		position = skipJSONSpace(source, keyEnd)
		if position >= len(source) || source[position] != ':' {
			return "", "", false
		}
		position = skipJSONSpace(source, position+1)
		if key == "role" || key == "type" {
			valueEnd, _, err := jsonStringEnd(source, position)
			if err != nil {
				return "", "", false
			}
			value, err := decodeJSONString(source[position:valueEnd])
			if err != nil {
				return "", "", false
			}
			if key == "role" {
				if seenRole {
					return "", "", false
				}
				role, seenRole = value, true
			} else {
				if seenType {
					return "", "", false
				}
				itemType, seenType = value, true
			}
			position = valueEnd
		} else if position, ok = jsonValueEnd(source, position, 0); !ok {
			return "", "", false
		}
		position = skipJSONSpace(source, position)
		if position >= len(source) {
			return "", "", false
		}
		switch source[position] {
		case ',':
			position = skipJSONSpace(source, position+1)
		case '}':
			return role, itemType, true
		default:
			return "", "", false
		}
	}
}
