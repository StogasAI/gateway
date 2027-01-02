package catalog

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

const (
	maxRequestJSONDepth = 128
	// The largest explicit per-request message ceiling in the provider survey.
	maxRequestMessages = 100_000
	// MaxRequestJSONValues separates structural work from text size. It admits 100,000 ordinary
	// messages with typed content blocks while bounding dense schemas and arrays.
	MaxRequestJSONValues = 1_000_000
)

var (
	errRequestMessageLimit   = requestLimitError("The request has too many messages or input items. The maximum is %s.", maxRequestMessages)
	errRequestJSONValueLimit = requestLimitError("The request has too many JSON values. The maximum is %s.", MaxRequestJSONValues)
	errRequestJSONDepthLimit = requestLimitError("The JSON of the request is nested too deeply. The maximum is %s levels.", maxRequestJSONDepth)
)

func requestLimitError(message string, limit int) APIError {
	return APIError{StatusCode: http.StatusRequestEntityTooLarge, Type: ErrorTypeInvalidRequest, Message: fmt.Sprintf(message, setting.Number(limit))}
}

// RefusedLimit names the limit at which DecodeRequestBody refused a request, and is empty for any other error.
func RefusedLimit(err error) string {
	switch {
	case errors.Is(err, errRequestMessageLimit):
		return "messages"
	case errors.Is(err, errRequestJSONValueLimit):
		return "json_values"
	case errors.Is(err, errRequestJSONDepthLimit):
		return "json_depth"
	}
	return ""
}

// admit, when supplied, reserves the decoded JSON structure before duplicate-name
// bookkeeping, request fields or typed message arrays are materialized. It
// receives the number of JSON values, including containers, and of the objects
// among them, with each null in a list, since it decodes into a whole empty item.
// Member names and string contents are not values.
// Values borrow body storage; callers may replace fields but must not mutate it.
// They spell names and types plainly (rawjson.Plain), so a search of their text finds each one.
func DecodeRequestBody(body []byte, admit func(values, objects int) error) (map[string]json.RawMessage, error) {
	if admit != nil {
		values, objects, _, err := scanRequestJSON(body, countRequestJSON)
		if err != nil {
			return nil, requestJSONError(err)
		}
		if err := admit(values, objects); err != nil {
			return nil, err
		}
	}
	_, _, fields, err := scanRequestJSON(body, decodeRequestJSON)
	if err != nil {
		return nil, requestJSONError(err)
	}
	rawData := make(map[string]json.RawMessage, len(fields))
	for _, field := range fields {
		rawData[field.name] = rawjson.Plain(field.value)
	}
	return rawData, nil
}

// typedChat, typedResponses and typedMessages decode a request's fields into core's types, and its
// input and tools apart from the rest. A decoded string refers to the whole JSON that it was decoded
// from, and the provider's call keeps the rest until it ends.
func typedChat(fields map[string]json.RawMessage) (*openaiprovider.OpenAIChatRequest, error) {
	request := &openaiprovider.OpenAIChatRequest{}
	err := decodeApart(fields, request.UnmarshalJSON, map[string]any{"messages": &request.Messages, "tools": &request.Tools})
	if err == nil {
		err = decodeClaudeSettings(fields, RouteChat)
	}
	return request, err
}

func typedResponses(fields map[string]json.RawMessage) (*openaiprovider.OpenAIResponsesRequest, error) {
	request := &openaiprovider.OpenAIResponsesRequest{}
	var input any = &request.Input
	if bytes.HasPrefix(bytes.TrimSpace(fields["input"]), []byte("[")) {
		// Core's decoder tries a string first, which copies the input once more.
		input = &request.Input.OpenAIResponsesRequestInputArray
	}
	err := decodeApart(fields, func(rest []byte) error { return sonic.Unmarshal(rest, request) }, map[string]any{"input": input, "tools": &request.Tools})
	if err == nil {
		err = decodeClaudeSettings(fields, RouteResponses)
	}
	return request, err
}

// decodeClaudeSettings holds the settings that OpenAI's formats borrow from Claude's to their types. Core keeps
// them as raw JSON until it writes a body for Claude, which goes without one that does not decode. The own
// context_management of OpenAI's Responses is a list, whose provider reads it.
func decodeClaudeSettings(fields map[string]json.RawMessage, route Route) error {
	for name, value := range map[string]any{
		"context_management": new(anthropicprovider.ContextManagement),
		"task_budget":        new(anthropicprovider.AnthropicTaskBudget),
		"stop_sequences":     new([]string),
		"top_k":              new(int),
	} {
		raw := fields[name]
		if !rawJSONValueSet(raw) || name == "context_management" && route == RouteResponses && rawjson.Kind(raw) == '[' {
			continue
		}
		if err := sonic.Unmarshal(raw, value); err != nil {
			return err
		}
	}
	return nil
}

func typedMessages(fields map[string]json.RawMessage) (*anthropicprovider.AnthropicMessageRequest, error) {
	request := &anthropicprovider.AnthropicMessageRequest{}
	return request, decodeApart(fields, request.UnmarshalJSON, map[string]any{"messages": &request.Messages, "system": &request.System, "tools": &request.Tools,
		// Core would send Claude the list that the gateway reads (modelLists), and knows only the text form of a credit.
		"fallbacks": new(json.RawMessage), "fallback_credit_token": new(json.RawMessage)})
}

// decodeApart decodes the fields that apart names each into its value, after decode has read the
// others together.
func decodeApart(fields map[string]json.RawMessage, decode func([]byte) error, apart map[string]any) error {
	rest := maps.Clone(fields)
	for name := range apart {
		delete(rest, name)
	}
	encoded, err := sonic.Marshal(rest)
	if err == nil {
		err = decode(encoded)
	}
	for name, value := range apart {
		if raw := fields[name]; err == nil && rawJSONValueSet(raw) {
			err = sonic.Unmarshal(raw, value)
		}
	}
	return err
}

// fieldsBytes is the size of a request body with these fields.
func fieldsBytes(fields map[string]json.RawMessage) int {
	size := len("{}")
	for name, value := range fields {
		size += len(name) + len(value) + len(`"":,`)
	}
	return size
}

func requestJSONError(err error) error {
	if RefusedLimit(err) != "" {
		return err
	}
	return ErrInvalidJSON
}

// isJSONObject reports whether a text holds a JSON object within the limits of a request, and with one meaning.
func isJSONObject(text string) bool {
	body := bytes.TrimSpace([]byte(text))
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	_, err := validateRequestJSON(body)
	return err == nil
}

func validateRequestJSON(body []byte) (int, error) {
	values, _, _, err := scanRequestJSON(body, validateJSON)
	return values, err
}

type requestJSONField struct {
	name  string
	value json.RawMessage
}

type requestJSONScanMode uint8

const (
	validateJSON requestJSONScanMode = iota
	countRequestJSON
	decodeRequestJSON
)

func scanRequestJSON(body []byte, mode requestJSONScanMode) (values, objects int, fields []requestJSONField, err error) {
	// The counting pass uses the same syntax/UTF-8/surrogate validation, but
	// defers duplicate-name maps and field retention until their byte charge
	// is admitted. The second pass always rejects duplicate names.
	decoder := jsontext.NewDecoder(bytes.NewBuffer(body), jsontext.AllowDuplicateNames(mode == countRequestJSON))
	request := mode != validateJSON
	captureFields := mode == decodeRequestJSON
	if request && decoder.PeekKind() != '{' {
		return 0, 0, nil, errors.New("expected JSON object")
	}
	// name is the last member name of the request itself, in a buffer that all of them share.
	var name []byte
	start := -1
	for {
		// An empty container at the boundary is valid; its child values are not.
		if decoder.StackDepth() > maxRequestJSONDepth {
			if kind := decoder.PeekKind(); kind != '}' && kind != ']' {
				return 0, 0, nil, errRequestJSONDepthLimit
			}
		}
		depth := decoder.StackDepth()
		container, index := decoder.StackIndex(depth)
		if request && depth == 2 && container == '[' && (string(name) == "messages" || string(name) == "input") && index >= maxRequestMessages && decoder.PeekKind() != ']' {
			return 0, 0, nil, errRequestMessageLimit
		}
		if request && depth == 1 && container == '{' && index%2 == 0 && decoder.PeekKind() == '"' {
			quoted, err := decoder.ReadValue()
			if err == nil {
				name, err = jsontext.AppendUnquote(name[:0], quoted)
			}
			if err != nil {
				return 0, 0, nil, err
			}
			continue
		}
		if captureFields && depth == 1 && container == '{' && index%2 == 1 {
			start = int(decoder.InputOffset())
		}
		token, err := decoder.ReadToken()
		if err != nil {
			return 0, 0, nil, err
		}
		if start >= 0 && decoder.StackDepth() == 1 {
			end := int(decoder.InputOffset())
			// ReadToken has already validated the separator and the entire value.
			value := bytes.TrimLeft(body[start:end:end], ": \r\n\t")
			fields = append(fields, requestJSONField{string(name), value})
			start = -1
		}
		if kind := token.Kind(); kind != '}' && kind != ']' && !(kind == '"' && container == '{' && index%2 == 0) {
			values++
			if kind == '{' || kind == 'n' && container == '[' {
				objects++
			}
			if values > MaxRequestJSONValues {
				return 0, 0, nil, errRequestJSONValueLimit
			}
		}
		if decoder.StackDepth() == 0 {
			break
		}
	}
	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		if err == nil {
			return 0, 0, nil, errors.New("trailing JSON value")
		}
		return 0, 0, nil, err
	}
	return values, objects, fields, nil
}

// jsonTypes are the types of JSON values in the words of OpenAI's errors, each with a small value of it.
var jsonTypes = []struct{ name, sample string }{
	{"a string", `""`}, {"a number", "1.5"}, {"an integer", "1"}, {"a boolean", "true"}, {"an object", "{}"}, {"an array", "[]"},
}

// typesTaken names the types of which a place takes a value.
func typesTaken(takes func(sample json.RawMessage) bool) (taken []string) {
	for _, each := range jsonTypes {
		if (each.name != "an integer" || !slices.Contains(taken, "a number")) && takes(json.RawMessage(each.sample)) {
			taken = append(taken, each.name)
		}
	}
	return taken
}

// invalidField refuses a value that its field does not take, in the words of OpenAI's API. taken are the types that
// the field takes, as jsonTypes names them, where they are known.
func invalidField(path string, value json.RawMessage, taken ...string) APIError {
	got := ""
	switch rawjson.Kind(value) {
	case 0:
		return invalidRequest(path, "Missing required parameter: '"+path+"'.")
	case '"':
		got = "a string"
	case '{':
		got = "an object"
	case '[':
		got = "an array"
	case 't', 'f':
		got = "a boolean"
	case 'n':
		got = "null"
	default:
		if got = "an integer"; bytes.ContainsAny(value, ".eE") {
			got = "a decimal number"
		}
		if slices.Contains(taken, "a number") {
			taken = nil
		}
	}
	if len(taken) == 0 || slices.Contains(taken, got) {
		return invalidRequest(path, "Invalid value for '"+path+"'.")
	}
	return invalidRequest(path, "Invalid type for '"+path+"': expected "+policy.Enumerated(taken, "or")+", but got "+got+" instead.")
}

// unsupportedValue refuses a word that is none of those that its field takes, in the words of OpenAI's API.
func unsupportedValue(path, value string, supported []string) APIError {
	return invalidRequest(path, "Invalid value: '"+value+"'. Supported values are: "+supportedValues(supported)+".")
}

// supportedValues lists the words that a field takes, as OpenAI's API does.
func supportedValues(words []string) string {
	quoted := quotedWords(words)
	if last := len(quoted) - 1; last > 1 {
		return strings.Join(quoted[:last], ", ") + ", and " + quoted[last]
	}
	return policy.Enumerated(quoted, "and")
}

func quotedWords(words []string) []string {
	quoted := make([]string, len(words))
	for index, word := range words {
		quoted[index] = "'" + word + "'"
	}
	return quoted
}

func invalidRequest(path, message string) APIError {
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Message: message, Param: path}
}

const (
	// maxLocatedBytes bounds what the search for an invalid value decodes besides the request itself and the
	// elements of its lists, since it decodes an object once for each of its members. An error past it names the
	// part that the search has reached.
	maxLocatedBytes      = 16 << 20
	maxLocatedFieldDepth = 10
)

// shapeError is a problem that the request's shape finds with a part that does not decode.
type shapeError misfitProblem

func (shapeError) Error() string { return "the request differs from its shape" }

// invalidRequestField names the field that keeps the typed decoding from reading fields of a request on route, whose
// JSON is valid.
func invalidRequestField(route Route, fields map[string]json.RawMessage) APIError {
	return invalidTypedField(fields, func(part map[string]json.RawMessage) (err error) {
		if route == RouteChat {
			_, err = typedChat(part)
		} else {
			_, err = typedResponses(part)
		}
		if err != nil {
			rewrite := false
			if found := requestBodies[route].decoded(part, pass{kinds: true, native: true, rewrite: &rewrite}); found != nil {
				return shapeError(found.problem)
			}
		}
		return err
	})
}

// invalidTypedField names the field that keeps a request of valid JSON from decoding. decode
// decodes a set of fields into the request's type. The search decodes one field
// at a time, then the elements of an array and the members of an object inside the field that
// fails, and names the smallest part without which the rest decodes.
func invalidTypedField(fields map[string]json.RawMessage, decode func(map[string]json.RawMessage) error) APIError {
	left := maxLocatedBytes
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		alone := func(value json.RawMessage) error {
			left -= len(value)
			return decode(map[string]json.RawMessage{name: value})
		}
		left += 2 * len(fields[name]) // The field, and the elements of a list in it.
		if alone(fields[name]) != nil {
			return locateInvalidValue(name, fields[name], alone, &left, 1)
		}
	}
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest,
		Message: "A value in the request has the wrong type."}
}

// locateInvalidValue refuses the smallest part of value that keeps it from decoding.
// decode decodes the field with another value in the place of value, and takes the
// bytes that it decodes from left.
func locateInvalidValue(path string, value json.RawMessage, decode func(json.RawMessage) error, left *int, depth int) APIError {
	if elements, err := rawjson.Array(value); err == nil && depth < maxLocatedFieldDepth && decode(json.RawMessage("[]")) == nil {
		for index, element := range elements {
			alone := func(replacement json.RawMessage) error {
				return decode(slices.Concat([]byte{'['}, replacement, []byte{']'}))
			}
			if *left < 0 {
				break
			}
			if alone(element) != nil {
				return locateInvalidValue(path+"["+strconv.Itoa(index)+"]", element, alone, left, depth+1)
			}
		}
	}
	if members, err := rawjson.Object(value); err == nil && depth < maxLocatedFieldDepth {
		with := func(name string, replacement json.RawMessage) error {
			changed := maps.Clone(members)
			if replacement == nil {
				delete(changed, name)
			} else {
				changed[name] = replacement
			}
			encoded, err := sonic.Marshal(changed)
			if err != nil {
				return err
			}
			return decode(encoded)
		}
		names, isTag := slices.Sorted(maps.Keys(members)), func(name string) bool { return name == "type" || name == "role" }
		decodes := func(name string, replacement json.RawMessage) bool {
			return *left >= 0 && with(name, replacement) == nil
		}
		invalid := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !decodes(name, nil) })
		// An object's type and role decide how its other members decode, so the object can decode
		// without them while another member holds the invalid value.
		if len(invalid) > 1 {
			invalid = slices.DeleteFunc(invalid, isTag)
		}
		// Another member can decide it too, and the object may need the one that holds the invalid value. With a
		// value of the right type in its place, the object decodes.
		if len(invalid) != 1 {
			invalid = slices.DeleteFunc(names, func(name string) bool {
				if isTag(name) {
					return rawjson.Kind(members[name]) == '"'
				}
				return typesTaken(func(sample json.RawMessage) bool { return decodes(name, sample) }) == nil
			})
		}
		if *left >= 0 && len(invalid) == 1 {
			name := invalid[0]
			return locateInvalidValue(path+"."+name, members[name], func(replacement json.RawMessage) error { return with(name, replacement) }, left, depth+1)
		}
	}
	return invalidField(path, value, typesTaken(func(sample json.RawMessage) bool {
		if *left < 0 {
			return false
		}
		switch err := decode(sample); err {
		case shapeError(missingTag):
			return sample[0] == '{' // An object goes there, with a member that this one lacks.
		case shapeError(unknownTag):
			return sample[0] == '"' // A text goes there, but one of a few words.
		default:
			return err == nil
		}
	})...)
}

func rawIntValue(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var value int
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return 0, false
	}
	return value, true
}

func rawStringListValue(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	var values []string
	if err := sonic.Unmarshal(raw, &values); err != nil {
		return nil, false
	}
	return values, true
}

func rawStringValue(raw json.RawMessage) string {
	value, _ := rawjson.String(raw)
	return value
}

func rawInteger(raw json.RawMessage) (int, bool) {
	var value int
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return 0, false
	}
	return value, true
}

// rawIntegerBeyondRange gives the sign of raw when it is a JSON integer that an int cannot hold:
// 1 above math.MaxInt, -1 below math.MinInt, and 0 for every other value.
func rawIntegerBeyondRange(raw json.RawMessage) int {
	text := string(bytes.TrimSpace(raw))
	if strings.Trim(strings.TrimPrefix(text, "-"), "0123456789") != "" {
		return 0
	}
	if _, err := strconv.Atoi(text); !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	if strings.HasPrefix(text, "-") {
		return -1
	}
	return 1
}

func copyRawRequestData(source map[string]json.RawMessage) map[string]json.RawMessage {
	if source == nil {
		return nil
	}
	copy := make(map[string]json.RawMessage, len(source))
	maps.Copy(copy, source)
	return copy
}

// cloneParameters copies a request's fields except the one that holds its input.
func cloneParameters(fields map[string]json.RawMessage) map[string]json.RawMessage {
	parameters := maps.Clone(fields)
	delete(parameters, "messages")
	delete(parameters, "input")
	return cloneFields(parameters)
}

func cloneFields(fields map[string]json.RawMessage) map[string]json.RawMessage {
	clone := make(map[string]json.RawMessage, len(fields))
	for name, value := range fields {
		clone[strings.Clone(name)] = bytes.Clone(value)
	}
	return clone
}

func rawJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func rawJSONFalse(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("false"))
}

func rawJSONTrue(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("true"))
}

// rawJSONTextFormat reports a plain-text output format, every provider's
// default.
func rawJSONTextFormat(raw json.RawMessage) bool {
	var format map[string]json.RawMessage
	return json.Unmarshal(raw, &format) == nil && len(format) == 1 && rawStringValue(format["type"]) == "text"
}

func rawJSONNullOrEmptyArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]"))
}

func rawJSONNullOrEmptyString(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`))
}

// rawObjectValue reads a JSON object as the gateway's request checks do: null reads as an empty
// object, and a repeated member name fails.
func rawObjectValue(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, true
	}
	object, err := rawjson.Object(raw)
	return object, err == nil
}
