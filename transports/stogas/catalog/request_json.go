package catalog

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"

	"github.com/bytedance/sonic"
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
	errRequestMessageLimit   = APIError{StatusCode: http.StatusRequestEntityTooLarge, Type: ErrorTypeInvalidRequest, Message: "Request exceeds the messages/input item limit"}
	errRequestJSONValueLimit = APIError{StatusCode: http.StatusRequestEntityTooLarge, Type: ErrorTypeInvalidRequest, Message: "Request exceeds the JSON structure limit"}
)

// admit, when supplied, reserves the decoded JSON structure before duplicate-name
// bookkeeping, request fields or typed message arrays are materialized. It
// receives the number of JSON values, including containers; member names and
// string contents are not values.
// Values borrow body storage; callers may replace fields but must not mutate it.
// They spell names and types plainly (rawjson.Plain), so a search of their text finds each one.
func DecodeRequestBody(body []byte, admit func(int) error) (map[string]json.RawMessage, error) {
	if admit != nil {
		values, _, err := scanRequestJSON(body, countRequestJSON)
		if err != nil {
			return nil, requestJSONError(err)
		}
		if err := admit(values); err != nil {
			return nil, err
		}
	}
	_, fields, err := scanRequestJSON(body, decodeRequestJSON)
	if err != nil {
		return nil, requestJSONError(err)
	}
	rawData := make(map[string]json.RawMessage, len(fields))
	for _, field := range fields {
		rawData[field.name] = rawjson.Plain(field.value)
	}
	return rawData, nil
}

func requestJSONError(err error) error {
	if errors.Is(err, errRequestMessageLimit) || errors.Is(err, errRequestJSONValueLimit) {
		return err
	}
	return ErrInvalidJSON
}

// ValidateJSONObjectText applies the request JSON ambiguity and resource limits
// to an object encoded inside a string, such as function-call arguments.
func ValidateJSONObjectText(value string) bool {
	body := bytes.TrimSpace([]byte(value))
	if len(body) == 0 || body[0] != '{' {
		return false
	}
	_, err := validateRequestJSON(body)
	return err == nil
}

func validateRequestJSON(body []byte) (int, error) {
	values, _, err := scanRequestJSON(body, validateJSON)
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

func scanRequestJSON(body []byte, mode requestJSONScanMode) (int, []requestJSONField, error) {
	// The counting pass uses the same syntax/UTF-8/surrogate validation, but
	// defers duplicate-name maps and field retention until their byte charge
	// is admitted. The second pass always rejects duplicate names.
	decoder := jsontext.NewDecoder(bytes.NewBuffer(body), jsontext.AllowDuplicateNames(mode == countRequestJSON))
	request := mode != validateJSON
	captureFields := mode == decodeRequestJSON
	if request && decoder.PeekKind() != '{' {
		return 0, nil, errors.New("expected JSON object")
	}
	values := 0
	var fields []requestJSONField
	var name string
	start := -1
	for {
		// An empty container at the boundary is valid; its child values are not.
		if decoder.StackDepth() > maxRequestJSONDepth {
			if kind := decoder.PeekKind(); kind != '}' && kind != ']' {
				return 0, nil, errors.New("JSON nesting exceeds limit")
			}
		}
		depth := decoder.StackDepth()
		container, index := decoder.StackIndex(depth)
		if request && depth == 2 && container == '[' && (name == "messages" || name == "input") && index >= maxRequestMessages && decoder.PeekKind() != ']' {
			return 0, nil, errRequestMessageLimit
		}
		if captureFields && depth == 1 && container == '{' && index%2 == 1 {
			start = int(decoder.InputOffset())
		}
		token, err := decoder.ReadToken()
		if err != nil {
			return 0, nil, err
		}
		if request && depth == 1 && container == '{' && index%2 == 0 && token.Kind() == '"' {
			name = token.String()
		}
		if start >= 0 && decoder.StackDepth() == 1 {
			end := int(decoder.InputOffset())
			// ReadToken has already validated the separator and the entire value.
			value := bytes.TrimLeft(body[start:end:end], ": \r\n\t")
			fields = append(fields, requestJSONField{name, value})
			start = -1
		}
		if kind := token.Kind(); kind != '}' && kind != ']' && !(kind == '"' && container == '{' && index%2 == 0) {
			values++
			if values > MaxRequestJSONValues {
				return 0, nil, errRequestJSONValueLimit
			}
		}
		if decoder.StackDepth() == 0 {
			break
		}
	}
	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		if err == nil {
			return 0, nil, errors.New("trailing JSON value")
		}
		return 0, nil, err
	}
	return values, fields, nil
}

// invalidField refuses a field whose JSON is valid but which holds a value that the request does
// not take there, such as a number where a string goes.
func invalidField(path string) APIError {
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest,
		Message: path + " has an invalid type or value", Param: path}
}

const (
	// maxLocatedRequestBytes bounds the body in which the gateway looks for an invalid field. The
	// search decodes parts of the body again, so a larger body gets the error without a name.
	maxLocatedRequestBytes = 1 << 20
	maxLocatedFieldDepth   = 6
)

// invalidTypedField names the field that keeps a request of valid JSON from decoding. decodes
// reports whether a set of fields decodes into the request's type. The search decodes one field
// at a time, then the elements of an array and the members of an object inside the field that
// fails, and names the smallest part without which the rest decodes.
func invalidTypedField(fields map[string]json.RawMessage, size int, decodes func(map[string]json.RawMessage) bool) APIError {
	unnamed := APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest,
		Message: "A request field has an invalid type or value"}
	if size > maxLocatedRequestBytes {
		return unnamed
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		alone := func(value json.RawMessage) bool { return decodes(map[string]json.RawMessage{name: value}) }
		if !alone(fields[name]) {
			return invalidField(locateInvalidValue(name, fields[name], alone, 1))
		}
	}
	return unnamed
}

// locateInvalidValue returns the path of the smallest part of value that keeps it from decoding.
// decodes reports whether the field decodes with another value in the place of value.
func locateInvalidValue(path string, value json.RawMessage, decodes func(json.RawMessage) bool, depth int) string {
	if depth == maxLocatedFieldDepth {
		return path
	}
	if elements, err := rawjson.Array(value); err == nil {
		for index, element := range elements {
			alone := func(replacement json.RawMessage) bool {
				return decodes(slices.Concat([]byte{'['}, replacement, []byte{']'}))
			}
			if !alone(element) {
				return locateInvalidValue(path+"["+strconv.Itoa(index)+"]", element, alone, depth+1)
			}
		}
		return path
	}
	members, err := rawjson.Object(value)
	if err != nil {
		return path
	}
	with := func(name string, replacement json.RawMessage) bool {
		changed := maps.Clone(members)
		if replacement == nil {
			delete(changed, name)
		} else {
			changed[name] = replacement
		}
		encoded, err := sonic.Marshal(changed)
		return err == nil && decodes(encoded)
	}
	var invalid []string
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if with(name, nil) {
			invalid = append(invalid, name)
		}
	}
	// An object's type and role decide how its other members decode, so the object can decode
	// without them while another member holds the invalid value.
	if len(invalid) > 1 {
		invalid = slices.DeleteFunc(invalid, func(name string) bool { return name == "type" || name == "role" })
	}
	if len(invalid) != 1 {
		return path
	}
	name := invalid[0]
	return locateInvalidValue(path+"."+name, members[name], func(replacement json.RawMessage) bool { return with(name, replacement) }, depth+1)
}
