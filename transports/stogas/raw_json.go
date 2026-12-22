package stogas

import (
	"bytes"
	"encoding/json"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// The readers of one value of a request's raw JSON, which policies and adapters check before core
// decodes the request. An absent value is empty, and JSON null is a value that is not set.

func rawJSONIsNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func rawJSONValueSet(raw json.RawMessage) bool {
	return len(raw) > 0 && !rawJSONIsNull(raw)
}

// rawJSONEmptyArray reports an array without elements.
func rawJSONEmptyArray(raw json.RawMessage) bool {
	var elements []json.RawMessage
	return len(raw) > 0 && sonic.Unmarshal(raw, &elements) == nil && elements != nil && len(elements) == 0
}

func rawBool(raw json.RawMessage) bool {
	var value bool
	return sonic.Unmarshal(raw, &value) == nil && value
}

// rawStringValue reads a string, and a null as an empty one.
func rawStringValue(raw json.RawMessage) (string, bool) {
	if rawJSONIsNull(raw) {
		return "", true
	}
	return rawjson.String(raw)
}

func rawString(raw json.RawMessage) string {
	value, _ := rawStringValue(raw)
	return value
}

func rawIntegerValue(raw json.RawMessage) (int, bool) {
	var value int
	if len(raw) == 0 || sonic.Unmarshal(raw, &value) != nil {
		return 0, false
	}
	return value, true
}

// rawInteger reads an integer field that a request may leave out, and refuses another value.
func rawInteger(raw json.RawMessage, name string) (int, bool, error) {
	if len(raw) == 0 {
		return 0, false, nil
	}
	value, ok := rawIntegerValue(raw)
	if !ok {
		return 0, true, invalidRequest(name + " must be an integer")
	}
	return value, true, nil
}

// rawObject reads an object's members, and reports a null as a valid value without members.
func rawObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	if rawJSONIsNull(raw) {
		return nil, true
	}
	object, err := rawjson.Object(raw)
	return object, err == nil
}
