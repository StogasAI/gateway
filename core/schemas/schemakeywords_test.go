package schemas

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/maximhq/bifrost/core/internal/memtest"
)

// A schema keeps every keyword that the client wrote, in the client's order, including those
// that no field of the struct holding it names.
const keywordSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","minProperties":1,` +
	`"properties":{"a":{"type":"string"}},"patternProperties":{"^x-":{"type":"string"}},"required":["a"],` +
	`"additionalProperties":false,"x-vendor":{"k":[1,2.50]}}`

func TestToolParametersKeepEveryKeyword(t *testing.T) {
	var tool ChatTool
	if err := Unmarshal([]byte(`{"type":"function","function":{"name":"f","parameters":`+keywordSchema+`}}`), &tool); err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]*ToolFunctionParameters{
		"decoded": tool.Function.Parameters,
		"copied":  DeepCopyToolFunctionParameters(tool.Function.Parameters),
	} {
		encoded, err := MarshalSorted(params)
		if err != nil {
			t.Fatal(err)
		}
		if string(encoded) != keywordSchema {
			t.Fatalf("%s parameters = %s", name, encoded)
		}
	}
}

func TestResponsesSchemasKeepEveryKeyword(t *testing.T) {
	var text ResponsesTextConfig
	if err := Unmarshal([]byte(`{"format":{"type":"json_schema","name":"answer","schema":`+keywordSchema+`,"strict":true}}`), &text); err != nil {
		t.Fatal(err)
	}
	encoded, err := MarshalSorted(text.Format.JSONSchema)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != keywordSchema {
		t.Fatalf("schema = %s", encoded)
	}
	if raw := text.Format.JSONSchema.RawSchemaJSON(); string(raw) != keywordSchema {
		t.Fatalf("raw schema = %s", raw)
	}

	// A Responses request served through Chat Completions sends the same schema.
	chat := ChatResponseFormatFromResponsesFormat(text.Format)
	want := `{"type":"json_schema","json_schema":{"name":"answer","schema":` + keywordSchema + `,"strict":true}}`
	if got := string((*chat).(json.RawMessage)); got != want {
		t.Fatalf("response_format = %s", got)
	}

	// A Chat Completions request served through Responses keeps it too.
	format := ResponsesTextConfigFormatFromChatResponseFormat(chat)
	if encoded, err := MarshalSorted(format.JSONSchema); err != nil || string(encoded) != keywordSchema {
		t.Fatalf("converted schema = %s, %v", encoded, err)
	}
	schema, err := MarshalSorted(format.JSONSchema.ToMap())
	if err != nil || string(schema) != keywordSchema {
		t.Fatalf("schema map = %s, %v", schema, err)
	}

	// A schema decoded without its order keeps its other keywords in sorted order.
	fromMap := JSONSchemaFromMap(map[string]interface{}{"type": "object", "x-b": true, "x-a": "a"})
	if encoded, err := MarshalSorted(fromMap); err != nil || string(encoded) != `{"type":"object","x-a":"a","x-b":true}` {
		t.Fatalf("map schema = %s, %v", encoded, err)
	}
}

// A float would round the limits of a 64-bit integer, which generators write into schemas, and a large ID.
func TestSchemasKeepTheirNumbers(t *testing.T) {
	const numbers = `{"type":"object","properties":{"id":{"type":"integer","minimum":-9223372036854775808,"maximum":18446744073709551615,` +
		`"enum":[9007199254740993,1e3]},"share":{"type":"number","multipleOf":0.10,"maximum":100}}}`
	var tool ChatTool
	if err := Unmarshal([]byte(`{"type":"function","function":{"name":"f","parameters":`+numbers+`}}`), &tool); err != nil {
		t.Fatal(err)
	}
	for name, parameters := range map[string]*ToolFunctionParameters{
		"decoded": tool.Function.Parameters, "copied": DeepCopyToolFunctionParameters(tool.Function.Parameters),
	} {
		if encoded, err := MarshalSorted(parameters); err != nil || string(encoded) != numbers {
			t.Errorf("%s parameters = %s, %v", name, encoded, err)
		}
	}
}

// The fields for the root of a schema hold no choice of numbers and no number that a float would change.
func TestSchemasKeepInexactValuesAtTheirRoot(t *testing.T) {
	for _, written := range []string{
		`{"enum":[1,"two",null],"description":"One of them."}`,
		`{"type":"integer","minimum":-9223372036854775808,"maximum":9223372036854775807,"default":1.0}`,
		`{"type":"array","minItems":1.0,"maxItems":1e2,"items":{"type":"string"}}`,
		`{"type":"string","minLength":2.0,"maxLength":2E1,"title":"A name"}`,
	} {
		var schema ResponsesTextConfigFormatJSONSchema
		if err := Unmarshal([]byte(written), &schema); err != nil {
			t.Fatal(err)
		}
		for name, schema := range map[string]*ResponsesTextConfigFormatJSONSchema{"decoded": &schema, "from a map": JSONSchemaFromMap([]byte(written))} {
			if encoded, err := MarshalSorted(schema); err != nil || string(encoded) != written {
				t.Errorf("%s schema = %s, %v", name, encoded, err)
			}
		}
	}
}

// Each spelling of a keyword is a member of its own, and a client can write a million of them.
func TestManySpellingsOfAKeywordAreLinear(t *testing.T) {
	memtest.AssertAllocScalingWith(t, memtest.Config{Base: 1000}, func(n int) []byte {
		schema := []byte(`{"type":"object"`)
		for i := 1; i <= n; i++ {
			name := []byte("additionalProperties")
			for letter := range name {
				name[letter] ^= byte(i>>letter&1) << 5
			}
			schema = fmt.Appendf(schema, `,%q:1.10`, name)
		}
		return append(schema, '}')
	}, func(schema []byte) { takeInexact(schema) })
}

// A tool can answer with an object, which goes on as the text that the client wrote, also where it holds the
// address of an image. An object that holds nothing else is a screenshot.
func TestAnObjectAsAToolsOutputStaysAsWritten(t *testing.T) {
	for written, want := range map[string]string{
		`{"open": true, "id": 1234567890123456789, "at": 1.10}`:              `{"open":true,"id":1234567890123456789,"at":1.10}`,
		`{"image_url": "https://a.example/plot.png", "caption": "Two bars"}`: `{"image_url":"https://a.example/plot.png","caption":"Two bars"}`,
		`{"file_id": "file-1", "ok": true}`:                                  `{"file_id":"file-1","ok":true}`,
		`{"image_url": "https://a.example/screen.png", "detail": "high"}`:    ``,
	} {
		var output ResponsesToolMessageOutputStruct
		if err := Unmarshal([]byte(written), &output); err != nil {
			t.Fatal(err)
		}
		if text := output.ResponsesToolCallOutputStr; want == "" {
			if output.ResponsesComputerToolCallOutput == nil {
				t.Errorf("%s is no screenshot", written)
			}
		} else if text == nil || *text != want {
			t.Errorf("%s = %v", written, text)
		}
	}
}

// A schema without a root type stays without one: Gemini takes such a schema and refuses an empty type.
func TestToolParametersWithoutATypeStateNone(t *testing.T) {
	const untyped = `{"properties":{"a":{"type":"string"}},"required":["a"]}`
	var tool ChatTool
	if err := Unmarshal([]byte(`{"type":"function","function":{"name":"f","parameters":`+untyped+`}}`), &tool); err != nil {
		t.Fatal(err)
	}
	if encoded, err := MarshalSorted(tool.Function.Parameters); err != nil || string(encoded) != untyped {
		t.Fatalf("parameters = %s, %v", encoded, err)
	}
}

// A schema that is no object has no keywords, and of members with the same name the last counts,
// as the decoder keeps it.
func TestSchemaKeywordsOfOddSchemas(t *testing.T) {
	var tool ChatTool
	if err := Unmarshal([]byte(`{"type":"function","function":{"name":"f","parameters":"null"}}`), &tool); err != nil {
		t.Fatal(err)
	}
	if encoded, err := MarshalSorted(tool); err != nil || !json.Valid(encoded) {
		t.Fatalf("tool = %s, %v", encoded, err)
	}
	var text ResponsesTextConfig
	if err := Unmarshal([]byte(`{"format":{"type":"json_schema","name":"a","schema":{"type":"object","x-a":1,"x-a":2}}}`), &text); err != nil {
		t.Fatal(err)
	}
	if encoded, err := MarshalSorted(text.Format.JSONSchema); err != nil || string(encoded) != `{"type":"object","x-a":2}` {
		t.Fatalf("schema = %s, %v", encoded, err)
	}
}
