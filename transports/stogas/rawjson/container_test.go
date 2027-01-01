package rawjson

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"reflect"
	"regexp"
	"testing"
)

// spelledName finds an escape that spells a letter, a digit or an underscore.
var spelledName = regexp.MustCompile(`(^|[^\\])(\\\\)*\\u00(3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa]|5[Ff])`)

func decoded(t *testing.T, source []byte) any {
	decoder := json.NewDecoder(bytes.NewReader(source))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestContainersRefuseWhatTheyCannotSplit(t *testing.T) {
	for _, source := range []string{``, `null`, `{}`, `[`, `[1`, `[1,`, `[1,]`, `[1 2]`, `[1] {}`, `["a]`} {
		if _, err := Array([]byte(source)); err == nil {
			t.Errorf("accepted array %s", source)
		}
	}
	for _, source := range []string{``, `null`, `[]`, `{`, `{"x"`, `{"x"}`, `{"x":`, `{"x":1`, `{"x":1,}`, `{x:1}`, `{1:1}`, `{} []`, `{"x":1,"x":2}`, `{"x":1,"\u0078":2}`} {
		if _, err := Object([]byte(source)); err == nil {
			t.Errorf("accepted object %s", source)
		}
	}
}

func TestMembersAreFoundAtAnyDepth(t *testing.T) {
	source := []byte(` [{"mark":{"of":"the parent"},"children":[
		{"mark" : ["a child"]},
		["mark",{"mark":null}]
	]},
	{"label":"mark","content":"{\"mark\":1}","quoted \"mark":2,"quoted \\":{"mark":"\"mark\":3"}},
	{"marks":4,"a mark":5,"Mark":6}] `)
	var got []string
	for _, value := range Members(source, "mark") {
		got = append(got, string(value))
	}
	if want := []string{`{"of":"the parent"}`, `["a child"]`, `null`, `"\"mark\":3"`}; !reflect.DeepEqual(got, want) {
		t.Fatalf("members %q, want %q", got, want)
	}
}

// A whole string counts, whether it is a name or a value, and nothing that a text only quotes.
func TestHoldsFindsWholeStrings(t *testing.T) {
	for source, want := range map[string]bool{
		`"file"`: true, `{"file":1}`: true, `[{"type":"input_image"}]`: true, "{\n\t\"type\" : \"file\"\n}": true,
		`["C:\\","file"]`: true, `{"a \"name\"":["","file"]}`: true,
		``: false, `"`: false, `""`: false, `"file`: false, `file`: false, `["files","a file","File","input_image_mask"]`: false,
		`["a \"file\" in a text"]`: false, `["\\\"file\\\""]`: false,
	} {
		if Holds([]byte(source), "input_image", "file") != want {
			t.Errorf("%s: holds = %v", source, !want)
		}
	}
}

func TestValuesCountsWhatEachContainerHolds(t *testing.T) {
	for source, want := range map[string][2]int{
		``: {}, ` `: {}, `null`: {1, 0}, ` -2.5e+3 `: {1, 0}, `[]`: {1, 0}, `{}`: {1, 1},
		`"a\\\"b\\\\"`: {1, 0}, `"[1,{\"a\":2}]"`: {1, 0}, `["a:b","{","]"]`: {4, 0},
		`[1,-2, true ,"x",null]`:                    {6, 0},
		`{"a":{"b":[{}, [ ]]},"c\"d" : "","e":[0]}`: {8, 3},
	} {
		if values, objects := Values([]byte(source)); values != want[0] || objects != want[1] {
			t.Errorf("%s holds %d values and %d objects, want %d", source, values, objects, want)
		}
	}
}

// Equal containers are equal bytes, whatever order a map gives its names in, and values stay as they were written.
func TestEncodeWritesNamesInOrder(t *testing.T) {
	const written = `[{"a":1e2,"b":"<é>","c":[{"z":null,"y":" "}],"d":{},"e":true,"f":"","g":0,"h":-0,"i":[ ]},7]`
	for range 20 {
		values, err := Array([]byte(written))
		if err != nil {
			t.Fatal(err)
		}
		object, err := Object(values[0])
		if err != nil {
			t.Fatal(err)
		}
		if values[0], err = Encode(object); err != nil {
			t.Fatal(err)
		}
		if got, err := Encode(values); string(got) != written || err != nil {
			t.Fatalf("encoded %s, %v", got, err)
		}
	}
}

func TestPlainSpellsNamesAsThemselves(t *testing.T) {
	for source, want := range map[string]string{
		`{"t\u0079pe":"\u006D\u0063p\u005f\u0063all"}`:   `{"type":"mcp_call"}`,
		`["\u0030\u0039\u0041\u005A\u0061\u007A"]`:       `["09AZaz"]`,
		`["\\\u0061","\\\\\u0062"]`:                      `["\\a","\\\\b"]`,
		`["\\u0061","\\\\u0062","\\u00"]`:                `["\\u0061","\\\\u0062","\\u00"]`,
		`["\u0022\u005c\u002f\u003c\u0000\u00e9\u0161"]`: `["\u0022\u005c\u002f\u003c\u0000\u00e9\u0161"]`,
	} {
		if got := Plain([]byte(source)); string(got) != want {
			t.Errorf("%s reads %s, want %s", source, got, want)
		}
	}
}

// Whatever valid JSON the gateway took in splits into the values that a decoder reads, which share
// the source's bytes and cannot grow into them. Other input never reads or changes anything outside
// the source.
func FuzzContainersHoldTheValuesOfValidJSON(f *testing.F) {
	for _, source := range []string{` {"nested": [null, {"text":"\u00e9🙂"}], "number": 1e999999999 } `, ` ["", [], {"escaped\"key":false}, "\\", "]" ] `, `[]`, `{}`, `"\ud83d\ude42 \"quoted\""`, `"plain"`, `{"t\u0079pe":"\\\u0061\\u0062"}`,
		`[{"x":1,"x":2}]`, `["a`, `{"a":[}`, `{"a":fal`} {
		f.Add([]byte(source))
	}
	f.Fuzz(func(t *testing.T, source []byte) {
		before := bytes.Clone(source)
		// This refuses invalid UTF-8 and a repeated name too, as the gateway does for a request.
		valid := jsontext.Value(source).IsValid()
		trimmed := bytes.TrimLeft(source, " \t\r\n")
		array, err := Array(source)
		if valid {
			var reference []json.RawMessage
			if (err == nil) != (trimmed[0] == '[') || err == nil && (json.Unmarshal(source, &reference) != nil || !reflect.DeepEqual(array, reference)) {
				t.Fatalf("array %q, want %q (%v)", array, reference, err)
			}
		}
		for _, value := range array {
			_ = append(value, '!')
		}
		object, err := Object(source)
		if valid {
			var reference map[string]json.RawMessage
			if (err == nil) != (trimmed[0] == '{') || err == nil && (json.Unmarshal(source, &reference) != nil || !reflect.DeepEqual(object, reference)) {
				t.Fatalf("object %q, want %q (%v)", object, reference, err)
			}
		}
		for _, value := range object {
			_ = append(value, '!')
		}
		if valid {
			var reference string
			want := trimmed[0] == '"' && json.Unmarshal(source, &reference) == nil
			if text, ok := String(source); ok != want || text != reference {
				t.Fatalf("string %q %t, want %q %t", text, ok, reference, want)
			}
		}
		if valid {
			if plain := Plain(source); spelledName.Match(plain) || !reflect.DeepEqual(decoded(t, plain), decoded(t, source)) {
				t.Fatalf("%q reads %q", source, plain)
			}
		}
		if !bytes.Equal(source, before) {
			t.Fatal("reading or appending to a value changed the source")
		}
	})
}
