package rawjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"iter"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/bytedance/sonic/decoder"
)

// Array and Object split a container into its values, which borrow the source: callers must not
// change either while the other is in use. Keeping the original bytes avoids copying whole prompts
// at each layer of a request.
//
// The source is JSON that was valid when the gateway took it in, such as any part of a request's
// body (catalog.DecodeRequestBody), or that the gateway wrote itself. So a step that walks a
// request finds only where each value ends, instead of checking its text again at every layer. Of
// other input they refuse what they cannot split, and a name that an object holds twice, but not
// what is wrong inside a value.
func Array(source []byte) ([]json.RawMessage, error) {
	values := make([]json.RawMessage, 0)
	err := split(source, '[', ']', func(at int) (int, error) {
		value, end, err := next(source, at)
		values = append(values, value)
		return end, err
	})
	if err != nil {
		return nil, err
	}
	return values, nil
}

func Object(source []byte) (map[string]json.RawMessage, error) {
	values := make(map[string]json.RawMessage)
	err := split(source, '{', '}', func(at int) (int, error) {
		quoted, end, err := next(source, at)
		if err != nil {
			return 0, err
		}
		name, ok := String(quoted)
		if at = skipSpace(source, end); !ok || at == len(source) || source[at] != ':' {
			return 0, errors.New("expected a member name")
		}
		value, end, err := next(source, at+1)
		if err != nil {
			return 0, err
		}
		if _, held := values[name]; held {
			return 0, errors.New("duplicate member name")
		}
		values[name] = value
		return end, nil
	})
	if err != nil {
		return nil, err
	}
	return values, nil
}

// sorted writes the members of a map in the order of their names.
var sorted = sonic.Config{SortMapKeys: true}.Froze()

// Encode writes the containers that Array and Object split. It writes the names of an object in order, so equal
// values are equal bytes: a screening service is asked once about what several providers would get alike.
func Encode(container any) (json.RawMessage, error) { return sorted.Marshal(container) }

// Fields and Items give the members of an object and the elements of an array in their order, under the same
// rule and without a container for them. Of a value of another kind they give none.
func Fields(source []byte) iter.Seq2[string, json.RawMessage] {
	return func(yield func(string, json.RawMessage) bool) {
		_ = split(source, '{', '}', func(at int) (int, error) {
			quoted, end, err := next(source, at)
			if err != nil {
				return 0, err
			}
			name, _ := String(quoted)
			value, end, err := next(source, skipSpace(source, end)+1)
			if err == nil && !yield(name, value) {
				err = errStopped
			}
			return end, err
		})
	}
}

func Items(source []byte) iter.Seq2[int, json.RawMessage] {
	return func(yield func(int, json.RawMessage) bool) {
		index := 0
		_ = split(source, '[', ']', func(at int) (int, error) {
			value, end, err := next(source, at)
			if err == nil && !yield(index, value) {
				err = errStopped
			}
			index++
			return end, err
		})
	}
}

var errStopped = errors.New("the reader stopped")

// Kind is the first character of a value, which tells its kind, or 0 where there is none.
func Kind(source []byte) byte {
	if at := skipSpace(source, 0); at < len(source) {
		return source[at]
	}
	return 0
}

// String returns the text of a JSON string under the same rule, and false for any other value.
func String(source []byte) (string, bool) {
	source = bytes.TrimSpace(source)
	if len(source) < 2 || source[0] != '"' {
		return "", false
	}
	if text := string(source[1 : len(source)-1]); strings.IndexByte(text, '\\') < 0 {
		return text, true
	}
	var text string
	return text, sonic.Unmarshal(source, &text) == nil
}

// Plain spells the letters, digits and underscores of JSON's strings as themselves. JSON can spell
// them with \u escapes too, which no ordinary encoder writes, and without such an escape a search of
// the text finds every name and type that the JSON holds. It returns a source that has none.
func Plain(source []byte) []byte {
	var plain []byte
	copied := 0
	for at := 0; ; at++ {
		found := bytes.Index(source[at:], []byte(`\u00`))
		if found < 0 {
			break
		}
		if at += found; escaped(source, at) {
			continue
		}
		code, err := strconv.ParseUint(string(source[at+4:at+6]), 16, 8)
		if letter := byte(code); err == nil && (letter == '_' || '0' <= letter && letter <= '9' || 'A' <= letter&^0x20 && letter&^0x20 <= 'Z') {
			plain = append(append(plain, source[copied:at]...), letter)
			copied = at + 6
		}
	}
	if copied == 0 {
		return source
	}
	return append(plain, source[copied:]...)
}

// Holds reports whether one of the texts is a name or a string of its own, at any depth of JSON that spells them
// plainly.
func Holds(source []byte, texts ...string) bool {
	return find(source, 0, texts...) > 0
}

// Members returns the value of each member with a name, at any depth of JSON that spells its names
// plainly.
func Members(source []byte, name string) []json.RawMessage {
	var values []json.RawMessage
	for at := 0; ; {
		if at = find(source, at, name); at == 0 {
			return values
		}
		if at = skipSpace(source, at); at == len(source) || source[at] != ':' {
			continue
		}
		if value, _, err := next(source, at+1); err == nil {
			values = append(values, value)
		}
	}
}

// find returns where the next string that is one of the texts ends, from a place on, or 0. It goes from quote to quote
// and looks for all of them at once. bytes.Index needs a pass for each, and a slow one, because it leaves its fast
// search at the many quotes that open a body.
func find(source []byte, at int, texts ...string) int {
	for {
		quote := bytes.IndexByte(source[at:], '"')
		if quote < 0 {
			return 0
		}
		at += quote + 1
		if at > 1 && source[at-2] == '\\' {
			continue // A text has a backslash before each of its quotes, and no string starts behind one.
		}
		for _, text := range texts {
			if end := at + len(text); end < len(source) && source[end] == '"' && string(source[at:end]) == text {
				return end + 1
			}
		}
	}
}

// Values counts the values that the source holds at any depth, containers among them and names not, and the
// objects among them.
func Values(source []byte) (values, objects int) {
	scalar := false
	for at := 0; at < len(source); at++ {
		switch source[at] {
		case '"':
			values++
			for at++; at < len(source) && source[at] != '"'; at++ {
				if source[at] == '\\' {
					at++
				}
			}
			scalar = false
		case '{', '[':
			if values++; source[at] == '{' {
				objects++
			}
			scalar = false
		case ':':
			values-- // The string before it was a name.
			scalar = false
		case '}', ']', ',', ' ', '\n', '\r', '\t':
			scalar = false
		default:
			if !scalar {
				values++
			}
			scalar = true
		}
	}
	return values, objects
}

// escaped reports whether a backslash escapes the character at a place of a JSON string.
func escaped(source []byte, at int) bool {
	return (at-len(bytes.TrimRight(source[:at], `\`)))%2 == 1
}

// split calls read at the start of each value or member between open and close, and read returns
// where it ends.
func split(source []byte, open, close byte, read func(at int) (int, error)) error {
	at := skipSpace(source, 0)
	if at == len(source) || source[at] != open {
		return errors.New("expected another JSON value")
	}
	if at = skipSpace(source, at+1); at < len(source) && source[at] == close {
		return finish(source, at+1)
	}
	for {
		end, err := read(at)
		if err != nil {
			return err
		}
		if at = skipSpace(source, end); at < len(source) && source[at] == ',' {
			at++
			continue
		}
		if at == len(source) || source[at] != close {
			return errors.New("expected the end of a JSON container")
		}
		return finish(source, at+1)
	}
}

func finish(source []byte, at int) error {
	if skipSpace(source, at) != len(source) {
		return errors.New("trailing JSON value")
	}
	return nil
}

// next returns the value that follows at, and where it ends. Skip puts the end of a literal that is
// cut off, such as fal, after the source.
func next(source []byte, at int) (json.RawMessage, int, error) {
	start, end := decoder.Skip(source[at:])
	if start < 0 || at+end > len(source) {
		return nil, 0, errors.New("expected a JSON value")
	}
	return source[at+start : at+end : at+end], at + end, nil
}

func skipSpace(source []byte, at int) int {
	for at < len(source) && (source[at] == ' ' || source[at] == '\n' || source[at] == '\r' || source[at] == '\t') {
		at++
	}
	return at
}
