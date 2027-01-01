package redaction

import (
	"bytes"
	"cmp"
	"encoding/json"
	"hash/fnv"
	"strconv"
	"strings"

	"github.com/tidwall/gjson"
)

const (
	// maxPlaceholderBytes bounds the name of a numbered placeholder: the longest name and a number.
	maxPlaceholderBytes = 64
	// maxBracketBackslashes is how many backslashes the escape of a bracket has in a document that
	// stands in a string of another, and so on, maxNestedDocuments deep.
	maxBracketBackslashes = 1 << (maxNestedDocuments - 1)
	// restoredValueBytes is what one value takes beside its own bytes: an entry in each map.
	restoredValueBytes = 192
)

// Restorer holds the values that the restoring redactions of one request replaced, each under
// its numbered placeholder, such as <EMAIL_ADDRESS_1>. A value keeps its number through the
// request, so the provider can tell two values apart, and the same conversation numbers its
// values the same way on every turn, because the walk reads its text in the same order. The
// values never leave the gateway: they go back only into the response of the same request.
type Restorer struct {
	// placeholders are the placeholders by their values.
	placeholders map[restoredValue]string
	// values are the values by the name of their placeholder, such as EMAIL_ADDRESS_1.
	values map[string]restorable
	// counts are the values of each placeholder that got a number after Redactor.numbersAfter.
	counts map[string]uint32
	// bare has the placeholders of the values that stood in the name of a message, which have no angle
	// brackets there (Redactor.bare). A model can repeat such a name in its reply.
	bare map[string]bool
	// escapes is set when a value holds a quote, a backslash or a control character, which JSON
	// escapes.
	escapes bool
	// bytes is the memory that the values take.
	bytes int
	// exports makes this what puts values back in an export (ForExports).
	exports bool
}

// ForExports returns what an export needs of the values: the numbers of all, and the values that exports
// keep, which alone go back into its reply. It shares them with r, which must not change any more.
func (r *Restorer) ForExports() *Restorer {
	if r == nil {
		return nil
	}
	exported := *r
	exported.exports = true
	return &exported
}

// restores returns r when it has a value for the reply of an export.
func (r *Restorer) restores() *Restorer {
	if r != nil {
		for _, value := range r.values {
			if value.kept {
				return r
			}
		}
	}
	return nil
}

// Bytes is the memory that the values take.
func (r *Restorer) Bytes() int {
	if r == nil {
		return 0
	}
	return r.bytes
}

type restoredValue struct {
	placeholder string
	value       string
}

type restorable struct {
	value string
	bare  bool
	// kept says that exports keep the value, which every detector that found it allows.
	kept bool
}

const (
	// The numbers that follow ciphertext start after one of otherNumbers numbers, the first of which
	// is ownNumbers. A request without ciphertext would need as many values of one kind to reach them.
	ownNumbers   = 10_000
	otherNumbers = 990_000
)

// startNumbers numbers every value of a request apart whose conversation began in another one: with a
// compaction, which stands for the requests before it, or with an encrypted message to an agent
// before anything that this agent wrote.
func (r *Redactor) startNumbers(input []byte) {
	begins := true
	gjson.ParseBytes(input).ForEach(func(_, item gjson.Result) bool {
		switch item.Get("type").Str {
		case "", "message":
			begins = begins && item.Get("role").Str != "assistant"
		case "agent_message":
			if message := item.Get(`content.#(type=="encrypted_content").encrypted_content`); begins && message.Exists() {
				r.numberApart([]byte(message.Raw))
				begins = false
			}
		case "compaction":
			r.numberApart([]byte(item.Get("encrypted_content").Raw))
			begins = false
		default:
			begins = false
		}
		return true
	})
}

// numberApart gives the values that the request has not held so far numbers of their own. The model
// wrote ciphertext in another request, as a compaction or as a message to an agent, and can have
// written placeholders of that request in it. When it repeats one of them, the reply must not get
// another value back that has the same number here. The placeholder then stays, and an agent that
// passes it on gives it back to the conversation that knows its value. The numbers follow from the
// ciphertext, so they are the same on every turn that sends it.
func (r *Redactor) numberApart(ciphertext []byte) {
	hash := fnv.New32a()
	_, _ = hash.Write(ciphertext)
	r.numbersAfter = ownNumbers + hash.Sum32()%otherNumbers
	if r.restorer != nil {
		clear(r.restorer.counts)
	}
}

// numbered returns the numbered placeholder of a value, giving the value the next number of its
// placeholder when the request has not held it before. An export repeats the numbers of its request, and
// gives a value without one the placeholder alone. kept says that exports may keep the value.
func (r *Redactor) numbered(base string, value []byte, kept bool) (string, error) {
	if r.exports {
		if r.restorer != nil {
			base = cmp.Or(r.restorer.placeholders[restoredValue{base, string(value)}], base)
		}
		if r.bare {
			base = base[1 : len(base)-1]
		}
		return base, nil
	}
	if r.restorer == nil {
		r.restorer = &Restorer{
			placeholders: map[restoredValue]string{}, values: map[string]restorable{}, counts: map[string]uint32{}, bare: map[string]bool{},
		}
	}
	restorer := r.restorer
	numbered, known := restorer.placeholders[restoredValue{base, string(value)}]
	if !known {
		// The value is kept beside the request text that held it.
		size := len(value) + restoredValueBytes
		if err := r.reserveGrowth(size); err != nil {
			return "", err
		}
		restorer.bytes += size
		// The numbers that follow two ciphertexts can meet.
		for taken := true; taken; _, taken = restorer.values[numbered[1:len(numbered)-1]] {
			restorer.counts[base]++
			numbered = base[:len(base)-1] + "_" + strconv.FormatUint(uint64(r.numbersAfter+restorer.counts[base]), 10) + ">"
		}
		text := string(value)
		restorer.placeholders[restoredValue{base, text}] = numbered
		restorer.values[numbered[1:len(numbered)-1]] = restorable{value: text, kept: kept}
		restorer.escapes = restorer.escapes || len(encodeJSONString(value)) > len(`""`)+len(value)
	}
	name := numbered[1 : len(numbered)-1]
	if held := restorer.values[name]; held.kept && !kept || r.bare && !held.bare {
		held.kept, held.bare = held.kept && kept, held.bare || r.bare
		restorer.values[name] = held
	}
	if !r.bare {
		return numbered, nil
	}
	restorer.bare[base] = true
	return name, nil
}

// restore puts the values back where a text of a reply holds their placeholders. inJSON says that
// the text is JSON, or a part of it: a bracket of a placeholder can then be an escape, as Google
// writes it, and a value is written as the inside of a JSON string.
func (r *Redactor) restore(text []byte, inJSON bool) ([]byte, uint32, error) {
	return r.restorePiece(text, 0, inJSON)
}

// restorePiece is restore for text[from:], which continues text[:from] that an earlier call read.
func (r *Redactor) restorePiece(text []byte, from int, inJSON bool) ([]byte, uint32, error) {
	v := r.values
	if v == nil || r.keepPlaceholders {
		return text[from:], 0, nil
	}
	var out []byte
	var restored uint32
	// out holds text[from:copied] with its values back.
	copied := from
	for position := from; position < len(text); position++ {
		if len(v.bare) == 0 {
			// Every placeholder starts with a bracket, or in JSON with its escape.
			starts := "<"
			if inJSON {
				starts = `<\`
			}
			next := bytes.IndexAny(text[position:], starts)
			if next < 0 {
				break
			}
			position += next
		}
		end, value, found, _ := v.read(text, position, inJSON)
		if !found {
			continue
		}
		if inJSON && v.escapes {
			encoded := encodeJSONString([]byte(value))
			value = string(encoded[1 : len(encoded)-1])
		}
		// A reply can repeat the placeholder of a long value many times, so each copy is admitted
		// before it is made.
		if err := r.reserveGrowth(len(value) - (end - position)); err != nil {
			return nil, 0, err
		}
		out = append(append(out, text[copied:position]...), value...)
		restored++
		copied, position = end, end-1
	}
	if restored == 0 {
		return text[from:], 0, nil
	}
	return append(out, text[copied:]...), restored, nil
}

// restoreDocument is restore for a reply's text that is a document. Each value goes back into the
// string that holds its placeholder, escaped for as many documents as hold that string.
func (r *Redactor) restoreDocument(source []byte, depth int) ([]byte, uint32, error) {
	if r.values == nil || r.keepPlaceholders {
		return source, 0, nil
	}
	if !r.values.escapes {
		// A stream gives such a document its values back as it arrives, and so it gets the same text.
		return r.restore(source, true)
	}
	var out []byte
	var restored uint32
	copied := 0
	for start, end := range jsonStrings(source) {
		content, nested := stringContent(source[start+1:end-1], depth)
		var changed []byte
		var found uint32
		var err error
		if nested {
			changed, found, err = r.restoreDocument(content, depth+1)
		} else {
			changed, found, err = r.restore(content, false)
		}
		if err != nil {
			return nil, 0, err
		}
		if found == 0 {
			continue
		}
		restored += found
		out = append(append(out, source[copied:start]...), encodeJSONString(changed)...)
		copied = end
	}
	if restored == 0 {
		return source, 0, nil
	}
	return append(out, source[copied:]...), restored, nil
}

// unfinished returns where the end of text[from:] starts that more text could complete into a
// placeholder, or the length of the text. A stream holds that end back until the rest arrives.
func (v *Restorer) unfinished(text []byte, from int, inJSON bool) int {
	const longest = maxPlaceholderBytes + 2*(maxBracketBackslashes+len("u003c"))
	for start := max(from, len(text)-longest); start < len(text); start++ {
		if _, _, _, unfinished := v.read(text, start, inJSON); unfinished {
			return start
		}
	}
	return len(text)
}

// read reads the placeholder that starts at start: where it ends, its value, and whether it has
// one. unfinished says that more text can continue what text ends in into a placeholder.
func (v *Restorer) read(text []byte, start int, inJSON bool) (end int, value string, found, unfinished bool) {
	name, unfinished := bracket(text, start, '<', inJSON)
	if unfinished {
		return 0, "", false, true
	}
	bare := name == start
	if bare && (len(v.bare) == 0 || start > 0 && isIdentifierByte(text[start-1])) {
		return 0, "", false, false
	}
	end = name
	for end < len(text) && placeholderByte(text[end]) {
		if end-name == maxPlaceholderBytes {
			return 0, "", false, false
		}
		end++
	}
	known, found := v.values[string(text[name:end])]
	if v.exports && !known.kept {
		known, found = restorable{}, false
	}
	if bare {
		ended := end == len(text)
		return end, known.value, known.bare && (ended || !isIdentifierByte(text[end])), ended && v.startsBare(text[name:end])
	}
	if end == len(text) {
		return 0, "", false, true
	}
	closed, unfinished := bracket(text, end, '>', inJSON)
	return closed, known.value, found && closed > end, unfinished
}

// startsBare reports whether more text could make name the placeholder of a value that stood in the
// name of a message.
func (v *Restorer) startsBare(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	for base := range v.bare {
		number, longer := strings.CutPrefix(string(name), base[1:len(base)-1])
		if !longer && strings.HasPrefix(base[1:], string(name)) ||
			longer && (number == "" || number[0] == '_' && strings.Trim(number[1:], "0123456789") == "") {
			return true
		}
	}
	return false
}

// bracket returns the position after which, one of the two angle brackets, at position, or position
// when it is not there. In JSON a bracket can be an escape such as \u003c, whose backslash is doubled
// for each document that stands in a string of another. unfinished says that text ends inside such an
// escape.
func bracket(text []byte, position int, which byte, inJSON bool) (end int, unfinished bool) {
	if position < len(text) && text[position] == which {
		return position + 1, false
	}
	end = position
	for inJSON && end < len(text) && end-position < maxBracketBackslashes && text[end] == '\\' {
		end++
	}
	if end == position {
		return position, false
	}
	for _, want := range []byte{'u', '0', '0', '3', "0123456789abcdef"[which&0x0f]} {
		if end == len(text) {
			return position, true
		}
		if lowerASCII(text[end]) != want {
			return position, false
		}
		end++
	}
	return end, false
}

func placeholderByte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

// encodeJSONString returns text as a JSON string, as encoding/json writes it without the escapes
// that only HTML needs.
func encodeJSONString(text []byte) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	// A string always encodes.
	_ = encoder.Encode(string(text))
	return buffer.Bytes()[:buffer.Len()-1]
}
