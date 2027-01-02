package redaction

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// streamedOptions are every preset, terms, a fuzzy term and patterns with and without a longest match.
func streamedOptions() Options {
	word := false
	return Options{
		Patterns: supportedPatterns[:],
		Literals: []Literal{{Text: "Project Nightjar", IgnoreCase: true}, {Text: "Halvorsen", Fuzzy: true}, {Text: "zq", WholeWord: &word},
			{Text: "Müller", IgnoreCase: true}},
		CustomPatterns: []CustomPattern{{Expression: `\bEMP-[0-9]+\b`}, {Expression: `(?i)ticket [a-z]{2}[0-9]{1,3}$`}, {Expression: `(?s)<<.*?>>`}},
		Parts:          PartsOf(PartResponse),
	}
}

// streamedAt gives a text to a ReplyText in two pieces, with a scan after the first, and returns
// what the client got: the part that the scan left final, and the rest at the end of the text.
func streamedAt(t testing.TB, policy *Policy, text string, cut int) string {
	t.Helper()
	stream := NewReply(policy, nil).NewReplyText(TextKind{})
	if stream.waits {
		t.Fatal("the reply does not support streaming")
	}
	if _, err := stream.Write(text[:cut], nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.scan(nil); err != nil {
		t.Fatal(err)
	}
	early, err := stream.Take(stream.final, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write(text[cut:], nil); err == nil {
		_, err = stream.End(nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	rest, err := stream.Take(stream.Len(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return early + rest
}

// wholeText returns a text as a reply that is no stream holds it.
func wholeText(t testing.TB, reply *Redactor, text string, kind TextKind) (string, error) {
	t.Helper()
	message := map[string]any{"role": "assistant"}
	switch {
	case kind.Reasoning:
		message["reasoning"] = text
	case kind.JSON:
		message["tool_calls"] = []any{map[string]any{"type": "function", "function": map[string]string{"name": "f", "arguments": text}}}
	default:
		message["content"] = text
	}
	body, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "message": message}}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := reply.RedactReply(body, ReplyChat, nil)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content   string
				Reasoning string
				ToolCalls []struct{ Function struct{ Arguments string } } `json:"tool_calls"`
			}
		}
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	changed := parsed.Choices[0].Message
	if len(changed.ToolCalls) > 0 {
		return changed.ToolCalls[0].Function.Arguments, nil
	}
	return changed.Content + changed.Reasoning, nil
}

// streamedText returns a text as the client of a stream gets it, whose pieces arrive as given, and
// how much of it the client had before the text ended.
func streamedText(t testing.TB, reply *Redactor, pieces []string, kind TextKind) (text string, early int, err error) {
	t.Helper()
	stream := reply.NewReplyText(kind)
	var got strings.Builder
	give := func(final int) error {
		out, err := stream.Take(final, nil)
		got.WriteString(out)
		return err
	}
	for _, piece := range pieces {
		if _, err := stream.Write(piece, nil); err != nil {
			return "", 0, err
		}
		final, err := stream.Final(nil)
		if err == nil {
			err = give(final)
		}
		if err != nil {
			return "", 0, err
		}
	}
	early = got.Len()
	if _, err := stream.End(nil); err != nil {
		return "", early, err
	}
	err = give(stream.Len())
	return got.String(), early, err
}

// piecesOf cuts a text into pieces of size bytes.
func piecesOf(text string, size int) []string {
	var pieces []string
	for start := 0; start < len(text); start += size {
		pieces = append(pieces, text[start:min(len(text), start+size)])
	}
	return pieces
}

func wholeReplyText(t testing.TB, policy *Policy, text string) (string, uint32) {
	t.Helper()
	reply := NewReply(policy, nil)
	whole, err := wholeText(t, reply, text, TextKind{})
	if err != nil {
		t.Fatal(err)
	}
	return whole, reply.Summary().ItemsRedacted
}

// requireStreamEqualsWhole cuts a text at every character from first to last, and requires that
// the client of the stream gets what the redaction of the whole text gives.
func requireStreamEqualsWhole(t *testing.T, policy *Policy, text string, first, last int) {
	t.Helper()
	whole, _ := wholeReplyText(t, policy, text)
	for cut := max(first, 1); cut < min(last, len(text)); cut++ {
		if !utf8.RuneStart(text[cut]) {
			continue
		}
		if got := streamedAt(t, policy, text, cut); got != whole {
			t.Fatalf("cut at %d of %d bytes\n text %q\n  got %q\n want %q", cut, len(text), text, got, whole)
		}
	}
}

// requireExampleStreamsWhole puts an example between two texts without a match and cuts the
// text at each character of the example and of the text after it.
func requireExampleStreamsWhole(t *testing.T, policy *Policy, before, example string) {
	t.Helper()
	text := before + example + " " + streamAfter
	requireStreamEqualsWhole(t, policy, text, len(before), len(text))
}

const streamFiller = "The quarterly review covers shipping, returns and the support queue in plain words. "

// streamAfter is a text without a match.
var streamAfter = strings.Repeat(streamFiller, 6)

// Each example of every detector, wherever the end of the text so far falls around it.
func TestReplyTextGivesWhatTheWholeTextGives(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, streamedOptions())
	texts := []string{
		"zone fe80::1%eth0 next", "mapped ::ffff:192.0.2.128 next", "prefix 2001:db8::192.0.2.1: next", "zones fe80::1%eth0::2 next",
		"Summarize this.\U000E0049\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065 next", "flag \U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F next",
		"Ask about Project Nightjar or Halvorsem today", "Badge EMP-004417 and ticket ab12\nnext", "Call +44 20 7946 0958 ext. 4417 today",
		"The number 856456789 is my ssn", "Card 4532015112830366 is my visa card",
		// Values that a label or the heading of their column names, and values beside other scripts.
		"Phone: 020 7946 0958 today", "name,phone,note\nana,020 7946 0958,x\nbo,07700 900123,y\nnext", "| Name | Phone |\n|---|---|\n| ana | 020 7946 0958 |\n| bo | 07700 900123 |\nnext",
		"name\tcard\nana\t4532015112830366\nbo\t4532 0151 1283 0366\nnext", "电话：+447700900123。邮箱是ana@contoso.com，谢谢", "メールはana@contoso.comです。IPは198.51.100.24です",
		// MAC addresses, which only the IP address preset finds.
		"MAC 00:1A:2B:3C:4D:5E", "Device 001a.2b3c.4d5e is offline", "hwaddr:00:1a:2b:3c:4d:5e:6f next", "ether 3c:22:fb:12:34:56. next",
	}
	for _, example := range structuredExamples {
		texts = append(texts, example.text)
	}
	// An example starts the text, follows a label, or follows a sentence.
	for index, text := range texts {
		requireExampleStreamsWhole(t, policy, []string{"", "Note: ", streamFiller}[index%3], text)
	}
	// Every cut of one text, also those that leave nothing final.
	every := "Call +44 20 7946 0958 or write to ana@contoso.com. " + streamFiller + "Send to GB82 WEST 1234 5698 7654 32 from 192.0.2.128. " + streamAfter
	requireStreamEqualsWhole(t, policy, every, 1, len(every))
}

// The longest texts that decide one match: the scan must not call final what the rest of such a
// text changes.
func TestReplyTextHoldsBackTheLongestMatches(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, streamedOptions())
	label := strings.Repeat("a", 60)
	// The longest email address: 64 bytes before the at sign and 253 after it.
	longEmail := "Mail " + strings.Repeat("b", 64) + "@" + strings.Repeat(label+".", 3) + strings.Repeat("c", 58) + ".contoso.com today"
	wide := func(digits string) string {
		var out strings.Builder
		for _, digit := range digits {
			out.WriteRune(digit - '0' + '０')
		}
		return out.String()
	}
	for index, text := range []string{
		// The longest email address, one whose domain turns out to be reserved, or too long, only
		// at its end, and one in letters of two bytes.
		longEmail,
		"Mail " + strings.Repeat("b", 64) + "@" + strings.Repeat(label+".", 3) + strings.Repeat("c", 58) + ".example.com today",
		"Mail " + strings.Repeat("é", 32) + "@" + strings.Repeat(strings.Repeat("ü", 30)+".", 3) + "contoso.com today",
		"Mail ana@" + strings.Repeat(label+".", 5) + "contoso.com today",
		// A phone number in full-width digits with spaces, an extension and its context.
		"Call " + wide("+44") + "　" + wide("20") + "　" + wide("7946") + "　" + wide("0958") + "   extension: 4417 today",
		"Number " + wide("856") + "\u2010" + wide("45") + "\u2010" + wide("6789") + strings.Repeat(" ", 20) + "is the ssn",
		"Number 856456789" + strings.Repeat(" ", 30) + "(ssn)",
		"Number 4532015112830366" + strings.Repeat(" ", 26) + "credit card",
		// An IPv6 address before an IPv4 address, in a run of the characters of both, and a zone.
		"Host 2001:0db8:85a3:0000:0000:8a2e:0370:7334%" + strings.Repeat("z", 60) + " next",
		"Run " + strings.Repeat("abcd:", 20) + "::ffff:192.0.2.128 next",
		"Run " + strings.Repeat("ab:", 60) + ":10.0.0.1:" + strings.Repeat("cd:", 60) + ":1 next",
		"Run 2001:db8::1" + strings.Repeat(":192.0.2.1", 12) + " next",
		// An IBAN in groups, and one that a later character ends.
		"Send to MT84 MALT 0110 0001 2345 MTLC AST0 01S today", "Send to GB82 WEST 1234 5698 7654 32X today",
		// A run of hidden characters that goes on, and a flag whose letters end without its tag.
		"Read" + strings.Repeat("\u200b", 200) + "this", "Flag \U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E next",
		// A term at the limit of its length would need a policy of its own; a fuzzy term here.
		"Ask Halvorsenn and Halvorse and HALVORSEN today",
	} {
		requireExampleStreamsWhole(t, policy, []string{"", streamFiller}[index%2], text)
	}
}

// A text waits for its end when a redaction can refuse it, or replace in it while a signature can
// follow it, or when it is JSON that changes as a whole. Every other text goes out as it arrives.
func TestOnlyATextThatChangesAsAWholeWaitsForItsEnd(t *testing.T) {
	t.Parallel()
	response := func(options Options) Options {
		options.Parts = PartsOf(PartResponse)
		return options
	}
	email := response(Options{Patterns: []Pattern{PatternEmailAddress}})
	record := email
	record.Action = ActionFlag
	restore := Options{Patterns: []Pattern{PatternEmailAddress, PatternAPIKeysAndSecrets}, Action: ActionRestore}
	for name, test := range map[string]struct {
		options []Options
		kind    TextKind
		waits   bool
	}{
		"personal data":       {[]Options{response(Options{Patterns: []Pattern{PatternEmailAddress, PatternPhoneNumber}})}, TextKind{}, false},
		"terms":               {[]Options{response(Options{Literals: []Literal{{Text: "Nightjar"}}})}, TextKind{}, false},
		"fixed pattern":       {[]Options{response(Options{CustomPatterns: []CustomPattern{{Expression: `EMP-\d{6}`}, {Expression: `(?i)(?:alpha|omega)-[a-f0-9]{1,32}\b`}}})}, TextKind{}, false},
		"secrets":             {[]Options{response(Options{Patterns: []Pattern{PatternEmailAddress, PatternAPIKeysAndSecrets}})}, TextKind{}, false},
		"open repeat":         {[]Options{response(Options{CustomPatterns: []CustomPattern{{Expression: `EMP-\d+`}}})}, TextKind{}, false},
		"long pattern":        {[]Options{response(Options{CustomPatterns: []CustomPattern{{Expression: `x{1000}y{100}`}}})}, TextKind{}, false},
		"refuse":              {[]Options{email, {Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse), Action: ActionBlock}}, TextKind{}, true},
		"record":              {[]Options{record}, TextKind{}, false},
		"record in JSON":      {[]Options{record}, TextKind{JSON: true}, false},
		"restore":             {[]Options{restore}, TextKind{}, false},
		"restore in JSON":     {[]Options{restore}, TextKind{JSON: true}, false},
		"reasoning":           {[]Options{email}, TextKind{Reasoning: true}, false},
		"signable reasoning":  {[]Options{email}, TextKind{Reasoning: true, Signable: true}, true},
		"signable, restored":  {[]Options{restore}, TextKind{Reasoning: true, Signable: true}, false},
		"signable, recorded":  {[]Options{record}, TextKind{Reasoning: true, Signable: true}, false},
		"JSON":                {[]Options{email}, TextKind{JSON: true}, true},
		"secrets in requests": {[]Options{email, {Patterns: []Pattern{PatternAPIKeysAndSecrets}}}, TextKind{}, false},
	} {
		policy := partsPolicy(t, test.options...)
		_, request, err := redactFields(t, policy, SurfaceChat, `{"messages":[{"role":"user","content":"I am ana@contoso.com"}]}`)
		if err != nil {
			t.Fatal(err)
		}
		if got := NewReply(policy, request.Restorer()).NewReplyText(test.kind).waits; got != test.waits {
			t.Errorf("%s: waits = %t, want %t", name, got, test.waits)
		}
	}
}

// A stream counts what the whole text counts, restores the request's values before its own
// detectors read them, and records beside replacing.
func TestReplyTextRestoresCountsAndRecords(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t,
		Options{Patterns: []Pattern{PatternEmailAddress}, Action: ActionRestore},
		Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)},
		Options{Patterns: []Pattern{PatternPhoneNumber, PatternIPAddress}, Parts: PartsOf(PartResponse), Action: ActionFlag},
	)
	body := `{"messages":[{"role":"user","content":"I am ana@contoso.com"}]}`
	_, request, err := redactFields(t, policy, SurfaceChat, body)
	if err != nil {
		t.Fatal(err)
	}
	text := "Write to <EMAIL_ADDRESS_1> or call +44 20 7946 0958 from 198.51.100.24. " + strings.Repeat(streamFiller, 10) + "Again <EMAIL_ADDRESS_1>."
	whole := NewReply(policy, request.Restorer())
	want, err := wholeText(t, whole, text, TextKind{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(want, "Write to ana@contoso.com or call <PHONE_NUMBER> from 198.51.100.24. ") || !strings.HasSuffix(want, "Again ana@contoso.com.") {
		t.Fatalf("whole = %q", want)
	}
	for _, size := range []int{1, 3, 17, 200} {
		reply := NewReply(policy, request.Restorer())
		got, early, err := streamedText(t, reply, piecesOf(text, size), TextKind{})
		if err != nil || got != want {
			t.Fatalf("pieces of %d: got %q, %v, want %q", size, got, err, want)
		}
		if early == 0 {
			t.Fatalf("pieces of %d: the client got nothing before the text ended", size)
		}
		if summary, expected := reply.Summary(), whole.Summary(); summary.ItemsRedacted != expected.ItemsRedacted || summary.ItemsRestored != expected.ItemsRestored || summary.ItemsFlagged != expected.ItemsFlagged {
			t.Fatalf("pieces of %d: summary = %+v, want %+v", size, summary, expected)
		}
	}
}

// A text that reaches a limit of redaction in the scans before its end is given out at its end,
// where the scan of the whole text decides as it does for a reply that is held.
func TestReplyTextStopsEarlyScansAtALimit(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, streamedOptions())
	reply := NewReply(policy, nil)
	stream := reply.NewReplyText(TextKind{})
	reply.interimWork = minScanWork
	text := "Mail ana@contoso.com today. " + strings.Repeat(streamFiller, 20)
	end, err := stream.Write(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	if final, err := stream.Final(nil); err != nil || final != 0 || !stream.whole {
		t.Fatalf("final = %d, whole = %t, err = %v", final, stream.whole, err)
	}
	if reply.scanWork != 0 {
		t.Fatalf("a scan before the end charged the reply's own budget: %d", reply.scanWork)
	}
	if _, err := stream.End(nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := stream.Take(end, nil); !strings.HasPrefix(got, "Mail <EMAIL_ADDRESS> today. ") {
		t.Fatalf("got %q", got)
	}
}

func FuzzReplyTextEqualsWholeText(f *testing.F) {
	policy, err := CompilePolicy(streamedOptions())
	if err != nil {
		f.Fatal(err)
	}
	for _, example := range structuredExamples {
		f.Add(example.text+" "+strings.Repeat(streamFiller, 8), uint16(700))
	}
	f.Add("Run "+strings.Repeat("ab:", 60)+":10.0.0.1:"+strings.Repeat("cd:", 60)+":1 next "+strings.Repeat(streamFiller, 8), uint16(900))
	f.Add("Mail "+strings.Repeat("b", 64)+"@"+strings.Repeat(strings.Repeat("a", 60)+".", 4)+"contoso.com "+strings.Repeat(streamFiller, 8), uint16(800))
	f.Fuzz(func(t *testing.T, text string, cut uint16) {
		if !utf8.ValidString(text) || len(text) < 2 || len(text) > 8192 {
			return
		}
		at := 1 + int(cut)%(len(text)-1)
		for at < len(text) && !utf8.RuneStart(text[at]) {
			at++
		}
		whole, _ := wholeReplyText(t, policy, text)
		if got := streamedAt(t, policy, text, at); got != whole {
			t.Fatalf("cut at %d of %d bytes\n text %q\n  got %q\n want %q", at, len(text), text, got, whole)
		}
	})
}

// Every text that a test of this package names, with every preset alone and with all detectors: the scan
// of each start of the text must call final only what the whole text keeps. The texts hold the examples and
// the near misses of every detector, so each new test adds its texts here.
func TestEveryTestTextIsFinalNoEarlierThanItsMatches(t *testing.T) {
	t.Parallel()
	texts := testTexts(t)
	// About half of the values that the texts hold start with one of these.
	excepting := streamedOptions()
	excepting.Exceptions = exceptPatterns(`(?is)[a-m0-4+].*`)
	policies := map[string]*Policy{"all": mustCompilePolicy(t, streamedOptions()), "exceptions": mustCompilePolicy(t, excepting)}
	for _, preset := range supportedPatterns {
		policies[string(preset)] = mustCompilePolicy(t, Options{Patterns: []Pattern{preset}})
	}
	for name, policy := range policies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, text := range texts {
				requireOpenIsFinal(t, policy, text)
			}
		})
	}
}

// testTexts returns the strings that the tests of this package write, which are valid UTF-8 and at
// most 4 KiB long.
func testTexts(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var texts []string
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(literal.Value)
			if err == nil && len(text) > 3 && len(text) <= 4096 && utf8.ValidString(text) && !seen[text] {
				seen[text] = true
				texts = append(texts, text)
			}
			return true
		})
	}
	if len(texts) < 1000 {
		t.Fatalf("only %d texts", len(texts))
	}
	return texts
}

// A reply without a value goes to the client as it arrives. Only its last words wait: one that can still
// become an address or a term, or the groups of an identifier, which a word with a digit joins. A text
// without spaces waits from its last punctuation mark, because an address can have letters of any script.
// A fuzzy term holds as many bytes as its longest match before the last character, which an accent can
// still join. Between two scans, the text grows by a 64th at most.
func TestReplyTextGoesOutAsItArrives(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, streamedOptions())
	redactor := NewWithPolicy(policy)
	fuzzy := 0
	for _, matcher := range policy.literals {
		fuzzy = max(fuzzy, matcher.longestFuzzy)
	}
	for text, words := range map[string]int{
		strings.Repeat(streamFiller, 40): 2,
		strings.Repeat("Die Prüfung umfasst Versand, Rücksendungen und Kundendienst. ", 40): 2,
		strings.Repeat("季度审查涵盖运输、退货和支持队列。", 80):                                             1,
		strings.Repeat("In 2026 the team shipped 14 releases. ", 80):                        3,
		strings.Repeat("Rotate the password and the token every quarter. ", 60):             2,
	} {
		most := 0
		for cut := range len(text) + 1 {
			if cut < len(text) && !utf8.RuneStart(text[cut]) {
				continue
			}
			waits := max(cut-lastWordsStart(text[:cut], words), min(cut, fuzzy+utf8.UTFMax))
			most = max(most, waits)
			if cut > 600 {
				continue
			}
			scan := redactor.newScan([]byte(text[:cut]))
			scan.growing = true
			matches, err := redactor.scan(policy, scan)
			if err != nil {
				t.Fatal(err)
			}
			if final := finalBefore(matches, scan.open); final < cut-waits {
				t.Fatalf("%q waits from %d", text[:cut], final)
			}
		}
		stream := NewReply(policy, nil).NewReplyText(TextKind{})
		given := 0
		for _, piece := range characterPiecesOf(text, 5) {
			if _, err := stream.Write(piece, nil); err != nil {
				t.Fatal(err)
			}
			final, err := stream.Final(nil)
			if err != nil {
				t.Fatal(err)
			}
			out, err := stream.Take(final, nil)
			if err != nil {
				t.Fatal(err)
			}
			given += len(out)
			if waiting := stream.Len() - given; waiting > most+stream.Len()/64+len(piece) {
				t.Fatalf("%q: %d bytes wait at %d", text[:20], waiting, stream.Len())
			}
		}
	}
}

// characterPiecesOf cuts text into pieces of whole characters, each of size bytes or the character
// that is longer.
func characterPiecesOf(text string, size int) []string {
	var pieces []string
	for start := 0; start < len(text); {
		end := min(len(text), start+size)
		for end < len(text) && !utf8.RuneStart(text[end]) {
			end++
		}
		pieces = append(pieces, text[start:end])
		start = end
	}
	return pieces
}

// lastWordsStart returns where the last words of text start, of letters, digits and marks.
func lastWordsStart(text string, words int) int {
	start := len(text)
	for ; words > 0 && start > 0; words-- {
		for start > 0 {
			character, width := utf8.DecodeLastRuneInString(text[:start])
			if unicode.IsLetter(character) || unicode.IsDigit(character) || unicode.IsMark(character) {
				break
			}
			start -= width
		}
		for start > 0 {
			character, width := utf8.DecodeLastRuneInString(text[:start])
			if !unicode.IsLetter(character) && !unicode.IsDigit(character) && !unicode.IsMark(character) {
				break
			}
			start -= width
		}
	}
	return start
}

// Pieces of the test texts, joined in random order with the signs that stand between a label, a value and
// the next text, are final no earlier than their matches: what one detector leaves open, another can end.
// Each text joins one with a match, cut at a random place, to others.
func TestJoinedTestTextsAreFinalNoEarlierThanTheirMatches(t *testing.T) {
	t.Parallel()
	texts := testTexts(t)
	policy := mustCompilePolicy(t, streamedOptions())
	redactor := NewWithPolicy(policy)
	var matching []string
	for _, text := range texts {
		if matches, err := redactor.scan(policy, redactor.newScan([]byte(text))); err == nil && len(matches) > 0 {
			matching = append(matching, text)
		}
	}
	random := rand.New(rand.NewPCG(7, 11))
	joins := []string{"", " ", "\n", ": ", "=", "<", ">", "|", ",", "\"", "-", "@", "#", "\t", " is ", "<US_SSN>", "<EMAIL_ADDRESS> "}
	cut := func(text string) string {
		end := random.IntN(len(text) + 1)
		for end < len(text) && !utf8.RuneStart(text[end]) {
			end++
		}
		return text[:end]
	}
	for range 1500 {
		pieces := []string{matching[random.IntN(len(matching))], texts[random.IntN(len(texts))], matching[random.IntN(len(matching))]}
		random.Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
		var text strings.Builder
		for index, piece := range pieces[:2+random.IntN(2)] {
			if index > 0 {
				text.WriteString(joins[random.IntN(len(joins))])
			}
			if random.IntN(2) == 0 {
				piece = cut(piece)
			}
			text.WriteString(piece)
		}
		requireOpenIsFinal(t, policy, text.String())
	}
}
