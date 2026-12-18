package redaction

import (
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Each way in which a text can write a term, and texts that only look like it.
func TestTermsMatchEveryWayOfWriting(t *testing.T) {
	t.Parallel()
	const found = "<CUSTOM_PII>"
	for _, test := range []struct {
		term  Literal
		texts map[string]string
	}{
		{Literal{Text: "Müller", IgnoreCase: true}, map[string]string{
			"Herr Müller kam":          "Herr " + found + " kam",
			"HERR MÜLLER KAM":          "HERR " + found + " KAM",
			"Herr Mu\u0308ller kam":    "Herr " + found + " kam",
			"HERR MU\u0308LLER KAM":    "HERR " + found + " KAM",
			`{"name":"M\u00fcller",`:   `{"name":"` + found + `",`,
			`{\"name\":\"M\\u00DCller`: `{\"name\":\"` + found,
			`b'M\xc3\xbcller'`:         `b'` + found + `'`,
			`'M\xfcller'`:              `'` + found + `'`,
			"?name=M%C3%BCller&x=1":    "?name=" + found + "&x=1",
			"?name=Mu%CC%88ller&x=1":   "?name=" + found + "&x=1",
			"<b>M&uuml;ller</b>":       "<b>" + found + "</b>",
			"<b>M&#252;ller</b>":       "<b>" + found + "</b>",
			"<b>M&#xFC;ller</b>":       "<b>" + found + "</b>",
			"Mül\u00adler":             found,
			"Mül\u200bler.":            found + ".",
			"Ｍüｌｌｅｒ":                   found,
			"Müller\u0301 kam":         "Müller\u0301 kam",
			"Müllerin Muller Mueller":  "Müllerin Muller Mueller",
			"M&uuml ller M%C3 M\\u00f": "M&uuml ller M%C3 M\\u00f",
		}},
		{Literal{Text: "Projekt Straße", IgnoreCase: true}, map[string]string{
			"PROJEKT STRASSE": found,
			"projekt\n    strasse, projekt\u00a0straße": found + ", " + found,
			"Projekt%20Stra%C3%9Fe":                     found,
			"projekt\u3000\tSTRAẞE":                     found,
			"ProjektStraße Projekt-Straße":              "ProjektStraße Projekt-Straße",
		}},
		{Literal{Text: "İstanbul", IgnoreCase: true}, map[string]string{
			"istanbul ISTANBUL İSTANBUL ıstanbul i\u0307stanbul I\u0307stanbul": strings.TrimSpace(strings.Repeat(found+" ", 6)),
		}},
		{Literal{Text: "ΝΙΚΟΣ", IgnoreCase: true}, map[string]string{"ο νικος και ο Νικοσ": "ο " + found + " και ο " + found}},
		{Literal{Text: "Обь-проект", IgnoreCase: true}, map[string]string{
			"ОБЬ-ПРОЕКТ, обь\u2011проект, Обь–проект": found + ", " + found + ", " + found,
		}},
		{Literal{Text: "O'Brien"}, map[string]string{
			"O'Brien O’Brien O´Brien O&#39;Brien O&rsquo;Brien": strings.TrimSpace(strings.Repeat(found+" ", 5)),
			"o'brien O’BRIEN": "o'brien O’BRIEN",
		}},
		{Literal{Text: "Office Affairs"}, map[string]string{
			"Oﬃce Aﬀairs": found, "Office affairs": "Office affairs", "𝗢𝗳𝗳𝗶𝗰𝗲 𝗔𝗳𝗳𝗮𝗶𝗿𝘀": found,
		}},
		{Literal{Text: "ガンダム"}, map[string]string{
			"機動戦士ｶﾞﾝﾀﾞﾑ": "機動戦士" + found, "カ\u3099ンタ\u3099ム": found, "カンタム": "カンタム",
		}},
		{Literal{Text: "김민준"}, map[string]string{
			"김민준은": found + "은", "\u1100\u1175\u11b7\u1106\u1175\u11ab\u110c\u116e\u11ab": found,
		}},
		{Literal{Text: "क़ुरैशी"}, map[string]string{"श्री \u0915\u093cुरैशी": "श्री " + found, "श्री \u0958ुरैशी": "श्री " + found}},
		{Literal{Text: "محمد"}, map[string]string{"السيد ﻣﺤﻤﺪ": "السيد " + found}},
		{Literal{Text: "project falcon", IgnoreCase: true}, map[string]string{
			"https://example.com/search?q=Project+Falcon&hl=en": "https://example.com/search?q=" + found + "&hl=en",
			"project+falcon, a+b":                               "project+falcon, a+b",
			"project" + strings.Repeat("\n", 500) + "falcon.":   found + ".",
		}},
		{Literal{Text: "AT&amp;T"}, map[string]string{"AT&T AT&amp;T &amp;": found + " " + found + " &amp;"}},
		{Literal{Text: "new"}, map[string]string{`C:\new\news`: `C:\` + found + `\news`}},
		{Literal{Text: "ACME_HOME"}, map[string]string{"%ACME_HOME%\\bin": "%" + found + "%\\bin"}},
		{Literal{Text: "Acme"}, map[string]string{"Acme™, Acme² and Acme®": found + "™, Acme² and " + found + "®"}},
		{Literal{Text: "fi", IgnoreCase: true, WholeWord: boolPtr(false)}, map[string]string{"ofﬁce": "of" + found + "ce"}},
		{Literal{Text: "Office", WholeWord: boolPtr(false)}, map[string]string{"BackOﬃces": "Back" + found + "s"}},
		{Literal{Text: "Halvorsen", Fuzzy: true}, map[string]string{
			"Ｈａｌｖｏｒｓｅｎ Halv&#111;rse \u200bHalvorsenn HALVORSEN": found + " " + found + " \u200b" + found + " HALVORSEN",
		}},
	} {
		policy := mustCompilePolicy(t, Options{Literals: []Literal{test.term}})
		for text, want := range test.texts {
			out, _, err := NewWithPolicy(policy).redactBytes([]byte(text))
			if err != nil || string(out) != want {
				t.Errorf("%q in %q: %q, %v, want %q", test.term.Text, text, out, err, want)
			}
		}
	}
}

// spelling is one way to write what a reader sees as plain.
type spelling struct{ written, plain string }

var spellings = []spelling{
	{"a", "a"}, {"A", "a"}, {"Ａ", "a"}, {`\u0041`, "a"}, {"%61", "a"}, {"&#97;", "a"}, {"𝐚", "a"}, {"b", "b"}, {"B", "b"},
	{"ü", "ü"}, {"Ü", "ü"}, {"u\u0308", "ü"}, {"U\u0308", "ü"}, {"%C3%BC", "ü"}, {`\\u00dc`, "ü"}, {"&Uuml;", "ü"}, {`u\u0308`, "ü"},
	{"ß", "ss"}, {"ﬁ", "fi"}, {"ʼ", "'"}, {"日", "日"}, {"😀", "😀"}, {`\ud83d\ude00`, "😀"}, {"-", "-"}, {"‑", "-"},
	{" ", " "}, {"\n", " "}, {"\u00a0", " "}, {"%20", " "}, {"&nbsp;", " "}, {"\u00ad", ""}, {"\u200b", ""}, {"&shy;", ""},
	{`\`, `\`}, {"%", "%"}, {"&", "&"}, {"\xff", "\xff"},
}

// Random texts of random spellings, against a search in what a reader sees. The text of every stream
// that these texts make must also be final no earlier than its matches are.
func TestTermsMatchWhatAReaderSees(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(7, 42))
	matched := 0
	for range 6000 {
		var text strings.Builder
		var plain []byte
		// covers holds, for each byte of plain, the part of the text that it stands for.
		var covers [][2]int
		for range 1 + rng.IntN(24) {
			atom := spellings[rng.IntN(len(spellings))]
			start := text.Len()
			text.WriteString(atom.written)
			if atom.plain == " " && len(plain) > 0 && plain[len(plain)-1] == ' ' {
				continue
			}
			for i := range len(atom.plain) {
				plain = append(plain, atom.plain[i])
				covers = append(covers, [2]int{start, text.Len()})
			}
		}
		from := rng.IntN(len(plain) + 1)
		term := string(plain[from:min(len(plain), from+1+rng.IntN(8))])
		if !utf8.ValidString(term) || strings.TrimSpace(term) == "" || strings.HasPrefix(term, " ") || strings.HasSuffix(term, " ") {
			continue
		}
		rule := Literal{Text: term, IgnoreCase: true, WholeWord: boolPtr(false)}
		if string(foldedForms.ofTerm(term)) != term {
			// The parts of a text can make an escape together.
			continue
		}
		read, _ := readTerms([]byte(text.String()), textForms(), nil)
		if seen := slices.Clone(read.text); !slices.Equal(formBytes(seen), plain) {
			// So can those of this text.
			continue
		}
		policy := mustCompilePolicy(t, Options{Literals: []Literal{rule}})
		covered := make([]bool, text.Len())
		for at := 0; at+len(term) <= len(plain); at++ {
			if string(plain[at:at+len(term)]) == term {
				matched++
				for _, part := range covers[at : at+len(term)] {
					for i := part[0]; i < part[1]; i++ {
						covered[i] = true
					}
				}
			}
		}
		redactor := NewWithPolicy(policy)
		matches, err := redactor.find([]byte(text.String()))
		if err != nil {
			t.Fatal(err)
		}
		got := make([]bool, text.Len())
		for _, match := range matches {
			for i := match.start; i < match.end; i++ {
				got[i] = true
			}
		}
		for i := range got {
			// A match can take characters without a width and more white space with it.
			if covered[i] && !got[i] {
				t.Fatalf("%q in %q: byte %d of %v is missing", term, text.String(), i, matches)
			}
		}
		for _, match := range matches {
			if !covered[match.start] {
				t.Fatalf("%q in %q: %v starts outside of the term", term, text.String(), match)
			}
			end := match.end
			for end > match.start && !covered[end-1] {
				end--
			}
			if rest := formBytes(mustRead(t, text.String()[end:match.end])); strings.TrimSpace(string(rest)) != "" {
				t.Fatalf("%q in %q: %v holds %q too", term, text.String(), match, rest)
			}
		}
		requireOpenIsFinal(t, policy, text.String())
	}
	if matched < 2000 {
		t.Fatalf("only %d matches", matched)
	}
}

func mustRead(t *testing.T, text string) []byte {
	t.Helper()
	read, err := readTerms([]byte(text), textForms(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Clone(read.text)
}

func formBytes(text []byte) []byte {
	for i, b := range text {
		text[i] = termBytes[b]
	}
	return text
}

// requireOpenIsFinal scans each start of a text as a stream does. What the scan calls final must hold
// the matches that the whole text has there.
func requireOpenIsFinal(t testing.TB, policy *Policy, text string) {
	t.Helper()
	redactor := NewWithPolicy(policy)
	whole, err := redactor.scan(policy, redactor.newScan([]byte(text)))
	if err != nil {
		t.Fatal(err)
	}
	whole = slices.Clone(whole)
	for cut := range len(text) + 1 {
		if cut < len(text) && !utf8.RuneStart(text[cut]) {
			continue
		}
		growing := redactor.newScan([]byte(text[:cut]))
		growing.growing = true
		matches, err := redactor.scan(policy, growing)
		if err != nil {
			t.Fatal(err)
		}
		final := finalBefore(matches, growing.open)
		before := func(matches []match) []match {
			end := slices.IndexFunc(matches, func(found match) bool { return found.start >= final })
			if end < 0 {
				end = len(matches)
			}
			return matches[:end]
		}
		if !slices.Equal(before(matches), before(whole)) {
			t.Fatalf("the first %d bytes of %q are final with %v, and the whole text has %v", final, text, before(matches), before(whole))
		}
	}
}

// The memory of a text's form is admitted before it is taken, whatever the text needs it for.
func TestTermTextAdmitsItsMemory(t *testing.T) {
	t.Parallel()
	full := errors.New("full")
	source := []byte(strings.Repeat("Ordinary text, then  two blanks, ﷺ, e\u0301, Ü, %C3%BC and \u00ad. ", 400))
	for allowed := range 64 {
		calls, held, peak := 0, 0, 0
		read, err := readTerms(source, textForms(), func(bytes int) error {
			if bytes > 0 {
				if calls == allowed {
					return full
				}
				calls++
			}
			held += bytes
			peak = max(peak, held)
			return nil
		})
		if err != nil {
			if !errors.Is(err, full) {
				t.Fatal(err)
			}
			continue
		}
		if calls < 5 || held < cap(read.text)+8*cap(read.places)-8*minRoom || peak > 12*len(source) {
			t.Fatalf("%d reservations hold %d bytes of at most %d for a text of %d and %d places", calls, held, peak, cap(read.text), cap(read.places))
		}
		return
	}
	t.Fatal("the text needs more than 64 reservations")
}

// Every character has a form that is stable, so that a term and a text meet in one form.
func TestTermFormsAreStable(t *testing.T) {
	t.Parallel()
	for character := rune(0); character <= utf8.MaxRune; character++ {
		if !utf8.ValidRune(character) {
			continue
		}
		written := string(character)
		once := mustRead(t, written)
		if character < firstRareCharacter || character >= 0x2F800 && character < 0x2FA20 || character >= 0xE0000 && character < 0xE1000 {
			if again := mustRead(t, string(once)); string(again) != string(once) {
				t.Fatalf("%U: %q becomes %q", character, once, again)
			}
		}
		if slow, _ := readTerms([]byte(written), foldedForms, nil); string(slow.text) != string(once) {
			t.Fatalf("%U: the table gives %q for %q", character, once, slow.text)
		}
	}
}

// A letter and the accents that join it compose as Unicode composes them, and every letter that one accent
// makes is in the table or a syllable of Korean.
func TestComposedLettersAreUnicodes(t *testing.T) {
	t.Parallel()
	letters := []rune{'a', 'i', 'I', 'ı', 'ẹ', 'ê', 'Ω', '가', '각', ' ', '\xff', 0x1100, 0x1112, 0x1113, 0x1161}
	accents := []rune{0x300, 0x301, 0x302, 0x307, 0x308, 0x323, 0x334, 0x345, 0x1160, 0x1161, 0x1175, 0x1176, 0x11A7, 0x11A8, 0x11C2, 0x11C3}
	for pair := range composedLetters() {
		letters, accents = append(letters, pair[0]), append(accents, pair[1])
	}
	slices.Sort(letters)
	slices.Sort(accents)
	letters, accents = slices.Compact(letters), slices.Compact(accents)
	check := func(text []rune) {
		written := string(text)
		normal := norm.NFC.String(written)
		composed, ok := composedLetter([]byte(written))
		if ok && string(composed) != normal {
			t.Fatalf("%+q composes to %+q, not %+q", written, normal, composed)
		}
		if one := []rune(normal); !ok && len(text) == 2 && len(one) == 1 && one[0] < firstRareCharacter {
			t.Fatalf("%+q composes to %+q, which the table misses", written, normal)
		}
	}
	for _, letter := range letters {
		for _, accent := range accents {
			check([]rune{letter, accent})
		}
	}
	for lead := rune(0x10FF); lead <= 0x1113; lead++ {
		for vowel := rune(0x1160); vowel <= 0x1176; vowel++ {
			for _, tail := range []rune{0x11A7, 0x11A8, 0x11B0, 0x11C2, 0x11C3, 0x301} {
				check([]rune{lead, vowel, tail})
			}
		}
	}
	rng := rand.New(rand.NewPCG(3, 5))
	for range 100_000 {
		text := []rune{letters[rng.IntN(len(letters))]}
		for range 1 + rng.IntN(3) {
			text = append(text, accents[rng.IntN(len(accents))])
		}
		check(text)
	}
}

// A plus sign stands for a space in the query of a web address that starts at most maxQueryBytes before it.
// Each sign of random texts gets the answer of a search back from it.
func TestPlusSignsInQueries(t *testing.T) {
	t.Parallel()
	searchBack := func(text []byte) bool {
		valued := false
		for index := len(text) - 1; index >= 0; index-- {
			switch b := text[index]; {
			case b == '=':
				valued = true
			case b == '?' && valued:
				return true
			case b <= ' ' || b == '"' || b == '<' || b == '>' || b == '`':
				return false
			}
		}
		return false
	}
	rng := rand.New(rand.NewPCG(11, 13))
	const signs = "aaaa++?=  \"<>`\n/&"
	for range 20_000 {
		text := make([]byte, rng.IntN(3*maxQueryBytes))
		for i := range text {
			text[i] = signs[rng.IntN(len(signs))]
		}
		if rng.IntN(2) == 0 {
			// Long runs without a sign that ends a query.
			for i := range text {
				if text[i] == ' ' || text[i] == '\n' {
					text[i] = 'b'
				}
			}
		}
		r := termReader{termText: termText{source: text}, query: webQuery{ended: -1, asked: -1, valued: -1}}
		for position, b := range text {
			if b != '+' {
				continue
			}
			if got, want := r.inQuery(position), searchBack(text[max(0, position-maxQueryBytes):position]); got != want {
				t.Fatalf("%q: the sign at %d is in a query: %t, want %t", text, position, got, want)
			}
		}
	}
	for text, want := range map[string]string{"/search?q=Project+Nightjar": "/search?q=Project Nightjar", "a+b": "a+b", "?q=a b+c": "?q=a b+c", "?q=a+b+c": "?q=a b c"} {
		if got := string(mustRead(t, text)); got != want {
			t.Errorf("%q reads %q, want %q", text, got, want)
		}
	}
}

// Letters of one word in different alphabets stay different.
func TestLookAlikeLettersStayDifferent(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, Options{Literals: []Literal{{Text: "Acme", IgnoreCase: true}}})
	// A Cyrillic A.
	text := "Аcme"
	if out, changed, err := NewWithPolicy(policy).redactBytes([]byte(text)); err != nil || changed {
		t.Fatalf("%q: %q, %v", text, out, err)
	}
}
