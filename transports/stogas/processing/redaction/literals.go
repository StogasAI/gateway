package redaction

import (
	"bytes"
	"cmp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

const (
	MaxLiterals          = 1000
	MaxLiteralBytes      = 256
	MaxLiteralTotalBytes = 65536
)

// Literal is a term: text, not an expression. It matches every way of writing that text (termText), with
// IgnoreCase in either case of its letters. A nil WholeWord requires word boundaries. Fuzzy permits one edit,
// including an adjacent transposition, of a term in ASCII, and always requires word boundaries.
type Literal struct {
	Text       string `json:"text"`
	IgnoreCase bool   `json:"ignoreCase"`
	WholeWord  *bool  `json:"wholeWord,omitempty"`
	Fuzzy      bool   `json:"fuzzy"`
}

// ValidateLiterals checks the terms of one or several redactions, and their bounds together.
func ValidateLiterals(rules []Literal) error {
	if len(rules) > MaxLiterals {
		return setting.At("", "Use at most %s values in all groups together", setting.Number(MaxLiterals))
	}
	total := 0
	for _, rule := range rules {
		size, err := rule.Validate()
		if err != nil {
			return err
		}
		if total += size; total > MaxLiteralTotalBytes {
			return setting.At("", "Use at most %s bytes of values in all groups together", setting.Number(MaxLiteralTotalBytes))
		}
	}
	return nil
}

// Validate checks one term, and returns the bytes that it counts of MaxLiteralTotalBytes.
func (rule Literal) Validate() (size int, err error) {
	if err := setting.Bytes("", rule.Text, MaxLiteralBytes); err != nil {
		return 0, err
	}
	form := foldedForms.ofTerm(rule.Text)
	if len(bytes.TrimSpace(form)) == 0 {
		return 0, setting.At("", "Write a visible character")
	}
	if len(form) > MaxLiteralBytes {
		return 0, setting.At("", "Use a shorter text, whose normal form has at most %d bytes", MaxLiteralBytes)
	}
	if rule.Fuzzy && (len(form) < 8 || len(form) > 64 || !asciiWord(form[0]) || !asciiWord(form[len(form)-1]) || slices.ContainsFunc(form, func(b byte) bool { return b < 32 || b > 126 })) {
		return 0, setting.At("", `Fuzzy matching needs 8 to 64 ASCII characters that start and end with a letter, a digit or "_"`)
	}
	if rule.Fuzzy && !wholeWord(rule) {
		return 0, setting.At("", "Fuzzy matching finds only whole words, so remove wholeWord or fuzzy")
	}
	return max(len(rule.Text), len(form)), nil
}

type literalAnchor struct{ rule, offset, length int }
type literalEdge struct {
	b     byte
	state int
}
type literalNode struct {
	edges   []literalEdge
	anchors []literalAnchor
	// depth is how many bytes of a seed lead to the node.
	fail, output, depth int
}

// literalTerm is a term in the forms in which texts are compared with it.
type literalTerm struct {
	folded, exact                []byte
	ignoreCase, wholeWord, fuzzy bool
}

// A compact Aho–Corasick trie uses failure/output links rather than copying
// suffix match lists or allocating a states×alphabet DFA. Both compile memory
// and retained memory are linear in the bounded seed text. All overlaps remain
// visible. Candidate verification, including rejected candidates, is metered.
type literalMatcher struct {
	placeholder string

	nodes []literalNode
	root  [256]int
	terms []literalTerm
	bytes int64
	// minWordRun is the longest word of the seed whose longest word is the shortest, and longestFuzzy
	// the longest text that a fuzzy term matches.
	minWordRun, longestFuzzy int
}

func asciiWord(b byte) bool { return b == '_' || isASCIIAlphanumeric(b) }
func wordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r) || r == '_'
}
func wholeWord(rule Literal) bool { return rule.WholeWord == nil || *rule.WholeWord }

func compileLiterals(rules []Literal, placeholder string) (*literalMatcher, error) {
	if err := ValidateLiterals(rules); err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, nil
	}
	m := &literalMatcher{placeholder: placeholder, nodes: []literalNode{{}}, minWordRun: MaxLiteralBytes}
	for _, rule := range rules {
		term := literalTerm{folded: foldedForms.ofTerm(rule.Text), ignoreCase: rule.IgnoreCase, wholeWord: wholeWord(rule), fuzzy: rule.Fuzzy}
		if !rule.IgnoreCase {
			term.exact = exactForms.ofTerm(rule.Text)
		}
		if rule.Fuzzy {
			m.longestFuzzy = max(m.longestFuzzy, len(term.folded)+1)
		}
		m.terms = append(m.terms, term)
	}
	type transition struct {
		state int
		b     byte
	}
	transitions := make(map[transition]int)
	add := func(seed []byte, a literalAnchor) {
		state := 0
		wordRun, longestRun := 0, 0
		for _, b := range seed {
			if asciiWord(b) {
				wordRun++
				longestRun = max(longestRun, wordRun)
			} else {
				wordRun = 0
			}
			key := transition{state, b}
			next, ok := transitions[key]
			if !ok {
				next = len(m.nodes)
				transitions[key] = next
				m.nodes = append(m.nodes, literalNode{depth: m.nodes[state].depth + 1})
				m.nodes[state].edges = append(m.nodes[state].edges, literalEdge{key.b, next})
			}
			state = next
		}
		m.minWordRun = min(m.minWordRun, longestRun)
		m.nodes[state].anchors = append(m.nodes[state].anchors, a)
	}
	frequency := make(map[string]int)
	for _, term := range m.terms {
		if term.fuzzy {
			for cut := 4; cut <= len(term.folded)-4; cut++ {
				frequency[string(term.folded[:cut])]++
				frequency[string(term.folded[cut:])]++
			}
		}
	}
	for id, term := range m.terms {
		text := term.folded
		if !term.fuzzy {
			add(text, literalAnchor{id, 0, len(text)})
			continue
		}
		cut := len(text) / 2
		score := func(cut int) int { return max(frequency[string(text[:cut])], frequency[string(text[cut:])]) }
		best := score(cut)
		for candidate := 4; candidate <= len(text)-4; candidate++ {
			score := score(candidate)
			if score < best || score == best && abs(2*candidate-len(text)) < abs(2*cut-len(text)) {
				cut, best = candidate, score
			}
		}
		add(text[:cut], literalAnchor{id, 0, cut})
		add(text[cut:], literalAnchor{id, cut, len(text) - cut})
		// A swap across the partition changes both halves; this third seed
		// covers that case. Swaps within a half leave the other half exact.
		if text[cut-1] != text[cut] {
			seed := bytes.Clone(text[:cut])
			seed[cut-1] = text[cut]
			add(seed, literalAnchor{id, 0, cut})
		}
	}
	for i := range m.nodes {
		sort.Slice(m.nodes[i].edges, func(a, b int) bool { return m.nodes[i].edges[a].b < m.nodes[i].edges[b].b })
	}
	queue := make([]int, 0, len(m.nodes))
	for _, e := range m.nodes[0].edges {
		m.root[e.b] = e.state
		queue = append(queue, e.state)
	}
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		for _, edge := range m.nodes[state].edges {
			fail := m.next(m.nodes[state].fail, edge.b)
			m.nodes[edge.state].fail = fail
			if len(m.nodes[fail].anchors) > 0 {
				m.nodes[edge.state].output = fail
			} else {
				m.nodes[edge.state].output = m.nodes[fail].output
			}
			queue = append(queue, edge.state)
		}
	}
	// Conservative retained allocation accounting, including slice capacities.
	m.bytes = 4096 + int64(cap(m.nodes))*80 + int64(cap(m.terms))*64
	for _, node := range m.nodes {
		m.bytes += int64(cap(node.edges))*16 + int64(cap(node.anchors))*24
	}
	for _, term := range m.terms {
		m.bytes += int64(len(term.folded)+len(term.exact)) + 16
	}
	return m, nil
}

// Every literal match needs one compiled seed. If the text has no ASCII word
// run long enough for any seed, a dictionary scan cannot find a candidate.
// One text pass supplies this necessary condition for every shared matcher.
func longestASCIIWordRun(text []byte, stopAt int) int {
	longest, current := 0, 0
	for _, b := range text {
		if asciiWord(b) {
			current++
			if current >= stopAt {
				return current
			}
			longest = max(longest, current)
		} else {
			current = 0
		}
	}
	return longest
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
func (m *literalMatcher) next(state int, b byte) int {
	for state != 0 {
		edges := m.nodes[state].edges
		if len(edges) <= 4 {
			for _, e := range edges {
				if e.b == b {
					return e.state
				}
			}
		} else {
			index := sort.Search(len(edges), func(i int) bool { return edges[i].b >= b })
			if index < len(edges) && edges[index].b == b {
				return edges[index].state
			}
		}
		state = m.nodes[state].fail
	}
	return m.root[b]
}

// literalBoundary reports whether the term that text[start:end] holds is a word of its own.
func literalBoundary(text []byte, start, end int) bool {
	if start > 0 {
		before, _ := utf8.DecodeLastRune(text[:start])
		first, _ := utf8.DecodeRune(text[start:end])
		if oneWord(before, first) && !afterEscape(text, start) {
			return false
		}
	}
	if end < len(text) {
		last, _ := utf8.DecodeLastRune(text[start:end])
		after, _ := utf8.DecodeRune(text[end:])
		if oneWord(after, last) {
			return false
		}
	}
	return true
}

// oneWord reports whether the character beside a term continues the word that the term's edge is in.
func oneWord(beside, edge rune) bool {
	return wordRune(beside) && (beside < utf8.RuneSelf && edge < utf8.RuneSelf || !unspaced(beside) && !unspaced(edge))
}

// unspaced reports whether a character belongs to a script whose text does not show where a word
// ends: Chinese, Japanese, Thai, Lao, Khmer and Burmese put no space between words, and Korean none
// between a name and its particle.
func unspaced(character rune) bool {
	switch character {
	case 'ー', 'ｰ', 'ﾞ', 'ﾟ':
		// Japanese marks that Unicode counts to no script.
		return true
	}
	return unicode.In(character, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.Bopomofo,
		unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar)
}

// scanLiterals finds the terms of one matcher in a text whose form termsOf has read.
func (r *Redactor) scanLiterals(source *scanText, found *matchList, m *literalMatcher) error {
	t := source.terms
	text := t.text
	if !r.chargeScanWork(uint64(len(text))) {
		return ErrWorkLimit
	}
	state, settled := 0, 0
	for index, b := range text {
		state = m.next(state, termBytes[b])
		if index < t.settled {
			settled = state
		}
		for output := state; output != 0; output = m.nodes[output].output {
			for _, a := range m.nodes[output].anchors {
				term := &m.terms[a.rule]
				start := index + 1 - a.length - a.offset
				lo, hi := 0, 0
				if term.fuzzy {
					lo, hi = -1, 1
				}
				for delta := lo; delta <= hi; delta++ {
					s := start + delta
					if s < 0 || s >= len(text) {
						continue
					}
					for length := len(term.folded) + lo; length <= len(term.folded)+hi; length++ {
						// Each place where the term can start and end costs the checks of its boundaries.
						if !r.chargeScanWork(8) {
							return ErrWorkLimit
						}
						e := s + length
						if e > len(text) || term.wholeWord && !literalBoundary(text, s, e) {
							continue
						}
						if term.fuzzy && (!asciiWord(text[s]) || !asciiWord(text[e-1])) {
							continue
						}
						if !r.chargeScanWork(uint64(2*len(term.folded) + 1)) {
							return ErrWorkLimit
						}
						from, to := t.start(s), t.end(e)
						if !term.matches(text[s:e], source.bytes[from:to]) {
							continue
						}
						if found.add(from, to, entityCustom, 1); found.err != nil {
							return found.err
						}
					}
				}
			}
		}
	}
	// A term that the text has not ended starts as deep before its end as the state is, and one with an
	// edit a whole term before it.
	found.mayStart(t.start(max(0, t.settled-max(m.nodes[settled].depth, m.longestFuzzy))))
	return nil
}

// matches reports whether a text is the term. candidate is in the folded form, and source is what it
// stands for. The seed of a term without an edit has compared the whole candidate.
func (term *literalTerm) matches(candidate, source []byte) bool {
	if term.fuzzy && !oneASCIIEdit(term.folded, candidate, &termBytes) {
		return false
	}
	if term.ignoreCase {
		return true
	}
	exact, _ := readTerms(source, exactForms, nil)
	if term.fuzzy {
		return oneASCIIEdit(term.exact, exact.text, &exactBytes)
	}
	// The source holds more than the term where the term ends inside a ligature.
	for rest := exact.text; len(rest) >= len(term.exact); rest = rest[1:] {
		if equalTerm(term.exact, rest[:len(term.exact)], &exactBytes) {
			return true
		}
	}
	return false
}

// equalTerm compares a term with a text of its length. form gives the form of the text's bytes.
func equalTerm(term, text []byte, form *[256]byte) bool {
	for i, b := range text {
		if term[i] != form[b] {
			return false
		}
	}
	return true
}

// oneASCIIEdit reports whether one edit at most makes text the term.
func oneASCIIEdit(term, text []byte, form *[256]byte) bool {
	for _, b := range text {
		if b >= utf8.RuneSelf {
			return false
		}
	}
	if abs(len(term)-len(text)) > 1 {
		return false
	}
	i := 0
	for i < len(term) && i < len(text) && term[i] == form[text[i]] {
		i++
	}
	if i == min(len(term), len(text)) {
		return true
	}
	x, y := i, i
	if len(term) == len(text) {
		if i+1 < len(term) && term[i] == form[text[i+1]] && term[i+1] == form[text[i]] {
			return equalTerm(term[i+2:], text[i+2:], form)
		}
		x++
		y++
	} else if len(term) > len(text) {
		x++
	} else {
		y++
	}
	return equalTerm(term[x:], text[y:], form)
}

// NormalizeLiterals puts terms in order and removes each whose matches another one finds too. Independent
// fuzzy and case flags never combine into a more permissive rule.
func NormalizeLiterals(rules []Literal) []Literal {
	type normalLiteral struct {
		rule  Literal
		exact string
	}
	covers := func(a, b normalLiteral) bool {
		return (a.rule.IgnoreCase || !b.rule.IgnoreCase && a.exact == b.exact) && (a.rule.Fuzzy || !b.rule.Fuzzy) &&
			(!wholeWord(a.rule) || wholeWord(b.rule))
	}
	// The order also decides which of two ways to write one term stays.
	ordered := slices.Clone(rules)
	slices.SortFunc(ordered, compareLiterals)
	groups := map[string][]normalLiteral{}
	for _, rule := range ordered {
		word := wholeWord(rule)
		rule.WholeWord = &word
		next, key := normalLiteral{rule, string(exactForms.ofTerm(rule.Text))}, string(foldedForms.ofTerm(rule.Text))
		if slices.ContainsFunc(groups[key], func(other normalLiteral) bool { return covers(other, next) }) {
			continue
		}
		groups[key] = append(slices.DeleteFunc(groups[key], func(other normalLiteral) bool { return covers(next, other) }), next)
	}
	out := make([]Literal, 0, len(rules))
	for _, group := range groups {
		for _, literal := range group {
			out = append(out, literal.rule)
		}
	}
	slices.SortFunc(out, compareLiterals)
	return out
}

func compareLiterals(a, b Literal) int {
	flags := func(rule Literal) (number int) {
		for _, set := range []bool{rule.IgnoreCase, wholeWord(rule), rule.Fuzzy} {
			number *= 2
			if set {
				number++
			}
		}
		return number
	}
	return cmp.Or(strings.Compare(a.Text, b.Text), flags(a)-flags(b))
}
