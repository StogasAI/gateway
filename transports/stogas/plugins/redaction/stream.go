package redaction

import (
	"bytes"
	"errors"
	"regexp/syntax"
	"unicode/utf8"
)

// A text of a streamed reply can go to the client before it ends, changed exactly as the whole
// text will be, when each detector decides a match from a bounded stretch of text. The reach of
// a detector is that bound: no byte further than the reach after the first byte of a match
// changes whether the match exists or where it ends. A scan of the text so far then finds, as
// they will stay, every match that starts more than the reach before the end of the text.
//
// The detectors of secrets have no reach: a private key, a token, a database URL and the value of
// a credential have no length limit, and the text before their end holds no match yet. A custom
// pattern has the reach of its longest match, and none when a repeat has no upper limit.
const (
	// builtinReach bounds the built-in detectors other than those of secrets. The longest are an
	// IPv6 address before an IPv4 address with a zone (390 bytes) and an email address (330
	// bytes); a number reads 48 characters, a phone extension and its context (270 bytes).
	builtinReach = 512
	// maxStreamReach is the longest reach that a reply streams with. A text is given out that far
	// behind the model, so a longer one would hold most replies whole anyway.
	maxStreamReach = 4096
	// streamStep is the least new text that a text is scanned again for. Each scan reads the text
	// from its start, so a text is also scanned again only once it has grown by a 64th: the
	// scans of a long text then read 64 times its length at most.
	streamStep = 128
)

// detectorReach returns the reach of the detectors together, or 0 when they have none, which is
// also the reach of a policy that nothing computed it for.
func detectorReach(entities entityMask, custom []*customMatcher, literals bool) int {
	if entities&secretEntityMask != 0 {
		return 0
	}
	reach := 0
	if entities != 0 {
		reach = builtinReach
	}
	if literals {
		// A term, one more byte of a fuzzy match, and the character after it.
		reach = max(reach, MaxLiteralBytes+1+utf8.UTFMax)
	}
	for _, pattern := range custom {
		parsed, err := syntax.Parse(pattern.expression, syntax.Perl)
		if err != nil {
			return 0
		}
		longest, bounded := regexpMaxBytes(parsed)
		if !bounded {
			return 0
		}
		// A word boundary and an end of line read the character after the match.
		reach = max(reach, longest+utf8.UTFMax)
	}
	if reach > maxStreamReach {
		return 0
	}
	return reach
}

// regexpMaxBytes returns the bytes of the longest text that an expression matches. It reports
// false when a repeat has no upper limit or the text is longer than a reply streams with.
func regexpMaxBytes(expression *syntax.Regexp) (longest int, bounded bool) {
	switch expression.Op {
	case syntax.OpLiteral:
		// A letter can match another of its case that takes more bytes.
		longest = len(expression.Rune) * utf8.UTFMax
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		longest = utf8.UTFMax
	case syntax.OpCapture, syntax.OpQuest, syntax.OpRepeat:
		if longest, bounded = regexpMaxBytes(expression.Sub[0]); !bounded {
			return 0, false
		}
		if expression.Op == syntax.OpRepeat {
			if expression.Max < 0 {
				return 0, false
			}
			longest *= expression.Max
		}
	case syntax.OpConcat, syntax.OpAlternate:
		for _, child := range expression.Sub {
			part, bounded := regexpMaxBytes(child)
			if !bounded {
				return 0, false
			}
			if expression.Op == syntax.OpAlternate {
				longest = max(longest, part)
			} else if longest += part; longest > maxStreamReach {
				return 0, false
			}
		}
	case syntax.OpEmptyMatch, syntax.OpNoMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
	default:
		// A star, a plus, and any operation that a later Go adds.
		return 0, false
	}
	return longest, longest <= maxStreamReach
}

// Refuses reports whether a redaction refuses a reply that it matches. Such a reply is held until
// it ends, because a refused reply gives the client none of its text.
func (r *Redactor) Refuses() bool {
	return r != nil && r.policy.at(PartResponse, ActionRefuse) != nil
}

// ReplyText changes one text of a streamed reply while the text arrives. Write takes each piece,
// Final says how much of the text no later piece can change, and Take gives that much out,
// changed. The pieces that Take gives out are together what RedactReply gives for the whole text.
type ReplyText struct {
	redactor *Redactor
	replace  *Policy
	// restore says that the text gets its values back, and inJSON that it is JSON.
	restore, inJSON bool
	// waits says that only the end of the text decides what it becomes: a detector without a reach
	// reads it, a redaction can refuse it, a signature can follow it, or it is JSON, which is changed
	// as a whole.
	waits bool
	// text is the text from position on, with the request's values back. tail is what the pieces end
	// in that may become a placeholder, and before the byte that precedes it.
	text         []byte
	position     int
	before, tail []byte
	// matches are those of the last scan, final says that no later text changes a match that
	// starts before it, and the text before sent has been given out. All are positions in the text.
	matches     []match
	final, sent int
	// scanned is the length of the text at the last scan, and whole stops the scans before the last
	// one once they reach a limit of redaction, so the scan of the whole text decides.
	scanned int
	whole   bool
}

// TextKind says what a text of a streamed reply is.
type TextKind struct {
	// Reasoning keeps its placeholders (RedactReply).
	Reasoning bool
	// JSON is a tool call's arguments, or the text of a reply to a request that asked for JSON.
	JSON bool
	// Signable is reasoning whose signature can follow it, after which it must not change.
	Signable bool
}

// NewReplyText starts one text of a reply.
func (r *Redactor) NewReplyText(kind TextKind) *ReplyText {
	t := &ReplyText{redactor: r, replace: r.policy.at(PartResponse, ActionReplace), restore: !kind.Reasoning && r.values != nil, inJSON: kind.JSON}
	t.waits = kind.Signable || r.Refuses() || t.replace != nil && (t.inJSON || t.replace.reach == 0) || t.inJSON && t.restore && r.values.escapes
	return t
}

// keeps reports whether the text is read again once it has ended.
func (t *ReplyText) keeps() bool {
	return t.waits || t.replace != nil || t.redactor.policy.at(PartResponse, ActionRecord) != nil
}

// Write takes the next piece of the text and returns where the piece ends in the text that Final
// and Take measure.
func (t *ReplyText) Write(piece string, reserve func(int) error) (int, error) {
	r := t.redactor
	defer r.time(reserve)()
	if t.keeps() {
		// The text is kept beside the reply until it ends.
		if err := r.reserveGrowth(len(piece)); err != nil {
			return 0, err
		}
	}
	if t.waits || !t.restore {
		t.text = append(t.text, piece...)
	} else if err := t.restorePiece(piece, false); err != nil {
		return 0, err
	}
	return t.Len(), nil
}

// restorePiece adds a piece to the text with the values back of the placeholders that end in it.
// ended says that no piece follows.
func (t *ReplyText) restorePiece(piece string, ended bool) error {
	r := t.redactor
	from := len(t.before)
	text := append(append(append(make([]byte, 0, from+len(t.tail)+len(piece)), t.before...), t.tail...), piece...)
	until := len(text)
	if !ended {
		until = r.values.unfinished(text, from, t.inJSON)
	}
	body, restored, err := r.restorePiece(text[:until], from, t.inJSON)
	if err != nil {
		return err
	}
	r.restored += restored
	t.text, t.tail = append(t.text, body...), text[until:]
	if until > 0 {
		t.before = text[until-1 : until : until]
	}
	return nil
}

// Len is the length of the text that Final and Take measure.
func (t *ReplyText) Len() int { return t.position + len(t.text) }

// Unfinished reports whether the last piece ends in what may become a placeholder, which Len leaves
// out until the next piece or the end of the text decides.
func (t *ReplyText) Unfinished() bool { return len(t.tail) > 0 }

// Final returns how much of the text is final. It scans the text when it has grown enough.
func (t *ReplyText) Final() (int, error) {
	switch {
	case t.waits:
		return t.final, nil
	case t.replace == nil:
		t.final = t.Len()
		return t.final, nil
	case t.whole || len(t.text)-t.scanned < max(streamStep, t.scanned/64):
		return t.final, nil
	}
	return t.final, t.scan()
}

// scan finds the matches of the text so far and how much of the text they leave final.
func (t *ReplyText) scan() error {
	r := t.redactor
	t.scanned = len(t.text)
	// The built-in detectors do not read the white space that ends a text.
	bound := len(bytes.TrimRight(t.text, " \t\r\n")) - t.replace.reach
	if bound <= t.final {
		return nil
	}
	defer r.time(nil)()
	// These scans read the text again, so all of them together have a budget of their own, and the
	// scans of the whole texts have the reply's.
	r.scanWork, r.interimWork = r.interimWork, r.scanWork
	matches, err := r.scan(t.replace, t.text)
	r.scanWork, r.interimWork = r.interimWork, r.scanWork
	if errors.Is(err, ErrWorkLimit) || errors.Is(err, ErrMatchLimit) {
		t.whole = true
		return nil
	}
	if err != nil {
		return err
	}
	t.matches = matches
	// A match that ends after the bound can still grow, and so can a match that later text
	// joins to it. The matches are in order and none overlaps another.
	for _, found := range matches {
		if found.end > bound {
			bound = min(bound, found.start)
			break
		}
	}
	t.final = max(t.final, bound)
	return nil
}

// End says that the text has ended, so all of it is final. It changes the whole text as RedactReply
// does, and counts the matches of the recording redactions. It reports whether the text was changed
// as a whole, so that the positions that Write returned no longer hold.
func (t *ReplyText) End(reserve func(int) error) (rewritten bool, err error) {
	r := t.redactor
	defer r.time(reserve)()
	if len(t.tail) > 0 {
		if err := t.restorePiece("", true); err != nil {
			return false, err
		}
	}
	if t.waits || t.replace == nil && t.keeps() {
		r.inJSON, r.keepPlaceholders = t.inJSON, !t.waits || !t.restore
		change, err := r.change(t.text)
		r.inJSON, r.keepPlaceholders = false, false
		if err != nil {
			return false, err
		}
		r.restored += change.restored
		t.text, rewritten = change.text, change.changed()
	} else if t.replace != nil {
		matches, err := r.scan(t.replace, t.text)
		if err != nil {
			return false, err
		}
		recorded, err := r.scan(r.policy.at(PartResponse, ActionRecord), t.text)
		if err != nil {
			return false, err
		}
		r.recorded = saturatingAdd(r.recorded, unchangedMatches(recorded, matches))
		t.matches = matches
	}
	t.final, t.whole = t.Len(), true
	return rewritten, nil
}

// Take gives out the text up to end, which is final, changed. A match that starts before end
// goes out whole, and the text that an earlier call gave out does not go out again.
func (t *ReplyText) Take(end int, reserve func(int) error) (string, error) {
	r := t.redactor
	if end = min(end, t.Len()); end <= t.sent {
		return "", nil
	}
	if !t.keeps() || len(t.matches) == 0 {
		piece := string(t.text[t.sent-t.position : end-t.position])
		t.sent = end
		if !t.keeps() {
			// Nothing reads the text again.
			t.text, t.position = t.text[end-t.position:], end
		}
		return piece, nil
	}
	defer r.time(reserve)()
	var out []byte
	position, replaced := t.sent, 0
	for _, found := range t.matches {
		if found.start < t.sent {
			continue
		}
		if found.start >= end {
			break
		}
		out = append(append(out, t.text[position:found.start]...), placeholder(found.entity)...)
		position = found.end
		replaced++
	}
	if position < end {
		out = append(out, t.text[position:end]...)
		position = end
	}
	if uint64(r.items)+uint64(replaced) > maxMatches {
		return "", ErrMatchLimit
	}
	if err := r.reserveGrowth(len(out) - (position - t.sent)); err != nil {
		return "", err
	}
	r.items += uint32(replaced)
	t.sent = position
	return string(out), nil
}
