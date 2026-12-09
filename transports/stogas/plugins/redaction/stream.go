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

// StreamsReply reports whether the texts of a streamed reply go to the client as they arrive
// (ReplyText): the response's redactions replace, none refuses, and their detectors have a
// reach. A reply that a redaction refuses stays whole, because a refused reply gives the client
// none of its text.
func (r *Redactor) StreamsReply() bool {
	if r == nil || r.policy.at(PartResponse, ActionRefuse) != nil {
		return false
	}
	replace := r.policy.at(PartResponse, ActionReplace)
	return replace != nil && replace.reach > 0
}

// ReplyText changes one text of a streamed reply while the text arrives. Write takes each piece,
// Final says how much of the text no later piece can change, and Take gives that much out,
// changed. The pieces that Take gives out are together what RedactReplyText gives for the whole
// text.
type ReplyText struct {
	redactor *Redactor
	replace  *Policy
	restore  bool
	// text is the text so far with the request's values back, and tail the end of it that may
	// become a placeholder.
	text, tail []byte
	// matches are those of the last scan, final says that no later text changes a match that
	// starts in text[:final], and text[:sent] has been given out.
	matches     []match
	final, sent int
	// scanned is the length of the text at the last scan, and work what the scans before the
	// last one have cost. whole stops those scans once they reach a limit of redaction, so the
	// scan of the whole text decides.
	scanned int
	work    uint64
	whole   bool
}

// NewReplyText starts one text of a reply that StreamsReply reports. restore is false for
// reasoning, which keeps its placeholders.
func (r *Redactor) NewReplyText(restore bool) *ReplyText {
	return &ReplyText{redactor: r, replace: r.policy.at(PartResponse, ActionReplace), restore: restore && r.values != nil}
}

// Write takes the next piece of the text and returns where the piece ends in the text that Final
// and Take measure.
func (t *ReplyText) Write(piece string, reserve func(int) error) (int, error) {
	r := t.redactor
	defer r.time(reserve)()
	// The text is kept beside the reply until it ends.
	if err := r.reserveGrowth(len(piece)); err != nil {
		return 0, err
	}
	if !t.restore {
		t.text = append(t.text, piece...)
		return len(t.text), nil
	}
	whole := append(t.tail, piece...)
	t.tail = []byte(UnfinishedPlaceholder(string(whole)))
	body, restored := r.values.restore(whole[:len(whole)-len(t.tail)], false)
	if err := r.reserveGrowth(len(body) + len(t.tail) - len(whole)); err != nil {
		return 0, err
	}
	r.restored += restored
	t.text = append(t.text, body...)
	return len(t.text), nil
}

// Len is the length of the text that Final and Take measure.
func (t *ReplyText) Len() int { return len(t.text) }

// Final scans the text when it has grown enough and returns how much of it is final.
func (t *ReplyText) Final() (int, error) {
	if t.whole || len(t.text)-t.scanned < max(streamStep, t.scanned/64) {
		return t.final, nil
	}
	if err := t.scan(); err != nil {
		return 0, err
	}
	return t.final, nil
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
	// These scans read the text again, so they have a budget of their own, and the scan of the
	// whole text has the reply's.
	reply := r.scanWork
	r.scanWork = t.work
	matches, err := r.scan(t.replace, t.text)
	t.work, r.scanWork = r.scanWork, reply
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

// End says that the text has ended, so all of it is final. It scans the whole text as
// RedactReplyText does, and counts the matches of the recording redactions.
func (t *ReplyText) End(reserve func(int) error) error {
	r := t.redactor
	defer r.time(reserve)()
	t.text, t.tail = append(t.text, t.tail...), nil
	matches, err := r.scan(t.replace, t.text)
	if err != nil {
		return err
	}
	if record := r.policy.at(PartResponse, ActionRecord); record != nil {
		recorded, err := r.scan(record, t.text)
		if err != nil {
			return err
		}
		r.recorded = saturatingAdd(r.recorded, unchangedMatches(recorded, matches))
	}
	t.matches, t.final, t.whole = matches, len(t.text), true
	return nil
}

// Take gives out the text up to end, which is final, changed. A match that starts before end
// goes out whole, and the text that an earlier call gave out does not go out again.
func (t *ReplyText) Take(end int, reserve func(int) error) (string, error) {
	r := t.redactor
	if end <= t.sent {
		return "", nil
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
	if uint64(r.items)+uint64(replaced) > maxMatchesPerRequest {
		return "", ErrMatchLimit
	}
	if err := r.reserveGrowth(len(out) - (position - t.sent)); err != nil {
		return "", err
	}
	r.items += uint32(replaced)
	t.sent = position
	return string(out), nil
}
