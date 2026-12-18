package redaction

import (
	"errors"
)

// A text of a streamed reply goes to the client before it ends, changed exactly as the whole text will be.
// Each scan of the text so far finds its matches, and each detector says where a match can start that later
// text can still add, change or remove: a value that the text has not ended, or one that a word after it can
// still name (matchList.open). The text before the earliest of these goes out. Each scan reads the text from
// its start, so a text is scanned again once it has grown by more than a 64th: the scans of a long text read
// at most 65 times its length, and those of a short one run for each piece.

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
	// waits says that only the end of the text decides what it becomes: a redaction can refuse it, or
	// it can be replaced in, and a signature can follow it or it is JSON, which is changed as a whole.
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
	// one once their work runs out, so the scan of the whole text decides.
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
	t.waits = r.Refuses() || t.replace != nil && (kind.Signable || t.inJSON) || t.inJSON && t.restore && r.values.escapes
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
func (t *ReplyText) Final(reserve func(int) error) (int, error) {
	switch {
	case t.waits:
		return t.final, nil
	case t.replace == nil:
		t.final = t.Len()
		return t.final, nil
	case t.whole || len(t.text)-t.scanned <= t.scanned/64:
		return t.final, nil
	}
	return t.final, t.scan(reserve)
}

// scan finds the matches of the text so far and how much of the text they leave final.
func (t *ReplyText) scan(reserve func(int) error) error {
	r := t.redactor
	t.scanned = len(t.text)
	defer r.time(reserve)()
	// These scans read the text again, so all of them together have a budget of their own, and the
	// scans of the whole texts have the reply's.
	text := r.newScan(t.text)
	text.growing = true
	r.scanWork, r.interimWork = r.interimWork, r.scanWork
	matches, err := r.scan(t.replace, text)
	r.scanWork, r.interimWork = r.interimWork, r.scanWork
	if errors.Is(err, ErrWorkLimit) {
		t.whole = true
		return nil
	}
	if err != nil {
		return err
	}
	t.matches = matches
	t.final = max(t.final, finalBefore(matches, text.open))
	return nil
}

// finalBefore returns how much of a text is final when no match that later text adds or changes starts before
// open. A match that ends after open can still grow, and so can one that later text joins to it. The matches
// are in order and none overlaps another.
func finalBefore(matches []match, open int) int {
	for _, found := range matches {
		if found.end > open {
			return min(open, found.start)
		}
	}
	return open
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
		r.textBytes += uint64(len(t.text))
		text := r.newScan(t.text)
		matches, err := r.scan(t.replace, text)
		if err != nil {
			return false, err
		}
		recorded, err := r.scan(r.policy.at(PartResponse, ActionRecord), text)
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
	if err := r.reserveGrowth(len(out) - (position - t.sent)); err != nil {
		return "", err
	}
	r.items += uint32(replaced)
	t.sent = position
	return string(out), nil
}
