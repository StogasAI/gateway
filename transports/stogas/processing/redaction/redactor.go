package redaction

import (
	"bytes"
	"cmp"
	"errors"
	"slices"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/maximhq/bifrost/transports/stogas/meteredregexp"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/classification"
)

// A request, and a reply, has one budget of work for its custom patterns, its terms, the lookahead of
// the built-in detectors and the matches of them all. A unit is one step of a pattern, about 4 ns.
const (
	// minScanWork is the budget of a short text, about a quarter of a second.
	minScanWork = 64 << 20
	// scanWorkPerByte is the budget of a text of more than 1 MiB for each of its bytes, because
	// everything else that a request costs grows with its text too. A chain has 39 policies at most.
	// A list of terms takes one unit a byte and a pattern that starts with fixed text a quarter, so
	// every policy can have both, whatever the length of the text: about 50 units a byte, and up to 8
	// more to read for terms the text of any language, with accents decomposed or escaped.
	scanWorkPerByte = 64
	// matchWork is what a match takes, about 200 ns: it is kept, put in order and replaced.
	matchWork = 50
	// skippedBytesPerUnit is how many bytes a search for the next place where a pattern can start
	// passes in the time of a unit: 8 at best and 3 at worst.
	skippedBytesPerUnit = 4
	// minRoom is the least room that a list gets.
	minRoom = 16
)

var ErrWorkLimit = errors.New("redaction work limit exceeded")
var ErrNonASCII = errors.New("input text must contain only ASCII characters")

// Entity is a high-confidence structured value that can be replaced without
// retaining the source value. The MVP deliberately excludes inferred names,
// street addresses, dates, and locations.
type Entity uint8

const (
	EntityEmail Entity = iota + 1
	EntityPhone
	EntityIPAddress
	EntityPaymentCard
	EntityIBAN
	EntityUSSSN
	EntityUSITIN
	EntityUSRoutingNumber
	EntityUKNHS
	EntityUKNINO
	EntityCanadaSIN
	EntityAustraliaTFN
	EntityAustraliaABN
	EntityAustraliaACN
	EntityAustraliaMedicare
	EntityIndiaAadhaar
	EntityBrazilCPF
	EntityBrazilCNPJ
	EntitySpainDNI
	EntityItalyFiscalCode
	EntityPolandPESEL
	EntityKoreaRRN
	EntityFinlandPersonalID
	EntityThailandNationalID
	EntitySingaporeNationalID
	EntityChinaResidentID
	EntityIsraelNationalID
	EntitySouthAfricaID
	EntityTurkeyNationalID
	EntityGermanyTaxID
	EntitySwedenPersonalID
	EntityUSNPI
	EntityKoreaBusinessNumber
	EntityItalyVAT
	EntityNigeriaNIN
	EntityUSMedicareID
	EntityGermanyHealthInsurance
	EntityGermanySocialSecurity
	EntityPassport
	EntityDriverLicense
	EntityIDCard
	EntityIndiaPAN
	EntityIndiaVoterID
	EntitySingaporeUEN
	EntityUKUTR
	EntityUSDEA
	EntityBankAccount
	EntitySWIFTCode
	EntityCryptoAddress
	EntityCardSecurityCode
	EntityMACAddress
	EntityTaxNumber
	EntityHealthRecordNumber
	EntityLicensePlate
	EntityVehicleIdentificationNumber
	EntityCompanyRegistrationNumber
	EntityGermanyPhysicianNumber
	EntityGermanyPracticeNumber
	EntityPrivateKey
	EntityVendorToken
	EntityJSONWebToken
	EntityCredential
	EntityDatabaseCredential
	EntityHiddenCharacters
	entityCustom
	// lastBuiltInEntity is the last entity that a built-in detector finds.
	lastBuiltInEntity = entityCustom - 1
)

type match struct {
	start    int
	end      int
	entity   Entity
	priority uint8
	// action is ActionReplace, or one of restoring for a match that no stricter detector found.
	action Action
	// detector is what found the match in the scanned policy: 0 for a built-in detector, or the
	// position of a custom pattern, from 1 on, or of a list of terms after the patterns.
	detector uint16
	// custom is the placeholder that the policy names for its patterns and terms.
	custom string
}

// placeholder is what stands in the place of the match.
func (m match) placeholder() string {
	if m.entity == entityCustom {
		return m.custom
	}
	return placeholder(m.entity)
}

// become makes the match what other is, in its own place.
func (m *match) become(other match) {
	other.start, other.end = m.start, m.end
	*m = other
}

// matchList holds the matches of one text. err is why it takes no more: the request has no work or
// no memory left for one.
type matchList struct {
	redactor *Redactor
	all      []match
	err      error
	// detector and custom are those of the matches that are added next.
	detector uint16
	custom   string
	// growing marks the text of a stream, which has not ended. No match that its next pieces can add,
	// change or remove starts before open, so each detector reports what it cannot decide yet.
	growing bool
	open    int
}

// mayStart says that the text after this one decides a match which starts at position.
func (l *matchList) mayStart(position int) { l.open = min(l.open, position) }

func (l *matchList) add(start, end int, entity Entity, priority uint8) {
	if end <= start || l.err != nil {
		return
	}
	if !l.redactor.chargeScanWork(matchWork) {
		l.err = ErrWorkLimit
		return
	}
	if len(l.all) == cap(l.all) {
		if l.all, l.err = withRoom(l.all, 1, l.redactor.reserveScratch); l.err != nil {
			return
		}
	}
	l.all = append(l.all, match{start: start, end: end, entity: entity, priority: priority, detector: l.detector, custom: l.custom})
}

// shift moves the matches from first on, which were found in a part of the text that starts at offset.
func (l *matchList) shift(first, offset int) {
	for i := range l.all[first:] {
		l.all[first+i].start += offset
		l.all[first+i].end += offset
	}
}

// Summary counts what one walk replaced. ItemsRestored counts the placeholders of a response
// that got their values back, and ItemsRecorded the matches of recording redactions that stayed
// as they were.
type Summary struct {
	ItemsRedacted uint32 `json:"items_redacted"`
	ItemsRestored uint32 `json:"items_restored,omitempty"`
	ItemsRecorded uint32 `json:"items_recorded,omitempty"`
	DurationUS    uint32 `json:"duration_us"`
}

// RefusedError reports text that a refusing redaction matched. It names the kind of value and
// never the value. Field is the request field of an identifier (RedactIdentifiers), or empty for
// text.
type RefusedError struct {
	placeholder string
	Field       string
	// Settings names each redaction that has the detector that found the value (Options.Settings).
	Settings [][64]byte
}

func (e *RefusedError) Error() string {
	return "text holds a value that a redaction refuses: " + e.placeholder
}

// Placeholder names the kind of value that the redaction refused, as its placeholder.
func (e *RefusedError) Placeholder() string { return e.placeholder }

// Redactor is local to one request or one response. It retains counts and elapsed duration,
// and never hashes or offsets. The values that restoring redactions replaced stay in it, and
// in the Restorer that it gives, for as long as the request runs.
type Redactor struct {
	policy *Policy
	// part is the part of the exchange that the walk reads.
	part  Part
	items uint32
	// recorded counts the matches of recording redactions that no other redaction changed.
	recorded uint32
	// restorer numbers the values that restoring redactions replace in a request. values holds
	// those of the request that a response answers, and restored counts the ones it put back.
	restorer *Restorer
	values   *Restorer
	restored uint32
	// numbersAfter is the number after which the next values get theirs (numberApart).
	numbersAfter uint32
	// reply marks the walk of a response, and inJSON a text of it that is JSON: the arguments of a
	// tool call, or the text of a reply in JSON. whole marks a text that a stream gives out only
	// whole, such as the result of a hosted tool, and that can be JSON.
	reply  bool
	inJSON bool
	whole  bool
	// bare marks the name of a message, where a placeholder is written without its angle
	// brackets, because providers refuse them in a name.
	bare bool
	// exports marks the walk of what an export keeps (Exchange). No provider reads that, so the walk
	// also changes the text that a provider takes only as it was, such as signed reasoning. kept says
	// that the walk of a request left a match in such text.
	exports, kept bool
	// jsonOutput marks a reply whose text is a JSON document, because its request asked for
	// JSON output.
	jsonOutput bool
	// keepPlaceholders is set while a reply's walk reads reasoning, which gets no value back.
	keepPlaceholders bool
	// input measures the provider-bound text that the walk passes, after redaction.
	input       inputText
	countHidden bool
	// duration is the time of every call, hiddenTime the part of it that counting hidden
	// characters took for classification.
	duration   time.Duration
	hiddenTime time.Duration
	// textBytes is the length of the texts that the detectors have read whole, which sets the budget
	// of work. scanWork is what those scans have cost, and interimWork what the scans of texts that a
	// stream has not ended have (ReplyText), which have a budget of their own.
	textBytes   uint64
	scanWork    uint64
	interimWork uint64
	custom      meteredregexp.Machine
	asciiOnly   bool
	// view is the document that the detectors read, or nil when they read text.
	view *documentView
	// expansion is how much longer the texts have become. scratch is the memory that the scans of the
	// current text have taken, and scratchPeak the most that those of one text took.
	expansion            int
	scratch, scratchPeak int
	reserveExpansion     func(int) error
	// sealedDetails counts the reasoning details that the walk has passed and that keep their
	// message's reasoning text as it is, so that a message knows whether it holds one.
	sealedDetails int
	// sealed reports a string of a document that only its provider reads (LeaveSealed).
	sealed func(text []byte) bool
}

// NewWithPolicy creates request-local state for an immutable compiled policy.
// A nil policy leaves text unchanged.
func NewWithPolicy(policy *Policy) *Redactor {
	return &Redactor{policy: policy, part: partUnknown}
}

// NewReply creates the state that redacts one response: the policy's detectors for the
// response, and the values that the request's restoring redactions replaced. It returns nil
// when neither changes a response.
func NewReply(policy *Policy, values *Restorer) *Redactor {
	if !policy.ReadsResponse() && values == nil {
		return nil
	}
	return &Redactor{policy: policy, part: PartResponse, reply: true, values: values}
}

// Kept reports whether the walk of a request left a match in text that its provider takes only as it was.
func (r *Redactor) Kept() bool { return r != nil && r.kept }

// JSONOutput marks a reply whose text is a JSON document, because its request asked for JSON
// output. A value that the reply gets back is then written as the inside of a JSON string, as in
// a tool call's arguments, so a value that holds a quote or a line break leaves the document valid.
func (r *Redactor) JSONOutput() {
	if r != nil {
		r.jsonOutput = true
	}
}

// LeaveSealed leaves the strings of a reply's documents that sealed reports as they are: ciphertext in
// the arguments of a call. A detector finds no value in it, but its letters can look like one, and its
// provider refuses it changed.
func (r *Redactor) LeaveSealed(sealed func(text []byte) bool) {
	if r != nil {
		r.sealed = sealed
	}
}

// Restorer returns the values that the walk replaced with numbered placeholders, or nil when
// it replaced none.
func (r *Redactor) Restorer() *Restorer {
	if r == nil || r.restorer == nil || len(r.restorer.values) == 0 {
		return nil
	}
	return r.restorer
}

// Summary is absent when no redaction rules were applied. A configured scan
// retains its metrics even when it finds no matches. Its duration leaves out the
// count of hidden characters, which is classification's time.
func (r *Redactor) Summary() *Summary {
	if r == nil || !r.policy.Enabled() && r.values == nil {
		return nil
	}
	return &Summary{ItemsRedacted: r.items, ItemsRestored: r.restored, ItemsRecorded: r.recorded, DurationUS: processing.Microseconds(r.duration - r.hiddenTime)}
}

// InputTextBytes counts decoded UTF-8 text after transformation. It uses the
// same request text traversal even when redaction is disabled, excluding
// protocol identifiers and protected reasoning replay.
func (r *Redactor) InputTextBytes() int {
	if r == nil {
		return 0
	}
	return r.input.bytes
}

// CountHidden has the walk also count the hidden characters of the text that
// InputTextBytes measures, as the request holds it before redaction
// (classification.Hidden), so that a redaction of them does not hide them.
func (r *Redactor) CountHidden() {
	r.countHidden = true
}

// HiddenCharacters is the count that CountHidden asked for, and the time that counting took.
func (r *Redactor) HiddenCharacters() (int, time.Duration) {
	if r == nil {
		return 0, 0
	}
	return r.input.hidden, r.hiddenTime
}

// inputText is what the walk measures of the text that it passes.
type inputText struct {
	bytes, hidden int
}

func (t inputText) minus(other inputText) inputText {
	return inputText{bytes: t.bytes - other.bytes, hidden: t.hidden - other.hidden}
}

// measure measures a text that redaction changed from original.
func (r *Redactor) measure(original, text []byte) {
	r.input.bytes += len(text)
	if r.countHidden {
		// A text that the walk measures and then takes back was still counted, so the time
		// stays.
		startedAt := time.Now()
		r.input.hidden += classification.CountHidden(original)
		r.hiddenTime += time.Since(startedAt)
	}
}

func (r *Redactor) scanBudget() uint64 { return max(minScanWork, scanWorkPerByte*r.textBytes) }

func (r *Redactor) chargeScanWork(amount uint64) bool {
	if budget := r.scanBudget(); amount > budget-r.scanWork {
		r.scanWork = budget
		return false
	}
	r.scanWork += amount
	return true
}

// skipWork is what a search for the next place where a pattern can start costs.
func skipWork(bytes int) uint64 { return uint64(bytes+skippedBytesPerUnit-1) / skippedBytesPerUnit }

func (r *Redactor) reserveGrowth(bytes int) error {
	if bytes <= 0 || r.reserveExpansion == nil {
		return nil
	}
	r.expansion += bytes
	return r.reserveExpansion(r.expansion + r.scratchPeak)
}

// withRoom returns a list with room for more. reserve admits the memory of both lists while one is copied.
func withRoom[T any](list []T, more int, reserve func(int) error) ([]T, error) {
	size := int(unsafe.Sizeof(*new(T)))
	room := minRoom + (len(list)+more)*3/2
	if reserve != nil {
		if err := reserve(room * size); err != nil {
			return list, err
		}
		_ = reserve(-cap(list) * size)
	}
	return append(make([]T, 0, room), list...), nil
}

// reserveScratch admits memory that the scans of the current text need until they end. A list that a
// longer one replaced gives its memory back.
func (r *Redactor) reserveScratch(bytes int) error {
	r.scratch += bytes
	if r.scratch <= r.scratchPeak || r.reserveExpansion == nil {
		return nil
	}
	r.scratchPeak = r.scratch
	return r.reserveExpansion(r.expansion + r.scratchPeak)
}

// scanText is one text that the detectors read.
type scanText struct {
	bytes []byte
	// terms is the text in the form of terms, which the first list of terms reads for all of them.
	terms *termText
	// growing and open are those of a matchList.
	growing bool
	open    int
}

// newScan starts the scans of a text.
func (r *Redactor) newScan(text []byte) *scanText {
	r.scratch = 0
	return &scanText{bytes: text, open: len(text)}
}

// readTerms reads the form of a text in which terms are compared.
func (r *Redactor) readTerms(text *scanText) error {
	if text.terms != nil {
		return nil
	}
	read, err := readTerms(text.bytes, textForms(), r.reserveScratch)
	if err != nil {
		return err
	}
	if !r.chargeScanWork(read.work) {
		return ErrWorkLimit
	}
	text.terms = &read
	return nil
}

func (r *Redactor) redactBytes(text []byte) ([]byte, bool, error) {
	if r == nil {
		return text, false, nil
	}
	if r.asciiOnly {
		for _, b := range text {
			if b >= 128 {
				return nil, false, ErrNonASCII
			}
		}
		return text, false, nil
	}
	matches, err := r.find(text)
	if err != nil {
		return nil, false, err
	}
	if len(matches) == 0 {
		return text, false, nil
	}
	if r.bare {
		matches = matchesOfName(text, matches)
	}
	grown := growth(matches)
	if err := r.reserveGrowth(grown); err != nil {
		return nil, false, err
	}
	out, err := r.fill(make([]byte, 0, len(text)+grown), text, 0, len(text), matches)
	return out, err == nil, err
}

// growth is how many bytes the placeholders of the matches add to their text at most.
func growth(matches []match) int {
	const number = len("_4294967295")
	bytes := 0
	for _, found := range matches {
		bytes += len(found.placeholder()) - (found.end - found.start)
		if found.action != ActionReplace {
			bytes += number
		}
	}
	return bytes
}

// maxNameCharacters is the longest name of a message that OpenAI takes.
const maxNameCharacters = 64

// matchesOfName returns the matches of a message's name, or one match of the whole name when the
// placeholders would make it longer than a provider takes.
func matchesOfName(name []byte, matches []match) []match {
	const number = len("_100000")
	length := utf8.RuneCount(name)
	whole := matches[0]
	whole.start, whole.end = 0, len(name)
	for _, found := range matches {
		length += len(found.placeholder()) - len("<>") - utf8.RuneCount(name[found.start:found.end])
		if found.action != ActionReplace {
			length += number
		}
		if found.action < whole.action {
			whole.become(found)
		}
	}
	if length <= maxNameCharacters {
		return matches
	}
	return []match{whole}
}

// reads reports whether a redaction reads the current part.
func (r *Redactor) reads() bool {
	for action := range actionCount {
		if r.policy.at(r.part, action) != nil {
			return true
		}
	}
	return false
}

// find returns the matches of a text that the redactions of the current part replace, in order and
// without an overlap. A match of a refusing redaction returns a RefusedError. find also counts the
// matches that a recording redaction finds and no other replaces.
func (r *Redactor) find(source []byte) ([]match, error) {
	r.textBytes += uint64(len(source))
	text := r.newScan(source)
	refusing := r.policy.at(r.part, ActionRefuse)
	if refused, err := r.scan(refusing, text); err != nil {
		return nil, err
	} else if len(refused) > 0 {
		settings, err := r.finders(refusing, source, refused[0])
		if err != nil {
			return nil, err
		}
		return nil, &RefusedError{placeholder: refused[0].placeholder(), Settings: settings}
	}
	matches, err := r.scan(r.policy.at(r.part, ActionReplace), text)
	if err != nil {
		return nil, err
	}
	for _, action := range restoring {
		restorable, err := r.scan(r.policy.at(r.part, action), text)
		if err != nil {
			return nil, err
		}
		for i := range restorable {
			restorable[i].action = action
		}
		matches = joinMatches(matches, restorable)
	}
	recorded, err := r.scan(r.policy.at(r.part, ActionRecord), text)
	if err != nil {
		return nil, err
	}
	r.recorded = saturatingAdd(r.recorded, unchangedMatches(recorded, matches))
	return matches, nil
}

// fill appends text[start:end] to out with the matches in it replaced. A match that reaches past
// either end is replaced only between them.
func (r *Redactor) fill(out, text []byte, start, end int, matches []match) ([]byte, error) {
	position := start
	for _, found := range matches {
		from, to := max(found.start, start), min(found.end, end)
		if from >= to {
			if found.start >= end {
				break
			}
			continue
		}
		r.items++
		name := found.placeholder()
		if found.action != ActionReplace {
			var err error
			if name, err = r.numbered(name, text[from:to], found.action == actionRestoreKept); err != nil {
				return nil, err
			}
		} else if r.bare {
			name = name[1 : len(name)-1]
		}
		out = append(append(out, text[position:from]...), name...)
		position = to
	}
	return append(out, text[position:end]...), nil
}

// unchangedMatches counts the recorded matches that no changed match overlaps. Both lists are
// in order and hold no overlap of their own.
func unchangedMatches(recorded, changed []match) uint32 {
	count, next := uint32(0), 0
	for _, found := range recorded {
		for next < len(changed) && changed[next].end <= found.start {
			next++
		}
		if next == len(changed) || changed[next].start >= found.end {
			count++
		}
	}
	return count
}

func saturatingAdd(total, more uint32) uint32 {
	if more > ^uint32(0)-total {
		return ^uint32(0)
	}
	return total + more
}

// scan returns the matches of one set of detectors in text, without those that every policy which
// found them leaves as they are, and merged where they overlap.
func (r *Redactor) scan(policy *Policy, source *scanText) ([]match, error) {
	found, err := r.detect(policy, source)
	if err == nil && len(found) > 0 && policy.excepts() {
		found, err = r.withoutExceptions(policy, source.bytes, found)
	}
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return normalizeMatches(found), nil
}

// withoutExceptions drops the matches that every policy which found them leaves as they are.
func (r *Redactor) withoutExceptions(policy *Policy, text []byte, found []match) ([]match, error) {
	kept := found[:0]
	for _, candidate := range found {
		finders, err := r.finders(policy, text, candidate)
		if err != nil {
			return nil, err
		}
		if len(finders) > 0 {
			kept = append(kept, candidate)
		}
	}
	return kept, nil
}

// finders returns the settings of the policies in p whose own detectors found a match and that do not
// leave its value as it is.
func (r *Redactor) finders(p *Policy, text []byte, found match) (settings [][64]byte, err error) {
	for _, member := range p.each() {
		if !p.finds(member, found) {
			continue
		}
		if left, err := r.leaves(member, text[found.start:found.end]); err != nil {
			return nil, err
		} else if !left {
			settings = append(settings, member.settings)
		}
	}
	return settings, nil
}

// leaves reports whether an exception of the policy covers a whole value.
func (r *Redactor) leaves(policy *Policy, value []byte) (bool, error) {
	if policy.exceptions == nil {
		return false, nil
	}
	// The value is a text of its own, also in a document, and what its scan took is free again after it.
	view, scratch := r.view, r.scratch
	r.view = nil
	defer func() { r.view, r.scratch = view, scratch }()
	covering, err := r.detect(policy.exceptions, &scanText{bytes: value, open: len(value)})
	return slices.ContainsFunc(covering, func(part match) bool { return part.start == 0 && part.end == len(value) }), err
}

// detect returns what one set of detectors finds in text, in no order.
func (r *Redactor) detect(policy *Policy, source *scanText) ([]match, error) {
	text := source.bytes
	if policy == nil || len(text) < policy.minimumBytes {
		source.open = 0
		return nil, nil
	}
	found := &matchList{redactor: r, growing: source.growing, open: len(text)}
	defer func() { source.open = min(source.open, found.open) }()
	if err := r.scanBuiltins(policy, text, found); err != nil {
		return nil, err
	}
	// Each requirement scans the original text. A combined alternation would
	// hide overlapping matches from another scope before interval merging.
	for i, expression := range policy.custom {
		found.detector, found.custom = uint16(1+i), expression.placeholder
		var err error
		if r.view != nil && !expression.readsQuotes {
			err = r.scanCustomValues(found, expression)
		} else {
			err = r.scanCustomPatterns(text, found, expression)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(policy.literals) > 0 {
		if err := r.readTerms(source); err != nil {
			return nil, err
		}
	}
	longestRun, neededRun := 0, 0
	for _, matcher := range policy.literals {
		neededRun = max(neededRun, matcher.minWordRun)
	}
	if neededRun > 0 {
		longestRun = longestASCIIWordRun(source.terms.text, neededRun)
	}
	for i, matcher := range policy.literals {
		found.detector, found.custom = uint16(1+len(policy.custom)+i), matcher.placeholder
		if matcher.minWordRun > longestRun && !source.growing {
			continue
		}
		if err := r.scanLiterals(source, found, matcher); err != nil {
			return nil, err
		}
	}
	return found.all, nil
}

// joinMatches joins the matches of a more lenient action into those of stricter ones. A value that a
// replacing detector reaches is replaced for good, so a restoring match that overlaps one joins it, and
// only the rest get their values back. In the same way, exports keep a value only where every detector
// that reaches it lets them.
func joinMatches(stricter, lenient []match) []match {
	if len(lenient) == 0 {
		return stricter
	}
	if len(stricter) == 0 {
		return lenient
	}
	all := append(stricter, lenient...)
	slices.SortStableFunc(all, func(a, b match) int { return cmp.Compare(a.start, b.start) })
	out := all[:0]
	for _, candidate := range all {
		if len(out) == 0 || candidate.start >= out[len(out)-1].end {
			out = append(out, candidate)
			continue
		}
		current := &out[len(out)-1]
		current.end = max(current.end, candidate.end)
		if candidate.action < current.action {
			current.become(candidate)
		}
	}
	return out
}

// Built-in PII cannot consist of surrounding whitespace. Retain one original
// boundary byte on either side, so detectors keep their boundary context while
// avoiding a complete padding scan for every detector. Custom rules still see
// the entire original text.
func (r *Redactor) scanBuiltins(policy *Policy, text []byte, found *matchList) error {
	if policy.entities == 0 {
		return nil
	}
	start := max(0, len(text)-len(bytes.TrimLeft(text, " \t\r\n"))-1)
	end := start + len(bytes.TrimRight(text[start:], " \t\r\n"))
	if found.growing {
		// More text can follow the space.
		start, end = 0, len(text)
	}
	if err := r.scanBuiltinText(policy, text[start:min(len(text), end+1)], found); err != nil {
		return err
	}
	found.shift(0, start)
	return nil
}

func (r *Redactor) scanBuiltinText(policy *Policy, text []byte, found *matchList) error {
	if policy.entities&secretEntityMask != 0 {
		if err := r.scanSecrets(text, found, policy.entities); err != nil {
			return err
		}
	}
	if policy.entities.has(EntityEmail) {
		scanEmails(text, found)
	}
	if policy.entities.has(EntityIPAddress) {
		scanIPAddresses(text, found)
	}
	if policy.entities.has(EntityMACAddress) {
		scanMACAddresses(text, found)
	}
	if policy.entities&(structuredNumberEntityMask|structuredIdentifierEntityMask) != 0 {
		scanStructured(text, found, policy.entities)
	}
	if policy.entities.has(EntityHiddenCharacters) {
		for _, span := range classification.HiddenSpans(text) {
			found.add(span.Start, span.End, EntityHiddenCharacters, 1)
		}
		// A run of them goes on, and one alone becomes a run.
		for open := len(text); open > 0; found.mayStart(open) {
			character, width := utf8.DecodeLastRune(text[:open])
			if !classification.DefaultIgnorable(character) {
				break
			}
			open -= width
		}
	}
	return found.err
}

func normalizeMatches(matches []match) []match {
	slices.SortFunc(matches, func(a, b match) int {
		return cmp.Or(
			cmp.Compare(a.start, b.start), cmp.Compare(b.priority, a.priority),
			cmp.Compare(b.end, a.end), cmp.Compare(a.entity, b.entity), cmp.Compare(a.detector, b.detector),
		)
	})

	out := matches[:0]
	for _, candidate := range matches {
		if len(out) == 0 || candidate.start >= out[len(out)-1].end {
			out = append(out, candidate)
			continue
		}
		current := &out[len(out)-1]
		// Two recognizers can cover different parts of the same sensitive value.
		// Keep the union so choosing the more specific entity never exposes the
		// lower-priority match's prefix or suffix.
		if candidate.end > current.end {
			current.end = candidate.end
		}
		if candidate.priority > current.priority {
			current.become(candidate)
		}
	}
	return out
}

func placeholder(entity Entity) string {
	switch entity {
	case EntityEmail:
		return "<EMAIL_ADDRESS>"
	case EntityPhone:
		return "<PHONE_NUMBER>"
	case EntityIPAddress:
		return "<IP_ADDRESS>"
	case EntityPaymentCard:
		return "<PAYMENT_CARD>"
	case EntityIBAN:
		return "<IBAN>"
	case EntityUSSSN:
		return "<US_SSN>"
	case EntityUSITIN:
		return "<US_ITIN>"
	case EntityUSRoutingNumber:
		return "<US_ROUTING_NUMBER>"
	case EntityUKNHS:
		return "<UK_NHS_NUMBER>"
	case EntityUKNINO:
		return "<UK_NATIONAL_INSURANCE_NUMBER>"
	case EntityCanadaSIN:
		return "<CA_SOCIAL_INSURANCE_NUMBER>"
	case EntityAustraliaTFN:
		return "<AU_TAX_FILE_NUMBER>"
	case EntityAustraliaABN:
		return "<AU_BUSINESS_NUMBER>"
	case EntityAustraliaACN:
		return "<AU_COMPANY_NUMBER>"
	case EntityAustraliaMedicare:
		return "<AU_MEDICARE_NUMBER>"
	case EntityIndiaAadhaar:
		return "<IN_AADHAAR_NUMBER>"
	case EntityBrazilCPF:
		return "<BR_CPF>"
	case EntityBrazilCNPJ:
		return "<BR_CNPJ>"
	case EntitySpainDNI:
		return "<ES_NATIONAL_ID>"
	case EntityItalyFiscalCode:
		return "<IT_FISCAL_CODE>"
	case EntityPolandPESEL:
		return "<PL_PESEL>"
	case EntityKoreaRRN:
		return "<KR_RESIDENT_NUMBER>"
	case EntityFinlandPersonalID:
		return "<FI_PERSONAL_ID>"
	case EntityThailandNationalID:
		return "<TH_NATIONAL_ID>"
	case EntitySingaporeNationalID:
		return "<SG_NATIONAL_ID>"
	case EntityChinaResidentID:
		return "<CN_RESIDENT_ID>"
	case EntityIsraelNationalID:
		return "<IL_NATIONAL_ID>"
	case EntitySouthAfricaID:
		return "<ZA_NATIONAL_ID>"
	case EntityTurkeyNationalID:
		return "<TR_NATIONAL_ID>"
	case EntityGermanyTaxID:
		return "<DE_TAX_ID>"
	case EntitySwedenPersonalID:
		return "<SE_PERSONAL_ID>"
	case EntityUSNPI:
		return "<US_NPI>"
	case EntityKoreaBusinessNumber:
		return "<KR_BUSINESS_REGISTRATION_NUMBER>"
	case EntityItalyVAT:
		return "<IT_VAT_NUMBER>"
	case EntityNigeriaNIN:
		return "<NG_NATIONAL_ID>"
	case EntityUSMedicareID:
		return "<US_MEDICARE_ID>"
	case EntityGermanyHealthInsurance:
		return "<DE_HEALTH_INSURANCE_ID>"
	case EntityGermanySocialSecurity:
		return "<DE_SOCIAL_SECURITY_NUMBER>"
	case EntityPassport:
		return "<PASSPORT_NUMBER>"
	case EntityDriverLicense:
		return "<DRIVER_LICENSE_NUMBER>"
	case EntityIDCard:
		return "<ID_CARD_NUMBER>"
	case EntityIndiaPAN:
		return "<IN_PERMANENT_ACCOUNT_NUMBER>"
	case EntityIndiaVoterID:
		return "<IN_VOTER_ID>"
	case EntitySingaporeUEN:
		return "<SG_UNIQUE_ENTITY_NUMBER>"
	case EntityUKUTR:
		return "<UK_TAXPAYER_REFERENCE>"
	case EntityUSDEA:
		return "<US_DEA_NUMBER>"
	case EntityBankAccount:
		return "<BANK_ACCOUNT_NUMBER>"
	case EntitySWIFTCode:
		return "<SWIFT_CODE>"
	case EntityCryptoAddress:
		return "<CRYPTO_ADDRESS>"
	case EntityCardSecurityCode:
		return "<CARD_SECURITY_CODE>"
	case EntityMACAddress:
		return "<MAC_ADDRESS>"
	case EntityTaxNumber:
		return "<TAX_NUMBER>"
	case EntityHealthRecordNumber:
		return "<HEALTH_RECORD_NUMBER>"
	case EntityLicensePlate:
		return "<LICENSE_PLATE>"
	case EntityVehicleIdentificationNumber:
		return "<VEHICLE_IDENTIFICATION_NUMBER>"
	case EntityCompanyRegistrationNumber:
		return "<COMPANY_REGISTRATION_NUMBER>"
	case EntityGermanyPhysicianNumber:
		return "<DE_PHYSICIAN_NUMBER>"
	case EntityGermanyPracticeNumber:
		return "<DE_PRACTICE_NUMBER>"
	case EntityPrivateKey:
		return "<PRIVATE_KEY>"
	case EntityVendorToken:
		return "<VENDOR_TOKEN>"
	case EntityJSONWebToken:
		return "<JSON_WEB_TOKEN>"
	case EntityDatabaseCredential:
		return "<DATABASE_URL>"
	case EntityHiddenCharacters:
		return "<HIDDEN_CHARACTERS>"
	case EntityCredential:
		return "<CREDENTIAL>"
	case entityCustom:
		return "<CUSTOM_PII>"
	default:
		return "<REDACTED>"
	}
}
