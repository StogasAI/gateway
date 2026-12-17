package redaction

import (
	"bytes"
	"cmp"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/meteredregexp"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/classification"
)

const (
	// maxMatches bounds the values that one request or response has replaced. The longest context of a
	// model is about 8 MB of text, where a list of phone numbers or IP addresses has a value every 13
	// bytes.
	maxMatches = 1 << 20
	// A text can have minTextMatches matches, or one for every bytesPerMatch of a longer text: more than
	// a list of personal data has, and few enough for the memory that the request reserves for its text.
	// What stops there is a rule that matches single characters.
	minTextMatches = 1 << 16
	bytesPerMatch  = 8
	// maxScanWork bounds what the custom patterns, terms and repeated lookahead of one request cost. A
	// unit is one step of a pattern, about 4 ns, so it is about a quarter of a second.
	maxScanWork = 64 * 1024 * 1024
	// skippedBytesPerUnit is how many bytes a search for the next place where a pattern can start
	// passes in that time: 8 at best and 3 at worst.
	skippedBytesPerUnit = 4
)

var ErrMatchLimit = errors.New("PII redaction match limit exceeded")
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
	// restore marks a match that only restoring detectors found.
	restore bool
}

// matchList holds the matches of one text. It takes a limited number, so that it stays small beside the
// memory that a request reserves for the text, and it is full once there is one more.
type matchList struct {
	all   []match
	limit int
	full  bool
}

func newMatchList(text []byte) *matchList {
	return &matchList{limit: max(minTextMatches, len(text)/bytesPerMatch)}
}

func (l *matchList) add(start, end int, entity Entity, priority uint8) {
	if len(l.all) == l.limit {
		l.full = true
	} else if end > start {
		l.all = append(l.all, match{start: start, end: end, entity: entity, priority: priority})
	}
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
	Entity Entity
	Field  string
}

func (e *RefusedError) Error() string {
	return "text holds a value that a redaction refuses: " + placeholder(e.Entity)
}

// Placeholder names the kind of value that the redaction refused, as its placeholder.
func (e *RefusedError) Placeholder() string { return placeholder(e.Entity) }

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
	// reply marks the walk of a response, and inJSON a text of it that is JSON: the arguments of a
	// tool call, or the text of a reply in JSON. whole marks a text that a stream gives out only
	// whole, such as the result of a hosted tool, and that can be JSON.
	reply  bool
	inJSON bool
	whole  bool
	// bare marks the name of a message, where a placeholder is written without its angle
	// brackets, because providers refuse them in a name.
	bare bool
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
	// scanWork is what the scans of whole texts have cost, and interimWork what the scans of texts
	// that a stream has not ended have (ReplyText).
	scanWork    uint64
	interimWork uint64
	custom      meteredregexp.Machine
	asciiOnly   bool
	// view is the document that the detectors read, or nil when they read text.
	view             *documentView
	expansion        int
	reserveExpansion func(int) error
	// sealedDetails counts the reasoning details that the walk has passed and that keep their
	// message's reasoning text as it is, so that a message knows whether it holds one.
	sealedDetails int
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

// JSONOutput marks a reply whose text is a JSON document, because its request asked for JSON
// output. A value that the reply gets back is then written as the inside of a JSON string, as in
// a tool call's arguments, so a value that holds a quote or a line break leaves the document valid.
func (r *Redactor) JSONOutput() {
	if r != nil {
		r.jsonOutput = true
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
	return &Summary{ItemsRedacted: r.items, ItemsRestored: r.restored, ItemsRecorded: r.recorded, DurationUS: plugins.Microseconds(r.duration - r.hiddenTime)}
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

func (r *Redactor) chargeScanWork(amount uint64) bool {
	if amount > maxScanWork-r.scanWork {
		r.scanWork = maxScanWork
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
	return r.reserveExpansion(r.expansion)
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
	out, err := r.fill(make([]byte, 0, len(text)), text, 0, len(text), matches)
	if err != nil {
		return nil, false, err
	}
	return out, true, r.reserveGrowth(len(out) - len(text))
}

// maxNameCharacters is the longest name of a message that OpenAI takes.
const maxNameCharacters = 64

// matchesOfName returns the matches of a message's name, or one match of the whole name when the
// placeholders would make it longer than a provider takes.
func matchesOfName(name []byte, matches []match) []match {
	const number = len("_100000")
	length := utf8.RuneCount(name)
	whole := match{end: len(name), entity: matches[0].entity, restore: true}
	for _, found := range matches {
		length += len(placeholder(found.entity)) - len("<>") - utf8.RuneCount(name[found.start:found.end])
		if found.restore {
			length += number
		} else if whole.restore {
			whole.entity, whole.restore = found.entity, false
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
func (r *Redactor) find(text []byte) ([]match, error) {
	if refused, err := r.scan(r.policy.at(r.part, ActionRefuse), text); err != nil {
		return nil, err
	} else if len(refused) > 0 {
		return nil, &RefusedError{Entity: refused[0].entity}
	}
	matches, err := r.scan(r.policy.at(r.part, ActionReplace), text)
	if err != nil {
		return nil, err
	}
	restorable, err := r.scan(r.policy.at(r.part, ActionRestore), text)
	if err != nil {
		return nil, err
	}
	matches = mergeRestorable(matches, restorable)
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
		if r.items >= maxMatches {
			return nil, ErrMatchLimit
		}
		r.items++
		name := placeholder(found.entity)
		if found.restore {
			var err error
			if name, err = r.numbered(found.entity, text[from:to]); err != nil {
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

// scan returns the matches of one set of detectors in text, merged where they overlap.
func (r *Redactor) scan(policy *Policy, text []byte) ([]match, error) {
	if policy == nil || len(text) < policy.minimumBytes {
		return nil, nil
	}
	found := newMatchList(text)
	if err := r.scanBuiltins(policy, text, found); err != nil {
		return nil, err
	}
	// Each requirement scans the original text. A combined alternation would
	// hide overlapping matches from another scope before interval merging.
	for _, expression := range policy.custom {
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
	longestRun, neededRun := 0, 0
	for _, matcher := range policy.literals {
		neededRun = max(neededRun, matcher.minWordRun)
	}
	if neededRun > 0 {
		longestRun = longestASCIIWordRun(text, neededRun)
	}
	for _, matcher := range policy.literals {
		if matcher.minWordRun > longestRun {
			continue
		}
		if err := r.scanLiterals(text, found, matcher); err != nil {
			return nil, err
		}
	}
	if len(found.all) == 0 {
		return nil, nil
	}
	return normalizeMatches(found.all), nil
}

// mergeRestorable joins the matches that restoring detectors found into those that replacing
// detectors found. A value that a replacing detector reaches is replaced for good, so a
// restoring match that overlaps one joins it, and only the rest get their values back.
func mergeRestorable(replaced, restorable []match) []match {
	if len(restorable) == 0 {
		return replaced
	}
	for i := range restorable {
		restorable[i].restore = true
	}
	if len(replaced) == 0 {
		return restorable
	}
	all := append(replaced, restorable...)
	slices.SortStableFunc(all, func(a, b match) int { return cmp.Compare(a.start, b.start) })
	out := all[:0]
	for _, candidate := range all {
		if len(out) == 0 || candidate.start >= out[len(out)-1].end {
			out = append(out, candidate)
			continue
		}
		current := &out[len(out)-1]
		current.end = max(current.end, candidate.end)
		if current.restore && !candidate.restore {
			current.entity, current.priority, current.restore = candidate.entity, candidate.priority, false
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
	if policy.entities&structuredNumberEntityMask != 0 {
		scanStructuredNumbers(text, found, policy.entities)
	}
	if policy.entities&structuredIdentifierEntityMask != 0 {
		scanStructuredIdentifiers(text, found, policy.entities)
	}
	if policy.entities.has(EntityHiddenCharacters) {
		for _, span := range classification.HiddenSpans(text) {
			found.add(span.Start, span.End, EntityHiddenCharacters, 1)
		}
	}
	if found.full {
		return ErrMatchLimit
	}
	return nil
}

func normalizeMatches(matches []match) []match {
	slices.SortFunc(matches, func(a, b match) int {
		return cmp.Or(
			cmp.Compare(a.start, b.start), cmp.Compare(b.priority, a.priority),
			cmp.Compare(b.end, a.end), cmp.Compare(a.entity, b.entity),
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
			current.entity = candidate.entity
			current.priority = candidate.priority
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
