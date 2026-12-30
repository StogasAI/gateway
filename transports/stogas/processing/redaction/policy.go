package redaction

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

const (
	defaultMinimumTextBytes = 6
	maxCustomPatterns       = 16
	maxCustomPatternBytes   = 512
	maxCustomInstructions   = 4_096
	maxPlaceholderName      = 32
)

var placeholderName = regexp.MustCompile(`^[A-Z]+(_[A-Z]+)*$`)

// ErrInvalidPolicy matches every error of a redaction that does not compile. The error's text is the reason
// alone, and never quotes what the redaction looks for.
var ErrInvalidPolicy = errors.New("invalid PII redaction policy")

// CustomPattern replaces each nonempty match with a placeholder (Options.Placeholder).
// Expressions use Go's RE2 syntax, which does not support exponential backtracking.
type CustomPattern struct {
	Expression string
}

// Pattern selects a preset of related built-in detectors.
type Pattern string

const (
	PatternEmailAddress         Pattern = "email_address"
	PatternPhoneNumber          Pattern = "phone_number"
	PatternSocialSecurityNumber Pattern = "social_security_number"
	PatternCreditCardNumber     Pattern = "credit_card_number"
	PatternIPAddress            Pattern = "ip_address"
	PatternAPIKeysAndSecrets    Pattern = "api_keys_and_secrets"
	PatternBankIdentifiers      Pattern = "bank_identifiers"
	PatternNationalIdentifiers  Pattern = "national_identifiers"
	PatternHealthIdentifiers    Pattern = "health_identifiers"
	PatternHiddenCharacters     Pattern = "hidden_characters"
)

// Part is a part of an exchange that holds text: one of the five parts of a
// request, by who wrote the text, or the response.
type Part uint8

const (
	// PartSystem is what the developer instructs: system and developer
	// messages, instructions and compaction instructions.
	PartSystem Part = iota
	// PartUser is what the user sends: user messages and a predicted output.
	PartUser
	// PartAssistant is what the model wrote earlier: assistant messages,
	// reasoning and tool calls.
	PartAssistant
	// PartToolResults is what tools returned.
	PartToolResults
	// PartTools is the tool definitions, the output format and stop sequences.
	PartTools
	// PartResponse is the response.
	PartResponse
	partCount
	// partUnknown is request text whose part the walk cannot tell, which
	// every redaction of any request part reads.
	partUnknown = partCount
)

// Parts is a set of parts.
type Parts uint8

// RequestParts is every part of a request, which a redaction reads unless it
// names its parts.
const RequestParts = Parts(1)<<PartSystem | 1<<PartUser | 1<<PartAssistant | 1<<PartToolResults | 1<<PartTools

// PartsOf returns the set of the parts.
func PartsOf(parts ...Part) Parts {
	var set Parts
	for _, part := range parts {
		set |= 1 << part
	}
	return set
}

func (p Parts) has(part Part) bool {
	if part == partUnknown {
		return p&RequestParts != 0
	}
	return p&(1<<part) != 0
}

// Action is what a redaction does with a match. Where redactions with
// different actions match the same text, refusing wins over replacing,
// replacing over restoring, and restoring over recording.
type Action uint8

const (
	// ActionReplace replaces a match with a placeholder for good.
	ActionReplace Action = iota
	// ActionRestore replaces a match with a numbered placeholder and puts
	// the value back wherever the response holds the placeholder.
	ActionRestore
	// ActionRefuse fails the request.
	ActionRefuse
	// ActionRecord counts a match and leaves the text as it is.
	ActionRecord
	actionCount
)

// Options explicitly selects built-in detectors and custom expressions.
// An empty pattern list disables all built-in detection.
type Options struct {
	Patterns       []Pattern
	CustomPatterns []CustomPattern
	Literals       []Literal
	// Placeholder names what the custom patterns and the literals find, such as EMPLOYEE_ID, which
	// becomes <EMPLOYEE_ID>. Without a name it becomes <CUSTOM_PII>.
	Placeholder string
	// Exceptions names the values that these detectors find and leave as they are.
	Exceptions Exceptions
	// Parts are the parts that the detectors read, or every request part
	// when zero.
	Parts Parts
	// Action is what a match does.
	Action Action
	// Settings names the settings behind these options, which a refusal gives back
	// (RefusedError.Settings).
	Settings [64]byte
}

// Exceptions are values that a redaction leaves as they are, such as a company's own support address.
// Each covers a value only as a whole: a pattern for the addresses of one domain, however greedy,
// never reaches the address beside them.
type Exceptions struct {
	CustomPatterns []CustomPattern
	Literals       []Literal
}

// Policy is immutable after compilation and can be shared by concurrent
// request-local Redactors.
type Policy struct {
	entities     entityMask
	custom       []*customMatcher
	minimumBytes int
	// literals are the lexicons of the policies that combined, each scanned
	// by the matcher of the policy that holds it.
	literals []*literalMatcher
	// exceptions finds the values that stay as they are. A combination has none of its own: those of
	// each policy hold for what that policy finds.
	exceptions *Policy
	// parts and action say where the detectors apply and what a match does.
	// A combination of policies that differ in either holds cells instead,
	// and its own detectors are then the union of them all.
	parts  Parts
	action Action
	cells  *policyCells
	// settings are those of a policy that CompilePolicy made, and members the policies that a
	// combination of them holds.
	settings [64]byte
	members  []*Policy
}

// policyCells holds the detectors of each part and action, with those of
// partUnknown last. Parts that the same policies read share one entry.
type policyCells struct {
	at [partCount + 1][actionCount]*Policy
	// uniform reports that every request part holds the same detectors, so
	// that a walk need not tell the parts of a request apart.
	uniform bool
}

// Enabled reports whether this policy inspects text.
func (p *Policy) Enabled() bool {
	return p != nil && (p.entities != 0 || len(p.custom) != 0 || len(p.literals) != 0)
}

// at returns the detectors that read a part with an action, or nil.
func (p *Policy) at(part Part, action Action) *Policy {
	switch {
	case !p.Enabled():
		return nil
	case p.cells != nil:
		return p.cells.at[part][action]
	case p.action == action && p.parts.has(part):
		return p
	}
	return nil
}

// uniform reports whether every part of a request holds the same detectors.
func (p *Policy) uniform() bool {
	switch {
	case !p.Enabled():
		return true
	case p.cells != nil:
		return p.cells.uniform
	}
	return p.parts&RequestParts == 0 || p.parts&RequestParts == RequestParts
}

// ChangesRequest reports whether a redaction replaces, restores or refuses matches in any part
// of a request. A redaction that only records them changes nothing.
func (p *Policy) ChangesRequest() bool {
	for action := range actionCount {
		if action != ActionRecord && p.at(partUnknown, action) != nil {
			return true
		}
	}
	return false
}

// ReadsRequest reports whether the policy reads any part of the request.
func (p *Policy) ReadsRequest() bool { return p.reads(partUnknown) }

// ReadsResponse reports whether the policy reads the response.
func (p *Policy) ReadsResponse() bool { return p.reads(PartResponse) }

func (p *Policy) reads(part Part) bool {
	for action := range actionCount {
		if p.at(part, action) != nil {
			return true
		}
	}
	return false
}

// ChangesResponse reports whether a redaction replaces or refuses matches in
// the response. A redaction that only records them changes nothing.
func (p *Policy) ChangesResponse() bool {
	return p.at(PartResponse, ActionReplace) != nil || p.at(PartResponse, ActionRefuse) != nil
}

// Restores reports whether the policy replaces any request text with
// placeholders that the response gets its values back for.
func (p *Policy) Restores() bool {
	return p.at(partUnknown, ActionRestore) != nil
}

// ForExports returns the policy that redacts what an export keeps (Exchange), or nil when a redaction
// at most records matches. It replaces every other match for good: an export holds no value that the
// request's provider or client did not get, and a value that the client gets back stays a placeholder.
func (p *Policy) ForExports() *Policy {
	if !p.Enabled() {
		return nil
	}
	var members []*Policy
	for _, member := range p.each() {
		if member.action != ActionRecord {
			replacing := *member
			replacing.action = ActionReplace
			members = append(members, &replacing)
		}
	}
	if members == nil {
		return nil
	}
	// Policies that compiled always combine.
	exports, _ := CombinePolicies(members)
	return exports
}

type entityMask uint64

var (
	secretEntityMask = maskOf(
		EntityPrivateKey,
		EntityVendorToken,
		EntityJSONWebToken,
		EntityCredential,
		EntityDatabaseCredential,
	)
	structuredNumberEntityMask = maskOf(
		EntityPhone,
		EntityPaymentCard,
		EntityUSSSN,
		EntityUSITIN,
		EntityUSRoutingNumber,
		EntityUKNHS,
		EntityCanadaSIN,
		EntityAustraliaTFN,
		EntityAustraliaABN,
		EntityAustraliaACN,
		EntityAustraliaMedicare,
		EntityIndiaAadhaar,
		EntityBrazilCPF,
		EntityBrazilCNPJ,
		EntityPolandPESEL,
		EntityKoreaRRN,
		EntityThailandNationalID,
		EntityIsraelNationalID,
		EntitySouthAfricaID,
		EntityTurkeyNationalID,
		EntityGermanyTaxID,
		EntitySwedenPersonalID,
		EntityUSNPI,
		EntityKoreaBusinessNumber,
		EntityItalyVAT,
		EntityNigeriaNIN,
		EntityUKUTR,
		EntityBankAccount,
		EntityCardSecurityCode,
	)
	structuredIdentifierEntityMask = maskOf(
		EntityIBAN,
		EntityUKNINO,
		EntitySpainDNI,
		EntityItalyFiscalCode,
		EntityFinlandPersonalID,
		EntitySingaporeNationalID,
		EntityChinaResidentID,
		EntityUSMedicareID,
		EntityGermanyHealthInsurance,
		EntityGermanySocialSecurity,
		EntityPassport,
		EntityDriverLicense,
		EntityIDCard,
		EntityIndiaPAN,
		EntityIndiaVoterID,
		EntitySingaporeUEN,
		EntityUSDEA,
		EntitySWIFTCode,
		EntityCryptoAddress,
		EntityTaxNumber,
		EntityHealthRecordNumber,
		EntityLicensePlate,
		EntityVehicleIdentificationNumber,
		EntityCompanyRegistrationNumber,
		EntityGermanyPhysicianNumber,
		EntityGermanyPracticeNumber,
	)
)

// CompilePolicy validates and compiles configuration once. It does not retain
// the caller's slices; the resulting policy retains only the entity mask and
// compiled matchers.
func CompilePolicy(options Options) (*Policy, error) {
	if err := ValidatePlaceholder(options.Placeholder); err != nil {
		return nil, err
	}
	name := placeholder(entityCustom)
	if options.Placeholder != "" {
		name = "<" + options.Placeholder + ">"
	}
	literals, err := compileLiterals(options.Literals, name)
	if err != nil {
		return nil, err
	}
	var enabled entityMask
	for index, pattern := range options.Patterns {
		entities, supported := entitiesForPattern(pattern)
		if !supported {
			return nil, policyError("pattern at index %d is not supported", index)
		}
		enabled |= entities
	}

	custom, err := compileCustomPatterns(options.CustomPatterns, name)
	if err == nil {
		err = refusePlaceholders(options.CustomPatterns, []string{name})
	}
	if err != nil {
		return nil, err
	}
	exceptions, err := compileExceptions(options.Exceptions)
	if err != nil {
		return nil, err
	}
	minimumBytes := maxInt()
	if enabled.without(EntityIPAddress).without(EntityHiddenCharacters) != 0 {
		minimumBytes = defaultMinimumTextBytes
	}
	// The shortest hidden text is one tag character or two soft hyphens.
	if enabled.has(EntityHiddenCharacters) {
		minimumBytes = min(minimumBytes, 4)
	}
	if enabled.has(EntityIPAddress) {
		minimumBytes = min(minimumBytes, 2)
	}
	if len(custom) > 0 || literals != nil {
		minimumBytes = 1
	}
	var matchers []*literalMatcher
	if literals != nil {
		matchers = []*literalMatcher{literals}
	}
	parts, action := options.Parts, options.Action
	if parts == 0 {
		parts = RequestParts
	}
	if parts >= 1<<partCount || action >= actionCount {
		return nil, policyError("parts or action is not supported")
	}
	if action == ActionRestore && parts.has(PartResponse) {
		return nil, policyError("a redaction that restores values cannot read the response")
	}
	return &Policy{
		entities: enabled, custom: custom, minimumBytes: minimumBytes, literals: matchers, parts: parts, action: action,
		exceptions: exceptions, settings: options.Settings,
	}, nil
}

// compileExceptions returns the matcher of the exceptions, or nil when there are none. Their patterns read
// only values that a detector found, so one that can match a placeholder is as good as any other.
func compileExceptions(exceptions Exceptions) (*Policy, error) {
	if len(exceptions.CustomPatterns)+len(exceptions.Literals) == 0 {
		return nil, nil
	}
	policy := &Policy{minimumBytes: 1}
	var err error
	if policy.custom, err = compileCustomPatterns(exceptions.CustomPatterns, ""); err != nil {
		return nil, err
	}
	literals, err := compileLiterals(exceptions.Literals, "")
	if err != nil {
		return nil, err
	}
	if literals != nil {
		policy.literals = []*literalMatcher{literals}
	}
	return policy, nil
}

// MemoryBytes conservatively accounts for retained matcher allocations, not
// process RSS. Compile callers separately bound concurrency and transient work.
func (p *Policy) MemoryBytes() int64 {
	if p == nil {
		return 0
	}
	bytes := int64(4096)
	for _, matcher := range p.custom {
		bytes += matcher.memoryBytes
	}
	for _, matcher := range p.literals {
		bytes += matcher.bytes
	}
	return bytes + p.exceptions.MemoryBytes()
}

func entitiesForPattern(pattern Pattern) (entityMask, bool) {
	switch pattern {
	case PatternEmailAddress:
		return maskOf(EntityEmail), true
	case PatternPhoneNumber:
		return maskOf(EntityPhone), true
	case PatternSocialSecurityNumber:
		return maskOf(EntityUSSSN), true
	case PatternCreditCardNumber:
		return maskOf(EntityPaymentCard, EntityCardSecurityCode), true
	case PatternIPAddress:
		return maskOf(EntityIPAddress, EntityMACAddress), true
	case PatternAPIKeysAndSecrets:
		return secretEntityMask, true
	case PatternBankIdentifiers:
		return maskOf(EntityIBAN, EntityUSRoutingNumber, EntityBankAccount, EntitySWIFTCode, EntityCryptoAddress), true
	case PatternNationalIdentifiers:
		return maskOf(
			EntityUSITIN, EntityUKNINO, EntityCanadaSIN,
			EntityAustraliaTFN, EntityAustraliaABN, EntityAustraliaACN,
			EntityIndiaAadhaar, EntityBrazilCPF, EntityBrazilCNPJ,
			EntitySpainDNI, EntityItalyFiscalCode, EntityPolandPESEL,
			EntityKoreaRRN, EntityFinlandPersonalID, EntityThailandNationalID,
			EntitySingaporeNationalID, EntityChinaResidentID, EntityIsraelNationalID,
			EntitySouthAfricaID, EntityTurkeyNationalID, EntityGermanyTaxID,
			EntitySwedenPersonalID, EntityKoreaBusinessNumber, EntityItalyVAT,
			EntityNigeriaNIN, EntityGermanySocialSecurity, EntityPassport,
			EntityDriverLicense, EntityIDCard, EntityIndiaPAN,
			EntityIndiaVoterID, EntitySingaporeUEN, EntityUKUTR,
			EntityTaxNumber, EntityCompanyRegistrationNumber, EntityLicensePlate,
			EntityVehicleIdentificationNumber,
		), true
	case PatternHealthIdentifiers:
		return maskOf(EntityUKNHS, EntityAustraliaMedicare, EntityUSNPI,
			EntityUSMedicareID, EntityGermanyHealthInsurance, EntityUSDEA,
			EntityHealthRecordNumber, EntityGermanyPhysicianNumber, EntityGermanyPracticeNumber), true
	case PatternHiddenCharacters:
		return maskOf(EntityHiddenCharacters), true
	default:
		return 0, false
	}
}

// ValidateCustomPatterns uses the same compiler as request execution without
// constructing a literal matcher. Policy editors use it before saving rules.
// The patterns of redactions and those of their exceptions share one bound, and no
// pattern of a redaction matches one of the names that they give placeholders.
func ValidateCustomPatterns(patterns, exceptions []CustomPattern, names []string) error {
	if _, err := compileCustomPatterns(slices.Concat(patterns, exceptions), ""); err != nil {
		return err
	}
	named := make([]string, 0, len(names))
	for _, name := range names {
		named = append(named, "<"+name+">")
	}
	return refusePlaceholders(patterns, named)
}

// ValidatePlaceholder refuses a name that no placeholder can have. A name has no digits, because a
// restored value gets a number after its name.
func ValidatePlaceholder(name string) error {
	if name != "" && (len(name) > maxPlaceholderName || !placeholderName.MatchString(name)) {
		return policyError(`a placeholder has up to %d capital letters, with "_" between words, such as EMPLOYEE_ID`, maxPlaceholderName)
	}
	return nil
}

// refusePlaceholders refuses a pattern that compiled and can match a placeholder: a built-in one, or
// one that a policy names.
func refusePlaceholders(patterns []CustomPattern, named []string) error {
	for _, pattern := range patterns {
		matcher, err := regexp.Compile(pattern.Expression)
		if err != nil {
			return policyError("a custom pattern does not compile")
		}
		if touched := touchedPlaceholder(matcher, named); touched != "" {
			return policyError("a custom pattern can match a placeholder such as %s", touched)
		}
	}
	return nil
}

func compileCustomPatterns(patterns []CustomPattern, placeholder string) ([]*customMatcher, error) {
	if len(patterns) > maxCustomPatterns {
		return nil, policyError("a policy has at most %d custom patterns, counting its rules", maxCustomPatterns)
	}
	seen := make(map[string]struct{}, len(patterns))
	compiled := make([]*customMatcher, 0, len(patterns))
	totalInstructions := 0
	for _, pattern := range patterns {
		expression := pattern.Expression
		if expression == "" {
			return nil, policyError("a custom pattern is empty")
		}
		if !utf8.ValidString(expression) {
			return nil, policyError("a custom pattern is not valid UTF-8")
		}
		if len(expression) > maxCustomPatternBytes {
			return nil, policyError("a custom pattern exceeds %d bytes", maxCustomPatternBytes)
		}
		if _, duplicate := seen[expression]; duplicate {
			continue
		}
		seen[expression] = struct{}{}

		parsed, parseErr := syntax.Parse(expression, syntax.Perl)
		if invalid := (*syntax.Error)(nil); errors.As(parseErr, &invalid) {
			return nil, policyError("a custom pattern has invalid syntax: %s", invalid.Code)
		} else if parseErr != nil {
			return nil, policyError("a custom pattern has invalid syntax")
		}
		parsed = parsed.Simplify()
		if minimumRegexpRunes(parsed) == 0 {
			return nil, policyError("a custom pattern can match empty text")
		}
		program, compileErr := syntax.Compile(parsed)
		if compileErr != nil {
			return nil, policyError("a custom pattern does not compile")
		}
		totalInstructions += len(program.Inst)
		if totalInstructions > maxCustomInstructions {
			return nil, policyError("the custom patterns of a policy and its rules are too complex")
		}
		compiled = append(compiled, newCustomMatcher(expression, placeholder, program))
	}
	return compiled, nil
}

func minimumRegexpRunes(expression *syntax.Regexp) int {
	switch expression.Op {
	case syntax.OpLiteral:
		return len(expression.Rune)
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return minimumRegexpRunes(expression.Sub[0])
	case syntax.OpConcat:
		minimum := 0
		for _, child := range expression.Sub {
			minimum += minimumRegexpRunes(child)
		}
		return minimum
	case syntax.OpAlternate:
		minimum := maxInt()
		for _, child := range expression.Sub {
			if childMinimum := minimumRegexpRunes(child); childMinimum < minimum {
				minimum = childMinimum
			}
		}
		return minimum
	case syntax.OpRepeat:
		return expression.Min * minimumRegexpRunes(expression.Sub[0])
	default:
		return 0
	}
}

// invalidPolicy is the reason why a redaction does not compile.
type invalidPolicy string

func (reason invalidPolicy) Error() string        { return string(reason) }
func (reason invalidPolicy) Is(target error) bool { return target == ErrInvalidPolicy }

func policyError(format string, arguments ...any) error {
	return invalidPolicy(fmt.Sprintf(format, arguments...))
}

func (m entityMask) has(entity Entity) bool {
	if !builtInEntity(entity) {
		return false
	}
	return m&(entityMask(1)<<uint(entity-1)) != 0
}

func (m entityMask) with(entity Entity) entityMask {
	if !builtInEntity(entity) {
		return m
	}
	return m | entityMask(1)<<uint(entity-1)
}

func (m entityMask) without(entity Entity) entityMask {
	if !builtInEntity(entity) {
		return m
	}
	return m &^ (entityMask(1) << uint(entity-1))
}

func maskOf(entities ...Entity) entityMask {
	var result entityMask
	for _, entity := range entities {
		result = result.with(entity)
	}
	return result
}

func builtInEntity(entity Entity) bool {
	return entity >= EntityEmail && entity <= lastBuiltInEntity && entity <= 64
}

func maxInt() int {
	return int(^uint(0) >> 1)
}

// CombinePolicies scans each component against the original text and merges
// intervals once. Applying redaction sequentially would lose overlapping matches.
// The combination has no bound of its own: each policy passed its bounds when
// it compiled, and every scan charges the request's work, so no policy can
// make another's fail to combine. It shares the components' matchers and reads
// none of their rules, so combining costs the same whatever they hold.
//
// Each part and action gets the detectors of the components that read that
// part with that action, so adding a component only ever makes the handling
// of a text stricter.
func CombinePolicies(policies []*Policy) (*Policy, error) {
	enabled := make([]*Policy, 0, len(policies))
	same := true
	for _, p := range policies {
		if !p.Enabled() {
			continue
		}
		enabled = append(enabled, p)
		same = same && p.cells == nil && p.parts == enabled[0].parts && p.action == enabled[0].action
	}
	if len(policies) == 1 {
		return policies[0], nil
	}
	out := unionOf(enabled)
	if len(enabled) == 0 {
		return out, nil
	}
	if same {
		out.parts, out.action = enabled[0].parts, enabled[0].action
		return out, nil
	}
	cells := &policyCells{uniform: true}
	shared := map[string]*Policy{}
	for part := range Part(partCount + 1) {
		for action := range actionCount {
			var members []*Policy
			key := make([]byte, 0, 8*len(enabled))
			for _, p := range enabled {
				if member := p.at(part, action); member != nil {
					members = append(members, member)
					key = fmt.Appendf(key, "%p,", member)
				}
			}
			if len(members) == 0 {
				continue
			}
			cell, ok := shared[string(key)]
			if !ok {
				cell = unionOf(members)
				// A cell is read through the combination, never as a policy of its own.
				cell.parts, cell.action = PartsOf(part), action
				shared[string(key)] = cell
			}
			cells.at[part][action] = cell
		}
	}
	for part := range PartResponse {
		if cells.at[part] != cells.at[PartSystem] {
			cells.uniform = false
		}
	}
	out.cells = cells
	return out, nil
}

// each returns the policies that p combines, or p alone.
func (p *Policy) each() []*Policy {
	if p.members == nil {
		return []*Policy{p}
	}
	return p.members
}

// excepts reports whether a policy in p leaves any value as it is.
func (p *Policy) excepts() bool {
	return slices.ContainsFunc(p.each(), func(member *Policy) bool { return member.exceptions != nil })
}

// finds reports whether a member of p has the detector of p that found the match.
func (p *Policy) finds(member *Policy, found match) bool {
	switch at := int(found.detector) - 1; {
	case at < 0:
		return member.entities.has(found.entity)
	case at < len(p.custom):
		return slices.ContainsFunc(member.custom, func(own *customMatcher) bool {
			return own.expression == p.custom[at].expression && own.placeholder == p.custom[at].placeholder
		})
	default:
		return slices.Contains(member.literals, p.literals[at-len(p.custom)])
	}
}

// unionOf returns the detectors of every policy together.
func unionOf(policies []*Policy) *Policy {
	out := &Policy{minimumBytes: maxInt()}
	seenCustom := map[[2]string]bool{}
	seenMatcher := map[*literalMatcher]bool{}
	for _, p := range policies {
		if p == nil {
			continue
		}
		out.members = append(out.members, p.each()...)
		out.entities |= p.entities
		out.minimumBytes = min(out.minimumBytes, p.minimumBytes)
		for _, custom := range p.custom {
			if key := [2]string{custom.expression, custom.placeholder}; !seenCustom[key] {
				seenCustom[key] = true
				out.custom = append(out.custom, custom)
			}
		}
		for _, matcher := range p.literals {
			if !seenMatcher[matcher] {
				seenMatcher[matcher] = true
				out.literals = append(out.literals, matcher)
			}
		}
	}
	return out
}
