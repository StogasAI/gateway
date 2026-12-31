package policy

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"slices"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// Rules are unordered, named settings. Neither a rule's name nor its position gives its settings
// precedence. A report-only rule changes no request: the request's log names it when its settings
// would have refused the request.
type Rule struct {
	Name       string
	When       *CELExpression
	Default    bool
	ReportOnly bool
	Value      *Source
	Encrypted  *SourceDocument
	Targets
}

var ErrUnknownCondition = errors.New("policy condition requires a catalog fact that is unavailable")

// UnknownConditionError locates a rule or a limit whose condition could not be decided.
type UnknownConditionError struct {
	Origin    Origin
	Condition string
}

func (e *UnknownConditionError) Error() string { return ErrUnknownCondition.Error() }
func (e *UnknownConditionError) Unwrap() error { return ErrUnknownCondition }

type ruleDocument struct {
	fields map[string]json.RawMessage
	source *SourceDocument
}

// ruleFields say where a rule's settings apply and with what precedence.
var ruleFields = []string{"when", "mode", "include", "exclude"}

// errPolicyName is what the name of a rule or of a limit gets that none can have.
var errPolicyName = configError(`Use up to 48 lowercase letters, digits, "_" and "-", starting with a letter, and not "constructor"`)

func parseRuleDocuments(raw json.RawMessage, envelopes map[sectionIdentity]encryptedSection) (map[string]ruleDocument, error) {
	if raw == nil {
		return nil, nil
	}
	var entries map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
		return nil, setting.At("rules", "Add at least one rule")
	}
	documents := make(map[string]ruleDocument, len(entries))
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		document, err := parseRuleDocument(name, entries[name], envelopes)
		if err != nil {
			return nil, setting.Within("rules."+name, err)
		}
		documents[name] = document
	}
	return documents, nil
}

func parseRuleDocument(name string, raw json.RawMessage, envelopes map[sectionIdentity]encryptedSection) (ruleDocument, error) {
	if !validPolicyName(name) {
		return ruleDocument{}, errPolicyName
	}
	var fields map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &fields) != nil {
		return ruleDocument{}, configError("Use an object")
	}
	settings := make(map[string]json.RawMessage, len(fields))
	for _, field := range slices.Sorted(maps.Keys(fields)) {
		switch {
		case slices.Contains(ruleFields, field):
		case slices.Contains(ruleSections, field):
			settings[field] = fields[field]
		default:
			return ruleDocument{}, setting.Unknown(field, slices.Concat(ruleFields, ruleSections))
		}
	}
	if len(settings) == 0 {
		return ruleDocument{}, setting.AddOne(ruleSections)
	}
	source, err := sourceDocument(canonicalSourceFields(settings), settings, envelopes)
	return ruleDocument{fields: fields, source: source}, err
}

func compileRules(documents map[string]ruleDocument, processing map[[64]byte]*Processing, compiler *celCompiler) ([]Rule, error) {
	rules := make([]Rule, 0, len(documents))
	for _, name := range slices.Sorted(maps.Keys(documents)) {
		rule, err := compileRule(name, documents[name], processing, compiler)
		if err != nil {
			return nil, setting.Within("rules."+name, err)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func compileRule(name string, document ruleDocument, processing map[[64]byte]*Processing, compiler *celCompiler) (rule Rule, err error) {
	rule.Name = name
	fields := document.fields
	if value, ok := fields["mode"]; ok {
		var mode string
		if err := setting.Within("mode", setting.Decode(value, &mode)); err != nil {
			return rule, err
		}
		if err := setting.Choice("mode", mode, "required", "default", "report_only"); err != nil {
			return rule, err
		}
		rule.Default, rule.ReportOnly = mode == "default", mode == "report_only"
	}
	if rule.When, err = compileWhen(fields["when"], compiler); err != nil {
		return rule, err
	}
	if rule.Targets, err = parseTargets(fields); err != nil {
		return rule, err
	}
	// A report-only rule names what would have refused a request. Only access, the node lists, the
	// routing filter and the parameters that must take effect refuse one by themselves: the body that an
	// input check reads differs from pair to pair, and the other settings change how a request runs
	// instead of whether it runs.
	if rule.ReportOnly && document.source.ownSections()&^reportSettings != 0 {
		return rule, configError(`A report-only rule can set only "access" | "routing.nodes" | "routing.filter" | "routing.dropParameters"`)
	}
	if rule.Value, err = document.source.compile(processing, compiler); err != nil {
		return rule, err
	}
	// Every default ordering of a chain applies to every request and candidate, and composition
	// places each without reading rules; sort expressions can read request fields instead. The
	// affinity is what random() in the ordering draws from, so it is set where the ordering is.
	if rule.Value.settings&(permissionSort|permissionAffinity) != 0 && (!rule.Default || rule.When != nil || rule.listed()) {
		return rule, configError(`A rule can set routing.sort or routing.affinity only with "mode": "default" and without when, include or exclude`)
	}
	// One fallback count, one total wait and one reply apply to every candidate, so only a
	// condition on the request may set them.
	if rule.When != nil && rule.When.reads&^readsRequest != 0 && rule.Value.settings&requestWidePermissions != 0 {
		return rule, setting.At("when", "A rule that sets routing.fallbacks, routing.fallbackOrder, timeouts.totalSeconds, padding or pacing cannot read what differs by deployment: %s", factsOfDeployments())
	}
	if document.source.Encrypted() {
		// Its condition and readable settings can be evaluated without the
		// root. Open only the active, selected request's encrypted sections.
		rule.Encrypted = document.source
	}
	return rule, nil
}

// Activate resolves one candidate's rules and limits before redaction or token counting.
// Each policy's budget is shared with its filters and sorting through Values. The
// returned configuration belongs to this request; cached sources stay immutable.
func (c *Config) Activate(values Values) (*Config, error) {
	if c == nil || !c.conditional {
		return c, nil
	}
	matched := make([]byte, 0, 64)
	match := func(when *CELExpression, origin Origin) error {
		if when != nil {
			known, matches, _, err := when.Evaluate(values)
			if err != nil {
				return err
			}
			if !known {
				return &UnknownConditionError{Origin: origin, Condition: when.Source}
			}
			if !matches {
				matched = append(matched, 0)
				return nil
			}
		}
		matched = append(matched, 1)
		return nil
	}
	for index, entry := range c.sources {
		for _, rule := range entry.Value.Rules {
			// The condition of a report-only rule waits for the caller, which evaluates it with a
			// budget of its own.
			if rule.ReportOnly {
				continue
			}
			if err := match(rule.When, Origin{Source: index, Rule: rule.Name}); err != nil {
				return nil, err
			}
		}
		for _, limit := range entry.Value.Limits {
			if err := match(limit.When, Origin{Source: index, Limit: limit.Name}); err != nil {
				return nil, err
			}
		}
	}
	budget := values.PolicyContext().Budget
	if budget == nil {
		return c.activate(matched)
	}
	if active, found := budget.activated[activationKey{c, string(matched)}]; found {
		return active, nil
	}
	active, err := c.activate(matched)
	if err != nil {
		return nil, err
	}
	budget.activated[activationKey{c, string(matched)}] = active
	return active, nil
}

// activate combines the chain with its matched rules. matched holds 1 for each rule and limit that
// matched and 0 for each other one, in the chain's order and without the report-only rules.
func (c *Config) activate(matched []byte) (*Config, error) {
	active := append([]ScopedSource{}, c.sources...)
	var limits []LimitMatch
	var opaque []EncryptedSections
	var reports []ReportOnlyRule
	next := func() bool {
		holds := matched[0] == 1
		matched = matched[1:]
		return holds
	}
	for index, entry := range c.sources {
		for _, rule := range entry.Value.Rules {
			if rule.ReportOnly {
				reports = append(reports, ReportOnlyRule{Origin: Origin{Source: index, Rule: rule.Name}, When: rule.When, Config: rule.Value.Config})
				continue
			}
			if !next() {
				continue
			}
			part := *rule.Value
			part.defaultSettings = rule.Default
			part.encryptedSections = rule.Encrypted
			active = append(active, ScopedSource{Scope: entry.Scope, Value: &part, rule: rule.Name, policy: index})
		}
		for _, limit := range entry.Value.Limits {
			if next() {
				limits = append(limits, LimitMatch{Source: index, Name: limit.Name})
			}
		}
	}
	yieldDefaults(active[len(c.sources):])
	out, err := composeSettings(active)
	if err != nil {
		return nil, err
	}
	for i, entry := range active {
		// A default's encrypted section applies unless a requirement sets the
		// same section, as its readable ones do.
		if document := entry.Value.encryptedSections; document != nil {
			if units := out.allowedSettings(entry.Value) & document.EncryptedUnits(); units != 0 {
				opaque = append(opaque, EncryptedSections{Document: document, Units: units, origin: entryOrigin(entry, i)})
			}
		}
	}
	out.ActiveLimits, out.ActiveEncryptedSections, out.ReportOnlyRules = limits, opaque, reports
	out.sources, out.activated = active, true
	return out, nil
}

// yieldDefaults lets the nearest default of each setting apply, so that a folder or a key can
// change a default of the policies above it: every matched default rule yields the settings that a
// default of a policy further down the chain sets. The rules arrive in the order of their
// policies, and those of one policy combine.
func yieldDefaults(rules []ScopedSource) {
	var nearer, own Permission
	policy := -1
	for _, rule := range slices.Backward(rules) {
		if !rule.Value.defaultSettings {
			continue
		}
		if rule.policy != policy {
			nearer, own, policy = nearer|own, 0, rule.policy
		}
		own |= rule.Value.settings
		rule.Value.yielded = nearer & rule.Value.settings
	}
}

// ReportOnlyRule is a report-only rule of an activated candidate's policies, with its condition and
// its settings, which never join the request's.
type ReportOnlyRule struct {
	Origin Origin
	When   *CELExpression
	Config *Config
}

// reportSettings are what a report-only rule can set: the settings that refuse a request by
// themselves.
const reportSettings = accessUnits | permissionNodes | permissionFilter | permissionDropParameters

// One order, fallback count and order, total wait, and padding and pacing of the reply apply to
// every candidate of a request. Each call's output idle wait and retries come from its own pair.
const requestWidePermissions = permissionSort | permissionAffinity | permissionFallbacks | permissionFallbackOrder | permissionTotalTimeout | permissionPadding | permissionPacing

// settingsMask turns sections into the kinds of setting that combine. A processing
// section is one kind, encrypted or not.
func settingsMask(value Permission) Permission {
	return value & requestPermissions &^ permissionEncrypted
}

// ExpressionBytes charges every immutable program once per source.
func (s *Source) ExpressionBytes() int64 {
	if s == nil {
		return 0
	}
	seen := make(map[*CELExpression]bool)
	var total int64
	add := func(expression *CELExpression) {
		if expression != nil && !seen[expression] {
			seen[expression] = true
			total += expression.bytes
		}
	}
	s.Config.visitExpressions(add)
	if s.defaultOrdering != nil {
		for _, criterion := range s.defaultOrdering.sorts {
			add(criterion.expression)
		}
	}
	for _, rule := range s.Rules {
		add(rule.When)
		rule.Value.Config.visitExpressions(add)
	}
	for _, limit := range s.Limits {
		add(limit.When)
	}
	return total
}
