package policy

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"sort"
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

func parseRuleDocuments(raw json.RawMessage, envelopes map[[64]byte]encryptedPlugin) (map[string]ruleDocument, error) {
	if raw == nil {
		return nil, nil
	}
	var entries map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &entries) != nil || entries == nil || len(entries) == 0 {
		return nil, configError("rules require a nonempty object")
	}
	documents := make(map[string]ruleDocument, len(entries))
	for name, entry := range entries {
		if !validPolicyName(name) {
			return nil, configError("rule names require lowercase letters, digits, underscores or hyphens, starting with a letter, and cannot be constructor")
		}
		var fields map[string]json.RawMessage
		if jsonv2.Unmarshal(entry, &fields) != nil || fields == nil {
			return nil, configError("rule %q requires an object", name)
		}
		settings := make(map[string]json.RawMessage, len(fields))
		for field, value := range fields {
			switch field {
			case "when", "mode", "include", "exclude":
			case "routing", "plugins", "input", "output", "access", "timeouts":
				settings[field] = value
			default:
				return nil, configError("unknown rule field %q", field)
			}
		}
		if len(settings) == 0 {
			return nil, configError("rule %q requires at least one setting", name)
		}
		document, err := sourceDocument(canonicalSourceFields(settings), settings, envelopes)
		if err != nil {
			return nil, err
		}
		documents[name] = ruleDocument{fields: fields, source: document}
	}
	return documents, nil
}

func compileRules(documents map[string]ruleDocument, plugins map[[64]byte]*Plugins, compiler *celCompiler) ([]Rule, error) {
	names := make([]string, 0, len(documents))
	for name := range documents {
		names = append(names, name)
	}
	sort.Strings(names)
	rules := make([]Rule, 0, len(names))
	for _, name := range names {
		document := documents[name]
		fields := document.fields
		rule := Rule{Name: name}
		if value, ok := fields["mode"]; ok {
			var mode string
			if json.Unmarshal(value, &mode) != nil || mode != "default" && mode != "required" && mode != "report_only" {
				return nil, configError("rule mode must be required, default or report_only")
			}
			rule.Default, rule.ReportOnly = mode == "default", mode == "report_only"
		}
		var err error
		if rule.When, err = compileWhen("rule", name, fields["when"], compiler); err != nil {
			return nil, err
		}
		if rule.Targets, err = parseTargets("rule", name, fields); err != nil {
			return nil, err
		}
		// A report-only rule names what would have refused a request. Only access, the node lists
		// and the routing filter refuse one by themselves: the body that an input check reads differs from
		// pair to pair, and the other settings change how a request runs instead of whether it runs.
		if rule.ReportOnly && document.source.ownSections()&^reportSettings != 0 {
			return nil, configError("rule %q with mode report_only can set only access, routing.nodes and routing.filter", name)
		}
		rule.Value, err = document.source.compile(plugins, compiler)
		if err != nil {
			return nil, err
		}
		// Every default ordering of a chain applies to every request and candidate, and composition
		// places each without reading rules; sort expressions can read request fields instead. The
		// affinity is what random() in the ordering draws from, so it is set where the ordering is.
		if rule.Value.settings&(permissionSort|permissionAffinity) != 0 && (!rule.Default || rule.When != nil || rule.listed()) {
			return nil, configError("rule %q can set routing.sort or routing.affinity only with mode default and no when, include or exclude", name)
		}
		// One fallback count, one total wait and one reply apply to every candidate, so only a
		// condition on the request may set them.
		if rule.When != nil && rule.When.reads&^readsRequest != 0 && rule.Value.settings&requestWidePermissions != 0 {
			return nil, configError("rule %q cannot set routing.fallbacks, routing.fallbackOrder, timeouts.totalSeconds or plugins.pacing because its condition reads what differs by deployment: %s", name, factsOfDeployments())
		}
		if document.source.Encrypted() {
			// Its condition and readable settings can be evaluated without the
			// root. Open only the active, selected request's encrypted plugins.
			rule.Encrypted = document.source
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// How a rule or a limit matches the deployments that a request uses: none of them, the one that
// serves the request, or only another whose model reads it too.
const (
	matchesNone byte = iota
	matchesOwn
	matchesOther
)

// deploymentSettings follow the deployment that a rule matches: whether a request may go there, and
// how the model there runs it. A rule's other settings say who may send a request, what it may hold
// and what happens to its content, so they hold for every request that the deployment reads.
const deploymentSettings = permissionNodes | permissionFilter | permissionRetries | permissionOutputIdleTimeout | permissionPromptCaching | outputUnits

// Activate resolves one candidate's rules and limits before redaction or token counting.
// Each policy's budget is shared with its filters and sorting through Values. The
// returned configuration belongs to this request; cached sources stay immutable.
//
// others are further deployments whose models read the request, as an advisor's does. A limit that
// matches one of them counts the request, and a rule that matches only such a deployment holds
// without its deploymentSettings. Otherwise a request would escape both by reaching the model as
// an advisor.
func (c *Config) Activate(values Values, others ...Values) (*Config, error) {
	if c == nil || !c.conditional {
		return c, nil
	}
	matched := make([]byte, 0, 64)
	match := func(when *CELExpression, origin Origin) error {
		how := matchesOwn
		if when != nil {
			matches, err := when.decide(values, origin)
			for i := 0; !matches && err == nil && i < len(others); i++ {
				how = matchesOther
				matches, err = when.decide(others[i], origin)
			}
			if err != nil {
				return err
			}
			if !matches {
				how = matchesNone
			}
		}
		matched = append(matched, how)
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

// decide evaluates the condition of the rule or the limit at origin for one deployment.
func (e *CELExpression) decide(values Values, origin Origin) (matches bool, err error) {
	known, matches, _, err := e.Evaluate(values)
	if err == nil && !known {
		err = &UnknownConditionError{Origin: origin, Condition: e.Source}
	}
	return matches, err
}

// activate combines the chain with its matched rules. matched says how each rule and limit matches,
// in the chain's order and without the report-only rules.
func (c *Config) activate(matched []byte) (*Config, error) {
	active := append([]ScopedSource{}, c.sources...)
	var limits []LimitMatch
	var opaque []EncryptedPlugins
	var reports []ReportOnlyRule
	next := func() byte {
		how := matched[0]
		matched = matched[1:]
		return how
	}
	for index, entry := range c.sources {
		for _, rule := range entry.Value.Rules {
			if rule.ReportOnly {
				reports = append(reports, ReportOnlyRule{Origin: Origin{Source: index, Rule: rule.Name}, When: rule.When, Config: rule.Value.Config})
				continue
			}
			how := next()
			if how == matchesNone {
				continue
			}
			part := *rule.Value
			part.defaultSettings = rule.Default
			part.encryptedPlugins = rule.Encrypted
			if how == matchesOther {
				part.withheld = deploymentSettings
				part.settings &^= deploymentSettings
			}
			active = append(active, ScopedSource{Scope: entry.Scope, Value: &part, rule: rule.Name, policy: index})
		}
		for _, limit := range entry.Value.Limits {
			if next() != matchesNone {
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
		// A default's encrypted plugin applies unless a requirement sets the
		// same plugin, as its readable plugins do.
		if document := entry.Value.encryptedPlugins; document != nil {
			if units := out.allowedSettings(entry.Value) & document.EncryptedUnits(); units != 0 {
				opaque = append(opaque, EncryptedPlugins{Document: document, Units: units, origin: entryOrigin(entry, i)})
			}
		}
	}
	out.ActiveLimits, out.ActiveEncryptedPlugins, out.ReportOnlyRules = limits, opaque, reports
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
const reportSettings = accessUnits | permissionNodes | permissionFilter

// One order, fallback count and order, total wait and pacing of the reply apply to every
// candidate of a request. Each call's output idle wait and retries come from its own pair.
const requestWidePermissions = permissionSort | permissionAffinity | permissionFallbacks | permissionFallbackOrder | permissionTotalTimeout | permissionPacing

// settingsMask turns sections into the kinds of setting that combine. Each
// plugin is its own kind, encrypted or not.
func settingsMask(value Permission) Permission {
	return value & requestPermissions &^ permissionEncryptedPlugins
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
