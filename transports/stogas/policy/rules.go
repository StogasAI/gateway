package policy

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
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

func parseRuleDocuments(raw json.RawMessage, envelopes map[[32]byte]encryptedPlugin) (map[string]ruleDocument, error) {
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
			case "routing", "plugins", "input", "access", "timeouts":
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

func compileRules(documents map[string]ruleDocument, plugins map[[32]byte]*Plugins, compiler *celCompiler) ([]Rule, error) {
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
			if json.Unmarshal(value, &mode) != nil || mode != "default" && mode != "required" && mode != "reportOnly" {
				return nil, configError("rule mode must be required, default or reportOnly")
			}
			rule.Default, rule.ReportOnly = mode == "default", mode == "reportOnly"
		}
		var err error
		if rule.When, err = compileWhen("rule", name, fields["when"], compiler); err != nil {
			return nil, err
		}
		if rule.Targets, err = parseTargets("rule", name, fields); err != nil {
			return nil, err
		}
		// A report-only rule names what would have refused a request. Only access and the routing filter
		// and lists refuse one by themselves: the body that an input check reads differs from pair to
		// pair, and the other settings change how a request runs instead of whether it runs.
		if rule.ReportOnly && document.source.ownSections()&^reportSettings != 0 {
			return nil, configError("rule %q with mode reportOnly can set only access, routing.filter, routing.authors, routing.models, routing.deployments, routing.routes and routing.providers", name)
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
			return nil, configError("rule %q cannot set routing.fallbacks, routing.fallbackOrder, timeouts.totalSeconds or plugins.padding because its condition reads author, model, deployment, route, provider or credential fields or request.store", name)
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
	var opaque []EncryptedPlugins
	var reports []ReportOnlyRule
	next := func() bool {
		holds := matched[0] == 1
		matched = matched[1:]
		return holds
	}
	for index, entry := range c.sources {
		for _, rule := range entry.Value.Rules {
			if rule.ReportOnly {
				reports = append(reports, ReportOnlyRule{Scope: entry.Scope, ID: entry.ID, Name: rule.Name, When: rule.When, Config: rule.Value.Config})
				continue
			}
			if !next() {
				continue
			}
			part := *rule.Value
			part.defaultSettings = rule.Default
			part.encryptedPlugins = rule.Encrypted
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
		// A default's encrypted plugin applies unless a requirement sets the
		// same plugin, as its readable plugins do.
		if document := entry.Value.encryptedPlugins; document != nil {
			if units := out.allowedSettings(entry.Value) & document.EncryptedUnits(); units != 0 {
				opaque = append(opaque, EncryptedPlugins{Document: document, Units: units, policy: policyPosition(entry, i)})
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
	for i := len(rules) - 1; i >= 0; i-- {
		if !rules[i].Value.defaultSettings {
			continue
		}
		if rules[i].policy != policy {
			nearer, own, policy = nearer|own, 0, rules[i].policy
		}
		own |= rules[i].Value.settings
		rules[i].Value.yielded = nearer & rules[i].Value.settings
	}
}

// ReportOnlyRule is a report-only rule of an activated candidate's policies: the policy that holds it, by
// scope and ID, its name, its condition and its settings, which never join the request's.
type ReportOnlyRule struct {
	Scope  Scope
	ID     string
	Name   string
	When   *CELExpression
	Config *Config
}

// reportSettings are what a report-only rule can set: the settings that refuse a request by
// themselves.
const reportSettings = accessUnits | permissionFilter | routingListUnits

// pluginPermissions are every plugin section, the permission to encrypt one
// among them.
const pluginPermissions = pluginUnits | permissionEncryptedPlugins

// One order, fallback count and order, total wait and padding of the reply apply to every
// candidate of a request. Each call's output idle wait and retries come from its own pair.
const requestWidePermissions = permissionSort | permissionAffinity | permissionFallbacks | permissionFallbackOrder | permissionTotalTimeout | permissionPadding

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
