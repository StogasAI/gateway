package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"sort"
)

// Rules are unordered, named settings. Names identify conditional counters;
// neither a rule's name nor its position gives its settings precedence.
// A report-only rule changes no request: the request's log names it when its
// settings would have refused the request.
type Rule struct {
	Name       string
	When       *CELExpression
	Default    bool
	ReportOnly bool
	Value      *Source
	Encrypted  *SourceDocument
	HasLimits  bool
	// Include lists the resources whose keys alone the rule applies to, and
	// Exclude the resources whose keys skip it.
	Include, Exclude map[Resource]struct{}
}

// targetKinds are the resources that a rule can include or exclude, under the
// names that delegation gives them. A credential is chosen for each attempt,
// so it cannot be listed. Only include lists roles: a rule for a role covers a
// member while they hold it, as the role's own policy does, but an excluded
// role would let whoever gives roles take a member out of a rule that they
// cannot edit.
var targetKinds = map[string]Scope{"folders": FolderScope, "roles": RoleScope, "members": MemberScope, "keys": KeyScope}

func parseTargets(name, field string, raw json.RawMessage) (map[Resource]struct{}, error) {
	kinds := "folders, members or keys"
	if field == "include" {
		kinds = "folders, roles, members or keys"
	}
	var lists map[string][]string
	if jsonv2.Unmarshal(raw, &lists) != nil || len(lists) == 0 {
		return nil, configError("rule %q %s requires lists of %s", name, field, kinds)
	}
	listed := map[Resource]struct{}{}
	for kind, ids := range lists {
		scope, ok := targetKinds[kind]
		if !ok || len(ids) == 0 || scope == RoleScope && field != "include" {
			return nil, configError("rule %q %s requires lists of %s", name, field, kinds)
		}
		for _, id := range ids {
			resource := Resource{scope, id}
			if _, twice := listed[resource]; twice || !policyEntityID.MatchString(id) {
				return nil, configError("rule %q %s requires distinct lowercase UUIDv7 IDs", name, field)
			}
			listed[resource] = struct{}{}
		}
	}
	return listed, nil
}

// skippedBy reports whether a chain skips the rule of its policy at position:
// a resource of the chain that the rule excludes, which it returns, or, for a
// rule with include, none of the chain's folders, roles, members and keys below
// the policy among the listed ones. A chain that holds none below it, such as the
// policy's own preview, decides nothing by include.
func (r Rule) skippedBy(chain []ScopedSource, position int) (Resource, bool) {
	if r.Include == nil && r.Exclude == nil {
		return Resource{}, false
	}
	below, included := false, r.Include == nil
	for _, entry := range chain[position+1:] {
		if _, kind := targetScopes[entry.Scope]; !kind || entry.ID == "" {
			continue
		}
		resource := Resource{entry.Scope, entry.ID}
		if _, listed := r.Exclude[resource]; listed {
			return resource, true
		}
		_, listed := r.Include[resource]
		below, included = true, included || listed
	}
	return Resource{}, below && !included
}

var targetScopes = map[Scope]struct{}{FolderScope: {}, RoleScope: {}, MemberScope: {}, KeyScope: {}}

// targetable reports whether a policy of scope can list resources in a rule. A policy lists
// only what lies under it, as it delegates: the organization and a folder hold folders and keys,
// and members, with their roles, use keys of every folder, so each policy above them can list one.
func targetable(scope Scope) bool {
	return scope == OrganizationScope || scope == FolderScope
}

func (s *Source) validateTargets(scope Scope) error {
	if targetable(scope) {
		return nil
	}
	for _, rule := range s.Rules {
		if rule.Include != nil || rule.Exclude != nil {
			return configError("%s policies cannot list folders, roles, members or keys in a rule's include or exclude", scope)
		}
	}
	return nil
}

// applyTargets returns the chain without the rules that it skips, so that a
// skipped rule requires, replaces and counts nothing. A source that loses
// rules is copied; its expressions, plugins and work allowance stay shared.
func applyTargets(sources []ScopedSource) ([]ScopedSource, error) {
	applied := sources
	for i, entry := range sources {
		if entry.Value == nil || !entry.Value.targets {
			continue
		}
		if err := entry.Value.validateTargets(entry.Scope); err != nil {
			return nil, err
		}
		rules := slices.DeleteFunc(slices.Clone(entry.Value.Rules), func(rule Rule) bool {
			_, skipped := rule.skippedBy(sources, i)
			return skipped
		})
		if len(rules) == len(entry.Value.Rules) {
			continue
		}
		if len(applied) > 0 && &applied[0] == &sources[0] {
			applied = slices.Clone(sources)
		}
		source := *entry.Value
		source.Rules = rules
		applied[i].Value = &source
	}
	return applied, nil
}

type RuleMatch struct {
	Source int
	Name   string
}

var ErrUnknownCondition = errors.New("policy condition requires a catalog fact that is unavailable")

// UnknownConditionError locates a rule whose condition could not be decided.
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
		// Every JavaScript object inherits a constructor property, so a reader that looks a rule
		// up by name in a plain object would find a function for it.
		if !policyName.MatchString(name) || name == "constructor" {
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
			case "limits", "routing", "plugins", "input", "access", "timeouts":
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
		if value, ok := fields["when"]; ok {
			var condition string
			if json.Unmarshal(value, &condition) != nil || condition == "" {
				return nil, configError("rule when requires a CEL condition")
			}
			var err error
			rule.When, err = compiler.compile(condition, true)
			if err != nil {
				return nil, err
			}
		}
		for _, target := range []struct {
			field string
			list  *map[Resource]struct{}
		}{{"include", &rule.Include}, {"exclude", &rule.Exclude}} {
			if value, ok := fields[target.field]; ok {
				var err error
				if *target.list, err = parseTargets(name, target.field, value); err != nil {
					return nil, err
				}
			}
		}
		for resource := range rule.Include {
			if _, both := rule.Exclude[resource]; both {
				return nil, configError("rule %q cannot list %s %s in both include and exclude", name, resource.Scope, resource.ID)
			}
		}
		rule.HasLimits = fields["limits"] != nil
		if rule.Default && rule.HasLimits {
			return nil, configError("shared limits must be required")
		}
		// A report-only rule names what would have refused a request. Only access and the routing filter
		// and lists refuse one by themselves: a limit refuses only with the counters that a hold keeps
		// for required limits, the body that an input check reads differs from pair to pair, and the
		// other settings change how a request runs instead of whether it runs.
		if rule.ReportOnly && document.source.ownSections()&^reportSettings != 0 {
			return nil, configError("rule %q with mode reportOnly can set only access, routing.filter, routing.authors, routing.models, routing.deployments, routing.routes and routing.providers", name)
		}
		var err error
		rule.Value, err = document.source.compile(plugins, compiler)
		if err != nil {
			return nil, err
		}
		// One ordering applies to every request and candidate; sort expressions
		// can read request fields instead. One fallback count, one total wait
		// and one reply apply to every candidate, so only a condition on the
		// request may set them.
		if rule.Value.settings&permissionSort != 0 && (!rule.Default || rule.When != nil) {
			return nil, configError("rule %q can set routing.sort only with mode default and no when", name)
		}
		// Every default ordering of a chain applies, and composition places
		// each without reading rules.
		listed := rule.Include != nil || rule.Exclude != nil
		if rule.Value.settings&permissionSort != 0 && listed {
			return nil, configError("rule %q cannot set routing.sort with include or exclude", name)
		}
		// The affinity is what random() in the ordering draws from, so it is set where the
		// ordering is.
		if rule.Value.settings&permissionAffinity != 0 && (!rule.Default || rule.When != nil || listed) {
			return nil, configError("rule %q can set routing.affinity only with mode default, no when, no include and no exclude", name)
		}
		// A parent's fallback order holds under every child, so the order has no default.
		if rule.Value.settings&permissionFallbackOrder != 0 && rule.Default {
			return nil, configError("rule %q cannot set routing.fallbackOrder with mode default", name)
		}
		if rule.When != nil && rule.When.candidate && rule.Value.settings&requestWidePermissions != 0 {
			return nil, configError("rule %q cannot set routing.fallbacks, routing.fallbackOrder, timeouts.totalSeconds or plugins.padding because its condition reads author, model, deployment, route, provider or credential fields", name)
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

// ConditionDigest separates counter populations after a condition edit while
// retaining their identity across whitespace and equivalent CEL formatting.
func (r Rule) ConditionDigest() string {
	condition := "true"
	if r.When != nil {
		condition = r.When.normalized
		if condition == "" {
			condition = r.When.Source
		}
	}
	digest := sha256.Sum256([]byte(condition))
	return hex.EncodeToString(digest[:])
}

// Activate resolves one candidate's rules before redaction or token counting.
// Each policy's budget is shared with its filters and sorting through Values. The
// returned configuration belongs to this request; cached sources stay immutable.
func (c *Config) Activate(values Values) (*Config, error) {
	if c == nil || !c.hasRules {
		return c, nil
	}
	active := append([]ScopedSource{}, c.sources...)
	var matches []RuleMatch
	var opaque []EncryptedPlugins
	var reports []ReportOnlyRule
	// conditions holds what each condition gave. Rules with one condition
	// share its expression, as do the rules of a policy that is saved at two
	// scopes of the chain, and it evaluates once.
	var conditions map[*CELExpression]bool
	for index, entry := range c.sources {
		for _, rule := range entry.Value.Rules {
			// Its condition waits for the caller, which evaluates it with a budget of its own.
			if rule.ReportOnly {
				reports = append(reports, ReportOnlyRule{Scope: entry.Scope, ID: entry.ID, Name: rule.Name, When: rule.When, Config: rule.Value.Config})
				continue
			}
			if rule.When == nil {
				if err := celBudget(values).charge(entry.Value.work, 1); err != nil {
					return nil, err
				}
			}
			if rule.When != nil {
				matched, evaluated := conditions[rule.When]
				if !evaluated {
					known, matches, _, err := rule.When.Evaluate(values, policyTime(values))
					if err != nil {
						return nil, err
					}
					if !known {
						return nil, &UnknownConditionError{Origin: Origin{Source: index, Rule: rule.Name}, Condition: rule.When.Source}
					}
					if conditions == nil {
						conditions = map[*CELExpression]bool{}
					}
					matched, conditions[rule.When] = matches, matches
				}
				if !matched {
					continue
				}
			}
			part := *rule.Value
			part.defaultSettings = rule.Default
			part.encryptedPlugins = rule.Encrypted
			active = append(active, ScopedSource{Scope: entry.Scope, Value: &part, rule: rule.Name, policy: index})
			if rule.HasLimits {
				matches = append(matches, RuleMatch{Source: index, Name: rule.Name})
			}
		}
	}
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
	out.ActiveRules, out.ActiveEncryptedPlugins, out.ReportOnlyRules = matches, opaque, reports
	out.sources, out.activated = active, true
	return out, nil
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
	return total
}
