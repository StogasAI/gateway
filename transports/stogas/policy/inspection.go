package policy

import (
	"cmp"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

// Inspection shares the execution compiler. Persistence, resource access and
// counter projection belong to its caller; this package performs no I/O.
type Inspection struct {
	Digest string `json:"digest"`
	// Effective is what a chain's sources combine to, as the combined view shows it.
	Effective map[string]any `json:"effective,omitempty"`
	// Conditions holds the digest of each limit's condition, by the limit's name.
	Conditions map[string]string `json:"conditions,omitempty"`
	Notes      []InspectionNote  `json:"notes,omitempty"`
	// Names lists the catalog names in one source, which Control compares with the catalog in
	// effect to warn about those that match nothing. A save keeps them, since a later catalog can
	// list a name.
	Names []InspectionName `json:"names,omitempty"`
}

// InspectionName is a name that a source gives catalog records: a selector of a list, whose Kind is
// empty, or a constant that an expression compares with a field that holds the IDs of records of
// Kind.
type InspectionName struct {
	Kind string `json:"kind,omitempty"`
	Name string `json:"name"`
}

// InspectionNote names another policy that affects the edited one. "kept"
// lists sections that the policy no longer lets the edited one set; they still
// apply. "replaced" lists the edited policy's default settings that the
// policy's required settings or nearer defaults replace, on every request, or with Rules only on
// the requests that those rules match.
type InspectionNote struct {
	Kind     string   `json:"kind"`
	Scope    Scope    `json:"scope"`
	ID       string   `json:"id,omitempty"`
	Sections []string `json:"sections,omitempty"`
	Rules    []string `json:"rules,omitempty"`
	// RuleCount counts the rules when there are more than Rules lists.
	RuleCount int `json:"ruleCount,omitempty"`
}

type InspectionSource struct {
	Scope  Scope           `json:"scope"`
	ID     string          `json:"id,omitempty"`
	Config json.RawMessage `json:"config"`
}

type InspectionEdit struct {
	Scope    Scope           `json:"scope"`
	ID       string          `json:"id,omitempty"`
	Previous json.RawMessage `json:"previous,omitempty"`
}

var ErrPolicyEditForbidden = errors.New("a parent policy does not permit this policy edit")

type policyEditError struct {
	scope, parent Scope
	sections      []string
}

func (e policyEditError) Error() string {
	return fmt.Sprintf("The %s policy does not let %s policies set %s", e.parent, e.scope, strings.Join(e.sections, ", "))
}

func (e policyEditError) Unwrap() error { return ErrPolicyEditForbidden }

func InspectSource(raw []byte) (*Inspection, error) {
	document, err := ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	compiler := &celCompiler{prepare: true}
	source, err := compileForSave(document, nil, compiler)
	if err != nil {
		return nil, err
	}
	conditions := make(map[string]string)
	for _, limit := range source.Limits {
		if limit.When != nil {
			conditions[limit.Name] = limit.ConditionDigest()
		}
	}
	return &Inspection{Digest: source.Digest, Conditions: conditions, Names: sourceNames(source, compiler)}, nil
}

// sourceNames returns the catalog names of a compiled source, in its lists and its expressions,
// each once and sorted by kind and name.
func sourceNames(source *Source, compiler *celCompiler) []InspectionName {
	var names []InspectionName
	add := func(kind string, values ...string) {
		for _, name := range values {
			names = append(names, InspectionName{kind, name})
		}
	}
	for list := range source.lists {
		add("", list.entries...)
	}
	for _, expression := range compiler.expressions {
		if expression.named == nil {
			continue
		}
		ast.PostOrderVisit(expression.named.checked.NativeRep().Expr(), ast.NewExprVisitor(func(constant ast.Expr) {
			kind, named := expression.named.constants[constant.ID()]
			text, literal := constant.AsLiteral().(types.String)
			if !named || constant.Kind() != ast.LiteralKind || !literal {
				return
			}
			name := string(text)
			if kind == termKind {
				kind, name = cutTerm(name)
			}
			add(kind, name)
		}))
	}
	slices.SortFunc(names, func(a, b InspectionName) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
	})
	return slices.Compact(names)
}

// lists yields each list of catalog names in a source and in its rules.
func (s *Source) lists(yield func(*Selectors) bool) {
	configs := []*Config{s.Config}
	for _, rule := range s.Rules {
		configs = append(configs, rule.Value.Config)
	}
	var lists []*Selectors
	order := func(criteria []Sort) {
		for _, criterion := range criteria {
			lists = append(lists, criterion.Order)
		}
	}
	for _, config := range configs {
		for _, both := range config.Routing.Nodes {
			lists = append(lists, both.Allow, both.Deny)
		}
		if query := config.Routing.Query; query != nil {
			order(query.OrderBy)
		}
	}
	// Compiling moves the ordering of a default rule to its policy.
	if s.defaultOrdering != nil {
		order(s.defaultOrdering.sorts)
	}
	for _, list := range lists {
		if list != nil && !yield(list) {
			return
		}
	}
}

// InspectStored compiles a stored source as a gateway does for a request: with checked
// expressions, without the further checks of a save, and with encrypted plugins left closed. A
// source that it refuses fails every request that the policy governs.
func InspectStored(raw []byte) (*Inspection, error) {
	document, err := ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	source, err := document.RoutingSource()
	if err != nil {
		return nil, err
	}
	return &Inspection{Digest: source.Digest}, nil
}

// compileForSave compiles a source with every check that a save runs: CEL type
// checks, which an unchanged stored source skips, and its redaction patterns.
func compileForSave(document *SourceDocument, plugins map[[64]byte]*Plugins, compiler *celCompiler) (*Source, error) {
	source, err := document.compile(plugins, compiler)
	if err != nil {
		return nil, err
	}
	if err := validateInspectionPlugins(source.Config.Plugins); err != nil {
		return nil, err
	}
	for _, rule := range source.Rules {
		if err := validateInspectionPlugins(rule.Value.Config.Plugins); err != nil {
			return nil, err
		}
	}
	return source, nil
}

// Inspector compiles one bounded source at a time and then composes the result.
// It retains no source JSON except the document currently being edited. This
// lets constrained hosts inspect large opaque policies without copying an
// entire organization's ciphertext into one intermediate JSON document.
type Inspector struct {
	entries        []InspectionSource
	documents      []*SourceDocument
	sources        []ScopedSource
	plugins        map[[64]byte]*Plugins
	envelopes      map[[64]byte]encryptedPlugin
	seen           map[[64]byte]int
	edit           *InspectionEdit
	omitCiphertext bool
}

// omitCiphertext lets bindings retain input envelopes in their host instead of
// copying them through the combined result. Source digests still cover them.
func NewInspector(edit *InspectionEdit, omitCiphertext bool) *Inspector {
	return &Inspector{edit: edit, omitCiphertext: omitCiphertext, seen: make(map[[64]byte]int), plugins: make(map[[64]byte]*Plugins), envelopes: make(map[[64]byte]encryptedPlugin)}
}

func (v *Inspector) Add(entry InspectionSource) error {
	if len(v.entries) >= MaxSources {
		return configError("at most %d sources may apply", MaxSources)
	}
	identity := sha512.Sum512(entry.Config)
	var document *SourceDocument
	var source *Source
	if prior, ok := v.seen[identity]; ok {
		document, source = v.documents[prior], v.sources[prior].Value
	} else {
		var err error
		document, err = parseSourceDocument(entry.Config, v.envelopes)
		if err != nil {
			return err
		}
		// The edited source gets a save's checks, so the preview fails where saving it would.
		if v.edit.covers(entry) {
			source, err = compileForSave(document, v.plugins, &celCompiler{prepare: true})
		} else {
			source, err = document.compile(v.plugins, &celCompiler{})
		}
		if err != nil {
			return err
		}
		// Execution fields live in Source; only the source limits and rules
		// remain necessary to render the preview.
		document.canonical = nil
		for name := range document.fields {
			if name != "limits" {
				delete(document.fields, name)
			}
		}
		if v.omitCiphertext {
			// The host restores each encrypted plugin as it was saved.
			for i := range document.encrypted {
				document.encrypted[i].skeleton, document.encrypted[i].sealed = nil, nil
			}
		}
		for _, rule := range document.rules {
			rule.source.canonical, rule.source.fields = nil, nil
			if rule.source.Encrypted() {
				// The rule's settings show its encrypted plugins as saved.
				for i := range rule.source.encrypted {
					rule.source.encrypted[i].skeleton, rule.source.encrypted[i].sealed = nil, nil
				}
				if v.omitCiphertext {
					var plugins map[string]json.RawMessage
					if json.Unmarshal(rule.fields["plugins"], &plugins) == nil {
						for _, plugin := range rule.source.encrypted {
							plugins[plugin.name] = json.RawMessage(`{"encrypted":{}}`)
						}
						rule.fields["plugins"] = canonicalObject(plugins)
					}
				}
			}
		}
		v.seen[identity] = len(v.entries)
	}
	if !v.edit.covers(entry) {
		entry.Config = nil
	}
	v.entries = append(v.entries, entry)
	v.documents = append(v.documents, document)
	v.sources = append(v.sources, ScopedSource{Scope: entry.Scope, ID: entry.ID, Value: source})
	return nil
}

// InspectSources composes stored sources for display. Validate each edited
// source with InspectSource before saving; unchanged expressions do not need
// execution programs to produce the combined view.
func InspectSources(entries []InspectionSource, edit *InspectionEdit) (*Inspection, error) {
	inspector := NewInspector(edit, false)
	for _, entry := range entries {
		if err := inspector.Add(entry); err != nil {
			return nil, err
		}
	}
	return inspector.Finish()
}

func (v *Inspector) Finish() (*Inspection, error) {
	entries, documents, sources, edit := v.entries, v.documents, v.sources, v.edit
	compiled, err := ComposeSources(sources)
	if err != nil {
		return nil, err
	}
	delegation, notes, err := inspectDelegation(entries, documents, sources, edit)
	if err != nil {
		return nil, err
	}
	delegation[requestPolicies] = compiled.RequestPermission
	effective := map[string]any{"delegation": delegation}
	if compiled.Input != nil {
		effective["input"] = compiled.Input
	}
	if compiled.Output != nil {
		effective["output"] = compiled.Output
	}
	if compiled.Timeouts != nil {
		effective["timeouts"] = compiled.Timeouts
	}
	if access := compiled.Access; access != nil && (access.Schedule != nil || access.Networks != nil || access.Countries != nil || access.Transports != nil || access.KeyExchanges != nil || access.Authentication != nil || access.WorkloadIssuers != nil) {
		shown := map[string]any{}
		if access.Schedule != nil {
			shown["schedule"] = access.Schedule.Effective()
		}
		if access.Networks != nil {
			shown["networks"] = access.Networks.Effective()
		}
		if countries := access.Countries; countries != nil {
			shown["countries"] = &Lists{Allow: namedCountries(countries.Allow), Deny: namedCountries(countries.Deny)}
		}
		if access.Transports != nil {
			shown["transports"] = access.Transports
		}
		if access.KeyExchanges != nil {
			shown["keyExchanges"] = access.KeyExchanges
		}
		if access.Authentication != nil {
			shown["authentication"] = access.Authentication
		}
		if access.WorkloadIssuers != nil {
			shown["workloadIssuers"] = access.WorkloadIssuers
		}
		effective["access"] = shown
	}
	routing := map[string]any{}
	if len(compiled.Routing.Nodes) > 0 {
		routing["nodes"] = effectiveNodes(compiled.Routing.Nodes)
	}
	if compiled.Routing.Query != nil {
		if len(compiled.Routing.Query.Filters) > 0 {
			routing["filter"] = queryFilterSource(compiled.Routing.Query)
		}
		if len(compiled.Routing.Query.OrderBy) > 0 {
			routing["sort"] = compiled.Routing.Query.OrderBy
			// Each run of criteria that one policy sets names the policy, and
			// a default run its rule. The editor links each policy object.
			var from []map[string]any
			for i, origin := range compiled.sortOrigins {
				if i > 0 && origin == compiled.sortOrigins[i-1] {
					from[len(from)-1]["criteria"] = from[len(from)-1]["criteria"].(int) + 1
					continue
				}
				run := map[string]any{"policy": inspectionReference(entries[origin.Source]), "criteria": 1}
				if origin.Rule != "" {
					run["rule"] = origin.Rule
				}
				from = append(from, run)
			}
			routing["sortFrom"] = from
		}
	}
	if origin := compiled.affinityOrigin; origin != nil {
		from := map[string]any{"policy": inspectionReference(entries[origin.Source])}
		if origin.Rule != "" {
			from["rule"] = origin.Rule
		}
		routing["affinity"], routing["affinityFrom"] = compiled.Routing.Affinity, from
	}
	var limits, opaque, rules []map[string]any
	// A rule that the chain skips requires and replaces nothing.
	applied := compiled.sources
	required := requirements(applied)
	defaults := replacedDefaults(documents, applied, required)
	notes = append(notes, replacedNotes(entries, defaults, edit)...)
	notes = append(notes, combinedNotes(entries, applied, required, edit)...)
	shown := map[ruleKey]map[string]any{}
	for i, entry := range entries {
		document := documents[i]
		for _, rule := range sources[i].Value.Rules {
			by, skipped := rule.skippedBy(sources, i)
			if skipped && by == (Resource{}) {
				// The rule lists only resources that this chain doesn't hold.
				continue
			}
			config := document.rules[rule.Name].fields
			if rule.Include != nil || rule.Exclude != nil {
				// The lists name other resources. This chain shows only the
				// one of its own that the rule excludes.
				config = maps.Clone(config)
				delete(config, "include")
				delete(config, "exclude")
			}
			// A default ordering joins routing.sort, whose sortFrom names its
			// rule, and a default affinity routing.affinity, whose affinityFrom
			// names it, so the rule lists only its other settings, if it has any.
			ordering, affinity := sources[i].Value.defaultOrdering, sources[i].Value.defaultAffinity
			if ordering != nil && ordering.rule == rule.Name || affinity != nil && affinity.rule == rule.Name {
				if config = withoutOrdering(config); len(ruleSettings(config)) == 0 {
					continue
				}
			}
			item := map[string]any{"policy": inspectionReference(entry), "name": rule.Name, "config": config}
			if skipped {
				item["skipped"] = by.String()
			}
			shown[ruleKey{i, rule.Name}] = item
			rules = append(rules, item)
		}
		for _, limit := range inspectedLimits(document.fields["limits"], sources, i) {
			limit["policy"] = inspectionReference(entry)
			limits = append(limits, limit)
		}
		settings := sources[i].Value.settings
		if settings&permissionRetries != 0 {
			routing["retries"] = compiled.Routing.Retries
		}
		if settings&permissionFallbacks != 0 {
			routing["fallbacks"] = compiled.Routing.Fallbacks
		}
		if settings&permissionFallbackOrder != 0 {
			routing["fallbackOrder"] = compiled.Routing.FallbackOrder
		}
		if settings&permissionMissingEncryptionKeys != 0 {
			routing["missingEncryptionKeys"] = compiled.Routing.MissingEncryptionKeys
		}
		if settings&permissionDropParameters != 0 {
			routing["dropParameters"] = compiled.Routing.DropParameters
		}
		for _, plugin := range document.encrypted {
			// Null when the host restores the plugin as it was saved.
			var config json.RawMessage
			if plugin.skeleton != nil {
				config = json.RawMessage(plugin.skeleton)
			}
			opaque = append(opaque, map[string]any{"policy": inspectionReference(entry), "plugin": plugin.name, "config": config})
		}
	}
	if len(routing) > 0 {
		effective["routing"] = routing
	}
	if len(limits) > 0 {
		effective["limits"] = limits
	}
	if len(rules) > 0 {
		effective["rules"] = rules
	}
	if setBy := inspectionSetBy(entries, sources, compiled); len(setBy) > 0 {
		effective["setBy"] = setBy
	}
	plugins, err := inspectionPlugins(compiled.PluginSources)
	if err != nil {
		return nil, err
	}
	if plugins != nil {
		effective["plugins"] = plugins
	}
	if len(opaque) > 0 {
		effective["uncheckedPlugins"] = opaque
	}
	// Each entry names one setting that replaces the default and leaves its condition to its rule's own
	// item, so the result grows with the defaults alone.
	for _, setting := range defaults {
		by, conditional, others := setting.by()
		value := map[string]any{"setting": setting.name, "policy": inspectionReference(entries[by.source])}
		if by.rule != "" {
			value["rule"] = by.rule
		}
		if conditional {
			value["conditional"] = true
		}
		if others > 0 {
			value["others"] = others
		}
		item := shown[setting.ruleKey]
		list, _ := item["replaced"].([]map[string]any)
		item["replaced"] = append(list, value)
	}
	return &Inspection{Digest: ChainDigest(sources), Effective: effective, Notes: notes}, nil
}

// inspectionReference names a source policy. Limits, rules and encrypted
// sections nest it under "policy", so that their own fields stay distinct.
func inspectionReference(entry InspectionSource) map[string]any {
	value := map[string]any{"scope": entry.Scope}
	if entry.ID != "" {
		value["id"] = entry.ID
	}
	return value
}

func validateInspectionPlugins(plugins *Plugins) error {
	if plugins == nil || plugins.Redaction == nil {
		return nil
	}
	patterns := make([]redaction.CustomPattern, 0, len(plugins.Redaction.CustomPatterns))
	for _, pattern := range plugins.Redaction.CustomPatterns {
		patterns = append(patterns, redaction.CustomPattern{Expression: pattern})
	}
	return redaction.ValidateCustomPatterns(patterns)
}

// inspectedPlugins are the plugins that a request's policies combine to. Redactions combine by
// the parts they read and what a match does, so the view lists one redaction for each.
type inspectedPlugins struct {
	*Plugins
	Redactions []*Redaction `json:"redactions,omitempty"`
}

func inspectionPlugins(parts []*Plugins) (*inspectedPlugins, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	plugins := &Plugins{TextExtraction: combineTextExtraction(parts), PromptCaching: combinePromptCaching(parts), Classification: combineClassification(parts), Pacing: combinePacing(parts), Instructions: combineInstructions(parts)}
	var err error
	if plugins.Export, err = combineExports(parts); err != nil {
		return nil, err
	}
	if plugins.Screening, err = combineScreenings(parts); err != nil {
		return nil, err
	}
	type union struct {
		*Redaction
		presets, patterns map[string]bool
	}
	unions := map[string]union{}
	for _, part := range parts {
		own := part.Redaction
		if own == nil {
			continue
		}
		key := strings.Join(own.Parts, ",") + "/" + own.Action
		combined, found := unions[key]
		if !found {
			combined = union{&Redaction{Parts: own.Parts, Action: own.Action}, map[string]bool{}, map[string]bool{}}
			unions[key] = combined
		}
		for _, preset := range own.Presets {
			combined.presets[preset] = true
		}
		for _, pattern := range own.CustomPatterns {
			combined.patterns[pattern] = true
		}
		combined.Literals = append(combined.Literals, own.Literals...)
	}
	inspected := &inspectedPlugins{Plugins: plugins}
	for _, key := range slices.Sorted(maps.Keys(unions)) {
		combined := unions[key]
		combined.Presets = slices.AppendSeq([]string{}, maps.Keys(combined.presets))
		slices.Sort(combined.Presets)
		combined.CustomPatterns = slices.Sorted(maps.Keys(combined.patterns))
		// Each section passed its own bounds when its policy compiled, and the
		// union of several policies has none.
		combined.Literals = redaction.NormalizeLiterals(combined.Literals)
		inspected.Redactions = append(inspected.Redactions, combined.Redaction)
	}
	return inspected, nil
}

// inspectionSetBy names the policies that set each combined setting outside
// rules. Where the smallest value or the stricter choice wins, that is the
// first policy that sets the winning value; where every policy's value
// combines, each policy that sets one. Ordering names its policy in
// routing.sortFrom.
func inspectionSetBy(entries []InspectionSource, sources []ScopedSource, compiled *Config) []map[string]any {
	var out []map[string]any
	add := func(setting string, mask Permission, all bool, same func(*Config) bool) {
		for i, entry := range sources {
			if entry.Value.settings&mask != 0 && same(entry.Value.Config) {
				out = append(out, map[string]any{"setting": setting, "policy": inspectionReference(entries[i])})
				if !all {
					return
				}
			}
		}
	}
	equal := func(value *int, other *int) bool { return value != nil && other != nil && *value == *other }
	always := func(*Config) bool { return true }
	if compiled.Access != nil && compiled.Access.Schedule != nil {
		add("access.schedule", permissionSchedule, true, func(c *Config) bool { return c.Access.schedule().periods() > 0 })
	}
	if compiled.Access != nil && compiled.Access.Networks != nil {
		add("access.networks", permissionNetworks, true, func(c *Config) bool { return c.Access != nil && c.Access.Networks != nil })
	}
	if compiled.Access != nil && compiled.Access.Countries != nil {
		add("access.countries", permissionCountries, true, func(c *Config) bool { return c.Access != nil && c.Access.Countries != nil })
	}
	if compiled.Access != nil && compiled.Access.Transports != nil {
		add("access.transports", permissionTransports, true, func(c *Config) bool { return c.Access != nil && c.Access.Transports != nil })
	}
	if compiled.Access != nil && compiled.Access.KeyExchanges != nil {
		add("access.keyExchanges", permissionKeyExchanges, true, func(c *Config) bool { return c.Access != nil && c.Access.KeyExchanges != nil })
	}
	if compiled.Access != nil && compiled.Access.Authentication != nil {
		add("access.authentication", permissionAuthentication, true, func(c *Config) bool { return c.Access != nil && c.Access.Authentication != nil })
	}
	if compiled.Access != nil && compiled.Access.WorkloadIssuers != nil {
		add("access.workloadIssuers", permissionWorkloadIssuers, true, func(c *Config) bool { return c.Access != nil && c.Access.WorkloadIssuers != nil })
	}
	if compiled.Input != nil && compiled.Input.ASCIIOnly {
		add("input.asciiOnly", permissionASCIIOnly, true, func(c *Config) bool { return c.Input != nil && c.Input.ASCIIOnly })
	}
	if compiled.Input != nil && compiled.Input.MediaTypes != nil {
		add("input.mediaTypes", permissionMediaTypes, true, func(c *Config) bool { return c.Input != nil && c.Input.MediaTypes != nil })
	}
	if o := compiled.Output; o != nil {
		add("output.maxReasoningEffort", permissionMaxReasoningEffort, false, func(c *Config) bool {
			return c.Output != nil && c.Output.MaxReasoningEffort == o.MaxReasoningEffort
		})
		add("output.maxTokens", permissionMaxTokens, false, func(c *Config) bool {
			return c.Output != nil && equal(c.Output.MaxTokens, o.MaxTokens)
		})
	}
	// These plugins name the policies whose settings for them combine. A required plugin replaces
	// the defaults of that plugin alone.
	for _, plugin := range []struct {
		setting string
		unit    Permission
	}{{"plugins.classification", permissionClassification}, {"plugins.export", permissionExport}, {"plugins.instructions", permissionInstructions}, {"plugins.pacing", permissionPacing}, {"plugins.redaction", permissionRedaction}, {"plugins.screening", permissionScreening}} {
		for _, part := range compiled.PluginSources {
			if part.units()&plugin.unit != 0 {
				add(plugin.setting, plugin.unit, true, always)
				break
			}
		}
	}
	// The strongest text extraction mode of a file wins, so each family names the first policy
	// that gives its files, or the files of one of its media types, their mode.
	extraction := compiled.TextExtraction()
	for _, family := range filetype.Families {
		unit := textExtractionFamilyUnits[family]
		var first []int
		for _, key := range slices.Sorted(maps.Keys(extraction)) {
			if textExtractionFamily(key) != family {
				continue
			}
			for i, entry := range sources {
				if own, ok := entry.Value.Config.TextExtraction().set(key); entry.Value.settings&unit != 0 && ok && own == extraction[key] {
					if !slices.Contains(first, i) {
						first = append(first, i)
					}
					break
				}
			}
		}
		slices.Sort(first)
		for _, i := range first {
			out = append(out, map[string]any{"setting": "plugins.textExtraction." + string(family), "policy": inspectionReference(entries[i])})
		}
	}
	// The strongest prompt caching mode wins, so it names the first policy that sets that mode.
	if mode := combinePromptCaching(compiled.PluginSources); mode != "" {
		add("plugins.promptCaching", permissionPromptCaching, false, func(c *Config) bool { return c.Plugins != nil && c.Plugins.PromptCaching == mode })
	}
	if len(compiled.Routing.Nodes) > 0 {
		add("routing.nodes", permissionNodes, true, func(c *Config) bool { return len(c.Routing.Nodes) > 0 })
	}
	add("routing.fallbacks", permissionFallbacks, false, func(c *Config) bool { return c.Routing.Fallbacks == compiled.Routing.Fallbacks })
	if compiled.Routing.FallbackOrder != "" {
		add("routing.fallbackOrder", permissionFallbackOrder, false, func(c *Config) bool { return c.Routing.FallbackOrder == compiled.Routing.FallbackOrder })
	}
	if compiled.Routing.MissingEncryptionKeys != "" {
		add("routing.missingEncryptionKeys", permissionMissingEncryptionKeys, false, func(c *Config) bool {
			return c.Routing.MissingEncryptionKeys == compiled.Routing.MissingEncryptionKeys
		})
	}
	if compiled.Routing.DropParameters != nil {
		add("routing.dropParameters", permissionDropParameters, true, always)
	}
	if query := compiled.Routing.Query; query != nil && len(query.Filters) > 0 {
		add("routing.filter", permissionFilter, true, func(c *Config) bool { return c.Routing.Query != nil && len(c.Routing.Query.Filters) > 0 })
	}
	add("routing.retries", permissionRetries, false, func(c *Config) bool { return c.Routing.Retries == compiled.Routing.Retries })
	if t := compiled.Timeouts; t != nil {
		add("timeouts.outputIdleSeconds", permissionOutputIdleTimeout, false, func(c *Config) bool {
			return c.Timeouts != nil && equal(c.Timeouts.OutputIdleSeconds, t.OutputIdleSeconds)
		})
		add("timeouts.totalSeconds", permissionTotalTimeout, false, func(c *Config) bool {
			return c.Timeouts != nil && equal(c.Timeouts.TotalSeconds, t.TotalSeconds)
		})
	}
	return out
}

type ruleKey struct {
	source int
	rule   string
}

// replacer is a group of settings that replaces defaults of the same kinds: a policy's own settings,
// which apply to every request, or the settings of a required rule, or of a default rule of a
// nearer policy, which apply to the requests that the rule's condition matches, or to every
// request without one.
type replacer struct {
	ruleKey
	conditional bool
	kinds       Permission
}

// replacers are what replaces the defaults of one kind: on every request, or on some.
type replacers struct{ always, sometimes []replacer }

func (r *replacers) add(by replacer) {
	if by.conditional {
		r.sometimes = append(r.sometimes, by)
	} else {
		r.always = append(r.always, by)
	}
}

// replacedDefault is a setting of a default rule that requirements or the defaults of a nearer
// policy replace.
type replacedDefault struct {
	ruleKey
	name             string
	required, nearer replacers
}

// always lists what replaces the setting on every request.
func (d replacedDefault) always() []replacer {
	if len(d.required.always) > 0 {
		return d.required.always
	}
	return d.nearer.always
}

// by names what replaces the setting, whether it does on some requests only, and how many others
// of the same reach replace the setting too. What applies to every request comes first, then
// requirements, then the nearest default.
func (d replacedDefault) by() (first replacer, conditional bool, others int) {
	if always := d.always(); len(always) > 0 {
		return always[0], false, len(always) - 1
	}
	others = len(d.required.sometimes) + len(d.nearer.sometimes) - 1
	if len(d.required.sometimes) > 0 {
		return d.required.sometimes[0], true, others
	}
	return d.nearer.sometimes[0], true, others
}

// maxNoteRules bounds the rule names that one note lists.
const maxNoteRules = 10

func requirements(sources []ScopedSource) []replacer {
	var required []replacer
	for i, entry := range sources {
		if entry.Value.settings != 0 {
			required = append(required, replacer{source: i, kinds: entry.Value.settings})
		}
		for _, rule := range entry.Value.Rules {
			if rule.Default || rule.ReportOnly || rule.Value.settings == 0 {
				continue
			}
			required = append(required, replacer{ruleKey{i, rule.Name}, rule.When != nil, rule.Value.settings})
		}
	}
	return required
}

// replacedDefaults finds the settings of default rules that others replace, as request activation
// decides it: a default yields each kind that a policy's own settings or a required rule sets, and
// each kind that a default of a nearer policy sets, on the requests that those rules match.
// Orderings are never replaced: a default ordering orders the ties that the others leave. The
// affinity's origin is in affinityFrom, which names the policy that decided.
func replacedDefaults(documents []*SourceDocument, sources []ScopedSource, required []replacer) []replacedDefault {
	var out []replacedDefault
	requirements := map[Permission]replacers{}
	// nearer holds the defaults of the policies after the one at hand, the nearest first. One that
	// applies to every request leaves nothing to those of the policies above it.
	nearer := map[Permission]replacers{}
	for i, entry := range slices.Backward(sources) {
		own := map[Permission]replacers{}
		for _, rule := range entry.Value.Rules {
			if !rule.Default {
				continue
			}
			for _, setting := range ruleSettings(documents[i].rules[rule.Name].fields) {
				kind := settingsMask(sectionPermission(setting))
				// A default ordering or affinity names its rule in sortFrom or affinityFrom.
				if kind&(permissionSort|permissionAffinity) != 0 {
					continue
				}
				if _, found := requirements[kind]; !found {
					var set replacers
					for _, by := range required {
						if by.kinds&kind != 0 {
							set.add(by)
						}
					}
					requirements[kind] = set
				}
				found := replacedDefault{ruleKey{i, rule.Name}, setting, requirements[kind], nearer[kind]}
				if len(found.always())+len(found.required.sometimes)+len(found.nearer.sometimes) > 0 {
					out = append(out, found)
				}
				set := own[kind]
				set.add(replacer{ruleKey{i, rule.Name}, rule.When != nil, kind})
				own[kind] = set
			}
		}
		for kind, set := range own {
			if found := nearer[kind]; len(found.always) == 0 {
				nearer[kind] = replacers{always: set.always, sometimes: append(found.sometimes, set.sometimes...)}
			}
		}
	}
	return out
}

// withoutOrdering copies a rule's fields without routing.sort and
// routing.affinity, and without routing when nothing else remains in it. A
// default rule sets each of them only without when, so it moves both to its
// policy.
func withoutOrdering(fields map[string]json.RawMessage) map[string]json.RawMessage {
	var routing map[string]json.RawMessage
	if json.Unmarshal(fields["routing"], &routing) != nil {
		return fields
	}
	delete(routing, "sort")
	delete(routing, "affinity")
	out := maps.Clone(fields)
	if len(routing) == 0 {
		delete(out, "routing")
	} else if raw, err := json.Marshal(routing); err == nil {
		out["routing"] = raw
	}
	return out
}

// ruleSettings names a rule's settings, sorted. Each plugin is its own setting,
// encrypted or not, and each file family of text extraction with its media types.
func ruleSettings(fields map[string]json.RawMessage) []string {
	var settings []string
	for name, raw := range fields {
		switch name {
		case "input", "output", "access", "plugins", "routing", "timeouts":
			eachSetting(name, raw, func(setting string, _ json.RawMessage) {
				if setting = settingSection(setting); !slices.Contains(settings, setting) {
					settings = append(settings, setting)
				}
			})
		}
	}
	sort.Strings(settings)
	return settings
}

// replacedNotes tells the edited policy which other policies replace its
// defaults: on every request, or with rules on the requests that they match. A
// setting replaced on every request is not repeated for the rules that replace
// it on some, orderings are never replaced, and the edited policy shows its own
// requirements.
func replacedNotes(entries []InspectionSource, defaults []replacedDefault, edit *InspectionEdit) []InspectionNote {
	type set map[string]bool
	always, sometimes, rules := map[int]set{}, map[int]set{}, map[int]set{}
	add := func(sets map[int]set, source int, value string) {
		if sets[source] == nil {
			sets[source] = set{}
		}
		sets[source][value] = true
	}
	// The same settings replace each default of a kind in one policy.
	seen := map[ruleKey]bool{}
	for _, setting := range defaults {
		key := ruleKey{setting.source, setting.name}
		if seen[key] || !edit.covers(entries[setting.source]) {
			continue
		}
		seen[key] = true
		for _, by := range setting.always() {
			if !edit.covers(entries[by.source]) {
				add(always, by.source, setting.name)
			}
		}
		if len(setting.always()) > 0 {
			continue
		}
		for _, some := range [][]replacer{setting.required.sometimes, setting.nearer.sometimes} {
			for _, by := range some {
				if !edit.covers(entries[by.source]) {
					add(sometimes, by.source, setting.name)
					add(rules, by.source, by.rule)
				}
			}
		}
	}
	var notes []InspectionNote
	for i, entry := range entries {
		if settings := always[i]; settings != nil {
			notes = append(notes, InspectionNote{Kind: "replaced", Scope: entry.Scope, ID: entry.ID, Sections: slices.Sorted(maps.Keys(settings))})
		}
		if settings := sometimes[i]; settings != nil {
			note := InspectionNote{Kind: "replaced", Scope: entry.Scope, ID: entry.ID, Sections: slices.Sorted(maps.Keys(settings)), Rules: slices.Sorted(maps.Keys(rules[i]))}
			if len(note.Rules) > maxNoteRules {
				note.RuleCount, note.Rules = len(note.Rules), note.Rules[:maxNoteRules]
			}
			notes = append(notes, note)
		}
	}
	return notes
}

// combinedNotes tells the edited policy which other policies require
// settings that it requires too, in its own settings or a required rule.
// Requirements combine, so where both apply the stricter value does, and the
// policy's value alone does not say what a request gets. Limits and orderings
// are left out, because every limit counts and every criterion orders.
func combinedNotes(entries []InspectionSource, sources []ScopedSource, required []replacer, edit *InspectionEdit) []InspectionNote {
	edited := map[int]bool{}
	var own Permission
	for i, entry := range entries {
		if !edit.covers(entry) {
			continue
		}
		edited[i] = true
		own |= sources[i].Value.settings
		for _, rule := range sources[i].Value.Rules {
			if !rule.Default && !rule.ReportOnly {
				own |= rule.Value.settings
			}
		}
	}
	shared := map[int][]string{}
	for _, r := range required {
		if edited[r.source] {
			continue
		}
		for _, setting := range replaceableSettings {
			if setting.kind&own&r.kinds != 0 && !slices.Contains(shared[r.source], setting.name) {
				shared[r.source] = append(shared[r.source], setting.name)
			}
		}
	}
	var notes []InspectionNote
	for i, entry := range entries {
		if settings := shared[i]; settings != nil {
			sort.Strings(settings)
			notes = append(notes, InspectionNote{Kind: "combined", Scope: entry.Scope, ID: entry.ID, Sections: settings})
		}
	}
	return notes
}

func (e *InspectionEdit) covers(entry InspectionSource) bool {
	return e != nil && e.Scope == entry.Scope && (e.ID == "" || e.ID == entry.ID)
}

// A policy may keep sections that its parents no longer permit, but it cannot
// add or change them. A move passes no previous policy, so the new parents
// check every section.
func inspectDelegation(entries []InspectionSource, documents []*SourceDocument, sources []ScopedSource, edit *InspectionEdit) (map[string]any, []InspectionNote, error) {
	permissions := map[Scope]Permission{}
	for _, scope := range resourceKinds {
		permissions[scope] = allPermissions
	}
	var notes []InspectionNote
	for i, entry := range entries {
		if edit.covers(entry) && entry.Scope != OrganizationScope {
			kept := documents[i].usedSections
			changed := kept
			if edit.Previous != nil {
				proposal, err := ParseSourceDocument(entry.Config)
				if err != nil {
					return nil, nil, err
				}
				// An unreadable previous policy keeps nothing.
				previous, _ := ParseSourceDocument(edit.Previous)
				changed = changedSections(proposal, previous)
			}
			for j, parent := range sources[:i] {
				allowed := parent.Value.Delegation.Permission(parent.Scope, entry.Scope, entry.ID)
				if blocked := changed &^ allowed; blocked != 0 {
					return nil, nil, policyEditError{scope: entry.Scope, parent: entries[j].Scope, sections: blocked.sectionNames()}
				}
				if blocked := kept &^ allowed; blocked != 0 {
					notes = append(notes, InspectionNote{Kind: "kept", Scope: entries[j].Scope, ID: entries[j].ID, Sections: blocked.sectionNames()})
					kept &^= blocked
				}
			}
		}
		// A delegation governs the policies after its own. A chain can hold several roles, and a
		// folder inside the folder whose delegation this is, and each exception names one.
		if delegation := sources[i].Value.Delegation; delegation != nil {
			for _, target := range resourceKinds {
				governed := false
				for _, later := range entries[i+1:] {
					if later.Scope == target {
						permissions[target] &= delegation.Permission(sources[i].Scope, target, later.ID)
						governed = true
					}
				}
				if !governed {
					permissions[target] &= delegation.Permission(sources[i].Scope, target, "")
				}
			}
		}
	}
	// It reads as in a policy: resources holds for every kind, and the entry of a kind narrows it.
	var resources Permission
	for _, permission := range permissions {
		resources |= permission
	}
	result := map[string]any{}
	if resources != allPermissions {
		result[everyResource] = resources
	}
	for scope, permission := range permissions {
		if permission != resources {
			result[delegatedKind(scope)] = permission
		}
	}
	return result, notes, nil
}

func queryFilterSource(query *Query) string {
	if len(query.Filters) == 1 {
		return query.Filters[0].Source
	}
	values := make([]string, len(query.Filters))
	for i, filter := range query.Filters {
		values[i] = "(" + filter.Source + ")"
	}
	return strings.Join(values, " && ")
}
