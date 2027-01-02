package policy

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
)

// inspectionReference names a source policy. Limits, rules and encrypted
// sections nest it under "policy", so that their own fields stay distinct.
func inspectionReference(entry InspectionSource) map[string]any {
	value := map[string]any{"scope": entry.Scope}
	if entry.ID != "" {
		value["id"] = entry.ID
	}
	return value
}

// setIn names the policy that sets something and, for a rule's setting, the rule.
func (v *Inspector) setIn(origin Origin) map[string]any {
	value := map[string]any{"policy": inspectionReference(v.entries[origin.Source])}
	if origin.Rule != "" {
		value["rule"] = origin.Rule
	}
	return value
}

// effectiveAccess shows what the access lists and schedules of every policy combine to.
func effectiveAccess(access *Access) map[string]any {
	if access == nil {
		return nil
	}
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
	for name, lists := range map[string]*Lists{"transports": access.Transports, "keyExchanges": access.KeyExchanges,
		"authentication": access.Authentication, "workloadIssuers": access.WorkloadIssuers} {
		if lists != nil {
			shown[name] = lists
		}
	}
	return shown
}

// effectiveRouting shows how the policies together choose among a request's candidates.
func (v *Inspector) effectiveRouting(compiled *Config) map[string]any {
	shown, routing := map[string]any{}, compiled.Routing
	if len(routing.Nodes) > 0 {
		shown["nodes"] = effectiveNodes(routing.Nodes)
	}
	if query := routing.Query; query != nil {
		if len(query.Filters) > 0 {
			shown["filter"] = queryFilterSource(query)
		}
		if len(query.OrderBy) > 0 {
			shown["sort"], shown["sortFrom"] = query.OrderBy, v.sortFrom(compiled.sortOrigins)
		}
	}
	if origin := compiled.affinityOrigin; origin != nil {
		shown["affinity"], shown["affinityFrom"] = routing.Affinity, v.setIn(*origin)
	}
	// These show where a policy sets one, also where its value is the default.
	var set Permission
	for _, source := range v.sources {
		set |= source.Value.settings
	}
	for _, setting := range []struct {
		name  string
		unit  Permission
		value any
	}{
		{"retries", permissionRetries, routing.Retries},
		{"fallbacks", permissionFallbacks, routing.Fallbacks},
		{"fallbackAfterSeconds", permissionFallbackAfter, routing.FallbackAfterSeconds},
		{"fallbackOrder", permissionFallbackOrder, routing.FallbackOrder},
		{"missingEncryptionKeys", permissionMissingEncryptionKeys, routing.MissingEncryptionKeys},
		{"dropParameters", permissionDropParameters, routing.DropParameters},
	} {
		if set&setting.unit != 0 {
			shown[setting.name] = setting.value
		}
	}
	return shown
}

// metadata shows the pairs that the policies give a request which sent none itself, and the policy that sets
// each of them.
func (v *Inspector) metadata(pairs map[string]placedPair) (Metadata, map[string]any) {
	shown, from := Metadata{}, map[string]any{}
	for key, pair := range pairs {
		shown[key], from[key] = pair.value, v.setIn(pair.origin)
	}
	return shown, from
}

// sortFrom names the policy of each run of criteria that one policy sets, and the rule of a default
// run. The editor links each policy object.
func (v *Inspector) sortFrom(origins []Origin) []map[string]any {
	var from []map[string]any
	for start, end := 0, 0; start < len(origins); start = end {
		for end = start; end < len(origins) && origins[end] == origins[start]; end++ {
		}
		run := v.setIn(origins[start])
		run["criteria"] = end - start
		from = append(from, run)
	}
	return from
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

// inspectProcessing adds what the processing sections of a request's policies combine to. Redactions
// combine by the parts they read, what a match does, what exports get of it, its placeholder and the
// values they leave, so the view lists one redaction for each.
func inspectProcessing(parts []*Processing, effective map[string]any) error {
	if extraction := combineTextExtraction(parts); extraction != nil {
		effective["textExtraction"] = extraction
	}
	if classification := combineClassification(parts); classification != nil {
		effective["classification"] = classification
	}
	if screening := combineScreenings(parts); screening != nil {
		effective["screening"] = screening
	}
	if instructions := combineInstructions(parts); instructions != nil {
		effective["instructions"] = instructions
	}
	if mode := combinePromptCaching(parts); mode != "" {
		effective["promptCaching"] = mode
	}
	if mode := combinePadding(parts); mode != "" {
		effective["padding"] = mode
	}
	if pacing := combinePacing(parts); pacing != nil {
		effective["pacing"] = pacing
	}
	if exports := combineExports(parts); exports != nil {
		effective["export"] = exports
	}
	type union struct {
		*redactionconfig.Config
		presets, patterns map[string]bool
	}
	unions := map[string]union{}
	for _, part := range parts {
		own := part.Redaction
		if own == nil {
			continue
		}
		// A placeholder and an exception hold for what their own redaction finds, so only redactions with
		// the same ones combine.
		exceptions, err := json.Marshal(own.Exceptions)
		if err != nil {
			return err
		}
		key := strings.Join([]string{strings.Join(own.Parts, ","), own.Action, own.Exports, own.Placeholder, string(exceptions)}, "/")
		combined, found := unions[key]
		if !found {
			combined = union{&redactionconfig.Config{Parts: own.Parts, Action: own.Action, Exports: own.Exports, Placeholder: own.Placeholder, Exceptions: own.Exceptions}, map[string]bool{}, map[string]bool{}}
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
	var redactions []*redactionconfig.Config
	for _, key := range slices.Sorted(maps.Keys(unions)) {
		combined := unions[key]
		combined.Presets = slices.AppendSeq([]string{}, maps.Keys(combined.presets))
		slices.Sort(combined.Presets)
		combined.CustomPatterns = slices.Sorted(maps.Keys(combined.patterns))
		// Each section passed its own bounds when its policy compiled, and the
		// union of several policies has none.
		combined.Literals = redaction.NormalizeLiterals(combined.Literals)
		redactions = append(redactions, combined.Config)
	}
	if redactions != nil {
		effective["redactions"] = redactions
	}
	return nil
}

// limits shows the limits of every policy.
func (v *Inspector) limits() []map[string]any {
	var limits []map[string]any
	for i, entry := range v.entries {
		for _, limit := range inspectedLimits(v.documents[i].fields["limits"], v.sources, i) {
			limit["policy"] = inspectionReference(entry)
			limits = append(limits, limit)
		}
	}
	return limits
}

// rules shows the rules of every policy and what replaces their defaults. Each entry of replaced
// names one setting that replaces the default and leaves its condition to its rule's own item, so
// the result grows with the defaults alone.
func (v *Inspector) rules(defaults []replacedDefault) []map[string]any {
	replaced := map[ruleKey][]map[string]any{}
	for _, setting := range defaults {
		by, conditional, others := setting.by()
		value := v.setIn(Origin{Source: by.source, Rule: by.rule})
		value["setting"] = setting.name
		if conditional {
			value["conditional"] = true
		}
		if others > 0 {
			value["others"] = others
		}
		replaced[setting.ruleKey] = append(replaced[setting.ruleKey], value)
	}
	var rules []map[string]any
	for i := range v.entries {
		for _, rule := range v.sources[i].Value.Rules {
			by, skipped := rule.skippedBy(v.sources, i)
			if skipped && by == (Resource{}) {
				// The rule lists only resources that this chain doesn't hold.
				continue
			}
			config := v.ruleConfig(i, rule)
			if config == nil {
				continue
			}
			item := v.setIn(Origin{Source: i})
			item["name"], item["config"] = rule.Name, config
			if skipped {
				item["skipped"] = by.String()
			}
			if by := replaced[ruleKey{i, rule.Name}]; by != nil {
				item["replaced"] = by
			}
			rules = append(rules, item)
		}
	}
	return rules
}

// ruleConfig is what a rule of the source at index shows, or nil when it only orders.
func (v *Inspector) ruleConfig(index int, rule Rule) map[string]json.RawMessage {
	source, config := v.sources[index].Value, v.documents[index].rules[rule.Name].fields
	if rule.Include != nil || rule.Exclude != nil {
		// The lists name other resources. This chain shows only the
		// one of its own that the rule excludes.
		config = maps.Clone(config)
		delete(config, "include")
		delete(config, "exclude")
	}
	// A default ordering joins routing.sort, whose sortFrom names its
	// rule, a default affinity routing.affinity, whose affinityFrom
	// names it, and default metadata the metadata, whose metadataFrom does,
	// so the rule lists only its other settings, if it has any.
	ordering, affinity, metadata := source.defaultOrdering, source.defaultAffinity, source.defaultMetadata
	if ordering != nil && ordering.rule == rule.Name || affinity != nil && affinity.rule == rule.Name || metadata != nil && metadata.rule == rule.Name {
		if config = withoutPlaced(config); len(ruleSettings(config)) == 0 {
			return nil
		}
	}
	return config
}

// encryptedSections shows the encrypted sections that no one here can check. The host restores each in
// place of its null config.
func (v *Inspector) encryptedSections() []map[string]any {
	var sections []map[string]any
	for i, entry := range v.entries {
		for _, section := range v.documents[i].encrypted {
			sections = append(sections, map[string]any{"policy": inspectionReference(entry), "section": section.name, "config": nil})
		}
	}
	return sections
}

// setBy names the policies that set each combined setting outside rules. Where every policy's value
// combines, that is each policy that sets one. Where the smallest value or the stricter choice wins,
// it is the first policy that sets the winning value. Ordering names its policy in routing.sortFrom, and
// each pair of the metadata in metadataFrom.
func (v *Inspector) setBy(compiled *Config) []map[string]any {
	var out []map[string]any
	name := func(setting string, index int) {
		out = append(out, map[string]any{"setting": setting, "policy": inspectionReference(v.entries[index])})
	}
	every := func(setting string, unit Permission) {
		for i, source := range v.sources {
			if source.Value.settings&unit != 0 {
				name(setting, i)
			}
		}
	}
	first := func(setting string, unit Permission, wins func(*Config) bool) {
		for i, source := range v.sources {
			if source.Value.settings&unit != 0 && wins(source.Value.Config) {
				name(setting, i)
				return
			}
		}
	}
	same := func(value, other *int) bool { return value != nil && other != nil && *value == *other }
	every("access.schedule", permissionSchedule)
	every("access.networks", permissionNetworks)
	every("access.countries", permissionCountries)
	every("access.transports", permissionTransports)
	every("access.keyExchanges", permissionKeyExchanges)
	every("access.authentication", permissionAuthentication)
	every("access.workloadIssuers", permissionWorkloadIssuers)
	if compiled.Input != nil && compiled.Input.ASCIIOnly {
		for i, source := range v.sources {
			if input := source.Value.Config.Input; input != nil && input.ASCIIOnly {
				name("input.asciiOnly", i)
			}
		}
	}
	every("input.mediaTypes", permissionMediaTypes)
	if output := compiled.Output; output != nil {
		first("output.maxReasoningEffort", permissionMaxReasoningEffort, func(c *Config) bool { return c.Output.MaxReasoningEffort == output.MaxReasoningEffort })
		first("output.maxTokens", permissionMaxTokens, func(c *Config) bool { return same(c.Output.MaxTokens, output.MaxTokens) })
		first("output.onExceed", permissionOnExceed, func(c *Config) bool { return c.Output.OnExceed == output.OnExceed })
	}
	// An encrypted section that combines with no readable one stands in uncheckedSections alone.
	var readable Permission
	for _, part := range compiled.ProcessingSources {
		readable |= part.units()
	}
	every("classification", readable&permissionClassification)
	every("export", readable&permissionExport)
	every("instructions", readable&permissionInstructions)
	every("pacing", readable&permissionPacing)
	every("redaction", readable&permissionRedaction)
	every("screening", readable&permissionScreening)
	// The strongest text extraction mode of a file wins, so each family names the first policy
	// that gives its files, or the files of one of its media types, their mode.
	extraction := compiled.TextExtraction()
	for _, family := range filetype.Families {
		var winners []int
		for key, mode := range extraction {
			if textExtractionFamily(key) != family {
				continue
			}
			if winner := slices.IndexFunc(v.sources, func(source ScopedSource) bool {
				own, set := source.Value.Config.TextExtraction().set(key)
				return source.Value.settings&textExtractionFamilyUnits[family] != 0 && set && own == mode
			}); winner >= 0 && !slices.Contains(winners, winner) {
				winners = append(winners, winner)
			}
		}
		slices.Sort(winners)
		for _, winner := range winners {
			name("textExtraction."+string(family), winner)
		}
	}
	// The strongest mode of prompt caching and of padding wins, so each names the first policy that sets it.
	caching := combinePromptCaching(compiled.ProcessingSources)
	first("promptCaching", permissionPromptCaching, func(c *Config) bool { return c.Processing.PromptCaching == caching })
	padding := combinePadding(compiled.ProcessingSources)
	first("padding", permissionPadding, func(c *Config) bool { return c.Processing.Padding == padding })
	every("routing.nodes", permissionNodes)
	routing := compiled.Routing
	first("routing.fallbacks", permissionFallbacks, func(c *Config) bool { return c.Routing.Fallbacks == routing.Fallbacks })
	first("routing.fallbackAfterSeconds", permissionFallbackAfter, func(c *Config) bool { return same(c.Routing.FallbackAfterSeconds, routing.FallbackAfterSeconds) })
	first("routing.fallbackOrder", permissionFallbackOrder, func(c *Config) bool { return c.Routing.FallbackOrder == routing.FallbackOrder })
	first("routing.missingEncryptionKeys", permissionMissingEncryptionKeys, func(c *Config) bool { return c.Routing.MissingEncryptionKeys == routing.MissingEncryptionKeys })
	every("routing.dropParameters", permissionDropParameters)
	every("routing.filter", permissionFilter)
	first("routing.retries", permissionRetries, func(c *Config) bool { return c.Routing.Retries == routing.Retries })
	if timeouts := compiled.Timeouts; timeouts != nil {
		first("timeouts.outputIdleSeconds", permissionOutputIdleTimeout, func(c *Config) bool { return same(c.Timeouts.OutputIdleSeconds, timeouts.OutputIdleSeconds) })
		first("timeouts.totalSeconds", permissionTotalTimeout, func(c *Config) bool { return same(c.Timeouts.TotalSeconds, timeouts.TotalSeconds) })
	}
	return out
}
