package policy

import (
	"encoding/json"
	"maps"
	"slices"
	"sort"
)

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
// affinity's origin is in affinityFrom and that of each pair of the metadata in metadataFrom, which
// name the policy that decided.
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
				// A default ordering, affinity or pair names its rule in sortFrom, affinityFrom or metadataFrom.
				if kind&(permissionSort|permissionAffinity|permissionMetadata) != 0 {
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

// withoutPlaced copies a rule's fields without metadata, routing.sort and
// routing.affinity, and without routing when nothing else remains in it. A
// default rule sets each of them only without when, so it moves them to its
// policy.
func withoutPlaced(fields map[string]json.RawMessage) map[string]json.RawMessage {
	out := maps.Clone(fields)
	delete(out, "metadata")
	var routing map[string]json.RawMessage
	if json.Unmarshal(fields["routing"], &routing) != nil {
		return out
	}
	delete(routing, "sort")
	delete(routing, "affinity")
	if len(routing) == 0 {
		delete(out, "routing")
	} else if raw, err := json.Marshal(routing); err == nil {
		out["routing"] = raw
	}
	return out
}

// ruleSettings names a rule's settings, sorted. A processing section is one setting, encrypted or
// not, except for text extraction, where each file family with its media types is one.
func ruleSettings(fields map[string]json.RawMessage) []string {
	var settings []string
	for name, raw := range fields {
		if !slices.Contains(ruleSections, name) {
			continue
		}
		eachSetting(name, raw, func(setting string, _ json.RawMessage) {
			if setting = settingSection(setting); !slices.Contains(settings, setting) {
				settings = append(settings, setting)
			}
		})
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
// Requirements combine, so where both apply the stricter value does, or for a
// key of the metadata the broader policy's, and the policy's value alone does not
// say what a request gets. Limits and orderings are left out, because every limit
// counts and every criterion orders.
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
		for _, setting := range combinedSettings {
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
