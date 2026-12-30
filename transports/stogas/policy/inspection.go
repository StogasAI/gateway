package policy

import (
	"cmp"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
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
// Kind, which Names lists.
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
	source, err := document.compile(nil, compiler)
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
// expressions, without the further checks of a save, and with encrypted sections left closed. A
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

// Inspector compiles one bounded source at a time and then composes the result.
// It retains no source JSON except the document currently being edited. This
// lets constrained hosts inspect large opaque policies without copying an
// entire organization's ciphertext into one intermediate JSON document.
type Inspector struct {
	entries        []InspectionSource
	documents      []*SourceDocument
	sources        []ScopedSource
	processing     map[[64]byte]*Processing
	envelopes      map[sectionIdentity]encryptedSection
	seen           map[[64]byte]int
	edit           *InspectionEdit
	omitCiphertext bool
}

// omitCiphertext lets bindings retain input envelopes in their host instead of
// copying them through the combined result. Source digests still cover them.
func NewInspector(edit *InspectionEdit, omitCiphertext bool) *Inspector {
	return &Inspector{edit: edit, omitCiphertext: omitCiphertext, seen: make(map[[64]byte]int), processing: make(map[[64]byte]*Processing), envelopes: make(map[sectionIdentity]encryptedSection)}
}

func (v *Inspector) Add(entry InspectionSource) error {
	if len(v.entries) >= MaxSources {
		return configError("At most %d policies apply to a request", MaxSources)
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
		source, err = document.compile(v.processing, &celCompiler{prepare: v.edit.covers(entry)})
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
			// The host restores each encrypted section as it was saved.
			for i := range document.encrypted {
				document.encrypted[i].skeleton, document.encrypted[i].sealed = nil, nil
			}
		}
		for _, rule := range document.rules {
			rule.source.canonical, rule.source.fields = nil, nil
			if rule.source.Encrypted() {
				// The rule's settings show its encrypted sections as saved.
				for i, section := range rule.source.encrypted {
					rule.source.encrypted[i].skeleton, rule.source.encrypted[i].sealed = nil, nil
					if v.omitCiphertext {
						rule.fields[section.name] = json.RawMessage(`{"encrypted":{}}`)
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

// Finish composes the added sources and shows what they combine to.
func (v *Inspector) Finish() (*Inspection, error) {
	compiled, err := ComposeSources(v.sources)
	if err != nil {
		return nil, err
	}
	delegation, notes, err := inspectDelegation(v.entries, v.documents, v.sources, v.edit)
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
	if err := inspectProcessing(compiled.ProcessingSources, effective); err != nil {
		return nil, err
	}
	// A rule that the chain skips requires and replaces nothing.
	required := requirements(compiled.sources)
	defaults := replacedDefaults(v.documents, compiled.sources, required)
	notes = append(notes, replacedNotes(v.entries, defaults, v.edit)...)
	notes = append(notes, combinedNotes(v.entries, compiled.sources, required, v.edit)...)
	if access := effectiveAccess(compiled.Access); len(access) > 0 {
		effective["access"] = access
	}
	if routing := v.effectiveRouting(compiled); len(routing) > 0 {
		effective["routing"] = routing
	}
	for name, entries := range map[string][]map[string]any{
		"limits": v.limits(), "rules": v.rules(defaults), "setBy": v.setBy(compiled), "uncheckedSections": v.encryptedSections(),
	} {
		if len(entries) > 0 {
			effective[name] = entries
		}
	}
	return &Inspection{Digest: ChainDigest(v.sources), Effective: effective, Notes: notes}, nil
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
