package policy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
)

// A selector names deployments by the catalog records that they lie under. A request's model field
// is one, and the lists of policies and credentials hold them, so that a name means the same
// wherever it stands. It holds terms separated by spaces:
//
//   - an ID, which names a model by its ID or an alias, or a deployment, as the model field of an
//     OpenAI or Anthropic client does;
//   - author/ID, OpenRouter's form, which also names the author of the model;
//   - kind:ID, where kind is one of SelectionKinds.
//
// A record stands for every deployment under it: provider:azure for all that Azure serves, and
// group:claude for the deployments of every Claude model at any provider. Each term narrows what
// the selector names, each kind appears once, and a selector names at most one model, group or
// deployment. Groups have a namespace of their own, so a group needs group:, and an alias may share
// a group's ID: gpt-5.6 names GPT-5.6 Sol, as at OpenAI, and group:gpt-5.6 every GPT-5.6 model.
// Kinds and IDs ignore case, and a dot or an underscore in an ID matches a hyphen, so
// claude-opus-4.5 names claude-opus-4-5; the catalog keeps the IDs of each namespace distinct under
// that rule.

// SelectionKinds are the kinds of record that a term names, in the order in which request.model
// lists them.
var SelectionKinds = [...]string{"author", "provider", "route", "model", "group", "deployment"}

// The places of the kinds in SelectionKinds.
const (
	AuthorKind = iota
	ProviderKind
	RouteKind
	ModelKind
	GroupKind
	DeploymentKind
)

// maxSelectorBytes bounds a selector: six terms of a kind and a 128-character ID fit with room to
// spare.
const maxSelectorBytes = 1024

// AutoModel is the model field of a request that names no model, for clients that must send one.
// It selects as an omitted field does, so the policies choose, and no catalog record takes the name.
const AutoModel = "auto"

// Term is one term of a selector, before a catalog has read its names. Kind is empty for a model or
// a deployment that the term names by its ID alone, and Author is set where the term is author/ID.
type Term struct {
	Kind, Author, ID string
}

// ParseSelector reads a selector's terms. Its error is a sentence for whoever wrote the selector.
func ParseSelector(text string) ([]Term, error) {
	if len(text) > maxSelectorBytes {
		return nil, fmt.Errorf("Name what to select in at most %d bytes.", maxSelectorBytes)
	}
	words := strings.Fields(text)
	terms := make([]Term, len(words))
	named := make([]string, 0, len(SelectionKinds))
	for at, word := range words {
		term, err := parseTerm(word)
		if err != nil {
			return nil, err
		}
		terms[at] = term
		kinds := []string{term.Kind}
		if term.Kind != "author" && term.Kind != "provider" && term.Kind != "route" {
			kinds[0] = "model, group or deployment"
		}
		if term.Author != "" {
			kinds = append(kinds, "author")
		}
		for _, kind := range kinds {
			if slices.Contains(named, kind) {
				return nil, fmt.Errorf("%q names more than one %s.", text, kind)
			}
		}
		named = append(named, kinds...)
	}
	return terms, nil
}

func parseTerm(word string) (Term, error) {
	kind, id, typed := strings.Cut(word, ":")
	if typed {
		if kind == "" || id == "" || strings.ContainsAny(id, ":/") {
			return Term{}, fmt.Errorf("Write %q as kind:ID, such as provider:azure, or author/model alone.", word)
		}
		if kind = strings.ToLower(kind); !slices.Contains(SelectionKinds[:], kind) {
			return Term{}, fmt.Errorf("Unknown term %q. Terms are IDs, author/model, or author:, provider:, route:, model:, group: or deployment: followed by an ID.", word)
		}
		return Term{Kind: kind, ID: id}, nil
	}
	author, id, slashed := strings.Cut(word, "/")
	if !slashed {
		return Term{ID: word}, nil
	}
	if author == "" || id == "" || strings.Contains(id, "/") {
		return Term{}, fmt.Errorf("Write %q as author/model, such as openai/gpt-5.5, or use terms such as provider:azure gpt-5.5.", word)
	}
	return Term{Author: author, ID: id}, nil
}

// Selection is what a selector names once a catalog has read its names: the ID of one record of a
// kind at most, by its place in SelectionKinds. A deployment lies in a selection when it lies under
// each record, and one that names nothing selects every deployment.
type Selection [len(SelectionKinds)]string

// Path is a deployment through one of its routes, as the records that it lies under. Groups holds
// the groups of its model with their ancestors, and the place of GroupKind stays empty.
type Path struct {
	Selection
	Groups []string
}

// Selects reports whether a path lies under each record that the selection names.
func (s *Selection) Selects(path *Path) bool {
	for kind, id := range s {
		if id != "" && id != path.Selection[kind] && (kind != GroupKind || !slices.Contains(path.Groups, id)) {
			return false
		}
	}
	return true
}

// Terms lists the selection as request.model reads it: kind:ID terms in the order of SelectionKinds
// with the catalog's IDs, so that policies read what a request names, however the client spelled
// it. A selection that names nothing has none.
func (s *Selection) Terms() []string {
	terms := make([]string, 0, len(s))
	for kind, id := range s {
		if id != "" {
			terms = append(terms, SelectionKinds[kind]+":"+id)
		}
	}
	return terms
}

// Selectors is a list of selectors, which holds a deployment when one of them selects it.
type Selectors struct {
	entries []string
	// current is the list as the catalog that a request last used reads it. A catalog changes
	// rarely, so a list is read about once for each.
	current atomic.Pointer[readSelectors]
}

// readSelectors is a list as a catalog reads it. Its entries stand under the kinds that they name,
// so that looking a path up costs a map read for each of these and not for each entry.
type readSelectors struct {
	names *Names
	sets  []selectorSet
}

// selectorSet holds the entries that name one set of kinds.
type selectorSet struct {
	kinds []int
	// first gives the place of the first entry with a selection, by the IDs that it names.
	first map[string]int
}

func (s *Selectors) UnmarshalJSON(raw []byte) error { return json.Unmarshal(raw, &s.entries) }

func (s *Selectors) MarshalJSON() ([]byte, error) { return json.Marshal(s.entries) }

// read returns the list as names reads it. An entry with a name that the catalog does not list
// selects nothing.
func (s *Selectors) read(names *Names) []selectorSet {
	if current := s.current.Load(); current != nil && current.names == names {
		return current.sets
	}
	var sets []selectorSet
	for at, entry := range s.entries {
		terms, err := ParseSelector(entry)
		if err != nil {
			continue
		}
		selection, unknown := names.Selection(terms)
		if unknown >= 0 {
			continue
		}
		var kinds []int
		for kind, id := range selection {
			if id != "" {
				kinds = append(kinds, kind)
			}
		}
		held := slices.IndexFunc(sets, func(set selectorSet) bool { return slices.Equal(set.kinds, kinds) })
		if held < 0 {
			held, sets = len(sets), append(sets, selectorSet{kinds, make(map[string]int)})
		}
		key := string(sets[held].appendKey(nil, &selection, selection[GroupKind]))
		if _, listed := sets[held].first[key]; !listed {
			sets[held].first[key] = at
		}
	}
	s.current.Store(&readSelectors{names, sets})
	return sets
}

// appendKey writes the IDs that a selection names of the set's kinds, whose group is group.
func (s *selectorSet) appendKey(key []byte, selection *Selection, group string) []byte {
	for _, kind := range s.kinds {
		id := selection[kind]
		if kind == GroupKind {
			id = group
		}
		key = append(append(key, id...), ' ')
	}
	return key
}

var noGroup = []string{""}

// find returns the place of the set's first entry that selects the path, and whether one does.
func (s *selectorSet) find(path *Path) (first int, found bool) {
	groups := noGroup
	if slices.Contains(s.kinds, GroupKind) {
		groups = path.Groups
	}
	var space [256]byte
	for _, group := range groups {
		if at, listed := s.first[string(s.appendKey(space[:0], &path.Selection, group))]; listed && (!found || at < first) {
			first, found = at, true
		}
	}
	return first, found
}

// Find returns the place of the first entry that selects the path, and whether one does.
func (s *Selectors) Find(names *Names, path *Path) (first int, found bool) {
	for _, set := range s.read(names) {
		if at, holds := set.find(path); holds && (!found || at < first) {
			first, found = at, true
		}
	}
	return first, found
}

// holds reports whether an entry selects the path.
func (s *Selectors) holds(names *Names, path *Path) bool {
	for _, set := range s.read(names) {
		if _, holds := set.find(path); holds {
			return true
		}
	}
	return false
}

var selectorIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// validate checks each entry of a setting's list. Whether the catalog lists the names is for the
// catalog that a request uses, so a name that none lists yet stays valid and selects nothing.
func (s *Selectors) validate(setting string) error {
	for _, entry := range s.entries {
		terms, err := ParseSelector(entry)
		if err != nil {
			return configError("%s: %s", setting, strings.TrimSuffix(err.Error(), "."))
		}
		if len(terms) == 0 {
			return configError("%s has an empty entry", setting)
		}
		for _, term := range terms {
			if term.Kind == "" && term.Author == "" && strings.EqualFold(term.ID, AutoModel) {
				return configError("%s has %q, but auto names no model", setting, entry)
			}
			for _, id := range []string{term.Author, term.ID} {
				if id != "" && !selectorIDPattern.MatchString(id) {
					return configError("%s has %q, but %q is not a catalog ID. To take all of an author, a provider or a group, name it, such as author:openai", setting, entry, id)
				}
			}
		}
	}
	return nil
}

// ModelLists limit the deployments that a request can use: to those that allow holds, when it is
// present, and to those that deny does not. The routing of policies and the model access of
// credentials use them.
type ModelLists struct {
	Allow *Selectors `json:"allow,omitempty"`
	Deny  *Selectors `json:"deny,omitempty"`
}

// Admits reports whether the lists leave a path, reading each name as names reads it.
func (l *ModelLists) Admits(names *Names, path *Path) bool {
	return l == nil || (l.Allow == nil || l.Allow.holds(names, path)) && (l.Deny == nil || !l.Deny.holds(names, path))
}

// Valid reports whether the lists that a credential states hold one at all.
func (l *ModelLists) Valid() bool { return l == nil || l.Allow != nil || l.Deny != nil }

// Key identifies what the lists say, so that credentials with one key can use the same models.
func (l *ModelLists) Key() string {
	if l == nil {
		return ""
	}
	raw, _ := json.Marshal(l)
	return string(raw)
}

// validate checks the lists of a setting, and puts each in order.
func (l *ModelLists) validate(setting string) error {
	if l == nil {
		return nil
	}
	lists := &Lists{}
	for _, list := range []struct {
		name      string
		selectors *Selectors
		entries   *[]string
	}{{"allow", l.Allow, &lists.Allow}, {"deny", l.Deny, &lists.Deny}} {
		if list.selectors == nil {
			continue
		}
		if err := list.selectors.validate(setting + "." + list.name); err != nil {
			return err
		}
		*list.entries = list.selectors.entries
	}
	return lists.validate(setting, "entry", "", func(string) bool { return true })
}

// EffectiveModels shows the model lists of several policies: the allow lists that a deployment must
// each be in, and what any policy denies.
type EffectiveModels struct {
	Allow [][]string `json:"allow,omitzero"`
	Deny  []string   `json:"deny,omitzero"`
}

func effectiveModels(policies []*ModelLists) *EffectiveModels {
	out := &EffectiveModels{}
	var allowed [][]string
	for _, lists := range policies {
		if lists.Allow != nil {
			allowed = append(allowed, lists.Allow.entries)
		}
		if lists.Deny != nil {
			out.Deny = append(out.Deny, lists.Deny.entries...)
		}
	}
	for index, list := range allowed {
		// Another allow list whose entries are all in this one is at least as strict, so this one
		// says nothing more. Of two equal lists the first stays.
		implied := false
		for at, other := range allowed {
			shorter := len(other) < len(list) || len(other) == len(list) && at < index
			implied = implied || shorter && holdsAll(list, other)
		}
		if !implied {
			out.Allow = append(out.Allow, list)
		}
	}
	if out.Deny != nil {
		slices.Sort(out.Deny)
		out.Deny = slices.Compact(out.Deny)
	}
	return out
}

// holdsAll reports whether a sorted list holds every value of another one.
func holdsAll(list, values []string) bool {
	for _, value := range values {
		for len(list) > 0 && list[0] < value {
			list = list[1:]
		}
		if len(list) == 0 || list[0] != value {
			return false
		}
	}
	return true
}
