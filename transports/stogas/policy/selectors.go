package policy

import (
	"encoding/json"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// A selector names deployments by the catalog records that they lie under. A request's model field
// is one, and the lists of policies and credentials hold them, so that a name means the same
// wherever it stands. It holds terms separated by spaces:
//
//   - kind:ID, where kind is one of SelectionKinds;
//   - an ID or an alias alone, which names a model, as in the model field of an OpenAI or Anthropic
//     client: gpt-5.5 is model:gpt-5.5;
//   - author/ID, OpenRouter's form, which names a model and its author.
//
// A record stands for every deployment under it: provider:azure for all that Azure serves, and
// group:claude for the deployments of every Claude model at any provider. Each term narrows what
// the selector names, each kind appears once, and a selector names at most one model, group or
// deployment. Each kind has a namespace of its own, so an ID may name records of several: gpt-5.6
// names GPT-5.6 Sol, as at OpenAI, and group:gpt-5.6 every GPT-5.6 model. Case makes no
// difference, nor do the separators and the order of the words in an ID, so claude-4.5-opus names
// claude-opus-4-5; the catalog keeps the names of each kind distinct under that rule.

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

// Term is one term of a selector, before a catalog has read its names. Author is set where the term
// is author/ID.
type Term struct {
	Kind, Author, ID string
}

// ParseSelector reads a selector's terms. Its error is a sentence for whoever wrote the selector.
func ParseSelector(text string) ([]Term, error) {
	if len(text) > maxSelectorBytes {
		return nil, fmt.Errorf("Name what to select in at most %s bytes.", setting.Number(maxSelectorBytes))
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
			return Term{}, fmt.Errorf("Unknown term %q. A term is a model, author/model, or author:, provider:, route:, model:, group: or deployment: followed by an ID.", word)
		}
		return Term{Kind: kind, ID: id}, nil
	}
	author, id, slashed := strings.Cut(word, "/")
	if !slashed {
		return Term{Kind: SelectionKinds[ModelKind], ID: word}, nil
	}
	if author == "" || id == "" || strings.Contains(id, "/") {
		return Term{}, fmt.Errorf("Write %q as author/model, such as openai/gpt-5.5, or use terms such as provider:azure gpt-5.5.", word)
	}
	return Term{Kind: SelectionKinds[ModelKind], Author: author, ID: id}, nil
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
	// correction says how to write the first entry that names a record of another kind as a model,
	// which is what a name without a kind is (Names.Correction). It is empty where no entry does.
	correction string
}

// selectorSet holds the entries that name one set of kinds.
type selectorSet struct {
	kinds []int
	// first gives the place of the first entry with a selection, by the IDs that it names.
	first map[string]int
}

func (s *Selectors) UnmarshalJSON(raw []byte) error { return setting.Decode(raw, &s.entries) }

func (s *Selectors) MarshalJSON() ([]byte, error) { return json.Marshal(s.entries) }

// read returns the list as names reads it. An entry with a name that the catalog does not list
// selects nothing.
func (s *Selectors) read(names *Names) *readSelectors {
	if current := s.current.Load(); current != nil && current.names == names {
		return current
	}
	var sets []selectorSet
	var correction string
	for at, entry := range s.entries {
		terms, err := ParseSelector(entry)
		if err != nil {
			continue
		}
		selection, unknown := names.Selection(terms)
		if unknown >= 0 {
			if names != nil && correction == "" && terms[unknown].Kind == SelectionKinds[ModelKind] {
				correction = names.Correction(terms[unknown])
			}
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
	read := &readSelectors{names, sets, correction}
	s.current.Store(read)
	return read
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
	for _, set := range s.read(names).sets {
		if at, holds := set.find(path); holds && (!found || at < first) {
			first, found = at, true
		}
	}
	return first, found
}

// Selections goes through what the entries name, in no order, as names reads them.
func (s *Selectors) Selections(names *Names) iter.Seq[Selection] {
	return func(yield func(Selection) bool) {
		for _, set := range s.read(names).sets {
			for key := range set.first {
				var selection Selection
				for _, kind := range set.kinds {
					selection[kind], key, _ = strings.Cut(key, " ")
				}
				if !yield(selection) {
					return
				}
			}
		}
	}
}

// holds reports whether an entry selects the path.
func (s *Selectors) holds(names *Names, path *Path) bool {
	for _, set := range s.read(names).sets {
		if _, holds := set.find(path); holds {
			return true
		}
	}
	return false
}

var selectorIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// selectorEntry takes what can name records of a catalog. Whether one lists the names is for the
// catalog that a request uses, so a name that none lists yet stays valid and selects nothing.
func selectorEntry(entry string) string {
	terms, err := ParseSelector(entry)
	if err != nil {
		return strings.TrimSuffix(err.Error(), ".")
	}
	if len(terms) == 0 {
		return "Name a model, or a record of the catalog such as provider:azure"
	}
	for _, term := range terms {
		if term.Kind == SelectionKinds[ModelKind] && term.Author == "" && strings.EqualFold(term.ID, AutoModel) {
			return `"auto" names no model, so name one, or a record of the catalog such as provider:azure`
		}
		if strings.Contains(term.ID, "*") {
			return "Name an author, a provider or a group to take all of its models, such as author:openai"
		}
		if !selectorIDPattern.MatchString(term.ID) || term.Author != "" && !selectorIDPattern.MatchString(term.Author) {
			return `Use letters, digits, ".", "_" and "-" in an ID`
		}
	}
	return ""
}

// NodeLists limit the deployments that a request can use by the catalog's nodes: to those that allow
// holds, when it is present, and to those that deny does not. The routing of policies and the model
// access of credentials use them.
type NodeLists struct {
	Allow *Selectors `json:"allow,omitempty"`
	Deny  *Selectors `json:"deny,omitempty"`
}

// Admits reports whether the lists leave a path, reading each name as names reads it.
func (l *NodeLists) Admits(names *Names, path *Path) bool {
	return l == nil || (l.Allow == nil || l.Allow.holds(names, path)) && (l.Deny == nil || !l.Deny.holds(names, path))
}

// Valid reports whether the lists that a credential states hold one at all.
func (l *NodeLists) Valid() bool { return l == nil || l.Allow != nil || l.Deny != nil }

// Key identifies what the lists say, so that credentials with one key can use the same models.
func (l *NodeLists) Key() string {
	if l == nil {
		return ""
	}
	raw, _ := json.Marshal(l)
	return string(raw)
}

// validate checks the lists, and puts each in order.
func (l *NodeLists) validate() error {
	lists := &Lists{}
	if l.Allow != nil {
		lists.Allow = l.Allow.entries
	}
	if l.Deny != nil {
		lists.Deny = l.Deny.entries
	}
	return lists.validate(selectorEntry)
}

// EffectiveNodes shows the node lists of several policies: the allow lists that a deployment must
// each be in, and what any policy denies.
type EffectiveNodes struct {
	Allow [][]string `json:"allow,omitzero"`
	Deny  []string   `json:"deny,omitzero"`
}

func effectiveNodes(policies []*NodeLists) *EffectiveNodes {
	out := &EffectiveNodes{}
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
