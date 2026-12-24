package catalog

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// A request's model field names what serves the request and, if the client wants, where. It
// holds terms separated by spaces:
//
//   - an ID, which names a model by its ID or an alias, or a deployment, as the model field of an
//     OpenAI or Anthropic client does;
//   - author/ID, OpenRouter's form, which also names the author of the model;
//   - kind:ID, where kind is author, provider, route, model, group or deployment.
//
// Groups have a namespace of their own, so a group needs group:, and an alias may share a group's
// ID: gpt-5.6 names GPT-5.6 Sol, as at OpenAI, and group:gpt-5.6 every GPT-5.6 model. Each term
// narrows the deployments that the field selects, each kind appears once, and the field names at
// most one model, group or deployment. A field that names none selects among every model, like an
// omitted field. Kinds and IDs ignore case, and a dot or an underscore in an ID matches a hyphen,
// so claude-opus-4.5 names claude-opus-4-5; the catalog keeps the IDs of each namespace distinct
// under that rule.
type modelSelection struct {
	author, provider, route  string
	model, group, deployment string
}

// terms lists the selection as request.model reads it: kind:ID terms in the order of
// policy.SelectionKinds with the catalog's IDs, so that policies read what a request names,
// however the client spelled it. A selection that names nothing has none.
func (sel modelSelection) terms() []string {
	ids := [len(policy.SelectionKinds)]string{sel.author, sel.provider, sel.route, sel.model, sel.group, sel.deployment}
	terms := make([]string, 0, len(ids))
	for index, id := range ids {
		if id != "" {
			terms = append(terms, policy.SelectionKinds[index]+":"+id)
		}
	}
	return terms
}

// maxModelTerms bounds the field: each kind once.
const maxModelTerms = len(policy.SelectionKinds)

// maxModelFieldBytes bounds the text that errors repeat: six terms of a kind and a 128-character
// ID, the longest that policies accept, fit with room to spare.
const maxModelFieldBytes = 1024

// names says whether the selection names a model, group or deployment.
func (sel modelSelection) names() bool {
	return sel.model != "" || sel.group != "" || sel.deployment != ""
}

// normalizedID is the form in which the model field matches a catalog ID.
func normalizedID(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '.' || r == '_':
			return '-'
		case 'A' <= r && r <= 'Z':
			return r + ('a' - 'A')
		}
		return r
	}, id)
}

type catalogSelector struct {
	kind, id string
}

// selectorIndex finds catalog IDs by their normalized form. Dated states share their base's
// index, since they keep every ID and alias.
type selectorIndex struct {
	// names holds the models, by ID and alias, and the deployments, by ID. Each other map holds the
	// records of a kind by every name of each.
	names     map[string]catalogSelector
	groups    map[string]string
	authors   map[string]string
	providers map[string]string
	routes    map[string]string
	// accountOptions holds the providers' account options, which share IDs across providers.
	accountOptions map[string]string
	// retired holds the day that each selector that had retired when the release loaded
	// retired; a group's is under groupSelector and a route's under routeSelector.
	retired map[string]string
	// unsupported holds each selector that names only what Stogas does not serve, keyed as
	// retired is.
	unsupported map[string]bool
	// models lists the models that each author: and group: term selects, and every model under "".
	models map[string][]string
	// deployments lists the deployments of each model on each of its routes, in the order of their
	// tiers, so a request reads the deployments of the models that it names and no others.
	deployments map[string]map[string][]string
	// paths holds, for each model, every deployment through each of its routes, current or retired.
	paths map[string][]servedPath
	// policyNames reads the names that policies give records as the model field reads its terms.
	policyNames *policy.Names
}

func newSelectorIndex(graph compiledGraph) *selectorIndex {
	index := &selectorIndex{
		names:          make(map[string]catalogSelector),
		groups:         make(map[string]string),
		authors:        make(map[string]string),
		providers:      make(map[string]string),
		routes:         make(map[string]string),
		accountOptions: make(map[string]string),
		models:         make(map[string][]string),
		deployments:    make(map[string]map[string][]string, len(graph.Models)),
	}
	for authorID, author := range graph.Authors {
		for _, name := range append([]string{authorID}, author.Aliases...) {
			index.authors[normalizedID(name)] = authorID
		}
	}
	for providerID, provider := range graph.Providers {
		for _, name := range append([]string{providerID}, provider.Aliases...) {
			index.providers[normalizedID(name)] = providerID
		}
		for _, option := range provider.AccountOptions {
			index.accountOptions[normalizedID(option.ID)] = option.ID
		}
	}
	for routeID := range graph.Routes {
		index.routes[normalizedID(routeID)] = routeID
	}
	for modelID, model := range graph.Models {
		for _, name := range append([]string{modelID}, model.Aliases...) {
			index.names[normalizedID(name)] = catalogSelector{kind: "model", id: modelID}
		}
		terms := []string{"", "author:" + model.AuthorID}
		for _, groupID := range model.GroupIDs {
			index.groups[normalizedID(groupID)] = groupID
			terms = append(terms, "group:"+groupID)
		}
		for _, term := range terms {
			index.models[term] = append(index.models[term], modelID)
		}
		index.deployments[modelID] = make(map[string][]string)
	}
	for deploymentID, deployment := range graph.Deployments {
		index.names[normalizedID(deploymentID)] = catalogSelector{kind: "deployment", id: deploymentID}
		routes := index.deployments[deployment.ModelID]
		for routeID := range deployment.Routes {
			routes[routeID] = append(routes[routeID], deploymentID)
		}
	}
	for _, routes := range index.deployments {
		for _, ids := range routes {
			slices.SortFunc(ids, func(a, b string) int {
				left, right := graph.Deployments[a].Upstream.ServiceTier, graph.Deployments[b].Upstream.ServiceTier
				return cmp.Or(cmp.Compare(tierRank(left), tierRank(right)), cmp.Compare(a, b))
			})
		}
	}
	index.policyNames = policy.NewNames(index.recordID)
	return index
}

// recordID returns the ID of the record of kind that a name stands for, as a term of that kind in
// the model field finds it.
func (index *selectorIndex) recordID(kind, name string) (string, bool) {
	key := normalizedID(name)
	var id string
	switch kind {
	case "author":
		id = index.authors[key]
	case "provider":
		id = index.providers[key]
	case "route":
		id = index.routes[key]
	case "group":
		id = index.groups[key]
	case "accountOption":
		id = index.accountOptions[key]
	case "model", "deployment":
		if target := index.names[key]; target.kind == kind {
			id = target.id
		}
	}
	return id, id != ""
}

func normalizedRetired[Value any](retired map[string]Value) map[string]Value {
	normalized := make(map[string]Value, len(retired))
	for selector, date := range retired {
		normalized[normalizedID(selector)] = date
	}
	return normalized
}

func invalidModel(format string, args ...any) APIError {
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Message: fmt.Sprintf(format, args...), Param: "model"}
}

// unknownModel is the error for an ID that names nothing in the catalog.
func unknownModel(kind, id string) APIError {
	return APIError{
		StatusCode: http.StatusBadRequest, Code: ErrModelUnavailable.Code, Type: ErrorTypeInvalidRequest, Param: "model",
		Message: fmt.Sprintf("The catalog has no %s %s. GET /v1/models lists the IDs.", kind, id),
	}
}

// parseModelSelection reads a request's model field.
func (s *snapshot) parseModelSelection(field string) (modelSelection, error) {
	var sel modelSelection
	if len(field) > maxModelFieldBytes {
		return sel, invalidModel("The model field takes at most %d bytes.", maxModelFieldBytes)
	}
	terms := strings.Fields(field)
	if len(terms) > maxModelTerms {
		return sel, invalidModel("The model field takes at most %d terms.", maxModelTerms)
	}
	// A term that names only what Stogas does not serve fails once every term has parsed, so
	// that a term that retired, or that the field cannot take, goes first whatever the order.
	unserved := false
	for _, term := range terms {
		kind, value, typed := strings.Cut(term, ":")
		if !typed {
			kind, value = "", term
			if author, rest, slashed := strings.Cut(term, "/"); slashed {
				if author == "" || rest == "" || strings.Contains(rest, "/") {
					return sel, invalidModel("Write %q as author/model, such as openai/gpt-5.5, or use terms such as provider:azure gpt-5.5.", term)
				}
				if err := s.selectTerm(&sel, "author", author, term); err != nil {
					return sel, err
				}
				value = rest
				// A model whose name other authors use too has its author at the end of its ID, which a
				// term that names the author can leave out.
				own := normalizedID(rest + "-" + sel.author)
				if _, served := s.index.names[own]; served || s.index.gone(own) != nil {
					value = own
				}
			}
		} else if kind == "" || value == "" || strings.ContainsAny(value, ":/") {
			return sel, invalidModel("Write %q as kind:ID, such as provider:azure, or author/model alone.", term)
		}
		kind = strings.ToLower(kind)
		if err := s.selectTerm(&sel, kind, value, term); err != nil {
			if err == errUnservedTerm {
				unserved = true
				continue
			}
			return sel, err
		}
	}
	if unserved {
		return sel, modelUnsupported()
	}
	if sel.author != "" {
		modelID := sel.model
		if deployment, ok := s.graph.Deployments[sel.deployment]; ok {
			modelID = deployment.ModelID
		}
		if model, ok := s.graph.Models[modelID]; ok && model.AuthorID != sel.author {
			return sel, invalidModel("%s is a model by %s, not by %s.", modelID, model.AuthorID, sel.author)
		}
	}
	return sel, nil
}

// errUnservedTerm says that a term names only what Stogas does not serve.
var errUnservedTerm = errors.New("Stogas does not serve what the term names")

// selectTerm adds one term to a selection. An empty kind names a model or a deployment.
func (s *snapshot) selectTerm(sel *modelSelection, kind, value, term string) error {
	index := s.index
	normalized := normalizedID(value)
	var id string
	var slot *string
	switch kind {
	case "author":
		id, slot = index.authors[normalized], &sel.author
	case "provider":
		id, slot = index.providers[normalized], &sel.provider
	case "route":
		id, slot = index.routes[normalized], &sel.route
		if id == "" {
			if err := index.gone(routeSelector(normalized)); err != nil {
				return err
			}
		}
	case "group":
		id, slot = index.groups[normalized], &sel.group
		if id == "" {
			if err := index.gone(groupSelector(normalized)); err != nil {
				return err
			}
			if target, ok := index.names[normalized]; ok {
				return invalidModel("%s is a %s. Write %s alone.", value, target.kind, value)
			}
		}
	case "", "model", "deployment":
		target, ok := index.names[normalized]
		if ok && kind != "" && target.kind != kind {
			return invalidModel("%s is a %s. Write %s alone.", value, target.kind, value)
		}
		if !ok {
			if err := index.gone(normalized); err != nil {
				return err
			}
			if group, ok := index.groups[normalized]; ok {
				terms := "group:" + value
				// An author that the field names stays, unless the group holds none of its models.
				if slices.ContainsFunc(index.models["group:"+group], func(modelID string) bool {
					return s.graph.Models[modelID].AuthorID == sel.author
				}) {
					terms = "author:" + sel.author + " " + terms
				}
				return invalidModel("%s is a group. Write %s to select among its models.", value, terms)
			}
			if kind != "" {
				return unknownModel(kind, value)
			}
			if err := index.gone(groupSelector(normalized)); err != nil {
				return err
			}
			_, author := index.authors[normalized]
			_, provider := index.providers[normalized]
			switch {
			case author && provider:
				return invalidModel("%s is an author and a provider. Write author:%s to select among its models, or provider:%s to select among its deployments.", value, value, value)
			case author:
				return invalidModel("%s is an author. Write author:%s to select among its models.", value, value)
			case provider:
				return invalidModel("%s is a provider. Write provider:%s to select among its deployments.", value, value)
			}
			return unknownModel("model or deployment", value)
		}
		kind, id = target.kind, target.id
		slot = map[string]*string{"model": &sel.model, "deployment": &sel.deployment}[kind]
	default:
		return invalidModel("Unknown term %q. Terms are IDs, author/model, or author:, provider:, route:, model:, group: or deployment: followed by an ID.", term)
	}
	if id == "" {
		if author, _, slashed := strings.Cut(term, "/"); slashed && kind == "author" && author == value {
			if _, provider := index.providers[normalized]; provider {
				return invalidModel("%s is not an author. To choose a provider, write provider:%s %s.", value, value, strings.TrimPrefix(term, author+"/"))
			}
		}
		return unknownModel(kind, value)
	}
	if (kind == "model" || kind == "group" || kind == "deployment") && sel.names() {
		return invalidModel("The model field names more than one model, group or deployment.")
	}
	if *slot != "" {
		return invalidModel("The model field names more than one %s.", kind)
	}
	*slot = id
	return nil
}

// gone returns the error for a selector, keyed as retired is, that names only what has retired or
// what Stogas does not serve, and nil for any other.
func (index *selectorIndex) gone(key string) error {
	if date, retired := index.retired[key]; retired {
		return modelRetired(date)
	}
	if index.unsupported[key] {
		return errUnservedTerm
	}
	return nil
}

// selects says whether a deployment on a route is one that the selection names.
func (s *snapshot) selects(sel modelSelection, routeNode compiledRoute, deploymentID string, deployment *compiledDeployment) bool {
	if sel.deployment != "" && deploymentID != sel.deployment ||
		sel.model != "" && deployment.ModelID != sel.model ||
		sel.route != "" && routeNode.ID != sel.route ||
		sel.provider != "" && routeNode.ProviderID != sel.provider {
		return false
	}
	if sel.group == "" && sel.author == "" {
		return true
	}
	model := s.graph.Models[deployment.ModelID]
	return (sel.group == "" || slices.Contains(model.GroupIDs, sel.group)) &&
		(sel.author == "" || model.AuthorID == sel.author)
}

// unservedSelection is the error for a selection that names only paths that do not serve now:
// every path that it selects, of any deployment through any route, has retired by now or is one
// that Stogas does not serve. A path that retired names the last day on which one did, whether it
// retired before the release loaded or after; otherwise the error says that Stogas does not serve
// the model. A selection of a model, group, deployment, route, provider
// or author, or of several, gets the same error. It is nil while a path serves.
func (s *snapshot) unservedSelection(sel modelSelection, now time.Time) error {
	if sel == (modelSelection{}) {
		return nil
	}
	// A selection that names a model or a deployment has the paths of one model.
	paths := s.index.paths
	if sel.model != "" || sel.deployment != "" {
		modelID := s.models(sel)[0]
		paths = map[string][]servedPath{modelID: paths[modelID]}
	}
	date, gone := withdrawn(func(yield func(servedPath) bool) {
		for _, named := range paths {
			for _, path := range named {
				if sel.deployment != "" && path.deployment != sel.deployment ||
					sel.route != "" && path.route != sel.route ||
					sel.provider != "" && path.provider != sel.provider ||
					sel.author != "" && path.author != sel.author ||
					sel.group != "" && !slices.Contains(path.groups, sel.group) {
					continue
				}
				if !yield(path) {
					return
				}
			}
		}
	}, now)
	switch {
	case date != "":
		return modelRetired(date)
	case gone:
		return modelUnsupported()
	}
	return nil
}

// models lists the models whose deployments a selection can name.
func (s *snapshot) models(sel modelSelection) []string {
	switch {
	case sel.deployment != "":
		return []string{s.graph.Deployments[sel.deployment].ModelID}
	case sel.model != "":
		return []string{sel.model}
	case sel.group != "":
		return s.index.models["group:"+sel.group]
	case sel.author != "":
		return s.index.models["author:"+sel.author]
	}
	return s.index.models[""]
}

// selectedRoutes yields, for each model that a selection can name and the query's policy does not
// rule out by its own facts, each route that both allow with the deployments of the model on it.
func (s *snapshot) selectedRoutes(q routingQuery, sel modelSelection) iter.Seq2[compiledRoute, []string] {
	return func(yield func(compiledRoute, []string) bool) {
		lists := q.lists()
		for _, modelID := range s.models(sel) {
			model := s.graph.Models[modelID]
			// The filters run for each candidate too, so they rule out a model first only where a
			// selection has several.
			if !lists.AdmitsModel(s.index.policyNames, model.AuthorID, model.GroupIDs, modelID) ||
				sel.model == "" && sel.deployment == "" && q.refusingFilter(s, modelID) >= 0 {
				continue
			}
			for routeID, ids := range s.index.deployments[modelID] {
				routeNode := s.graph.Routes[routeID]
				if sel.route != "" && routeID != sel.route || sel.provider != "" && routeNode.ProviderID != sel.provider ||
					!lists.AdmitsRoute(s.index.policyNames, routeID, routeNode.ProviderID) {
					continue
				}
				if !yield(routeNode, ids) {
					return
				}
			}
		}
	}
}

// maxSelections is the most deployments that one request can reach. Planning costs about 2 µs and
// 1.3 KB for each, and up to 8 µs under the longest chain of policies, so without a bound the cost
// of a request that names no model would grow with the catalog.
const maxSelections = 8192

// routingSelections returns the deployments that a selection reaches (candidates) in the order of
// their IDs and then of their routes, since stable ties must not depend on Go map iteration or
// catalog serialization.
func (s *snapshot) routingSelections(q routingQuery, sel modelSelection) ([]routingSelection, error) {
	reached := q
	if q.trace != nil {
		// A trace records each deployment that the policy rules out, so it reaches them all.
		reached.policy = nil
	}
	selections := make([]routingSelection, 0)
	for routeNode, id := range s.candidates(reached, sel) {
		deployment, ok := s.deploymentFromCompiledAt(id, routeNode, q.now)
		if !ok {
			continue
		}
		selection := routingSelection{deployment: &deployment, provider: schemas.ModelProvider(routeNode.ProviderID)}
		if q.trace != nil && q.trace.rulesOut(s, q, sel, selection) {
			continue
		}
		if len(selections) == maxSelections {
			return nil, invalidModel("More than %d deployments can serve this request. Name a model, a group, an author or a provider in the model field, or limit the models in a policy.", maxSelections)
		}
		selections = append(selections, selection)
	}
	slices.SortFunc(selections, func(a, b routingSelection) int {
		return cmp.Or(cmp.Compare(a.deployment.ID, b.deployment.ID), cmp.Compare(a.deployment.RouteID, b.deployment.RouteID))
	})
	return selections, nil
}

// candidates yields each deployment that a selection reaches on the query's interface at its variant,
// with its route, without those that the policy's lists or a model's own facts rule out. A named
// deployment keeps its own tier and reasoning mode
// unless the request sets one; other selections use the Standard tier, or the request's, which each
// route serves at the first of its servingTiers that it offers for the model. A deployment joins on
// one route (servedElsewhere).
//
// A trace names providers without a credential or the interface and, for a selection that names a
// model, group or deployment, providers that serve it only at another tier or reasoning mode. A
// selection without a name leaves out providers without the interface, since every provider would
// show.
func (s *snapshot) candidates(q routingQuery, sel modelSelection) iter.Seq2[compiledRoute, string] {
	return func(yield func(compiledRoute, string) bool) {
		pinned, want, trace, lists := sel.deployment != "", q.variant, q.trace, q.lists()
		tiers, mode := servingTiers(cmp.Or(want.tier, TierStandard)), want.upstreamMode()
		skipped := providerSkips{trace: trace}
		// otherVariant holds the providers that serve the selection only at another variant, and
		// whether they serve it in the requested mode.
		otherVariant := map[schemas.ModelProvider]bool{}
		served := map[schemas.ModelProvider]bool{}
		var eligible []string
		for routeNode, ids := range s.selectedRoutes(q, sel) {
			provider := schemas.ModelProvider(routeNode.ProviderID)
			bridging := routeBridges(routeNode, q.route)
			supported := bridging || routeSupportsInterface(routeNode, q.route)
			credentialed := q.credentials == nil || len(q.credentials[routeNode.ProviderID]) > 0
			if trace == nil && (!supported || !credentialed) || trace != nil && !supported && !sel.names() {
				continue
			}
			// best is the position in tiers of the tier that the route runs the model at.
			best := len(tiers)
			eligible = eligible[:0]
			for _, id := range ids {
				if pinned && id != sel.deployment {
					continue
				}
				compiled := s.graph.Deployments[id]
				if !s.selects(sel, routeNode, id, compiled) || !servesAt(compiled, routeNode, q.now) ||
					s.servedElsewhere(q, sel, routeNode, id, compiled) {
					continue
				}
				eligible = append(eligible, id)
				if rank := slices.Index(tiers, compiled.Upstream.ServiceTier); rank >= 0 && compiled.Upstream.ReasoningMode == mode {
					best = min(best, rank)
				}
			}
			for _, id := range eligible {
				compiled := s.graph.Deployments[id]
				inMode := compiled.Upstream.ReasoningMode == mode
				atTier := best < len(tiers) && tiers[best] == compiled.Upstream.ServiceTier
				if pinned {
					inMode, atTier = want.mode == "" || inMode, want.tier == "" || slices.Contains(tiers, compiled.Upstream.ServiceTier)
				}
				if !inMode || !atTier {
					if supported && credentialed {
						otherVariant[provider] = otherVariant[provider] || inMode
					}
					continue
				}
				if !supported || !credentialed {
					skipped.add(provider, supported)
					break
				}
				served[provider] = true
				skipped.served(provider)
				if lists.AdmitsDeployment(s.index.policyNames, id) && !yield(routeNode, id) {
					return
				}
			}
		}
		skipped.record()
		if trace == nil || !sel.names() {
			return
		}
		for _, provider := range slices.Sorted(maps.Keys(otherVariant)) {
			if served[provider] {
				continue
			}
			if otherVariant[provider] {
				trace.removeProvider(provider, RemovedServiceTier)
			} else if want.mode != "" {
				trace.removeProvider(provider, RemovedReasoningMode)
			}
		}
	}
}
