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

// normalizedID is the form in which a selector matches a catalog ID.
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
	// policyNames reads the names of records, in the model field and in policies.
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

// recordID returns the ID of the record of kind that a name stands for.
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

// parseModelSelection reads a request's model field, which is a selector (policy.ParseSelector) or
// policy.AutoModel, which names nothing, as an omitted field does.
func (s *snapshot) parseModelSelection(field string) (policy.Selection, error) {
	if s == nil {
		return policy.Selection{}, ErrCatalogUnavailable
	}
	if strings.EqualFold(strings.TrimSpace(field), policy.AutoModel) {
		return policy.Selection{}, nil
	}
	terms, err := policy.ParseSelector(field)
	if err != nil {
		return policy.Selection{}, invalidModel("%s", err)
	}
	selection, unknown := s.index.policyNames.Selection(terms)
	if unknown >= 0 {
		return selection, s.namingError(terms)
	}
	author, modelID := selection[policy.AuthorKind], selection[policy.ModelKind]
	if deployment, ok := s.graph.Deployments[selection[policy.DeploymentKind]]; ok {
		modelID = deployment.ModelID
	}
	if model, ok := s.graph.Models[modelID]; ok && author != "" && model.AuthorID != author {
		for _, term := range terms {
			if err := s.index.goneByAuthor(term, author); err != nil {
				return selection, err
			}
		}
		return selection, invalidModel("%s is a model by %s, not by %s.", modelID, model.AuthorID, author)
	}
	return selection, nil
}

// errUnservedTerm says that a term names only what Stogas does not serve.
var errUnservedTerm = errors.New("Stogas does not serve what the term names")

// namingError is the error for a model field with a term that names nothing in the catalog. A term
// that names only what Stogas does not serve comes last, so that one that retired, or that names
// nothing at all, decides whatever the order.
func (s *snapshot) namingError(terms []policy.Term) error {
	var author string
	for _, term := range terms {
		if selection, unknown := s.index.policyNames.Selection([]policy.Term{term}); unknown < 0 {
			author = cmp.Or(author, selection[policy.AuthorKind])
		}
	}
	for _, term := range terms {
		if _, unknown := s.index.policyNames.Selection([]policy.Term{term}); unknown < 0 {
			continue
		}
		if err := s.termError(term, author); err != errUnservedTerm {
			return err
		}
	}
	return modelUnsupported()
}

// termError says why a term names nothing in the catalog, and what to write where the name is one
// of another kind. author is the author that the other terms of the field name, if one does.
func (s *snapshot) termError(term policy.Term, author string) error {
	index, id, normalized := s.index, term.ID, normalizedID(term.ID)
	if term.Author != "" {
		var ok bool
		if author, ok = index.authors[normalizedID(term.Author)]; !ok {
			if _, provider := index.providers[normalizedID(term.Author)]; provider {
				return invalidModel("%s is not an author. To choose a provider, write provider:%s %s.", term.Author, term.Author, id)
			}
			return unknownModel("author", term.Author)
		}
		if err := index.goneByAuthor(term, author); err != nil {
			return err
		}
	}
	switch term.Kind {
	case "author", "provider":
		return unknownModel(term.Kind, id)
	case "route":
		if err := index.gone(routeSelector(normalized)); err != nil {
			return err
		}
		return unknownModel(term.Kind, id)
	case "group":
		if err := index.gone(groupSelector(normalized)); err != nil {
			return err
		}
	}
	if target, ok := index.names[normalized]; ok {
		return invalidModel("%s is a %s. Write %s alone.", id, target.kind, id)
	}
	if term.Kind == "group" {
		return unknownModel(term.Kind, id)
	}
	if err := index.gone(normalized); err != nil {
		return err
	}
	if group, ok := index.groups[normalized]; ok {
		terms := "group:" + id
		// An author that the field names stays, unless the group holds none of its models.
		if slices.ContainsFunc(index.models["group:"+group], func(modelID string) bool {
			return s.graph.Models[modelID].AuthorID == author
		}) {
			terms = "author:" + author + " " + terms
		}
		return invalidModel("%s is a group. Write %s to select among its models.", id, terms)
	}
	if term.Kind != "" {
		return unknownModel(term.Kind, id)
	}
	if err := index.gone(groupSelector(normalized)); err != nil {
		return err
	}
	if strings.EqualFold(id, policy.AutoModel) {
		return invalidModel("Write auto alone, or leave it out beside other terms.")
	}
	_, isAuthor := index.authors[normalized]
	_, isProvider := index.providers[normalized]
	switch {
	case isAuthor && isProvider:
		return invalidModel("%s is an author and a provider. Write author:%s to select among its models, or provider:%s to select among its deployments.", id, id, id)
	case isAuthor:
		return invalidModel("%s is an author. Write author:%s to select among its models.", id, id)
	case isProvider:
		return invalidModel("%s is a provider. Write provider:%s to select among its deployments.", id, id)
	}
	return unknownModel("model or deployment", id)
}

// goneByAuthor returns the error for a term author/ID whose model retired or is not served, where
// the model's ID ends with its author (policy.Names.Selection), and nil for any other.
func (index *selectorIndex) goneByAuthor(term policy.Term, author string) error {
	if term.Author == "" {
		return nil
	}
	return index.gone(normalizedID(term.ID + "-" + author))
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

// path returns the records that a deployment lies under through one of its routes.
func (s *snapshot) path(deploymentID string, routeNode compiledRoute) policy.Path {
	modelID := s.graph.Deployments[deploymentID].ModelID
	model := s.graph.Models[modelID]
	return policy.Path{Groups: model.GroupIDs, Selection: policy.Selection{
		policy.AuthorKind: model.AuthorID, policy.ProviderKind: routeNode.ProviderID, policy.RouteKind: routeNode.ID,
		policy.ModelKind: modelID, policy.DeploymentKind: deploymentID,
	}}
}

// broad says whether a selection can hold several models.
func broad(sel policy.Selection) bool {
	return sel[policy.ModelKind] == "" && sel[policy.DeploymentKind] == ""
}

// unservedSelection is the error for a selection that names only paths that do not serve now:
// every path that it selects, of any deployment through any route, has retired by now or is one
// that Stogas does not serve. A path that retired names the last day on which one did, whether it
// retired before the release loaded or after; otherwise the error says that Stogas does not serve
// the model. A selection of a model, group, deployment, route, provider
// or author, or of several, gets the same error. It is nil while a path serves.
func (s *snapshot) unservedSelection(sel policy.Selection, now time.Time) error {
	if sel == (policy.Selection{}) {
		return nil
	}
	// A selection that names a model or a deployment has the paths of one model.
	paths := s.index.paths
	if !broad(sel) {
		modelID := s.models(sel)[0]
		paths = map[string][]servedPath{modelID: paths[modelID]}
	}
	date, gone := withdrawn(func(yield func(servedPath) bool) {
		for _, named := range paths {
			for _, path := range named {
				if sel.Selects(&path.Path) && !yield(path) {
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
func (s *snapshot) models(sel policy.Selection) []string {
	switch {
	case sel[policy.DeploymentKind] != "":
		return []string{s.graph.Deployments[sel[policy.DeploymentKind]].ModelID}
	case sel[policy.ModelKind] != "":
		return []string{sel[policy.ModelKind]}
	case sel[policy.GroupKind] != "":
		return s.index.models["group:"+sel[policy.GroupKind]]
	case sel[policy.AuthorKind] != "":
		return s.index.models["author:"+sel[policy.AuthorKind]]
	}
	return s.index.models[""]
}

// maxSelections is the most deployments that one request can reach. Planning costs about 8 µs and
// 6.4 KB for each, and up to 60 µs under the longest chain of policies, so without a bound the cost
// of a request that names no model would grow with the catalog.
const maxSelections = 8192

// selections returns the deployments that the query reaches (candidates) and that its policy does
// not leave out whatever credential calls them (screen), in the order of their IDs and then of
// their routes, since stable ties must not depend on Go map iteration or catalog serialization. It
// returns none when the variant, a credential, the interface or the policy leaves none, and the
// caller names which.
func (q routingQuery) selections() ([]routingSelection, error) {
	screened := q.screen()
	selections := make([]routingSelection, 0)
	for path := range q.candidates() {
		if by := screened(&path); by != admitted {
			q.trace.removePath(q, &path, by)
			continue
		}
		routeNode := q.state.graph.Routes[path.Selection[policy.RouteKind]]
		deployment, ok := q.state.deploymentFromCompiledAt(path.Selection[policy.DeploymentKind], routeNode, q.now)
		if !ok {
			continue
		}
		if len(selections) == maxSelections {
			return nil, invalidModel("More than %d deployments can serve this request. Name a model, a group, an author or a provider in the model field, or limit the models in a policy.", maxSelections)
		}
		selections = append(selections, routingSelection{deployment: &deployment, provider: schemas.ModelProvider(routeNode.ProviderID)})
	}
	if len(selections) == 0 {
		return nil, q.state.unservedSelection(q.selection, q.now)
	}
	slices.SortFunc(selections, func(a, b routingSelection) int {
		return cmp.Or(cmp.Compare(a.deployment.ID, b.deployment.ID), cmp.Compare(a.deployment.RouteID, b.deployment.RouteID))
	})
	return selections, nil
}

// candidates yields each deployment that the query's selection reaches on its interface at its
// variant, through the route that serves it, whatever the policy says. A named deployment keeps its
// own tier and reasoning mode unless the request sets one; other selections use the Standard tier,
// or the request's, which each route serves at the first of its servingTiers that it offers for the
// model. A deployment joins on one route (servedElsewhere).
//
// A trace names providers without a credential or the interface and, for a selection that names a
// model, group or deployment, providers that serve it only at another tier or reasoning mode. A
// selection without a name leaves out providers without the interface, since every provider would
// show.
func (q routingQuery) candidates() iter.Seq[policy.Path] {
	return func(yield func(policy.Path) bool) {
		s, sel, want, trace := q.state, q.selection, q.variant, q.trace
		pinned := sel[policy.DeploymentKind]
		named := !broad(sel) || sel[policy.GroupKind] != ""
		// The records above a deployment decide for every deployment of a model on a route.
		above := sel
		above[policy.DeploymentKind] = ""
		tiers, mode := servingTiers(cmp.Or(want.tier, TierStandard)), want.upstreamMode()
		skipped := providerSkips{trace: trace}
		// otherVariant holds the providers that serve the selection only at another variant, and
		// whether they serve it in the requested mode.
		otherVariant := map[schemas.ModelProvider]bool{}
		served := map[schemas.ModelProvider]bool{}
		var eligible []string
		for _, modelID := range s.models(sel) {
			for routeID, ids := range s.index.deployments[modelID] {
				routeNode := s.graph.Routes[routeID]
				path := s.path(ids[0], routeNode)
				if !above.Selects(&path) {
					continue
				}
				provider := schemas.ModelProvider(routeNode.ProviderID)
				supported := routeBridges(routeNode, q.route) || routeSupportsInterface(routeNode, q.route)
				credentialed := q.credentials == nil || len(q.credentials[routeNode.ProviderID]) > 0
				if trace == nil && (!supported || !credentialed) || trace != nil && !supported && !named {
					continue
				}
				// best is the position in tiers of the tier that the route runs the model at.
				best := len(tiers)
				eligible = eligible[:0]
				for _, id := range ids {
					compiled := s.graph.Deployments[id]
					if pinned != "" && id != pinned || !servesAt(compiled, routeNode, q.now) || q.servedElsewhere(routeNode, id, compiled) {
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
					if pinned != "" {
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
					path.Selection[policy.DeploymentKind] = id
					if !yield(path) {
						return
					}
				}
			}
		}
		skipped.record()
		if trace == nil || !named {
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
