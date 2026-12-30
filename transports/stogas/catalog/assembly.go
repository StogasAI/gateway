package catalog

import (
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// assembly builds a release at an instant out of its root and the parts in effect then.
type assembly struct {
	root  catalogRoot
	parts []partFile
	at    time.Time
	// graph holds the records of the base state, starts the position of each dated state by when it starts, and changes
	// the records that each one changes.
	graph   compiledGraph
	starts  map[string]int
	changes []compiledGraph
	// retired holds the day on which each name retired, and unsupported each other name that Stogas does not serve.
	retired     map[string]string
	unsupported map[string]bool
}

// assemble reads a release at an instant: the authors and providers that the root holds whole,
// and the records of the parts in effect then that have not retired, of which each model has a
// deployment, with their changes in each dated state. Each selector of a deployment, model, group
// or route that has retired keeps the day that it retired, and every path that the root
// summarizes keeps the day that it stops serving.
func assemble(rootData []byte, named rootFiles, files map[string][]byte, at time.Time) (compiledCatalog, error) {
	a := assembly{parts: named.Parts, at: at, retired: make(map[string]string), unsupported: make(map[string]bool)}
	if err := decodeStrict(rootData, &a.root); err != nil {
		return compiledCatalog{}, fmt.Errorf("decode catalog root: %w", err)
	}
	records, err := a.countRecords()
	if err != nil {
		return compiledCatalog{}, err
	}
	a.graph = compiledGraph{
		Authors:     a.root.Summaries.Authors,
		Deployments: make(map[string]*compiledDeployment),
		Models:      make(map[string]compiledModel),
		Providers:   a.root.Summaries.Providers,
		Routes:      make(map[string]compiledRoute),
	}
	a.starts = make(map[string]int, len(a.root.Schedule))
	for position, entry := range a.root.Schedule {
		a.starts[entry.Start] = position
	}
	a.changes = make([]compiledGraph, len(a.root.Schedule))
	for index, file := range a.parts {
		if !file.inEffect(at) {
			continue
		}
		if err := a.readPart(index, files[file.SHA512], records[index]); err != nil {
			return compiledCatalog{}, err
		}
	}
	chains, err := readChains(files[named.Chains.SHA512], a.starts)
	if err != nil {
		return compiledCatalog{}, err
	}
	a.dropRetired()
	paths, err := servedPaths(a.root.Summaries, a.parts)
	if err != nil {
		return compiledCatalog{}, err
	}
	a.withdrawNames(paths)
	models, err := a.modelNames()
	if err != nil {
		return compiledCatalog{}, err
	}
	a.dropUndeployed()
	schedule, err := a.schedule(chains.changes)
	if err != nil {
		return compiledCatalog{}, err
	}
	locations := make(map[string][]string, len(a.root.Locations))
	for id, node := range a.root.Locations {
		locations[id] = node.ParentIDs
	}
	return compiledCatalog{
		Locations: locations, Companies: a.root.Companies, Graph: a.graph, Chains: inGraph(chains.base, a.graph.Deployments),
		Schedule: schedule, Retired: a.retired, Models: models, Unsupported: a.unsupported, Paths: paths,
	}, nil
}

// countRecords counts the records that the root places in each part. A part's date bounds the dates of its records, so
// a part that leaves holds no record that still serves.
func (a *assembly) countRecords() ([]int, error) {
	records := make([]int, len(a.parts))
	for _, kind := range []struct {
		name      string
		summaries map[string]summary
	}{{"model", a.root.Summaries.Models}, {"route", a.root.Summaries.Routes}, {"deployment", a.root.Summaries.Deployments}} {
		for id, summary := range kind.summaries {
			if summary.Part < 0 || summary.Part >= len(a.parts) {
				return nil, fmt.Errorf("%s %s names no part of the root", kind.name, id)
			}
			date, through := summary.RetirementDate, a.parts[summary.Part].Through
			if (date != nil && !validDate(*date)) || (through != nil && (date == nil || *date > *through)) {
				return nil, fmt.Errorf("%s %s retires after its part", kind.name, id)
			}
			records[summary.Part]++
		}
	}
	return records, nil
}

// readPart adds a part's records to the graph and its changes to each dated state's. records is how many the root
// places there.
func (a *assembly) readPart(index int, data []byte, records int) error {
	if data == nil {
		return fmt.Errorf("catalog part %d is in effect but missing", index)
	}
	var part catalogPart
	if err := decodeStrict(data, &part); err != nil {
		return fmt.Errorf("decode catalog part %d: %w", index, err)
	}
	if part.Schema != catalogPartSchema {
		return fmt.Errorf("catalog part schema %q is unsupported", part.Schema)
	}
	deployments, err := a.placed(index, &part.Facts, part.Graph)
	if err != nil {
		return err
	}
	if len(part.Graph.Models)+len(part.Graph.Routes)+len(part.Graph.Deployments) != records {
		return fmt.Errorf("catalog part %d omits a record", index)
	}
	for id, deployment := range deployments {
		if !equalDates(deployment.RetirementDate, a.root.Summaries.Deployments[id].RetirementDate) {
			return fmt.Errorf("deployment %s retires on another date than its summary", id)
		}
	}
	maps.Copy(a.graph.Models, part.Graph.Models)
	maps.Copy(a.graph.Routes, part.Graph.Routes)
	maps.Copy(a.graph.Deployments, deployments)
	for _, entry := range part.Schedule {
		position, ok := a.starts[entry.Start]
		if !ok {
			return fmt.Errorf("catalog part %d changes records from %s, which the root does not list", index, entry.Start)
		}
		deployments, err := a.placed(index, &part.Facts, entry.Graph)
		if err != nil {
			return err
		}
		changed := &a.changes[position]
		changed.Models = merged(changed.Models, entry.Graph.Models)
		changed.Routes = merged(changed.Routes, entry.Graph.Routes)
		changed.Deployments = merged(changed.Deployments, deployments)
	}
	return nil
}

// placed checks that each of a part's records, or of its changes, belongs to a summary that places it there, and that
// Stogas serves each deployment in the ways that the part says. It puts each model in all of its groups and returns the
// deployments with the facts that the part holds once for all of them.
func (a *assembly) placed(index int, facts *partFacts, records partGraph) (map[string]*compiledDeployment, error) {
	summaries := a.root.Summaries
	for _, kind := range []struct {
		name string
		ids  iter.Seq[string]
		in   map[string]summary
	}{
		{"model", maps.Keys(records.Models), summaries.Models},
		{"route", maps.Keys(records.Routes), summaries.Routes},
		{"deployment", maps.Keys(records.Deployments), summaries.Deployments},
	} {
		for id := range kind.ids {
			if summary, ok := kind.in[id]; !ok || summary.Part != index {
				return nil, fmt.Errorf("catalog part %d holds %s %s that the root places elsewhere", index, kind.name, id)
			}
		}
	}
	for id, deployment := range records.Deployments {
		if deployment.Serving != a.parts[index].Serving {
			return nil, fmt.Errorf("deployment %s and its part differ on how Stogas serves it", id)
		}
	}
	if err := inAncestorGroups(records.Models, summaries.Groups); err != nil {
		return nil, err
	}
	return facts.deployments(records.Deployments)
}

// dropRetired takes the deployments and routes that have retired out of the graph. The build dates a deployment by its
// last route, so one that another route serves goes on through that route. It drops the routes that retired, as do its
// dated changes.
func (a *assembly) dropRetired() {
	for id, summary := range a.root.Summaries.Deployments {
		if retiredAt(summary.RetirementDate, a.at) {
			delete(a.graph.Deployments, id)
			a.retired[recordKey("deployment", id)] = *summary.RetirementDate
		}
	}
	routes := make(map[string]bool)
	for id, summary := range a.root.Summaries.Routes {
		if retiredAt(summary.RetirementDate, a.at) {
			delete(a.graph.Routes, id)
			routes[id] = true
			a.retired[recordKey("route", id)] = *summary.RetirementDate
		}
	}
	drop := func(deployments map[string]*compiledDeployment) {
		for _, deployment := range deployments {
			maps.DeleteFunc(deployment.Routes, func(id string, _ compiledDeploymentRoute) bool { return routes[id] })
		}
	}
	drop(a.graph.Deployments)
	for _, changed := range a.changes {
		drop(changed.Deployments)
	}
}

// withdrawNames keeps each name of a deployment, route, model or group that Stogas does not serve, unless it has
// retired, which a request learns first. A record that Stogas does not serve sits in a part that the gateway never
// reads. A model serves through its paths, and a group through those of its models.
func (a *assembly) withdrawNames(paths map[string][]servedPath) {
	summaries := a.root.Summaries
	unserved := func(key string, part int) {
		if _, gone := a.retired[key]; !gone && !a.parts[part].Serves() {
			a.unsupported[key] = true
		}
	}
	for id, summary := range summaries.Deployments {
		unserved(recordKey("deployment", id), summary.Part)
	}
	for id, summary := range summaries.Routes {
		unserved(recordKey("route", id), summary.Part)
	}
	served := make(map[string][]servedPath)
	for id, model := range summaries.Models {
		for _, name := range append([]string{id}, model.Aliases...) {
			served[recordKey("model", name)] = paths[id]
		}
		for _, groupID := range paths[id][0].Groups {
			key := recordKey("group", groupID)
			served[key] = append(served[key], paths[id]...)
		}
	}
	for key, named := range served {
		if date, gone := withdrawn(slices.Values(named), a.at); date != "" {
			a.retired[key] = date
		} else if gone {
			a.unsupported[key] = true
		}
	}
}

// modelNames returns the names of the models, after checking that each name is of one record of its kind, also among the
// records that do not serve. A request that sends auto names no model, so no model takes that name.
func (a *assembly) modelNames() (namespace, error) {
	models, groups := namespace{policy.AutoModel: "any model"}, make(namespace)
	for id, model := range a.root.Summaries.Models {
		if err := models.add("model", id, model.Aliases); err != nil {
			return nil, err
		}
	}
	for id := range a.root.Summaries.Groups {
		if err := groups.add("group", id, nil); err != nil {
			return nil, err
		}
	}
	return models, nil
}

// dropUndeployed takes the models without a deployment out of the graph, because a model serves only through one.
func (a *assembly) dropUndeployed() {
	deployed := make(map[string]bool, len(a.graph.Models))
	for _, deployment := range a.graph.Deployments {
		deployed[deployment.ModelID] = true
	}
	maps.DeleteFunc(a.graph.Models, func(id string, _ compiledModel) bool { return !deployed[id] })
}

// schedule returns the dated states, with the changes to the records that the graph holds.
func (a *assembly) schedule(chains []chainHashes) ([]scheduleEntry, error) {
	schedule := make([]scheduleEntry, len(a.root.Schedule))
	for position, entry := range a.root.Schedule {
		start, err := time.Parse(time.RFC3339, entry.Start)
		if err != nil {
			return nil, fmt.Errorf("catalog schedule entry %d has an invalid start", position)
		}
		changed := a.changes[position]
		schedule[position] = scheduleEntry{Start: start, Graph: compiledGraph{
			Authors:     entry.Summaries.Authors,
			Deployments: inGraph(changed.Deployments, a.graph.Deployments),
			Models:      inGraph(changed.Models, a.graph.Models),
			Providers:   entry.Summaries.Providers,
			Routes:      inGraph(changed.Routes, a.graph.Routes),
		}, Chains: inGraph(chains[position], a.graph.Deployments)}
	}
	return schedule, nil
}

// releaseChains are the chain hashes of a release: those of its graph, and those that change in
// each dated state that the root lists, in its order.
type releaseChains struct {
	base    chainHashes
	changes []chainHashes
}

// readChains reads a release's file of chain hashes. starts holds the position of each dated
// state by when it starts.
func readChains(data []byte, starts map[string]int) (releaseChains, error) {
	if data == nil {
		return releaseChains{}, errors.New("catalog file of chain hashes is missing")
	}
	var file catalogChains
	if err := decodeStrict(data, &file); err != nil {
		return releaseChains{}, fmt.Errorf("decode catalog chain hashes: %w", err)
	}
	if file.Schema != catalogChainsSchema {
		return releaseChains{}, fmt.Errorf("catalog chains schema %q is unsupported", file.Schema)
	}
	chains := releaseChains{base: file.Graph, changes: make([]chainHashes, len(starts))}
	for _, entry := range file.Schedule {
		position, ok := starts[entry.Start]
		if !ok {
			return releaseChains{}, fmt.Errorf("catalog chain hashes change from %s, which the root does not list", entry.Start)
		}
		chains.changes[position] = entry.Graph
	}
	return chains, nil
}

// servedPaths lists, for each model, every deployment of the root through each of its routes,
// current or retired, so that a request learns the day on which what it names stopped serving,
// whether that was before the release loaded or after. A model that no deployment uses has one
// path, and the routes that none uses stand under no model.
func servedPaths(summaries rootSummaries, parts []partFile) (map[string][]servedPath, error) {
	models := make(map[string]compiledModel, len(summaries.Models))
	for id, model := range summaries.Models {
		models[id] = compiledModel{GroupIDs: model.GroupIDs}
	}
	if err := inAncestorGroups(models, summaries.Groups); err != nil {
		return nil, err
	}
	paths := make(map[string][]servedPath, len(summaries.Models))
	reached := make(map[string]bool, len(summaries.Routes))
	for deploymentID, deployment := range summaries.Deployments {
		model, ok := summaries.Models[deployment.ModelID]
		if !ok {
			return nil, fmt.Errorf("deployment %s names model %s, which the root does not summarize", deploymentID, deployment.ModelID)
		}
		for _, routeID := range deployment.RouteIDs {
			route, ok := summaries.Routes[routeID]
			if !ok {
				return nil, fmt.Errorf("deployment %s names route %s, which the root does not summarize", deploymentID, routeID)
			}
			date := deployment.RetirementDate
			if route.RetirementDate != nil && (date == nil || *route.RetirementDate < *date) {
				date = route.RetirementDate
			}
			reached[routeID] = true
			paths[deployment.ModelID] = append(paths[deployment.ModelID], servedPath{
				Groups: models[deployment.ModelID].GroupIDs, Selection: policy.Selection{
					policy.AuthorKind: model.AuthorID, policy.ProviderKind: route.ProviderID, policy.RouteKind: routeID,
					policy.ModelKind: deployment.ModelID, policy.DeploymentKind: deploymentID,
				},
				retirementDate: date, unsupported: !parts[deployment.Part].Serves(),
			})
		}
	}
	for id, model := range summaries.Models {
		if len(paths[id]) == 0 {
			paths[id] = []servedPath{{unsupported: true,
				Groups: models[id].GroupIDs, Selection: policy.Selection{policy.AuthorKind: model.AuthorID, policy.ModelKind: id}}}
		}
	}
	for id, route := range summaries.Routes {
		if !reached[id] {
			paths[""] = append(paths[""], servedPath{unsupported: true,
				Selection: policy.Selection{policy.ProviderKind: route.ProviderID, policy.RouteKind: id}})
		}
	}
	return paths, nil
}

// withdrawn says why no path of some serves at a time: the last day on which one of them retired
// or, when none has, no date, since Stogas serves none. It is false while a path serves.
func withdrawn(paths iter.Seq[servedPath], at time.Time) (date string, gone bool) {
	for path := range paths {
		switch {
		case retiredAt(path.retirementDate, at):
			date = max(date, *path.retirementDate)
		case !path.unsupported:
			return "", false
		}
		gone = true
	}
	return date, gone
}

// inAncestorGroups puts each model in every group that contains a group that it names, so that
// each of those groups selects it. Its groups are in order.
func inAncestorGroups(models map[string]compiledModel, groups map[string]groupSummary) error {
	for id, model := range models {
		in := make(map[string]bool, len(model.GroupIDs))
		for pending := slices.Clone(model.GroupIDs); len(pending) > 0; {
			groupID := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			group, ok := groups[groupID]
			if !ok {
				return fmt.Errorf("model %s is in unknown group %s", id, groupID)
			}
			if !in[groupID] {
				in[groupID] = true
				pending = append(pending, group.ParentIDs...)
			}
		}
		model.GroupIDs = slices.AppendSeq(make([]string, 0, len(in)), maps.Keys(in))
		slices.Sort(model.GroupIDs)
		models[id] = model
	}
	return nil
}

// merged adds a part's changes of one kind to a dated state's.
func merged[T any](state, part map[string]T) map[string]T {
	if state == nil {
		return part
	}
	maps.Copy(state, part)
	return state
}

// inGraph keeps the changes to the records that the graph holds.
func inGraph[T, U any](changes map[string]T, graph map[string]U) map[string]T {
	maps.DeleteFunc(changes, func(id string, _ T) bool {
		_, ok := graph[id]
		return !ok
	})
	return changes
}

func equalDates(left, right *string) bool {
	return (left == nil) == (right == nil) && (left == nil || *left == *right)
}
