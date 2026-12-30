package catalog

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// valueChecks remembers the result of each check of a single value, because a release repeats most
// of its values across many records.
type valueChecks struct {
	// fields holds, for each policy field, whether it can have a value.
	fields map[string]map[string]bool
	rates  map[string]bool
}

func newValueChecks() *valueChecks {
	return &valueChecks{fields: make(map[string]map[string]bool), rates: make(map[string]bool)}
}

// field returns the first of some values that a policy field cannot have, or false when it can have
// each one.
func (c *valueChecks) field(path string, values []string) (string, bool) {
	known, ok := c.fields[path]
	if !ok {
		known = make(map[string]bool)
		c.fields[path] = known
	}
	for _, value := range values {
		valid, checked := known[value]
		if !checked {
			valid = policy.ValidFieldValue(path, value)
			known[value] = valid
		}
		if !valid {
			return value, true
		}
	}
	return "", false
}

// rate reports whether a price is an exact amount of dollars.
func (c *valueChecks) rate(price string) bool {
	valid, checked := c.rates[price]
	if !checked {
		_, valid = billing.ParseRate(price)
		c.rates[price] = valid
	}
	return valid
}

// hashed says whether each route of a deployment has the hash of its chain.
func (c chainHashes) hashed(id string, deployment *compiledDeployment) bool {
	for routeID := range deployment.Routes {
		if !validSHA512Digest(c[id][routeID]) {
			return false
		}
	}
	return true
}

func validSHA512Digest(value string) bool {
	if !strings.HasPrefix(value, "sha512:") || len(value) != len("sha512:")+sha512.Size*2 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha512:"))
	return err == nil
}

func validateCompiledGraph(graph compiledGraph, checks *valueChecks) error {
	if len(graph.Authors) == 0 ||
		len(graph.Models) == 0 ||
		len(graph.Providers) == 0 ||
		len(graph.Routes) == 0 ||
		len(graph.Deployments) == 0 {
		return fmt.Errorf("compiled catalog is missing required graph nodes")
	}
	if err := validateCompiledAuthors(graph); err != nil {
		return err
	}
	if err := validateCompiledProviders(graph); err != nil {
		return err
	}
	if err := validateCompiledModels(graph); err != nil {
		return err
	}
	if err := validateCompiledRoutes(graph); err != nil {
		return err
	}
	return validateCompiledDeployments(graph, checks)
}

// namespace holds the record of one kind that each name belongs to, by its nameKey. Names that
// match must be of one record.
type namespace map[string]string

func (n namespace) add(kind, id string, aliases []string) error {
	if len(aliases) > maxAliasesPerNode {
		return fmt.Errorf("%s %s has too many aliases", kind, id)
	}
	for _, name := range append([]string{id}, aliases...) {
		if name == "" || strings.ContainsAny(name, "/: \t\r\n") {
			return fmt.Errorf("%s name %q is not canonical", kind, name)
		}
		key := nameKey(name)
		if owner, held := n[key]; held && owner != id {
			return fmt.Errorf("%s name %s is shared by %s and %s", kind, name, owner, id)
		}
		n[key] = id
	}
	return nil
}

func validateCompiledAuthors(graph compiledGraph) error {
	names := make(namespace)
	for authorID, author := range graph.Authors {
		if err := names.add("author", authorID, author.Aliases); err != nil {
			return err
		}
	}
	return nil
}

func validateCompiledProviders(graph compiledGraph) error {
	names := make(namespace)
	for providerID, provider := range graph.Providers {
		if err := names.add("provider", providerID, provider.Aliases); err != nil {
			return err
		}
		if err := validateAccountOptions(providerID, provider); err != nil {
			return err
		}
	}
	return nil
}

func validateCompiledModels(graph compiledGraph) error {
	// A request that sends auto names no model, so no model takes that name.
	names, groups := namespace{policy.AutoModel: "any model"}, make(namespace)
	for modelID, model := range graph.Models {
		if _, ok := graph.Authors[model.AuthorID]; !ok {
			return fmt.Errorf("model %s references unknown author %s", modelID, model.AuthorID)
		}
		if err := validateCompiledModel(modelID, model); err != nil {
			return err
		}
		if err := names.add("model", modelID, model.Aliases); err != nil {
			return err
		}
		for _, groupID := range model.GroupIDs {
			if err := groups.add("group", groupID, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCompiledModel(modelID string, model compiledModel) error {
	if model.ReleaseDate != nil && !validDate(*model.ReleaseDate) {
		return fmt.Errorf("model %s has an invalid releaseDate", modelID)
	}
	return validateModelReasoning(modelID, model)
}

func validateCompiledRoutes(graph compiledGraph) error {
	names := make(namespace)
	for routeID, route := range graph.Routes {
		if err := names.add("route", routeID, nil); err != nil {
			return err
		}
		if err := validateCompiledRoute(graph, routeID, route); err != nil {
			return err
		}
	}
	return nil
}

func validateCompiledRoute(graph compiledGraph, routeID string, route compiledRoute) error {
	served, ok := providerRoutes[routeID]
	if !ok ||
		route.ProviderID != string(served.provider) ||
		route.Interface != served.api ||
		!listsAcceptedInterfaces(route.AcceptedInterfaces, served.accepts()) {
		return fmt.Errorf("route %s is not a compiled gateway transport contract", routeID)
	}
	if _, ok := graph.Providers[route.ProviderID]; !ok {
		return fmt.Errorf("route %s references unknown provider %s", routeID, route.ProviderID)
	}
	if err := validateDocumentFormats(route.DocumentFormats); err != nil {
		return fmt.Errorf("route %s: %w", routeID, err)
	}
	if route.RetirementDate != nil && !validDate(*route.RetirementDate) {
		return fmt.Errorf("route %s has an invalid retirementDate", routeID)
	}
	return nil
}

// listsAcceptedInterfaces reports whether a route lists only interfaces that the gateway accepts
// on it, each once. A route can list fewer, so that a gateway serves an interface before catalogs
// list it.
func listsAcceptedInterfaces(listed, served []string) bool {
	for index, name := range listed {
		if !slices.Contains(served, name) || slices.Contains(listed[:index], name) {
			return false
		}
	}
	return len(listed) > 0
}

// validateCompanies checks that a graph names only the catalog's companies: each author and
// provider names one and repeats its headquarters, and each deployment's hosting, and each
// company that its requests, an account option's or a hosted tool's content are shared with, is
// one of them or unknown. An author whose company no source names has unknown for both.
func validateCompanies(graph compiledGraph, companies map[string]company) error {
	owned := func(owner, companyID, country string) error {
		if listed, ok := companies[companyID]; !ok || listed.HeadquarteredCountry != country {
			return fmt.Errorf("%s names company %q, which the catalog does not list with its headquarters", owner, companyID)
		}
		return nil
	}
	for id, author := range graph.Authors {
		if author.CompanyID == HostingUnknown && author.HeadquarteredCountry == HostingUnknown {
			continue
		}
		if err := owned("author "+id, author.CompanyID, author.HeadquarteredCountry); err != nil {
			return err
		}
	}
	for id, provider := range graph.Providers {
		if err := owned("provider "+id, provider.CompanyID, provider.HeadquarteredCountry); err != nil {
			return err
		}
	}
	listed := func(ids ...string) bool {
		for _, id := range ids {
			if _, ok := companies[id]; !ok && id != HostingUnknown {
				return false
			}
		}
		return true
	}
	for id, provider := range graph.Providers {
		for _, option := range provider.AccountOptions {
			if !listed(option.DataHandling.SharedWith...) {
				return fmt.Errorf("provider %s account option %s shares requests with a company that the catalog does not list", id, option.ID)
			}
		}
	}
	for deploymentID, deployment := range graph.Deployments {
		if !listed(deployment.Hosting) {
			return fmt.Errorf("deployment %s names a hosting that the catalog does not list", deploymentID)
		}
		if !listed(deployment.DataHandling.SharedWith...) {
			return fmt.Errorf("deployment %s shares requests with a company that the catalog does not list", deploymentID)
		}
		for routeID, route := range deployment.Routes {
			for tool, offer := range route.HostedTools {
				shared := offer.DataHandling.SharedWith
				if !listed(shared...) || !slices.IsSorted(shared) || len(slices.Compact(slices.Clone(shared))) != len(shared) {
					return fmt.Errorf("deployment %s route %s has an invalid list of companies that %s shares content with", deploymentID, routeID, tool)
				}
			}
		}
	}
	return nil
}

// validateLocations checks that a graph names only the catalog's places: each deployment's data
// handling, and each of its hosted tools', names one of them or unknown, or none for the
// deployment's storage. Each Region that can call a Bedrock deployment lies where it processes, so
// that no call leaves that place on its way in. A headquarters is a country of the catalog, which
// snapshotFromCompiled checks for each company and validateCompanies holds to the company's.
func validateLocations(graph compiledGraph, places *location.Places) error {
	for deploymentID, deployment := range graph.Deployments {
		if !places.Valid(deployment.DataHandling.ProcessingLocation, false) || !places.Valid(deployment.DataHandling.StorageLocation, true) {
			return fmt.Errorf("deployment %s names a location that the catalog does not list", deploymentID)
		}
		for _, region := range deployment.Upstream.Regions {
			if place := "aws-" + region; !places.Within(place, deployment.DataHandling.ProcessingLocation) {
				return fmt.Errorf("deployment %s can be called from %s, which does not lie in %s", deploymentID, place, deployment.DataHandling.ProcessingLocation)
			}
		}
		for routeID, route := range deployment.Routes {
			// A tool's own locations join the deployment's, so none, which joins to nothing, is
			// left out rather than written.
			for tool, offer := range route.HostedTools {
				effect := offer.DataHandling
				if effect.ProcessingLocation != "" && !places.Valid(effect.ProcessingLocation, false) ||
					effect.StorageLocation != "" && !places.Valid(effect.StorageLocation, false) {
					return fmt.Errorf("deployment %s route %s has %s data handling in a location that the catalog does not list", deploymentID, routeID, tool)
				}
			}
		}
	}
	return nil
}

// certificationsInOrder accepts a list of known certifications in the catalog's order, each once.
func certificationsInOrder(ids []string) bool { return inOrder(ids, policy.Certifications) }

// inOrder accepts a list of known values in their own order, each once.
func inOrder(values, known []string) bool {
	previous := -1
	for _, value := range values {
		rank := slices.Index(known, value)
		if rank <= previous {
			return false
		}
		previous = rank
	}
	return true
}

// allIn reports whether every value is one of allowed.
func allIn(values, allowed []string) bool {
	for _, value := range values {
		if !slices.Contains(allowed, value) {
			return false
		}
	}
	return true
}

// sortedIn reports whether every value of a sorted list is in another sorted list.
func sortedIn(values, allowed []string) bool {
	for _, value := range values {
		for len(allowed) > 0 && allowed[0] < value {
			allowed = allowed[1:]
		}
		if len(allowed) == 0 || allowed[0] != value {
			return false
		}
	}
	return true
}

// uniqueNonEmpty accepts a list with at least one value and no repeats. The policy vocabulary
// pass checks the values themselves.
func uniqueNonEmpty(values []string) bool {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if seen[value] {
			return false
		}
		seen[value] = true
	}
	return len(seen) > 0
}

func validDate(value string) bool {
	parsed, err := time.Parse(time.DateOnly, value)
	return err == nil && parsed.Format(time.DateOnly) == value
}
