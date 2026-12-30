package catalog

import (
	"fmt"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// AccountOption is one thing about a customer's account with a provider that changes how the
// provider handles requests: an agreement, a setting, or a place for stored content. The catalog
// states the facts of an account that changed nothing, and an option states what it changes. It
// never changes the upstream, a price, a limit or a TEE fact, which are a deployment's.
type AccountOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// RetirementDate is the day after which no deployment that the option reaches serves. Readers
	// stop offering the option then; the gateway needs no date, since those deployments retire.
	RetirementDate shown `json:"retirementDate"`
	// StogasByok is false when Stogas serves none of the deployments that the option reaches with
	// a customer's credential. Readers stop offering the option; the gateway routes to none of
	// those deployments.
	StogasByok shown `json:"stogasByok"`
	// Group names a setting with several values: a credential holds one option of a group at most.
	// Options that state one fact of one record share a group, so a request never has two answers
	// for a fact, and the order in which options apply changes nothing.
	Group *string `json:"group"`
	// Routes are the provider's routes whose requests the option covers. An option that changes
	// something else on other routes has an entry for each set of routes.
	Routes       []string                  `json:"routes"`
	DataHandling AccountOptionDataHandling `json:"dataHandling"`
	// Grants are the certifications that hold once the account has taken the option up, each for
	// a deployment that lists the entry with the suffix -eligible.
	Grants []string `json:"grants"`
}

// AccountOptionDataHandling holds the facts that an option states, each of which takes the place of
// the deployment's. An unset field leaves the deployment's value.
type AccountOptionDataHandling struct {
	StorageLocation string `json:"storageLocation,omitzero"`
	// RetentionDays is set without a value when the provider names no end for what it keeps under
	// the option.
	RetentionDays     Stated[int] `json:"retentionDays,omitzero"`
	TrainingUse       *bool       `json:"trainingUse,omitzero"`
	ZeroDataRetention *bool       `json:"zeroDataRetention,omitzero"`
	// SharedWith lists every company that receives request content under the option, empty when it
	// ends the sharing. Nil leaves the deployment's.
	SharedWith []string `json:"sharedWith,omitzero"`
	// Certifications lists the deployment's certifications that still cover its requests under the
	// option. Nil leaves the deployment's.
	Certifications []string `json:"certifications,omitzero"`
}

const eligibleSuffix = "-eligible"

// AppliedOptions returns, in the provider's order, the options among held that reach the
// deployment. An account holds one option of a group at most, so a credential that states several
// of one group, whether or not each reaches the deployment, states no fact that an account can
// have, and none of them applies.
func (d Deployment) AppliedOptions(held []string) []string {
	var applied []string
	for _, option := range d.AccountOptions {
		if !slices.Contains(held, option.ID) {
			continue
		}
		others := option.Group != nil && slices.ContainsFunc(held, func(id string) bool {
			return id != option.ID && d.optionGroups[id] == *option.Group
		})
		if !others {
			applied = append(applied, option.ID)
		}
	}
	return applied
}

// groupOptions gives each provider the group of each of its options that has one.
func groupOptions(providers map[string]compiledProvider) {
	for id, provider := range providers {
		provider.optionGroups = make(map[string]string)
		for _, option := range provider.AccountOptions {
			if option.Group != nil {
				provider.optionGroups[option.ID] = *option.Group
			}
		}
		providers[id] = provider
	}
}

// sameOptionNames says whether two states of a provider have the same account options in the same
// order.
func sameOptionNames(left, right compiledProvider) bool {
	return slices.EqualFunc(left.AccountOptions, right.AccountOptions, func(a, b AccountOption) bool {
		return a.ID == b.ID
	})
}

// missingOptions names, as the provider does, the options that the deployment requires when
// applied holds none of them. Each opens the deployment, as each of a provider's programs that
// covers a model does, so a credential serves the deployment when it holds one.
func (d Deployment) missingOptions(applied []string) (ids, names []string) {
	if slices.ContainsFunc(applied, func(held string) bool { return slices.Contains(d.RequiredAccountOptions, held) }) {
		return nil, nil
	}
	for _, id := range d.RequiredAccountOptions {
		name := id
		if i := slices.IndexFunc(d.AccountOptions, func(option AccountOption) bool { return option.ID == id }); i >= 0 {
			name = d.AccountOptions[i].Name
		}
		ids, names = append(ids, id), append(names, name)
	}
	return ids, names
}

// optionsKey names a set of applied options, so that pairs with equal options share a candidate.
func optionsKey(applied []string) string {
	return strings.Join(applied, " ")
}

// set puts each fact that the option states in the place of the deployment's, which hosting runs.
// The hosting receives every request already, so a list of recipients leaves it out, as the list of
// the deployment itself does.
func (o AccountOption) set(handling *DataHandling, hosting string) {
	effect := o.DataHandling
	if effect.StorageLocation != "" {
		handling.StorageLocation = effect.StorageLocation
	}
	if effect.RetentionDays.Set {
		handling.RetentionDays = nil
		if effect.RetentionDays.Value != nil {
			handling.RetentionDays = new(*effect.RetentionDays.Value)
		}
	}
	if effect.TrainingUse != nil {
		training := *effect.TrainingUse
		handling.TrainingUse = &training
	}
	if effect.ZeroDataRetention != nil {
		handling.ZeroDataRetention = *effect.ZeroDataRetention
	}
	if effect.SharedWith != nil {
		handling.SharedWith = slices.DeleteFunc(slices.Clone(effect.SharedWith), func(company string) bool { return company == hosting })
	}
	if effect.Certifications != nil {
		handling.Certifications = slices.Clone(effect.Certifications)
	}
}

// grant adds each granted certification whose -eligible entry the facts still list, so a hosted
// tool that an agreement does not cover, whose list leaves that entry out, also keeps the grant
// away.
func grant(handling *DataHandling, options []AccountOption) {
	for _, option := range options {
		for _, id := range option.Grants {
			if slices.Contains(handling.Certifications, id+eligibleSuffix) && !slices.Contains(handling.Certifications, id) {
				handling.Certifications = append(slices.Clone(handling.Certifications), id)
			}
		}
	}
	slices.SortFunc(handling.Certifications, func(a, b string) int {
		return slices.Index(policy.Certifications, a) - slices.Index(policy.Certifications, b)
	})
}

// optionsNamed returns the provider's options with the IDs that a deployment's record of a route
// lists, each as it is on that route.
func (p compiledProvider) optionsNamed(ids []string, routeID string) []AccountOption {
	options := make([]AccountOption, 0, len(ids))
	for _, option := range p.AccountOptions {
		if slices.Contains(ids, option.ID) && slices.Contains(option.Routes, routeID) {
			options = append(options, option)
		}
	}
	return options
}

// validateReachingOptions checks the account options that a deployment lists: each is an option of the
// provider that covers every route of the deployment, once, in the provider's order, each option that
// the deployment requires is among them, and with any one of them the deployment keeps the facts that
// every deployment must. The catalog's build decides which options reach a deployment.
func validateReachingOptions(owner string, deployment *compiledDeployment, provider compiledProvider) error {
	for _, routeID := range sortedRouteIDs(deployment) {
		options := provider.optionsNamed(deployment.AccountOptions, routeID)
		if !slices.EqualFunc(options, deployment.AccountOptions, func(option AccountOption, id string) bool { return option.ID == id }) {
			return fmt.Errorf("%s lists account options that do not cover route %s, in its provider's order", owner, routeID)
		}
		for _, option := range options {
			handling := deployment.DataHandling
			option.set(&handling, deployment.Hosting)
			if err := validateDeploymentDataHandling(owner+" with account option "+option.ID, handling); err != nil {
				return err
			}
		}
	}
	// A credential can hold only an option that reaches the deployment, so a required one that does
	// not would leave the deployment without any credential.
	for _, id := range deployment.RequiredAccountOptions {
		if !slices.Contains(deployment.AccountOptions, id) {
			return fmt.Errorf("%s requires account option %s, which does not reach it", owner, id)
		}
	}
	return nil
}

// validateAccountOptions checks what the gateway's own lookups need of a provider's options: each
// ID is one that a policy can name, its entries belong to one group, and one of them at most covers
// a route. The catalog's build owns every other rule of an option.
func validateAccountOptions(providerID string, provider compiledProvider) error {
	first := make(map[string]AccountOption, len(provider.AccountOptions))
	covered := make(map[string]bool)
	for _, option := range provider.AccountOptions {
		if !policy.ValidFieldValue("credential.accountOptions", option.ID) {
			return fmt.Errorf("provider %s account option %q has an invalid ID", providerID, option.ID)
		}
		if entry, ok := first[option.ID]; !ok {
			first[option.ID] = option
		} else if entry.Name != option.Name || !equalStrings(entry.Group, option.Group) {
			return fmt.Errorf("provider %s account option %s has entries with other names or groups", providerID, option.ID)
		}
		for _, route := range option.Routes {
			if covered[option.ID+" "+route] {
				return fmt.Errorf("provider %s account option %s covers route %s twice", providerID, option.ID, route)
			}
			covered[option.ID+" "+route] = true
		}
	}
	return nil
}
