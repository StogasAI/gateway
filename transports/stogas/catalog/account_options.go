package catalog

import (
	"fmt"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// AccountOption is one thing about a customer's account with a provider that changes how the
// provider handles requests: an agreement, a setting, or a place for stored content. The catalog
// states the facts of an account that changed nothing, and an option states what it changes. It
// never changes the upstream, a price, a limit or a TEE fact, which are a deployment's.
type AccountOption struct {
	ID string `json:"id"`
	// FormerIDs are IDs that the option had in published catalogs, which credentials and
	// policies keep naming it by.
	FormerIDs []string `json:"formerIds"`
	Name      string   `json:"name"`
	// RetirementDate is the day after which no deployment that the option reaches serves. Readers
	// stop offering the option then; the gateway needs no date, since those deployments retire.
	RetirementDate shown `json:"retirementDate"`
	// StogasByok is false when Stogas serves none of the deployments that the option reaches with
	// a customer's credential. Readers stop offering the option; the gateway routes to none of
	// those deployments.
	StogasByok shown `json:"stogasByok"`
	// Group names a setting with several values: a credential holds one option of a group at most.
	Group *string `json:"group"`
	// Routes are the provider's routes whose requests the option covers.
	Routes       []string                  `json:"routes"`
	DataHandling AccountOptionDataHandling `json:"dataHandling"`
	// Grants are the certifications that hold once the account has taken the option up, each for
	// a deployment that lists the entry with the suffix -eligible.
	Grants []string `json:"grants"`
}

// AccountOptionDataHandling holds the facts that an option sets, each as a whole value. An unset
// field leaves the deployment's value.
type AccountOptionDataHandling struct {
	StorageLocation   string `json:"storageLocation,omitzero"`
	RetentionDays     *int   `json:"retentionDays,omitzero"`
	TrainingUse       *bool  `json:"trainingUse,omitzero"`
	ZeroDataRetention *bool  `json:"zeroDataRetention,omitzero"`
	// SharedWith lists the companies that receive request content under the option, which join
	// the deployment's.
	SharedWith []string `json:"sharedWith,omitzero"`
}

// HeldOption is an account option that a credential holds.
type HeldOption = billing.HeldOption

const eligibleSuffix = "-eligible"

// AppliedOptions returns, in the provider's order and by their current IDs, the options among
// held that reach the deployment. A credential can hold an option by a former ID. An account holds
// one option of a group at most, so a credential that states several of one group states no fact
// that an account can have, and none of them applies.
func (d Deployment) AppliedOptions(held []HeldOption) []HeldOption {
	var applied []HeldOption
	var groups []*string
	for _, option := range d.AccountOptions {
		if i := slices.IndexFunc(held, func(h HeldOption) bool {
			return h.ID == option.ID || slices.Contains(option.FormerIDs, h.ID)
		}); i >= 0 {
			applied = append(applied, HeldOption{ID: option.ID, Declared: held[i].Declared})
			groups = append(groups, option.Group)
		}
	}
	stated := make(map[string]int)
	for _, group := range groups {
		if group != nil {
			stated[*group]++
		}
	}
	kept := applied[:0]
	for i, option := range applied {
		if groups[i] == nil || stated[*groups[i]] == 1 {
			kept = append(kept, option)
		}
	}
	return kept
}

// sameOptionNames says whether two states of a provider have the same account options in the same
// order, with the same former IDs.
func sameOptionNames(left, right compiledProvider) bool {
	return slices.EqualFunc(left.AccountOptions, right.AccountOptions, func(a, b AccountOption) bool {
		return a.ID == b.ID && slices.Equal(a.FormerIDs, b.FormerIDs)
	})
}

// missingOptions names, as the provider does, the options that the deployment requires when
// applied holds none of them. Each opens the deployment, as each of a provider's programs that
// covers a model does, so a credential serves the deployment when it holds one.
func (d Deployment) missingOptions(applied []HeldOption) (ids, names []string) {
	if slices.ContainsFunc(applied, func(held HeldOption) bool { return slices.Contains(d.RequiredAccountOptions, held.ID) }) {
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
func optionsKey(applied []HeldOption) string {
	var key strings.Builder
	for _, option := range applied {
		key.WriteString(option.ID)
		if option.Declared {
			key.WriteByte('!')
		}
		key.WriteByte(' ')
	}
	return key.String()
}

// set writes the facts that the option sets over those of a deployment that hosting runs. The
// hosting receives every request already, so an option that shares content with it adds nothing.
func (o AccountOption) set(handling *DataHandling, hosting string) {
	effect := o.DataHandling
	if effect.StorageLocation != "" {
		handling.StorageLocation = effect.StorageLocation
	}
	if effect.RetentionDays != nil {
		days := *effect.RetentionDays
		handling.RetentionDays = &days
	}
	if effect.TrainingUse != nil {
		training := *effect.TrainingUse
		handling.TrainingUse = &training
	}
	if effect.ZeroDataRetention != nil {
		handling.ZeroDataRetention = *effect.ZeroDataRetention
	}
	if shared := slices.DeleteFunc(slices.Clone(effect.SharedWith), func(company string) bool { return company == hosting }); len(shared) > 0 {
		handling.SharedWith = slices.Compact(slices.Sorted(slices.Values(slices.Concat(handling.SharedWith, shared))))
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

// optionsNamed returns the provider's options with the IDs that a deployment's route record lists.
func (p compiledProvider) optionsNamed(ids []string) []AccountOption {
	var options []AccountOption
	for _, option := range p.AccountOptions {
		if slices.Contains(ids, option.ID) {
			options = append(options, option)
		}
	}
	return options
}

// validateReachingOptions checks the account options that the route record of a deployment that
// hosting runs lists: each is an option of the provider, once, in the provider's order, each
// option that the deployment requires is among them, and with any one of them the record keeps the
// facts that every record must. The catalog's build decides which options reach a record.
func validateReachingOptions(owner string, required []string, record compiledDeploymentRoute, provider compiledProvider, hosting string) error {
	options := provider.optionsNamed(record.AccountOptions)
	if !slices.EqualFunc(options, record.AccountOptions, func(option AccountOption, id string) bool { return option.ID == id }) {
		return fmt.Errorf("%s lists account options that are not its provider's, in its provider's order", owner)
	}
	// A credential can hold only an option that reaches the record, so a required one that does
	// not would leave the deployment without any credential.
	for _, id := range required {
		if !slices.Contains(record.AccountOptions, id) {
			return fmt.Errorf("%s requires account option %s, which does not reach it", owner, id)
		}
	}
	for _, option := range options {
		handling := record.DataHandling
		option.set(&handling, hosting)
		if err := validateDeploymentDataHandling(owner+" with account option "+option.ID, handling); err != nil {
			return err
		}
	}
	return nil
}

// optionNames holds what validateAccountOptions has read of earlier providers' options: the former
// IDs of each option ID, and the option ID that each name stands for.
type optionNames struct {
	formerIDs map[string][]string
	ids       map[string]string
}

// validateAccountOptions checks what the gateway's own lookups need of a provider's options: each
// ID and former ID is one that a policy can name, once for the provider. Providers share option
// IDs, and a policy or a credential names an option once for all of them, so each name stands for
// one option ID and options that share an ID share their former IDs. The catalog's build owns
// every other rule of an option.
func validateAccountOptions(providerID string, provider compiledProvider, names optionNames) error {
	seen := make(map[string]bool, len(provider.AccountOptions))
	for _, option := range provider.AccountOptions {
		if len(option.FormerIDs) > maxAliasesPerNode {
			return fmt.Errorf("provider %s account option %s has too many former IDs", providerID, option.ID)
		}
		if earlier, ok := names.formerIDs[option.ID]; ok && !slices.Equal(earlier, option.FormerIDs) {
			return fmt.Errorf("provider %s lists other former IDs of account option %s than another provider does", providerID, option.ID)
		}
		names.formerIDs[option.ID] = option.FormerIDs
		for _, name := range append([]string{option.ID}, option.FormerIDs...) {
			if !policy.ValidFieldValue("credential.accountOptions", name) || seen[name] {
				return fmt.Errorf("provider %s account option %q has an invalid or repeated ID", providerID, name)
			}
			seen[name] = true
			if other, ok := names.ids[name]; ok && other != option.ID {
				return fmt.Errorf("account option name %s stands for both %s and %s", name, other, option.ID)
			}
			names.ids[name] = option.ID
		}
	}
	return nil
}
