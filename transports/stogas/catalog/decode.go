package catalog

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"time"
)

// shown is a field that readers show and the gateway skips. Naming each one keeps decoding
// strict: a field that the gateway does not know refuses the catalog.
type shown struct{}

func (*shown) UnmarshalJSONFrom(decoder *jsontext.Decoder) error { return decoder.SkipValue() }

// decodeStrict decodes a file of a release, refusing any member that the gateway does not know.
// Records share each distinct price list that prices decodes, so a release decodes each once.
func decodeStrict(data []byte, value any, prices *json.Unmarshalers) error {
	return json.Unmarshal(data, value, json.RejectUnknownMembers(true), json.WithUnmarshalers(prices))
}

func sharedJSON[T any]() *json.Unmarshalers {
	pool := make(map[string]T)
	return json.UnmarshalFromFunc(func(decoder *jsontext.Decoder, destination *T) error {
		raw, err := decoder.ReadValue()
		if err != nil {
			return err
		}
		if existing, ok := pool[string(raw)]; ok {
			*destination = existing
			return nil
		}
		var value T
		if err := json.Unmarshal(raw, &value, json.RejectUnknownMembers(true)); err != nil {
			return err
		}
		pool[string(raw)] = value
		*destination = value
		return nil
	})
}

// catalogRoot is a release's root: the places that data handling names, the companies that
// records name, a summary of every record, current or retired, the parts that hold the records
// that are not whole in it, and the dated states.
type catalogRoot struct {
	Schema    string                  `json:"schema"`
	Locations map[string]locationNode `json:"locations"`
	Companies map[string]company      `json:"companies"`
	Summaries rootSummaries           `json:"summaries"`
	Parts     []PartFile              `json:"parts"`
	Periods   shown                   `json:"periods"`
	Schedule  []rootState             `json:"schedule"`
}

// rootSummaries holds the authors and providers whole.
type rootSummaries struct {
	Authors     map[string]compiledAuthor   `json:"authors"`
	Groups      map[string]groupSummary     `json:"groups"`
	Models      map[string]summary          `json:"models"`
	Providers   map[string]compiledProvider `json:"providers"`
	Routes      map[string]summary          `json:"routes"`
	Deployments map[string]summary          `json:"deployments"`
}

// summary is what the gateway reads of a model, route or deployment in the root: the part that
// holds it, the date that it retires, a model's aliases and the record's former IDs, which still
// name it once it retires, and what links it to the others: a model's author and groups, a
// route's provider, and a deployment's model and routes. The rest repeat the record.
type summary struct {
	AcceptedInterfaces shown `json:"acceptedInterfaces"`
	Interface          shown `json:"interface"`
	Name               shown `json:"name"`
	ReleaseDate        shown `json:"releaseDate"`
	Succeeds           shown `json:"succeeds"`

	Aliases        []string `json:"aliases"`
	AuthorID       string   `json:"authorId"`
	FormerIDs      []string `json:"formerIds"`
	GroupIDs       []string `json:"groupIds"`
	ModelID        string   `json:"modelId"`
	Part           int      `json:"part"`
	ProviderID     string   `json:"providerId"`
	RetirementDate *string  `json:"retirementDate"`
	RouteIDs       []string `json:"routeIds"`
	Serving
}

// groupSummary is what the gateway reads of a group: the groups that contain it, the IDs that it
// had, and the date on which it retires with its models. A model is in each group that it names
// and in every group that contains one of them.
type groupSummary struct {
	AuthorID shown `json:"authorId"`
	Name     shown `json:"name"`
	Notes    shown `json:"notes"`

	FormerIDs      []string `json:"formerIds"`
	ParentIDs      []string `json:"parentIds"`
	RetirementDate *string  `json:"retirementDate"`
	Serving
}

// locationNode is what the gateway reads of a location: the places that directly contain it.
// The countries that a region lists only explain what it covers, since the parents already say
// what holds each place, and a cloud region's ID already starts with its provider.
type locationNode struct {
	Countries shown `json:"countries"`
	Kind      shown `json:"kind"`
	Name      shown `json:"name"`
	Provider  shown `json:"provider"`

	ParentIDs []string `json:"parentIds"`
}

// company is what the gateway reads of a company: the country of its headquarters, which the
// authors and providers that name the company repeat.
type company struct {
	Name shown `json:"name"`

	HeadquarteredCountry string `json:"headquarteredCountry"`
}

// rootState is a dated state as the root lists it: when it starts, and the summaries that
// differ then. The parts hold the records that differ.
type rootState struct {
	Start     string `json:"start"`
	Summaries struct {
		Authors     map[string]compiledAuthor   `json:"authors"`
		Groups      shown                       `json:"groups"`
		Models      shown                       `json:"models"`
		Providers   map[string]compiledProvider `json:"providers"`
		Routes      shown                       `json:"routes"`
		Deployments shown                       `json:"deployments"`
	} `json:"summaries"`
}

// catalogPart holds some of a release's models, routes and deployments, and how they differ in
// each dated state that changes them.
type catalogPart struct {
	Schema   string    `json:"schema"`
	Graph    partGraph `json:"graph"`
	Schedule []struct {
		Start string    `json:"start"`
		Graph partGraph `json:"graph"`
	} `json:"schedule"`
}

type partGraph struct {
	Models      map[string]compiledModel       `json:"models"`
	Routes      map[string]compiledRoute       `json:"routes"`
	Deployments map[string]*compiledDeployment `json:"deployments"`
}

// compiledCatalog is a release as the gateway reads it at an instant: each place with the places
// that directly contain it, the companies, the graph, how each dated state changes it, the day that each
// selector of a record that has retired retired, and every path that the root summarizes.
type compiledCatalog struct {
	Locations map[string][]string `json:"locations"`
	Companies map[string]company  `json:"companies"`
	Graph     compiledGraph       `json:"graph"`
	Schedule  []scheduleEntry     `json:"schedule"`
	Retired   map[string]string   `json:"retired"`
	// Unsupported holds each selector that names only what Stogas does not serve.
	Unsupported map[string]bool `json:"unsupported"`
	Paths       []servedPath    `json:"-"`
	// GroupFormerIDs holds the former IDs of each group that has any, which keep naming it.
	GroupFormerIDs map[string][]string `json:"-"`
}

// servedPath is a deployment through one of its routes, current or retired, as the root
// summarizes it: what a model field can name of it, and the date on which it stops serving, the
// earlier of the deployment's and the route's. Groups hold every group that contains the model.
type servedPath struct {
	author, provider, route, model, deployment string
	groups                                     []string
	retirementDate                             *string
	// unsupported says that Stogas does not serve the deployment.
	unsupported bool
}

// A schedule entry lists every node that differs from the base graph from Start until the
// next entry starts.
type scheduleEntry struct {
	Start time.Time     `json:"start"`
	Graph compiledGraph `json:"graph"`
}
