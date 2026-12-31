package catalog

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// shown is a field that readers show and the gateway skips. Naming each one keeps decoding
// strict: a field that the gateway does not know refuses the catalog.
type shown struct{}

func (*shown) UnmarshalJSONFrom(decoder *jsontext.Decoder) error { return decoder.SkipValue() }

// decodeStrict decodes a file of a release, refusing any member that the gateway does not know.
func decodeStrict(data []byte, value any) error {
	return json.Unmarshal(data, value, json.RejectUnknownMembers(true))
}

// catalogRoot is a release's root: the places that data handling names, the companies that
// records name, a summary of every record, current or retired, the parts that hold the records
// that are not whole in it, the file of chain hashes, and the dated states.
type catalogRoot struct {
	Schema    string                  `json:"schema"`
	Locations map[string]locationNode `json:"locations"`
	Companies map[string]company      `json:"companies"`
	Summaries rootSummaries           `json:"summaries"`
	Parts     []rootPart              `json:"parts"`
	Chains    File                    `json:"chains"`
	Periods   shown                   `json:"periods"`
	Schedule  []rootState             `json:"schedule"`
}

// rootSummaries holds the authors and providers whole. The root lists the deployments beside their
// parts.
type rootSummaries struct {
	Authors   map[string]compiledAuthor   `json:"authors"`
	Groups    map[string]groupSummary     `json:"groups"`
	Models    map[string]summary          `json:"models"`
	Providers map[string]compiledProvider `json:"providers"`
	Routes    map[string]summary          `json:"routes"`
}

// summary is what the gateway reads of a model or route in the root: the part that holds it, which
// also says how Stogas serves it, the date that it retires, a model's aliases, which still name it
// once it retires, and what links it to the others: a model's author and groups, and a route's
// provider. The rest repeat the record.
type summary struct {
	Interface   shown `json:"interface"`
	Name        shown `json:"name"`
	ReleaseDate shown `json:"releaseDate"`
	Succeeds    shown `json:"succeeds"`

	Aliases        []string `json:"aliases"`
	AuthorID       string   `json:"authorId"`
	GroupIDs       []string `json:"groupIds"`
	Part           int      `json:"part"`
	ProviderID     string   `json:"providerId"`
	RetirementDate *string  `json:"retirementDate"`
}

// rootPart is a part as the root names it, with every deployment that it holds.
type rootPart struct {
	partFile
	Deployments []deploymentList `json:"deployments"`
}

// deploymentList holds the IDs of the deployments of a part that share their routes and their
// retirement date, by the model that each is of.
type deploymentList struct {
	Models         map[string][]string `json:"models"`
	RetirementDate *string             `json:"retirementDate"`
	RouteIDs       []string            `json:"routeIds"`
}

// groupSummary is what the gateway reads of a group: the groups that contain it. A model is in
// each group that it names and in every group that contains one of them, and a group serves and
// retires with its models.
type groupSummary struct {
	AuthorID       shown `json:"authorId"`
	Name           shown `json:"name"`
	RetirementDate shown `json:"retirementDate"`
	StogasByok     shown `json:"stogasByok"`
	StogasManaged  shown `json:"stogasManaged"`
	Type           shown `json:"type"`

	ParentIDs []string `json:"parentIds"`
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
	Name       shown `json:"name"`
	WebsiteURL shown `json:"websiteUrl"`

	HeadquarteredCountry string `json:"headquarteredCountry"`
}

// rootState is a dated state as the root lists it: when it starts, and the summaries that change
// then, as they are from then on. The parts hold the records that change.
type rootState struct {
	Start     string `json:"start"`
	Summaries struct {
		Authors   map[string]compiledAuthor   `json:"authors"`
		Groups    shown                       `json:"groups"`
		Models    shown                       `json:"models"`
		Providers map[string]compiledProvider `json:"providers"`
		Routes    shown                       `json:"routes"`
	} `json:"summaries"`
}

// catalogPart holds some of a release's models, routes and deployments, and those that change in
// each dated state that changes one, as they are from then on.
type catalogPart struct {
	Schema   string    `json:"schema"`
	Facts    partFacts `json:"facts"`
	Graph    partGraph `json:"graph"`
	Schedule []struct {
		Start string    `json:"start"`
		Graph partGraph `json:"graph"`
	} `json:"schedule"`
}

type partGraph struct {
	Models      map[string]compiledModel  `json:"models"`
	Routes      map[string]compiledRoute  `json:"routes"`
	Deployments map[string]partDeployment `json:"deployments"`
}

// partFacts holds each distinct value of the facts that the deployments of a part share. They name
// it by its position here, and no reader changes it.
type partFacts struct {
	AccountOptions   [][]string                       `json:"accountOptions"`
	Capabilities     []Capabilities                   `json:"capabilities"`
	DataHandling     []DataHandling                   `json:"dataHandling"`
	DocumentFormats  []DocumentFormats                `json:"documentFormats"`
	HostedTools      []map[HostedTool]HostedToolOffer `json:"hostedTools"`
	InputLimits      []InputLimits                    `json:"inputLimits"`
	InputModalities  [][]string                       `json:"inputModalities"`
	Pricing          []Pricing                        `json:"pricing"`
	ReasoningEfforts [][]string                       `json:"reasoningEfforts"`
	Sampling         []Sampling                       `json:"sampling"`
}

// partDeployment is a deployment as its part holds it, which names its shared facts by position.
type partDeployment struct {
	compiledDeployment
	AccountOptions position                       `json:"accountOptions"`
	DataHandling   position                       `json:"dataHandling"`
	Pricing        position                       `json:"pricing"`
	Routes         map[string]partDeploymentRoute `json:"routes"`
}

type partDeploymentRoute struct {
	Capabilities     position `json:"capabilities"`
	DocumentFormats  position `json:"documentFormats"`
	HostedTools      position `json:"hostedTools"`
	InputLimits      position `json:"inputLimits"`
	InputModalities  position `json:"inputModalities"`
	ReasoningEfforts position `json:"reasoningEfforts"`
	Sampling         position `json:"sampling"`
}

// position is the place of a value in one of the lists of partFacts, counted from one, so that a
// record which leaves one out names no value.
type position uint32

func (p *position) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	var index uint16
	if err := json.UnmarshalDecode(decoder, &index); err != nil {
		return err
	}
	*p = position(index) + 1
	return nil
}

// deployments gives each deployment of a graph the facts that it names.
func (f *partFacts) deployments(held map[string]partDeployment) (map[string]*compiledDeployment, error) {
	deployments := make(map[string]*compiledDeployment, len(held))
	for id, named := range held {
		deployment := named.compiledDeployment
		ok := fact(&deployment.AccountOptions, f.AccountOptions, named.AccountOptions) &&
			fact(&deployment.DataHandling, f.DataHandling, named.DataHandling) &&
			fact(&deployment.Pricing, f.Pricing, named.Pricing)
		deployment.Routes = make(map[string]compiledDeploymentRoute, len(named.Routes))
		for routeID, named := range named.Routes {
			var route compiledDeploymentRoute
			ok = ok && fact(&route.Capabilities, f.Capabilities, named.Capabilities) &&
				fact(&route.DocumentFormats, f.DocumentFormats, named.DocumentFormats) &&
				fact(&route.HostedTools, f.HostedTools, named.HostedTools) &&
				fact(&route.InputLimits, f.InputLimits, named.InputLimits) &&
				fact(&route.InputModalities, f.InputModalities, named.InputModalities) &&
				fact(&route.ReasoningEfforts, f.ReasoningEfforts, named.ReasoningEfforts) &&
				fact(&route.Sampling, f.Sampling, named.Sampling)
			deployment.Routes[routeID] = route
		}
		if !ok {
			return nil, fmt.Errorf("deployment %s names a fact that its part does not hold", id)
		}
		deployments[id] = &deployment
	}
	return deployments, nil
}

// fact sets a record's fact to the value at a position, or returns false where there is none.
func fact[T any](into *T, values []T, at position) bool {
	if at == 0 || int(at) > len(values) {
		return false
	}
	*into = values[at-1]
	return true
}

// catalogChains is a release's file of chain hashes: the hash of the chain of each deployment that
// Stogas serves on each of its routes, and those that change in each dated state that changes one.
type catalogChains struct {
	Schema   string      `json:"schema"`
	Graph    chainHashes `json:"graph"`
	Schedule []struct {
		Start string      `json:"start"`
		Graph chainHashes `json:"graph"`
	} `json:"schedule"`
}

// chainHashes holds the hash of each chain by deployment and route.
type chainHashes map[string]map[string]string

// compiledCatalog is a release as the gateway reads it at an instant: each place with the places
// that directly contain it, the companies, the graph with the hash of each of its chains, what each
// dated state changes of both, the day that each selector of a record that has retired retired, the
// models that the catalog lists by their names, and every path that the root summarizes, by model.
type compiledCatalog struct {
	Locations map[string][]string `json:"locations"`
	Companies map[string]company  `json:"companies"`
	Graph     compiledGraph       `json:"graph"`
	Chains    chainHashes         `json:"chains"`
	Schedule  []scheduleEntry     `json:"schedule"`
	Retired   map[string]string   `json:"retired"`
	Models    namespace           `json:"models"`
	// Unsupported holds each selector that names only what Stogas does not serve.
	Unsupported map[string]bool         `json:"unsupported"`
	Paths       map[string][]servedPath `json:"-"`
}

// servedPath is a deployment through one of its routes, current or retired, as the root
// summarizes it, with the date on which it stops serving, the earlier of the deployment's and the
// route's. A model or a route that no deployment uses has a path alone, which nothing serves.
type servedPath struct {
	policy.Path
	retirementDate *string
	// unsupported says that Stogas does not serve the path.
	unsupported bool
}

// A schedule entry lists every node that changes at Start, as it is from then on, and the hashes of
// each deployment whose chains change then, which a change to another node of the chain can do too.
// So each state is the one before it with what its entry lists.
type scheduleEntry struct {
	Start  time.Time     `json:"start"`
	Graph  compiledGraph `json:"graph"`
	Chains chainHashes   `json:"chains"`
}
