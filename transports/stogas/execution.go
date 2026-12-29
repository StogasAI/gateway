package stogas

import (
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A reply can say which model ran the request. The provider has read the prompt by then, so a reply that names
// another model than the deployment's reaches the client all the same, at the deployment's price, and names the model
// that ran (ServedModel). The record keeps the provider's own name for it (billing.ProviderAttempt), which Control
// compares with what the deployment's earlier calls named.

// Execution is what a pair's reply says about its own execution.
type Execution struct {
	// ActualTier is the service tier that ran, which ExecutionDeployment prices.
	ActualTier string
	// ReservedCapacity is set when the reply says that the account's reserved capacity ran the
	// call (catalog.ReservedCapacity).
	ReservedCapacity bool
	// ActualModel is the model that the reply names, and OtherModel the one that it names although the
	// deployment runs another.
	ActualModel, OtherModel string
}

// ServedModel is the model that the client's reply names: the catalog's ID for the deployment's model, which the
// client can send, whatever its provider calls it, or the provider's name for another model that it ran.
func (s *State) ServedModel() string {
	switch {
	case s == nil || s.Resolution == nil:
		return ""
	case s.OtherModel != "":
		return s.OtherModel
	}
	return s.Resolution.Deployment.ModelID
}

// observeExecution reads what a reply, or an event of a stream, says about its own execution. Anthropic names a
// model that stepped in for the request's own in usage.
func observeExecution(state *State, model string, tier *schemas.BifrostServiceTier, speed *string, routing schemas.RoutingInfo) {
	observeActualExecution(state, tier, speed)
	observeModel(state, model)
	observeFallbackModel(state, routing.ServerSideFallbackModel)
}

func observeActualExecution(state *State, serviceTier *schemas.BifrostServiceTier, speed *string) {
	if state == nil || state.Resolution == nil {
		return
	}
	if reported := catalog.ReportedTier(state.Resolution.Provider, state.Resolution.Deployment, serviceTier, speed); reported != "" {
		state.ActualTier = reported
	}
	if catalog.ReservedCapacity(state.Resolution.Provider, state.Resolution.Deployment, serviceTier) {
		state.ReservedCapacity = true
	}
}

func observeModel(state *State, model string) {
	if state == nil || state.Resolution == nil {
		return
	}
	model = strings.TrimSpace(model)
	if state.Resolution.Provider == schemas.Azure {
		model = state.azureModel(model)
	}
	if model == "" {
		return
	}
	if !state.runsModel(model) {
		state.OtherModel = model
	}
	state.ActualModel = model
}

func observeFallbackModel(state *State, model *string) {
	if model != nil {
		observeModel(state, *model)
	}
}

// runsModel reports whether a model that a reply names is the deployment's.
func (s *State) runsModel(model string) bool {
	resolution := s.Resolution
	switch {
	case resolution.Provider == schemas.Azure:
		return !s.azureRunsOther(model)
	case resolution.Deployment.Hosting == catalog.HostingUnknown:
		// An operator that the catalog does not know names the model in its own terms, but runs one
		// model for a reply.
		return s.ActualModel == "" || s.ActualModel == model
	}
	expected := resolution.BareModel(strings.TrimSpace(resolution.ReportedModel()))
	return expected == "" || providerModelMatchesSelected(expected, resolution.BareModel(model))
}

// providerModelMatchesSelected accepts the selected model alone or with a revision date.
func providerModelMatchesSelected(expected, actual string) bool {
	if actual == expected {
		return true
	}
	prefix := expected + "-"
	return strings.HasPrefix(actual, prefix) && revisionDate(strings.TrimPrefix(actual, prefix))
}

// revisionDate reports whether value is a date as providers suffix it: YYYYMMDD or YYYY-MM-DD.
func revisionDate(value string) bool {
	if len(value) == 8 {
		return asciiDigits(value)
	}
	return len(value) == 10 && value[4] == '-' && value[7] == '-' &&
		asciiDigits(value[:4]) && asciiDigits(value[5:7]) && asciiDigits(value[8:])
}

func asciiDigits(value string) bool {
	if value == "" {
		return false
	}
	for index := range len(value) {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}
