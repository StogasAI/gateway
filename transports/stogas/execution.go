package stogas

import (
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/location"
)

// A reply can say which model ran the request and where. The provider has read the prompt by then, so a reply
// that names another model or place than the deployment's reaches the client all the same, at the deployment's
// price. The call's record says what differs (billing.ProviderAttempt), the reply names the model that ran
// (ServedModel), and Control alerts the operators.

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
	// ActualLocation is the place that the reply names, and OtherLocation is set where the catalog
	// promises that the deployment runs elsewhere.
	ActualLocation string
	OtherLocation  bool
}

// Mismatch lists what of the execution differs from the deployment, in the words of the record.
func (e *Execution) Mismatch() []string {
	mismatch := []string{}
	if e.OtherModel != "" {
		mismatch = append(mismatch, "model")
	}
	if e.OtherLocation {
		mismatch = append(mismatch, "location")
	}
	return mismatch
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
func observeExecution(state *State, model string, tier *schemas.BifrostServiceTier, speed, place *string, routing schemas.RoutingInfo) {
	observeActualExecution(state, tier, speed)
	observeModel(state, model)
	observeFallbackModel(state, routing.ServerSideFallbackModel)
	observeLocation(state, place)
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

// observeLocation reads the place that a reply names. A value that the gateway cannot place satisfies only a
// promise that names no narrower location.
func observeLocation(state *State, place *string) {
	if state == nil || state.Resolution == nil || place == nil {
		return
	}
	reported := strings.ToLower(strings.TrimSpace(*place))
	if reported == "" {
		return
	}
	deployment := state.Resolution.Deployment
	state.ActualLocation = reported
	if !deployment.Locations.Within(reportedInferenceLocation(reported), deployment.DataHandling.ProcessingLocation) {
		state.OtherLocation = true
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

// reportedInferenceLocation maps a reported usage.inference_geo to a catalog location: global,
// the EU, or the country of a geography that the catalog's upstreams name.
func reportedInferenceLocation(reported string) string {
	switch reported {
	case "global":
		return location.World
	case "eu":
		return "eu"
	case "us", "jp", "au", "in", "ca":
		return strings.ToUpper(reported)
	}
	return location.Unknown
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
