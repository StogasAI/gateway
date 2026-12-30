package stogas

import (
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A reply can say which tier, model and place ran the request. The provider has read the prompt by then, so whatever ran
// reaches the client, and everything after the call follows the deployment that ran (ExecutionDeployment): the charge,
// the request record, the receipt and the model that the reply names.

// Execution is what a pair's reply says about its own execution.
type Execution struct {
	// ActualTier is the service tier that ran, and ActualGeo the geography, which only Claude's replies report.
	ActualTier, ActualGeo string
	// ReservedCapacity is set when the reply says that the account's reserved capacity ran the
	// call (catalog.ReservedCapacity).
	ReservedCapacity bool
	// ActualModel is the model that the reply names, and OtherModel the one that it names although the
	// deployment runs another.
	ActualModel, OtherModel string
}

// ExecutionDeployment returns the deployment that ran the request: the one that the request resolved to, or the one that
// the reply names in its place (catalog.ResolvedRequest.RanDeployment).
func ExecutionDeployment(state *State) catalog.Deployment {
	if state == nil || state.Resolution == nil {
		return catalog.Deployment{}
	}
	return state.Resolution.RanDeployment(catalog.Ran{Tier: state.ActualTier, Geo: state.ActualGeo, Model: state.OtherModel})
}

// ServedModel is the model that the client's reply names: the catalog's ID for the model that ran, which the client can
// send, whatever its provider calls it, or the provider's name of a model that the catalog does not offer there.
func (s *State) ServedModel() string {
	if s == nil || s.Resolution == nil {
		return ""
	}
	chosen := s.Resolution.Deployment.ModelID
	if s.OtherModel == "" {
		return chosen
	}
	if ran := ExecutionDeployment(s).ModelID; ran != chosen {
		return ran
	}
	return s.OtherModel
}

// observeExecution reads what a reply, or an event of a stream, says about its own execution. Anthropic names a
// model that stepped in for the request's own in usage.
func observeExecution(state *State, model string, tier *schemas.BifrostServiceTier, speed, geo *string, routing schemas.RoutingInfo) {
	observeActualExecution(state, tier, speed, geo)
	observeModel(state, model)
	observeFallbackModel(state, routing.ServerSideFallbackModel)
}

func observeActualExecution(state *State, serviceTier *schemas.BifrostServiceTier, speed, geo *string) {
	if state == nil || state.Resolution == nil {
		return
	}
	if reported := catalog.ReportedTier(state.Resolution.Provider, state.Resolution.Deployment, serviceTier, speed); reported != "" {
		state.ActualTier = reported
	}
	// Claude says not_available for a model that runs wherever Anthropic has capacity.
	if geo != nil && *geo != "" && *geo != "not_available" {
		state.ActualGeo = *geo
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
	return resolution.RunsModel(model)
}
