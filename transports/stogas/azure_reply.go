package stogas

import (
	"context"
	"regexp"
	"strings"
	"sync"

	"github.com/maximhq/bifrost/core/schemas"
)

// A customer states which model and version each of their Azure deployments runs, and nothing
// reads their account to confirm it. Azure can change a deployment in place: it upgrades the
// version of a deployment whose upgrade option allows it, and its owner can put another model
// under the same name. A reply that names the model is the only proof of what ran, so a reply
// that names another model than the target declares, or a version that the catalog's deployment
// does not list, stops the target. The request that found it is delivered and charged as its hold
// priced it, because the reply had already run. Every gateway's next hold refuses the target
// (billing.Service.StopAzureTarget), the dashboard shows what the reply named, and the owner
// starts the target again by saving the credential's targets. Nothing moves a target to another
// model by itself.
//
// A reply that names no model proves nothing, and the target keeps serving: Claude's reply names
// the model without its version, and some models' replies name neither.

// azureVersionedModel is the form in which Azure names a served model: the model's name, a hyphen,
// and its version, which is a date or a number.
var azureVersionedModel = regexp.MustCompile(`^.+-(?:\d{4}-\d{2}-\d{2}|\d+)$`)

// azureServedOther reports whether served, the model that an Azure reply names, is another model
// than the declared one or a version that the catalog's deployment does not list. Each listed
// version has the same weights at the same meters, so a target that Azure upgraded to one of them
// keeps serving. Only a name in Azure's own form is proof: a reply that names the model without a
// version, as Claude's does, or in a form that Azure adopts later, changes nothing, so a change of
// Azure's naming cannot stop every target.
func azureServedOther(name string, versions []string, served string) bool {
	served = strings.TrimSpace(served)
	if served == "" || strings.EqualFold(served, name) {
		return false
	}
	for _, version := range versions {
		if strings.EqualFold(served, name+"-"+version) {
			return false
		}
	}
	return azureVersionedModel.MatchString(served)
}

// azureStops holds the targets that this gateway stopped, so that the requests in flight on a
// target write its stop once.
type azureStops struct {
	mu      sync.Mutex
	stopped map[string]struct{}
}

// azureStopsLimit bounds the set. Past it the set starts again, which costs at most one more write
// for a target that requests still reach.
const azureStopsLimit = 4096

// claim reports whether the caller is the first to stop the target.
func (s *azureStops) claim(bindingID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, found := s.stopped[bindingID]; found {
		return false
	}
	if s.stopped == nil || len(s.stopped) >= azureStopsLimit {
		s.stopped = make(map[string]struct{})
	}
	s.stopped[bindingID] = struct{}{}
	return true
}

func (s *azureStops) release(bindingID string) {
	s.mu.Lock()
	delete(s.stopped, bindingID)
	s.mu.Unlock()
}

var stoppedAzureTargets azureStops

// stopMismatchedAzureTarget stops the Azure target of a request whose reply named another model
// than the target declares. The write runs beside the request's settlement and outlives the
// request. A write that fails is tried again by the next such reply.
func stopMismatchedAzureTarget(billing billingAuthorizer, state *State, served string) {
	if state.Resolution == nil || state.Resolution.Provider != schemas.Azure || state.Authorization.AzureBinding == nil {
		return
	}
	binding := state.Authorization.AzureBinding
	// An Instant project names no deployment: Azure chooses what runs each of its models, so its
	// owner declared nothing that a reply can contradict.
	if binding.DeploymentType == azureInstant {
		return
	}
	// The hold bound a version that the deployment lists (billingUpstreamTarget).
	if !azureServedOther(binding.ModelName, state.Resolution.Deployment.Upstream.ModelVersions, served) || !stoppedAzureTargets.claim(binding.ID) {
		return
	}
	organizationID, requestID := state.Authorization.OrganizationID, state.Authorization.RequestID
	observed := strings.TrimSpace(served)
	go func() {
		event := operationalLogEvent{Event: "azure_target_stopped", ReasonCode: "reply_named_another_model", RequestID: requestID, Severity: "warn"}
		if err := billing.StopAzureTarget(context.Background(), organizationID, binding.ID, observed); err != nil {
			stoppedAzureTargets.release(binding.ID)
			event = operationalLogEvent{Event: "azure_target_stop_failed", ErrorType: safeOperationalErrorType(err), RequestID: requestID, Severity: "error"}
		}
		writeOperationalLog(event)
	}()
}
