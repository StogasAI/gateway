package catalog

import (
	"encoding/json"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// SimulatedCall is a deployment and a credential that a simulated request calls.
type SimulatedCall struct {
	Provider   schemas.ModelProvider
	Deployment Deployment
	Credential int
	// Retries is how many more calls the pair gets after a failure that another call can fix.
	Retries int
}

// SimulateRouting plans a Responses request whose Fields hold no input, and returns what it calls while a server
// error ends every call: its first pair, and then its fallbacks in their order. It prepares no credential, opens no
// encrypted content and calls no provider. Conditions read the input's arrival, and no access list checks it, because
// a simulation runs from a dashboard and not from the client that sends the request.
func SimulateRouting(input RequestInput) ([]SimulatedCall, error) {
	input.now, input.policyBudget, input.simulated = time.Now().UTC(), policy.NewCELBudget(), true
	input.state = stateAt(input.now)
	// An empty text stands in for the input.
	input.Fields["input"] = json.RawMessage(`[{"role":"user","content":""}]`)
	plan, err := planInputRoutes(input, RouteResponses)
	if err != nil {
		return nil, err
	}
	var calls []SimulatedCall
	for plan.hasNext() {
		pair := plan.call()
		call := SimulatedCall{Provider: pair.candidate.Provider, Deployment: pair.candidate.Deployment, Credential: pair.index}
		if config := pair.candidate.policy.Config; config != nil {
			call.Retries = config.Routing.Retries
		}
		calls = append(calls, call)
		plan.fail(DeploymentFailure, billing.RefusedBy{})
	}
	return calls, nil
}
