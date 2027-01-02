package stogashttp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const policySimulationPath = "/v1/policies/simulate"

// simulationRequest asks what a Responses request with a prompt alone would call.
type simulationRequest struct {
	// Model is the request's model, or empty for a request that names none.
	Model string
	// Policy is a draft that stands in for the saved policy of its scope and ID.
	Policy *billing.PolicyValidationSource
}

// policySimulation lists the calls that the request makes while a server error ends each of them, the first
// one and then its fallbacks, or holds the error that the request gets.
type policySimulation struct {
	Calls []simulatedCall  `json:"calls"`
	Error *simulationError `json:"error"`
}

// simulatedCall names what it calls as the attempts of a request's record do.
type simulatedCall struct {
	Provider   schemas.ModelProvider `json:"provider"`
	Deployment string                `json:"deployment"`
	Chain      string                `json:"chain"`
	// Byok is the ID of the customer's credential, or nil for a credential of ours.
	Byok    *string `json:"byok"`
	Retries int     `json:"retries"`
}

type simulationError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// billingSimulationError returns the code and the message that a request gets for a billing error.
func billingSimulationError(err error) *simulationError {
	public := stogas.PublicBillingErrorFor(err)
	return &simulationError{Code: billing.NormalizeStogasErrorCode(public.Code, public.StatusCode), Message: public.Message}
}

// routingSimulationError returns the code and the message that a request gets for a routing error.
func routingSimulationError(err error) *simulationError {
	public := catalog.PublicError(err)
	return &simulationError{Code: billing.NormalizeStogasErrorCode(public.Code, public.StatusCode), Message: public.Message}
}

// readSimulationRequest reads the decoded fields of a body.
func readSimulationRequest(fields map[string]json.RawMessage) (input simulationRequest, valid bool) {
	for name, raw := range fields {
		var target any
		switch name {
		case "model":
			target = &input.Model
		case "policy":
			target = &input.Policy
		default:
			return input, false
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) != nil {
			return input, false
		}
	}
	draft := input.Policy
	return input, draft == nil || draft.Scope.Valid() && draft.ID != "" && len(draft.ID) <= 64 && len(draft.Config) > 0
}

// simulatePolicy runs routing for a key that a dashboard user can see, with a
// policy draft in place of its saved policy. It prepares no credential and
// calls no provider.
func (s *Server) simulatePolicy(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if credential.Token == nil || credential.Token.WorkloadIdentityID != "" {
		s.writeError(ctx, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "permission_denied", "message": "Routing simulations require a dashboard session.", "type": "permission_denied"}})
		return
	}
	fields, ok := s.decodeBody(ctx, credential)
	if !ok {
		return
	}
	defer func() { ctx.share.leave() }()
	input, ok := readSimulationRequest(fields)
	if !ok || ctx.request.URL.RawQuery != "" {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "Send only 'model', a string, and 'policy', with 'scope', 'id' and 'config'. Both are optional.", "type": "invalid_request_error"}})
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	ctx.share.leave()
	config, applied, err := s.runtime.Billing().SimulationConfig(ctx.request.Context(), credential.Token, input.Policy)
	if errors.Is(err, billing.ErrInvalidAPIKey) || errors.Is(err, billing.ErrDashboardKeyDenied) || errors.Is(err, billing.ErrRateLimit) ||
		errors.Is(err, billing.ErrGatewayUnavailable) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		s.writeBillingError(ctx, err)
		return
	}
	refuse := func(refusal *simulationError) {
		s.writeJSON(ctx, http.StatusOK, policySimulation{Calls: []simulatedCall{}, Error: refusal})
	}
	switch {
	case input.Policy != nil && !applied:
		refuse(&simulationError{Code: "policy_not_applied", Message: "This policy does not apply to the key."})
		return
	case err != nil: // Requests get the same error, so it is the simulation's result.
		refuse(billingSimulationError(err))
		return
	}
	ctx.claims = config.Claims
	if !s.enterShare(ctx, shareOrganization(credential, config)) {
		return
	}
	now := time.Now().UTC()
	routing := simulatedRoutingInput(config, now)
	// Conditions read this request's own country and connection, and the key's secret as the method.
	routing.Arrival, routing.Pause = s.arrival(ctx, credential), ctx.share.pause
	routing.Arrival.Authentication = policy.AuthenticationSecret
	routing.OrderCredentials = orderByWeight(config)
	// The simulated request sends every registered encryption key.
	routing.CheckRoots = func(pairs []catalog.PlannedPair, _ bool) error {
		if _, err := neededRoots(config, pairs); err != nil {
			return publicCatalogError(err)
		}
		return nil
	}
	routing.Fields = map[string]json.RawMessage{}
	if input.Model != "" {
		routing.Fields["model"], _ = json.Marshal(input.Model)
	}
	calls, err := catalog.SimulateRouting(routing)
	if cancelledLocally(err) {
		return
	}
	if err != nil {
		refuse(routingSimulationError(err))
		return
	}
	result := policySimulation{Calls: make([]simulatedCall, len(calls))}
	for i, call := range calls {
		result.Calls[i] = simulatedCall{Provider: call.Provider, Deployment: call.Deployment.ID, Chain: call.Deployment.ChainHash, Retries: call.Retries}
		if id := config.Credentials[string(call.Provider)][call.Credential].ID; id != "" {
			result.Calls[i].Byok = &id
		}
	}
	s.writeJSON(ctx, http.StatusOK, result)
}

// simulatedRoutingInput is the routing input of a key's simulated requests at now: every credential in
// assignment order, and the policy that each one adds.
func simulatedRoutingInput(config *billing.KeyConfigSnapshot, now time.Time) catalog.RequestInput {
	input := routingInput(config, now)
	input.AvailableCredentials = map[string][]int{}
	for provider, selections := range config.Credentials {
		for index := range selections {
			input.AvailableCredentials[provider] = append(input.AvailableCredentials[provider], index)
		}
	}
	input.CredentialPolicy = func(provider schemas.ModelProvider, index int) (catalog.RequestPolicy, error) {
		selected, err := config.SimulatedPolicyForCredential(string(provider), index, now)
		if err != nil {
			return catalog.RequestPolicy{}, publicCatalogError(err)
		}
		return catalog.RequestPolicy{Config: selected.Config, Versions: selected.Versions}, nil
	}
	return input
}

// orderByWeight orders the credentials of a balanced list by weight, the one that most often comes
// first at the top. A request draws its order instead.
func orderByWeight(config *billing.KeyConfigSnapshot) func(schemas.ModelProvider, []int, func() uint64) []int {
	return func(provider schemas.ModelProvider, indexes []int, _ func() uint64) []int {
		selections := config.Credentials[string(provider)]
		weight := func(index int) int {
			if index < len(selections) && selections[index].Weight != nil {
				return *selections[index].Weight
			}
			return 0
		}
		ordered := slices.Clone(indexes)
		slices.SortStableFunc(ordered, func(a, b int) int { return cmp.Compare(weight(b), weight(a)) })
		return ordered
	}
}

// publicCatalogError gives routing a billing error with the public error that requests get.
func publicCatalogError(err error) error {
	public := stogas.PublicBillingErrorFor(err)
	return errors.Join(err, catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message, RefusedBy: refusedBy(err)})
}
