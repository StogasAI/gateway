package stogashttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const policyReachPath = "/v1/policies/reach"

// policyReach lists, under each interface that the request names, the deployments that the key's
// requests reach when they name one and hold nothing else, sending no encryption keys.
// EncryptionKeys lists the labels of the registered keys that would reach more. Error is the error
// that every request of the key gets now, such as a deny period of its schedule, and then no
// interface lists any.
type policyReach struct {
	Deployments    map[string][]string `json:"deployments"`
	EncryptionKeys []string            `json:"encryptionKeys"`
	Error          *simulationError    `json:"error"`
}

// reachPolicy lists the deployments that a key that a dashboard user can see reaches through each
// interface, as a simulation of a request that names each one finds them, so the Playground offers
// only those. The dashboard never holds an organization's encryption keys, so its requests skip a
// pair whose credential or policy needs one, and so does this simulation; it names the keys that
// would reach the deployments it leaves out for that. It prepares no credential and calls no
// provider.
func (s *Server) reachPolicy(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if credential.Token == nil || credential.Token.WorkloadIdentityID != "" {
		s.writeError(ctx, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "permission_denied", "message": "Routing simulations need a dashboard session", "type": "permission_denied"}})
		return
	}
	fields, err := catalog.DecodeRequestBody(ctx.body, ctx.memory.admitJSON)
	if err != nil {
		if errors.Is(err, errRequestMemoryCapacity) {
			s.writeRequestMemoryCapacity(ctx)
			return
		}
		s.writeCatalogError(ctx, err)
		return
	}
	var interfaces []string
	valid := ctx.request.URL.RawQuery == "" && len(fields) == 1 && fields["interfaces"] != nil
	valid = valid && json.Unmarshal(fields["interfaces"], &interfaces) == nil && len(interfaces) > 0
	routes := make([]catalog.Route, 0, len(interfaces))
	for i, name := range interfaces {
		route, known := catalog.RouteForInterface(name)
		valid = valid && known && !slices.Contains(interfaces[:i], name)
		routes = append(routes, route)
	}
	if !valid {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "Provide interfaces as a list of chat_completions, responses and messages, each once", "type": "invalid_request_error"}})
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	config, _, err := s.runtime.Billing().SimulationConfig(ctx.request.Context(), credential.Token, nil)
	if errors.Is(err, billing.ErrInvalidAPIKey) || errors.Is(err, billing.ErrDashboardKeyDenied) ||
		errors.Is(err, billing.ErrGatewayUnavailable) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		s.writeBillingError(ctx, err)
		return
	}
	result := policyReach{Deployments: map[string][]string{}, EncryptionKeys: []string{}}
	// Requests get the same error, so it is the result.
	if err != nil {
		public := stogas.PublicBillingErrorFor(err)
		result.Error = &simulationError{Code: public.Code, Message: public.Message}
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	ctx.claims = config.Claims
	ticket, ok := s.enterShare(ctx, shareOrganization(credential, config))
	if !ok {
		return
	}
	defer ticket.leave()
	defer ticket.chargeSince(time.Now())
	now := time.Now().UTC()
	// The Playground sends its requests as it sends this one: from the same client, in the same
	// encrypted session and with the same dashboard token. So the key's access lists refuse them
	// exactly when they refuse this request.
	client, transport, keyExchange := s.client(ctx), ctx.transport(), ctx.keyExchange()
	authentication, issuer := credential.authentication()
	var refused error
	if config.Config.DeniedAt(now) {
		refused = catalog.ErrScheduleDenied
	} else if refusal := config.Config.ClientRefusal(client); refusal != policy.Admitted {
		refused = catalog.ClientDenied(client, refusal)
	} else if config.Config.TransportDenied(transport) {
		refused = catalog.TransportDenied(transport)
	} else if config.Config.KeyExchangeDenied(keyExchange) {
		refused = catalog.KeyExchangeDenied(keyExchange)
	} else if refusal, denied := catalog.AuthenticationRefusal(config.Config, authentication, issuer); denied {
		refused = refusal
	}
	if refused != nil {
		public := catalog.PublicError(refused)
		result.Error = &simulationError{Code: public.Code, Message: public.Message}
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	routing := keyRoutingInput(config, now, nil)
	routing.Client, routing.Transport, routing.KeyExchange = client, transport, keyExchange
	routing.Authentication, routing.WorkloadIssuer = authentication, issuer
	routing.CheckRoots = func(pairs []catalog.PlannedPair, _ bool) error {
		ids, err := neededRoots(config, pairs)
		if err == nil {
			err = customerkey.MissingLabels(config.EncryptionKeys, nil, ids...)
		}
		return err
	}
	reached, labels, err := catalog.ReachableDeployments(routing, routes)
	if public := catalog.PublicError(err); public.Code == "policy_work_limit_exceeded" {
		// The key's policies cost too much to list what it reaches, which is the key's own state.
		result.Error = &simulationError{Code: public.Code, Message: public.Message}
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	if err != nil {
		s.writeCatalogError(ctx, err)
		return
	}
	for i, name := range interfaces {
		result.Deployments[name] = reached[routes[i]]
	}
	if labels != nil {
		result.EncryptionKeys = labels
	}
	s.writeJSON(ctx, http.StatusOK, result)
}
