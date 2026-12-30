package stogashttp

import (
	"net/http"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const keyOptionsPath = "/v1/key/options"

// keyOptions lists what requests of a member's key can use, so that a client offers only that: the
// deployments that its credentials serve, and the connection modes and key exchanges that its
// policies accept from every request. The gateway applies the rules that a request meets
// (catalog.ServedDeployments and the access lists), so no client copies them. What a policy decides
// for one request, such as by a rule, the request's refusal says.
func (s *Server) keyOptions(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if credential.Token == nil || credential.Token.WorkloadIdentityID != "" {
		s.writeError(ctx, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "permission_denied", "message": "A key's options need a dashboard session", "type": "permission_denied"}})
		return
	}
	fields, ok := s.decodeBody(ctx, credential)
	if !ok {
		return
	}
	defer func() { ctx.share.leave() }()
	if len(fields) != 0 || ctx.request.URL.RawQuery != "" {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "Send an empty JSON object", "type": "invalid_request_error"}})
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	ctx.share.leave()
	config, _, err := s.runtime.Billing().SimulationConfig(ctx.request.Context(), credential.Token, nil)
	if err != nil {
		s.writeBillingError(ctx, err)
		return
	}
	ctx.claims = config.Claims
	if !s.enterShare(ctx, shareOrganization(credential, config)) {
		return
	}
	now := time.Now().UTC()
	routing := simulatedRoutingInput(config, now, nil)
	deployments, ok := catalog.ServedDeployments(&routing, now)
	if !ok {
		s.writeCatalogError(ctx, catalog.ErrCatalogUnavailable)
		return
	}
	transports, keyExchanges, err := config.Config.Connections()
	if err != nil {
		s.writeCatalogError(ctx, err)
		return
	}
	s.writeJSON(ctx, http.StatusOK, struct {
		Deployments  []string `json:"deployments"`
		Transports   []string `json:"transports"`
		KeyExchanges []string `json:"keyExchanges"`
	}{deployments, transports, keyExchanges})
}
