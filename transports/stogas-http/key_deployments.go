package stogashttp

import (
	"errors"
	"net/http"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const keyDeploymentsPath = "/v1/key/deployments"

// keyDeployments lists the deployments that the credentials of a member's key can serve, so that a
// client offers only those. The gateway applies the rule that its plans apply
// (catalog.ServedDeployments), so no client copies it, and no policy takes part: a policy decides
// for one request, and the request's refusal says so.
func (s *Server) keyDeployments(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if credential.Token == nil || credential.Token.WorkloadIdentityID != "" {
		s.writeError(ctx, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "permission_denied", "message": "A key's deployments need a dashboard session", "type": "permission_denied"}})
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
	if len(fields) != 0 || ctx.request.URL.RawQuery != "" {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "Send an empty JSON object", "type": "invalid_request_error"}})
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	config, _, err := s.runtime.Billing().SimulationConfig(ctx.request.Context(), credential.Token, nil)
	if err != nil {
		s.writeBillingError(ctx, err)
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
	routing := keyRoutingInput(config, now, nil)
	deployments, ok := catalog.ServedDeployments(&routing, now)
	if !ok {
		s.writeCatalogError(ctx, catalog.ErrCatalogUnavailable)
		return
	}
	s.writeJSON(ctx, http.StatusOK, struct {
		Deployments []string `json:"deployments"`
	}{deployments})
}
