package stogashttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// Control uses a secret before it stores the secret through these paths, checks a stored
// credential, and lists the deployments of a stored Azure credential's resource, so every call to a
// provider comes from the fleet's addresses. It also asks which deployments a credential reaches, so
// that routing's rule has no copy. Control sends the grant that it signed for the one use as the API
// key, and a new secret as its owner entered it, or what the credential's owner states about it, or
// for the other uses an empty object. No log or error may repeat what such a request holds.
const (
	storedByokProbePath            = "/v1/byok/stored/probe"
	storedByokCheckPath            = "/v1/byok/stored/check"
	storedByokAzureDeploymentsPath = "/v1/byok/stored/azure-deployments"
	storedByokReachPath            = "/v1/byok/stored/reach"
	// A secret of the largest size that Control takes, escaped as JSON, and its target fit with room
	// to spare.
	storedByokMaxBody = 16 << 10
	// Control bounds a credential's model access to 150,000 characters.
	storedByokReachMaxBody = 256 << 10
)

func isStoredByokPath(path string) bool {
	return path == storedByokProbePath || path == storedByokCheckPath || path == storedByokAzureDeploymentsPath || path == storedByokReachPath
}

func (s *Server) probeStoredByok(ctx *requestContext) {
	useStoredByok(s, ctx, s.runtime.ProbeStoredByok)
}

func (s *Server) checkStoredByok(ctx *requestContext) {
	useStoredByok(s, ctx, func(call context.Context, grant *billing.StoredByokGrant, _ struct{}) (*stogas.StoredByokCheck, error) {
		return s.runtime.CheckStoredByok(call, grant)
	})
}

func (s *Server) listStoredAzureDeployments(ctx *requestContext) {
	useStoredByok(s, ctx, func(call context.Context, grant *billing.StoredByokGrant, _ struct{}) (*stogas.AzureDeploymentList, error) {
		return s.runtime.ListStoredAzureDeployments(call, grant)
	})
}

// useStoredByok answers a request with what the use of a credential that its grant allows gave.
func useStoredByok[Request, Result any](
	s *Server, ctx *requestContext, use func(context.Context, *billing.StoredByokGrant, Request) (Result, error),
) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	var request Request
	if !s.decodeStoredByokRequest(ctx, storedByokMaxBody, &request) {
		return
	}
	if s.runtime == nil || credential.Stored == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	result, err := use(ctx.request.Context(), credential.Stored, request)
	if err != nil {
		s.writeBillingError(ctx, err)
		return
	}
	s.writeJSON(ctx, http.StatusOK, result)
}

// storedByokReachRequest is what the owner of a credential states about it, saved or still in a form:
// the target of an AWS or Google Cloud credential with the Regions that its account may call, the
// other account options that the account holds, and the models that it can call.
type storedByokReachRequest struct {
	Target         *billing.CloudTarget `json:"target"`
	AccountOptions []string             `json:"accountOptions"`
	ModelAccess    *policy.NodeLists    `json:"modelAccess"`
}

// Why a credential does not reach a deployment: the company that runs it or the credential's
// Regions, into which a target divides, or what routing calls the reason.
const (
	reachHosting = "hosting"
	reachRegion  = "region"
)

// storedByokReachDeployment is a deployment that Stogas serves with a customer's credential of the
// provider.
type storedByokReachDeployment struct {
	ID string `json:"id"`
	// Reason names what keeps the credential from the deployment, and is absent when nothing does.
	Reason string `json:"reason,omitempty"`
	// Hosting names the company that runs a deployment which the credential misses for it.
	Hosting string `json:"hosting,omitempty"`
	// AccountOptions lists the options, by ID, of which the account would need one.
	AccountOptions []string `json:"accountOptions,omitempty"`
}

// reachStoredByok lists the deployments of the grant's provider that Stogas serves with a customer's
// credential, with the reason beside each that a credential with the stated facts does not reach, and
// the Regions that the credential can choose from. It applies the rule that a request meets before
// any policy (catalog.CredentialDeployments). An Azure credential serves what its resource holds,
// which its own list says.
func (s *Server) reachStoredByok(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	var request storedByokReachRequest
	if !s.decodeStoredByokRequest(ctx, storedByokReachMaxBody, &request) {
		return
	}
	grant := credential.Stored
	if grant == nil || grant.Scope != billing.StoredByokReach {
		s.writeBillingError(ctx, billing.ErrStoredByokGrant)
		return
	}
	provider, target := schemas.ModelProvider(grant.Provider), request.Target
	if provider == schemas.Azure || !target.Fits(grant.Provider) || !request.ModelAccess.Valid() {
		s.writeBillingError(ctx, billing.ErrStoredByokRequest)
		return
	}
	now := time.Now().UTC()
	routing := simulatedRoutingInput(&billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{
		grant.Provider: {{Mode: catalog.CredentialStored, Credential: &billing.CachedCredential{
			Target: target, AccountOptions: request.AccountOptions, ModelAccess: request.ModelAccess,
		}}},
	}}, now)
	deployments, ok := catalog.CredentialDeployments(&routing, provider, now)
	if !ok {
		s.writeCatalogError(ctx, catalog.ErrCatalogUnavailable)
		return
	}
	listed := make([]storedByokReachDeployment, len(deployments))
	for i, deployment := range deployments {
		listed[i] = storedByokReachDeployment{ID: deployment.ID, Reason: deployment.Removed, AccountOptions: deployment.MissingOptions}
		if deployment.Removed == catalog.RemovedCredentialTarget {
			listed[i].Reason = reachRegion
			if !slices.Contains(target.Hosting, deployment.Hosting) {
				listed[i].Reason, listed[i].Hosting = reachHosting, deployment.Hosting
			}
		}
	}
	s.writeJSON(ctx, http.StatusOK, struct {
		Deployments []storedByokReachDeployment `json:"deployments"`
		Regions     []string                    `json:"regions"`
	}{listed, stogas.CloudRegions(provider, target, deployments)})
}

// decodeStoredByokRequest reads one JSON object of at most limit bytes with only the fields of target,
// and no query.
func (s *Server) decodeStoredByokRequest(ctx *requestContext, limit int, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(ctx.body))
	decoder.DisallowUnknownFields()
	if ctx.request.URL.RawQuery != "" || len(ctx.body) > limit ||
		decoder.Decode(target) != nil || !errors.Is(decoder.Decode(new(json.RawMessage)), io.EOF) {
		s.writeBillingError(ctx, billing.ErrStoredByokRequest)
		return false
	}
	return true
}
