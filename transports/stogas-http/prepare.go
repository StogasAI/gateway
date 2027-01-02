package stogashttp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// refusedRun is a request that ended before any provider call, with what its answer depends on.
type refusedRun struct {
	err    error
	answer func()
	// keyConfig is what the gateway knew of the key, if it read that far.
	keyConfig *billing.KeyConfigSnapshot
	// bound is the run whose pairs all failed to bind, if it was planned.
	bound *providerRun
}

// startRun resolves the request's pairs and binds the first one that
// prepares. It returns nil after it has written the response.
//
// The gateway keeps a key's settings for a while, so a save can overtake a
// request. Its hold finds that out before anything is sent, and a refusal asks
// whether the settings behind it still apply. The request then starts over
// from its body, once, so that the settings of now decide it and no request
// fails because somebody saved.
func (s *Server) startRun(ctx *requestContext, startedAt time.Time) *providerRun {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return nil
	}
	ctx.credential = nil
	var err error
	if ctx.dryRun, err = dryRunRequested(ctx.request.Header); err != nil {
		s.writeCatalogError(ctx, err)
		return nil
	}
	if ctx.acceptedPolicies, err = readAcceptedPolicies(ctx.request.Header); err != nil {
		s.writeCatalogError(ctx, err)
		return nil
	}
	run, refused := s.planRun(ctx, credential, startedAt)
	if refused != nil && s.settingsChanged(ctx, credential, refused) {
		refused.bound.abandon()
		run, refused = s.planRun(ctx, credential, startedAt)
	}
	if refused != nil {
		refused.answer()
	}
	return run
}

// settingsChanged reports whether the key's settings are no longer those that
// refused the request. A hold compares them, so a request that one answered
// was judged by the current settings unless the hold says otherwise. A request
// that got a hold keeps the settings that it got it under, and ends with it.
func (s *Server) settingsChanged(ctx *requestContext, credential apiCredential, refused *refusedRun) bool {
	bound := refused.bound
	switch {
	case bound != nil && bound.held != nil:
		return false
	case errors.Is(refused.err, billing.ErrAPIKeyConfigStale):
		return true
	// PostgreSQL has just refused a key that comes without settings.
	case refused.keyConfig == nil, refused.keyConfig.Versions == nil, bound != nil && bound.asked, endsWait(refused.err),
		errors.Is(refused.err, billing.ErrRateLimit), errors.Is(refused.err, errRequestMemoryCapacity):
		return false
	}
	current, err := s.keyConfigForCredential(credential, true, ctx.share.outside)
	return !errors.Is(err, billing.ErrGatewayUnavailable) && !refused.keyConfig.SameSettings(current)
}

// planRun plans the request under the key's settings and binds its first pair.
// It returns neither a run nor a refusal after it has written the response.
func (s *Server) planRun(ctx *requestContext, credential apiCredential, startedAt time.Time) (*providerRun, *refusedRun) {
	fields, ok := s.decodeBody(ctx, credential)
	if !ok {
		return nil, nil
	}
	// The place ends with the first preparation, when this function returns.
	defer func() { ctx.share.leave() }()
	// A refusal before the plan resolves logs the type and the models that the body asks for.
	ctx.requestType, ctx.requestedModels, ctx.skippedCandidates = requestTypeOf(ctx.request.URL.Path, fields), stogas.RequestedModels(fields), nil
	sentPolicy, sentEncryptionKeys := fields["policy"], fields["encryption_keys"]
	var err error
	credential.EncryptionKeys, err = takeEncryptionKeys(fields)
	if err != nil {
		s.writeBillingError(ctx, err)
		return nil, nil
	}
	// No hold compares the settings of a dry run.
	keyConfig, err := s.keyConfigForCredential(credential, ctx.dryRun, ctx.share.outside)
	if keyConfig != nil {
		ctx.policyVersions = keyConfig.Logged
		if credential.Token != nil && keyConfig.Claims != nil {
			ctx.claims = keyConfig.Claims
		}
	}
	if err != nil {
		credential.EncryptionKeys.Clear()
		return nil, &refusedRun{err: err, keyConfig: keyConfig, answer: func() {
			if !cancelledLocally(err) {
				s.writeBillingError(ctx, err)
			}
		}}
	}
	if !s.admitPreparation(ctx, shareOrganization(credential, keyConfig)) {
		credential.EncryptionKeys.Clear()
		return nil, nil
	}
	run := &providerRun{
		server: s, client: ctx, credential: credential, keyConfig: keyConfig, share: ctx.share,
		bodyBytes: len(ctx.body), startedAt: startedAt, arrival: s.arrival(ctx, credential),
		sentPolicy: sentPolicy, sentEncryptionKeys: sentEncryptionKeys,
	}
	refuse := func(err error) (*providerRun, *refusedRun) {
		run.releasePlan()
		return nil, &refusedRun{err: err, keyConfig: keyConfig, answer: func() { s.writeLocalError(ctx, err) }}
	}
	if err := run.admit(run.arrival); err != nil {
		return refuse(err)
	}
	run.finishPreprocessing = s.beginWork(run.share, len(ctx.body))
	first, err := run.resolve(fields, run.arrival)
	if err != nil {
		run.finishPreprocessing()
		run.plan = first
		return refuse(err)
	}
	ctx.requestType = string(first.RequestType)
	run.plan, run.planBytes = first, max(cap(ctx.body), first.PlanBytes())
	run.request, run.state, run.cancel, err = newRequestContext(ctx, startedAt, first, credential, s.nodeID())
	if err != nil {
		run.finishPreprocessing()
		run.releasePlan()
		if errors.Is(err, context.DeadlineExceeded) {
			s.writeBillingError(ctx, err)
			return nil, nil
		}
		s.writeError(ctx, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"message": err.Error(), "type": "invalid_request_error"},
		})
		return nil, nil
	}
	run.state.ClientCountry = run.arrival.Client.RecordedCountry()
	if ctx.dryRun {
		s.dryRun(ctx, run, first)
		return nil, nil
	}
	// The commitments cover the received request, which the run releases
	// with its plan.
	if wantsCommitments(run.request) {
		if _, err := ctx.receiptRequestDigest(); err != nil {
			run.finishPreprocessing()
			run.cancel()
			run.releasePlan()
			if refusal, ok := receiptContentError(err, commitmentHeaders(run.request)); ok {
				s.writeCatalogError(ctx, refusal)
			} else {
				s.writeProofError(ctx)
			}
			return nil, nil
		}
	}
	if !run.bindFrom(first) {
		return nil, &refusedRun{err: run.local, answer: func() { s.failRun(ctx, run, true) }, keyConfig: keyConfig, bound: run}
	}
	return run, nil
}

// keyConfigForCredential reads the settings of the credential's key, which recent limits to the last
// few seconds. It runs what waits for the database in outside.
func (s *Server) keyConfigForCredential(credential apiCredential, recent bool, outside func(func() error) error) (*billing.KeyConfigSnapshot, error) {
	if s == nil || s.runtime == nil || s.runtime.Billing() == nil {
		return nil, billing.ErrGatewayUnavailable
	}
	if credential.Token != nil {
		return s.runtime.Billing().ConfigForToken(context.Background(), credential.Token, credential.EncryptionKeys, recent, outside)
	}
	return s.runtime.Billing().ConfigForAPIKey(context.Background(), credential.Raw, credential.Claims, credential.EncryptionKeys, recent, outside)
}

// shareOrganization names the organization whose CPU share a request uses.
func shareOrganization(credential apiCredential, keyConfig *billing.KeyConfigSnapshot) string {
	switch {
	case keyConfig != nil && keyConfig.Claims != nil:
		return keyConfig.Claims.OrganizationID
	case credential.Claims != nil:
		return credential.Claims.OrganizationID
	}
	return ""
}
