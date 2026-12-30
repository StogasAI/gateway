package stogashttp

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

// neededRoots returns the distinct roots that pairs need, sorted. The log lists
// the roots that a request needs and those it lacks, so pairs that need more
// than customerkey.MaxRequestKeys fail the request.
func neededRoots(keyConfig *billing.KeyConfigSnapshot, pairs []catalog.PlannedPair) ([]string, error) {
	var ids []string
	for _, pair := range pairs {
		ids = append(ids, keyConfig.RequiredRoots(string(pair.Provider), pair.Credential, pair.Policy)...)
	}
	ids = customerkey.SortedIDs(ids)
	if len(ids) > customerkey.MaxRequestKeys {
		return nil, billing.ErrRequestKeys
	}
	return ids, nil
}

// orderSeed returns the value that a request's weighted orders follow: random() in a routing sort
// and a balanced credential list. Where the request's policies keep conversations together, it is
// SHA-512 of the request's session ID, else of its prompt cache key, else of the request's own ID,
// so the requests of one conversation keep to one deployment and account, where the provider keeps
// their prompt cache. A session is one conversation or agent run, while a client may share one
// prompt cache key among many, as OpenAI suggests a key for each customer or user, so the session
// decides where both are sent. Every other request draws by its ID, which its record holds, so
// anyone who reads the record can repeat the draw, and a request that a client sends again after a
// rate limit draws again instead of reaching the same account. It hashes only when an order needs
// it.
func orderSeed(fields map[string]json.RawMessage, header http.Header, requestID func() string) func(conversation bool) uint64 {
	hash := func(value string) uint64 {
		sum := sha512.Sum512([]byte(value))
		return binary.BigEndian.Uint64(sum[:8])
	}
	own := sync.OnceValue(func() uint64 { return hash(requestID()) })
	shared := sync.OnceValue(func() uint64 {
		if session, _ := stogas.RequestSessionID(fields, header); session != "" {
			return hash(session)
		}
		var key string
		if json.Unmarshal(fields["prompt_cache_key"], &key) == nil && key != "" {
			return hash(key)
		}
		return own()
	})
	return func(conversation bool) uint64 {
		if conversation {
			return shared()
		}
		return own()
	}
}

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
	var header catalog.RequestInput
	if isMessagesRequest(ctx.request) {
		header.AnthropicBeta = catalog.Betas(ctx.request.Header.Values("anthropic-beta"))
	}
	run, refused := s.planRun(ctx, credential, header, startedAt)
	if refused != nil && s.settingsChanged(ctx, credential, refused) {
		refused.bound.abandon()
		run, refused = s.planRun(ctx, credential, header, startedAt)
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

// planRun plans the request under the key's settings and binds its first pair. header holds what the
// request's headers say of it.
// It returns neither a run nor a refusal after it has written the response.
func (s *Server) planRun(ctx *requestContext, credential apiCredential, header catalog.RequestInput, startedAt time.Time) (*providerRun, *refusedRun) {
	lease := ctx.memory
	fields, ok := s.decodeBody(ctx, credential)
	if !ok {
		return nil, nil
	}
	// The place ends with the first preparation, when this function returns.
	defer func() { ctx.share.leave() }()
	// A refusal before the plan resolves logs the type that the body asks for.
	ctx.requestType, ctx.skippedCandidates = requestTypeOf(ctx.request.URL.Path, fields), nil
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
	refuse := func(err error, answer func()) (*providerRun, *refusedRun) {
		return nil, &refusedRun{err: err, answer: answer, keyConfig: keyConfig}
	}
	if err != nil {
		credential.EncryptionKeys.Clear()
		return refuse(err, func() {
			if !cancelledLocally(err) {
				s.writeBillingError(ctx, err)
			}
		})
	}
	if !s.admitPreparation(ctx, shareOrganization(credential, keyConfig)) {
		credential.EncryptionKeys.Clear()
		return nil, nil
	}
	ticket := ctx.share
	run := &providerRun{
		server: s, client: ctx, credential: credential, keyConfig: keyConfig, share: ticket,
		policyMemory: s.memory.newLease(requestLifetimeMemory),
		bodyBytes:    len(ctx.body), startedAt: startedAt,
	}
	refuseLocally := func(err error) (*providerRun, *refusedRun) {
		run.releasePlan()
		return refuse(err, func() { s.writeLocalError(ctx, err) })
	}
	if err := run.accountPolicyMemory(); err != nil {
		return refuseLocally(err)
	}
	saved := catalog.RequestPolicy{Config: keyConfig.Config, Versions: keyConfig.Versions}
	if refusal, refused := saved.ScheduleRefusal(startedAt.UTC()); refused {
		return refuseLocally(refusal)
	}
	arrival := s.arrival(ctx, credential)
	if refusal, refused := saved.AccessRefusal(arrival); refused {
		return refuseLocally(refusal)
	}
	// The plan's root check covers every pair the request may try, so its
	// roots are the ones the request needs. The checks before the plan find
	// the pairs that leave it for a root that the request did not send.
	var roots, lacking []string
	seed := orderSeed(fields, ctx.request.Header, func() string {
		// A failure to make the ID fails the request when its context is made.
		id, _ := inferenceRequestID(ctx)
		return id
	})
	run.finishPreprocessing = s.beginWork(ticket, len(ctx.body))
	first, err := catalog.ResolveRequest(catalog.RequestInput{
		Body:                 ctx.body,
		Fields:               fields,
		AnthropicBeta:        header.AnthropicBeta,
		Method:               ctx.request.Method,
		Path:                 ctx.request.URL.Path,
		Arrival:              arrival,
		Policy:               keyConfig.Config,
		PolicyVersions:       keyConfig.Versions,
		AvailableCredentials: keyConfig.AvailableCredentials(),
		OrderSeed:            seed,
		OrderCredentials: func(provider schemas.ModelProvider, indexes []int, seed func() uint64) []int {
			return keyConfig.DrawCredentials(string(provider), indexes, seed)
		},
		CredentialTarget:  stogas.CredentialTarget(keyConfig),
		CredentialAccount: stogas.CredentialAccount(keyConfig),
		CredentialAccess: func(provider schemas.ModelProvider, index int) *policy.NodeLists {
			return keyConfig.ModelAccess(string(provider), index)
		},
		CredentialKind: func(provider schemas.ModelProvider, index int) string {
			return keyConfig.CredentialKind(string(provider), index)
		},
		CredentialOptions: stogas.CredentialAccountOptions(keyConfig),
		CredentialHolders: stogas.CredentialHolders(keyConfig),
		CredentialClass: func(provider schemas.ModelProvider, index int) int {
			return keyConfig.CredentialClass(string(provider), index, startedAt)
		},
		LoadRedactionPolicy: func() (*redaction.Policy, error) {
			compiled, err := keyConfig.RedactionPolicy()
			if err != nil {
				return nil, publicCatalogError(err)
			}
			return compiled, nil
		},
		ReserveBody: func(body, beside int) error { return lease.prepare(max(run.bodyBytes, body), beside) },
		Pause:       ticket.pause,
		ReadPDF: func(read func(context.Context)) error {
			// A client that leaves ends the reader of its file.
			return ticket.read(func() { read(ctx.request.Context()) })
		},
		CompileRequestPolicy: func(raw []byte) (*policy.Request, error) {
			compiled, err := policy.CompileRequest(raw, keyConfig.Claims.OrganizationID, credential.EncryptionKeys)
			ctx.requestPolicySHA512 = compiled.Digest()
			return compiled, err
		},
		CheckRoots: func(pairs []catalog.PlannedPair, plan bool) error {
			ids, err := neededRoots(keyConfig, pairs)
			if err == nil {
				if plan {
					roots = ids
				}
				err = credential.EncryptionKeys.Missing(keyConfig.EncryptionKeys, ids...)
				// A pair that lacks a root leaves the plan without failing the request, so
				// the lacking roots are kept here.
				if missing := (*customerkey.MissingError)(nil); errors.As(err, &missing) {
					lacking = append(lacking, missing.IDs...)
				}
			}
			if err != nil {
				return publicCatalogError(err)
			}
			return nil
		},
		CheckCandidate: func(provider schemas.ModelProvider, index int, deployment catalog.Deployment) error {
			candidate, err := s.runtime.Billing().PrepareCredential(keyConfig, string(provider), index, credential.EncryptionKeys)
			if err == nil {
				err = stogas.ValidatePreparedCredential(candidate, provider, deployment)
			}
			if err != nil {
				candidate.Clear()
				return publicCatalogError(err)
			}
			run.prepared.Clear()
			run.prepared = candidate
			return nil
		},
		PairWaits: func(provider schemas.ModelProvider, index int, deployment catalog.Deployment, waits catalog.CallWaits) (catalog.FailureCause, error) {
			if ctx.dryRun {
				return catalog.AccountFailure, nil // It lists every pair and calls none.
			}
			return s.pairWaits.refusal(pairWaitKey(keyConfig, provider, index, deployment.ID, waits))
		},
		// The run ranks a pair that the plan refused like a failed call, and
		// the plan, when it refuses every pair, keeps the one the run would.
		PairSkipped: func(provider schemas.ModelProvider, index int, deployment catalog.Deployment, err error) {
			run.noteLocal(err, -1, deployment.ID)
			run.skip(err, deployment.ID, keyConfig.CustomerCredentialID(string(provider), index))
		},
		Prefers: func(err, kept error) bool {
			return localFailure(err, -1, "").replaces(localFailure(kept, -1, ""))
		},
		CredentialPolicy: func(provider schemas.ModelProvider, index int) (catalog.RequestPolicy, error) {
			selected, err := keyConfig.PolicyForCredential(string(provider), index, credential.EncryptionKeys, startedAt)
			if err != nil {
				return catalog.RequestPolicy{}, publicCatalogError(err)
			}
			return catalog.RequestPolicy{Config: selected.Config, Versions: selected.Versions, LoadActiveProcessing: func(config *policy.Config) (*policy.ActiveProcessing, error) {
				compiled, err := keyConfig.ActiveProcessing(config, credential.EncryptionKeys)
				if err != nil {
					return nil, publicCatalogError(err)
				}
				return compiled, nil
			}}, nil
		},
	})
	if err == nil {
		err = run.accountPolicyMemory()
	}
	// The log names the roots that the plan needs, also when the request
	// fails after planning, and the roots whose absence left a pair out of
	// the plan, also when another pair serves the request: a client that
	// forgot a key otherwise runs on another credential without a trace.
	// Planning that fails earlier names no needed root. The log lists at
	// most customerkey.MaxRequestKeys roots, so a request with more fails
	// and names none.
	if missing := (*customerkey.MissingError)(nil); errors.As(err, &missing) {
		lacking = append(lacking, missing.IDs...)
	}
	lacking = customerkey.SortedIDs(lacking)
	roots = slices.DeleteFunc(roots, func(id string) bool { return slices.Contains(lacking, id) })
	if len(roots)+len(lacking) > customerkey.MaxRequestKeys {
		roots, lacking = nil, nil
		if err == nil {
			err = publicCatalogError(billing.ErrRequestKeys)
		}
	}
	ctx.encryptionKeyIDs, ctx.missingEncryptionKeyIDs = roots, lacking
	if err != nil {
		run.finishPreprocessing()
		run.plan = first
		return refuseLocally(err)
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
	run.state.ClientCountry = arrival.Client.RecordedCountry()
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
