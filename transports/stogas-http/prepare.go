package stogashttp

import (
	"context"
	"crypto/sha256"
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
// SHA-256 of the request's session ID, else of its prompt cache key, else of the request's own ID,
// so the requests of one conversation keep to one deployment and account, where the provider keeps
// their prompt cache. A session is one conversation or agent run, while a client may share one
// prompt cache key among many, as OpenAI suggests a key for each customer or user, so the session
// decides where both are sent. Every other request draws by its ID, which its record holds, so
// anyone who reads the record can repeat the draw, and a request that a client sends again after a
// rate limit draws again instead of reaching the same account. It hashes only when an order needs
// it.
func orderSeed(fields map[string]json.RawMessage, header http.Header, requestID func() string) func(conversation bool) uint64 {
	hash := func(value string) uint64 {
		sum := sha256.Sum256([]byte(value))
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

// startRun resolves the request's pairs and binds the first one that
// prepares. It returns nil after it has written the response.
func (s *Server) startRun(ctx *requestContext, startedAt time.Time, preparation *requestMemoryLease) *providerRun {
	lease := ctx.memory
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
	// Claude Code sends the request again without a beta value that a refusal names, so the
	// values get their refusal before the body does.
	var betas []string
	if isMessagesRequest(ctx.request) {
		if betas, err = catalog.MessagesBetas(ctx.request.Header.Values("anthropic-beta")); err != nil {
			s.writeCatalogError(ctx, err)
			return nil
		}
	}
	decodeStarted := time.Now()
	s.jsonDecode.start()
	fields, err := catalog.DecodeRequestBody(ctx.body, lease.admitJSON)
	decoded := time.Since(decodeStarted)
	s.jsonDecode.finish(decoded, uint64(len(ctx.body)))
	if err != nil {
		if errors.Is(err, errRequestMemoryCapacity) {
			s.writeRequestMemoryCapacity(ctx)
			return nil
		}
		s.writeCatalogError(ctx, err)
		return nil
	}
	// A refusal before the plan resolves logs the type that the body asks for.
	ctx.requestType = requestTypeOf(ctx.request.URL.Path, fields)
	credential.EncryptionKeys, err = takeEncryptionKeys(fields)
	if err != nil {
		s.writeBillingError(ctx, err)
		return nil
	}
	keyConfig, err := s.keyConfigForCredential(credential)
	if keyConfig != nil {
		ctx.policyVersions = keyConfig.Logged
		if credential.Token != nil && keyConfig.Claims != nil {
			ctx.claims = keyConfig.Claims
		}
	}
	if err != nil {
		credential.EncryptionKeys.Clear()
		s.writeBillingError(ctx, err)
		return nil
	}
	// Selection is the first work that an organization's own policies make
	// expensive, so the request takes its turn before it. The place ends with
	// the first preparation, when this function returns.
	ticket, ok := s.enterShare(ctx, shareOrganization(credential, keyConfig))
	if !ok {
		credential.EncryptionKeys.Clear()
		return nil
	}
	defer ticket.leave()
	ticket.charge(decoded)
	run := &providerRun{
		server: s, client: ctx, credential: credential, keyConfig: keyConfig, share: ticket,
		policyMemory: s.memory.newLease(requestLifetimeMemory), preparation: preparation,
		bodyBytes: len(ctx.body), startedAt: startedAt,
	}
	if err := run.accountPolicyMemory(); err != nil {
		run.releasePlan()
		s.writeRequestMemoryCapacity(ctx)
		return nil
	}
	if keyConfig.Config.DeniedAt(startedAt.UTC()) {
		run.releasePlan()
		s.writeCatalogError(ctx, catalog.ErrScheduleDenied)
		return nil
	}
	client := s.client(ctx)
	if refusal := keyConfig.Config.ClientRefusal(client); refusal != policy.Admitted {
		run.releasePlan()
		s.writeCatalogError(ctx, catalog.ClientDenied(client, refusal))
		return nil
	}
	transport := ctx.transport()
	if keyConfig.Config.TransportDenied(transport) {
		run.releasePlan()
		s.writeCatalogError(ctx, catalog.TransportDenied(transport))
		return nil
	}
	keyExchange := ctx.keyExchange()
	if keyConfig.Config.KeyExchangeDenied(keyExchange) {
		run.releasePlan()
		s.writeCatalogError(ctx, catalog.KeyExchangeDenied(keyExchange))
		return nil
	}
	authentication, issuer := credential.authentication()
	if refusal, refused := catalog.AuthenticationRefusal(keyConfig.Config, authentication, issuer); refused {
		run.releasePlan()
		s.writeCatalogError(ctx, refusal)
		return nil
	}
	// The plan's root check covers every pair the request may try, so its
	// roots are the ones the request needs. The checks before the plan find
	// the pairs that leave it for a root that the request did not send.
	var roots, lacking []string
	rootsError := func(err error) error {
		public := stogas.PublicBillingErrorFor(err)
		return errors.Join(err, catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message})
	}
	bodyCapacity := cap(ctx.body)
	seed := orderSeed(fields, ctx.request.Header, func() string {
		// A failure to make the ID fails the request when its context is made.
		id, _ := inferenceRequestID(ctx)
		return id
	})
	run.finishPreprocessing = s.beginWork(ticket, len(ctx.body))
	first, err := catalog.ResolveRequest(catalog.RequestInput{
		Body:                 ctx.body,
		Fields:               fields,
		AnthropicBeta:        betas,
		Method:               ctx.request.Method,
		Path:                 ctx.request.URL.Path,
		Client:               client,
		Transport:            transport,
		KeyExchange:          keyExchange,
		Authentication:       authentication,
		WorkloadIssuer:       issuer,
		Policy:               keyConfig.Config,
		AvailableCredentials: keyConfig.AvailableCredentials(),
		OrderSeed:            seed,
		OrderCredentials: func(provider schemas.ModelProvider, indexes []int, seed func() uint64) []int {
			return keyConfig.DrawCredentials(string(provider), indexes, seed)
		},
		CredentialTarget: stogas.CredentialTarget(keyConfig, startedAt),
		CredentialKind: func(provider schemas.ModelProvider, index int) string {
			return keyConfig.CredentialKind(string(provider), index)
		},
		CredentialOptions: stogas.CredentialAccountOptions(keyConfig),
		CredentialHolders: stogas.CredentialHolders(keyConfig),
		CredentialClass: func(provider schemas.ModelProvider, index int) int {
			return keyConfig.CredentialClass(string(provider), index, startedAt)
		},
		LoadRedactionPolicy: keyConfig.RedactionPolicy,
		ReserveBody: func(bytes int) error {
			if !lease.resize(max(bodyCapacity, bytes)) {
				return errRequestMemoryCapacity
			}
			return nil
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
				return rootsError(err)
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
				public := stogas.PublicBillingErrorFor(err)
				return errors.Join(err, catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message})
			}
			run.prepared.Clear()
			run.prepared = candidate
			return nil
		},
		PairWaits: func(provider schemas.ModelProvider, index int, deployment catalog.Deployment) (catalog.FailureCause, error) {
			if key, ok := pairWaitKey(keyConfig, provider, index, deployment.ID); ok {
				return s.pairWaits.refusal(key)
			}
			return catalog.AccountFailure, nil
		},
		// The run ranks a pair that the plan refused like a failed call, and
		// the plan, when it refuses every pair, keeps the one the run would.
		PairSkipped: func(deployment catalog.Deployment, err error) { run.noteLocal(err, -1, deployment.ID) },
		Prefers: func(err, kept error) bool {
			return localFailure(err, -1, "").replaces(localFailure(kept, -1, ""))
		},
		CredentialPolicy: func(provider schemas.ModelProvider, index int) (catalog.RequestPolicy, error) {
			selected, err := keyConfig.PolicyForCredential(string(provider), index, credential.EncryptionKeys, startedAt)
			if err != nil {
				public := stogas.PublicBillingErrorFor(err)
				return catalog.RequestPolicy{}, errors.Join(err, catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message})
			}
			return catalog.RequestPolicy{Config: selected.Config, LoadActivePlugins: func(config *policy.Config) (*policy.ActivePlugins, error) {
				compiled, err := keyConfig.ActivePlugins(config, credential.EncryptionKeys)
				if err != nil {
					public := stogas.PublicBillingErrorFor(err)
					return nil, errors.Join(err, catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message})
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
			err = rootsError(billing.ErrRequestKeys)
		}
	}
	ctx.encryptionKeyIDs, ctx.missingEncryptionKeyIDs = roots, lacking
	if err != nil {
		run.finishPreprocessing()
		run.plan = first
		run.releasePlan()
		if errors.Is(err, errRequestMemoryCapacity) {
			s.writeRequestMemoryCapacity(ctx)
			return nil
		}
		s.writeCatalogError(ctx, err)
		return nil
	}
	ctx.requestType = string(first.RequestType)
	run.plan = first
	run.request, run.state, run.cancel, err = newRequestContext(ctx, startedAt, first, credential, s.nodeID())
	if err != nil {
		run.finishPreprocessing()
		run.releasePlan()
		if errors.Is(err, context.DeadlineExceeded) {
			s.writeBillingError(ctx, err)
			return nil
		}
		s.writeError(ctx, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"message": err.Error(), "type": "invalid_request_error"},
		})
		return nil
	}
	run.state.ClientCountry = client.RecordedCountry()
	if ctx.dryRun {
		s.dryRun(ctx, run, first)
		return nil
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
			return nil
		}
	}
	if !run.bindFrom(first) {
		s.failRun(ctx, run, true)
		return nil
	}
	return run
}

func (s *Server) keyConfigForCredential(credential apiCredential) (*billing.KeyConfigSnapshot, error) {
	if s == nil || s.runtime == nil || s.runtime.Billing() == nil {
		return nil, billing.ErrGatewayUnavailable
	}
	if credential.Token != nil {
		return s.runtime.Billing().ConfigForToken(context.Background(), credential.Token, credential.EncryptionKeys)
	}
	return s.runtime.Billing().ConfigForAPIKey(context.Background(), credential.Raw, credential.Claims, credential.EncryptionKeys)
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
