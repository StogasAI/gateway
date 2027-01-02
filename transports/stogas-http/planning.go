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
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

// routingInput is what planning reads of a key at now: its policy, and the facts of its credentials
// without their secrets. A request and its simulation start from the same one, so that they plan alike.
func routingInput(config *billing.KeyConfigSnapshot, now time.Time) catalog.RequestInput {
	return catalog.RequestInput{
		Policy:           config.Config,
		PolicyVersions:   config.Versions,
		CredentialTarget: stogas.CredentialTarget(config),
		CredentialAccess: func(provider schemas.ModelProvider, index int) *policy.NodeLists {
			return config.ModelAccess(string(provider), index)
		},
		CredentialKind: func(provider schemas.ModelProvider, index int) string {
			return config.CredentialKind(string(provider), index)
		},
		CredentialOptions: stogas.CredentialAccountOptions(config),
		CredentialHolders: stogas.CredentialHolders(config),
		CredentialClass: func(provider schemas.ModelProvider, index int) int {
			return config.CredentialClass(string(provider), index, now)
		},
	}
}

// admit refuses a request that the key's policy does not let in, whatever it asks for.
func (r *providerRun) admit(arrival policy.Arrival) error {
	if err := r.holdPolicies(); err != nil {
		return err
	}
	return refuseArrival(r.keyConfig, arrival, r.startedAt)
}

// refuseArrival returns the refusal that the key's saved policies give every request at now or from
// there, or nil.
func refuseArrival(config *billing.KeyConfigSnapshot, arrival policy.Arrival, now time.Time) error {
	saved := catalog.RequestPolicy{Config: config.Config, Versions: config.Versions}
	if refusal, refused := saved.ScheduleRefusal(now.UTC()); refused {
		return refusal
	}
	if refusal, refused := saved.AccessRefusal(arrival); refused {
		return refusal
	}
	return nil
}

// resolve plans the pairs that may serve the request and prepares the first one. The plan comes back
// with an error too, for the log.
func (r *providerRun) resolve(fields map[string]json.RawMessage, arrival policy.Arrival) (*catalog.ResolvedRequest, error) {
	ctx, planned := r.client, planning{run: r}
	input := routingInput(r.keyConfig, r.startedAt)
	input.Body, input.Fields = ctx.body, fields
	input.Path, input.Arrival, input.Classifier = ctx.request.URL.Path, arrival, ctx.classifies != nil
	if isMessagesRequest(ctx.request) {
		input.AnthropicBeta = catalog.Betas(ctx.request.Header.Values("anthropic-beta"))
	}
	input.AvailableCredentials = r.keyConfig.AvailableCredentials()
	input.CredentialAccount = stogas.CredentialAccount(r.keyConfig)
	input.OrderSeed = orderSeed(fields, ctx.request.Header, func() string {
		// A failure to make the ID fails the request when its context is made.
		id, _ := inferenceRequestID(ctx)
		return id
	})
	input.OrderCredentials = func(provider schemas.ModelProvider, indexes []int, seed func() uint64) []int {
		return r.keyConfig.DrawCredentials(string(provider), indexes, seed)
	}
	input.LoadRedactionPolicy = func() (*redaction.Policy, error) {
		compiled, err := r.keyConfig.RedactionPolicy()
		if err != nil {
			return nil, publicCatalogError(err)
		}
		return compiled, nil
	}
	input.ReserveBody = func(body, beside int) error { return ctx.memory.prepare(max(r.bodyBytes, body), beside) }
	input.Pause = r.share.pause
	input.ReadPDF = func(read func(context.Context)) error {
		// A client that leaves ends the reader of its file.
		return r.share.read(func() { read(ctx.request.Context()) })
	}
	input.CompileRequestPolicy = func(raw []byte) (*policy.Request, error) {
		compiled, err := policy.CompileRequest(raw, r.keyConfig.Claims.OrganizationID, r.credential.EncryptionKeys)
		ctx.requestPolicySHA512 = compiled.Digest()
		return compiled, err
	}
	input.CredentialPolicy = planned.credentialPolicy
	input.CheckRoots = planned.checkRoots
	input.CheckCandidate = planned.checkCandidate
	input.PairWaits = planned.pairWaits
	input.PairSkipped = planned.pairSkipped
	input.Prefers = func(err, kept error) bool {
		return localFailure(err, -1, "").replaces(localFailure(kept, -1, ""))
	}
	first, err := catalog.ResolveRequest(input)
	if err == nil {
		err = r.holdPolicies()
	}
	return first, planned.logRoots(err)
}

// planning answers what the plan of a request asks about its key, and collects the roots that the plan
// needs and those that the request lacks.
type planning struct {
	run *providerRun
	// The plan's root check covers every pair the request may try, so its roots are the ones the
	// request needs. The checks before the plan find the pairs that leave it for a root that the
	// request did not send.
	needed, lacking []string
}

func (p *planning) checkRoots(pairs []catalog.PlannedPair, plan bool) error {
	ids, err := neededRoots(p.run.keyConfig, pairs)
	if err == nil {
		if plan {
			p.needed = ids
		}
		err = p.run.credential.EncryptionKeys.Missing(p.run.keyConfig.EncryptionKeys, ids...)
		// A pair that lacks a root leaves the plan without failing the request, so
		// the lacking roots are kept here.
		p.noteLacking(err)
	}
	if err != nil {
		return publicCatalogError(err)
	}
	return nil
}

func (p *planning) noteLacking(err error) {
	if missing := (*customerkey.MissingError)(nil); errors.As(err, &missing) {
		p.lacking = append(p.lacking, missing.IDs...)
	}
}

// logRoots names in the log the roots that the plan needs, also when the
// request fails with err after planning, and the roots whose absence left a
// pair out of the plan, also when another pair serves the request: a client
// that forgot a key otherwise runs on another credential without a trace.
// Planning that fails earlier names no needed root. The log lists at most
// customerkey.MaxRequestKeys roots, so a request with more fails and names
// none.
func (p *planning) logRoots(err error) error {
	p.noteLacking(err)
	lacking := customerkey.SortedIDs(p.lacking)
	needed := slices.DeleteFunc(p.needed, func(id string) bool { return slices.Contains(lacking, id) })
	if len(needed)+len(lacking) > customerkey.MaxRequestKeys {
		needed, lacking = nil, nil
		if err == nil {
			err = publicCatalogError(billing.ErrRequestKeys)
		}
	}
	p.run.client.encryptionKeyIDs, p.run.client.missingEncryptionKeyIDs = needed, lacking
	return err
}

func (p *planning) credentialPolicy(provider schemas.ModelProvider, index int) (catalog.RequestPolicy, error) {
	run := p.run
	selected, err := run.keyConfig.PolicyForCredential(string(provider), index, run.credential.EncryptionKeys, run.startedAt)
	if err != nil {
		return catalog.RequestPolicy{}, publicCatalogError(err)
	}
	return catalog.RequestPolicy{
		Config: selected.Config, Versions: selected.Versions,
		LoadActiveProcessing: func(config *policy.Config) (*policy.ActiveProcessing, error) {
			active, err := run.keyConfig.ActiveProcessing(config, run.credential.EncryptionKeys)
			if err != nil {
				return nil, publicCatalogError(err)
			}
			if err := run.client.memory.compile(active.OwnBytes); err != nil {
				return nil, catalog.NoCapacity(err)
			}
			return active, nil
		},
	}, nil
}

// checkCandidate prepares the pair's credential, which replaces the one of an earlier pair.
func (p *planning) checkCandidate(provider schemas.ModelProvider, index int, deployment catalog.Deployment) error {
	run := p.run
	candidate, err := run.server.runtime.Billing().PrepareCredential(run.keyConfig, string(provider), index, run.credential.EncryptionKeys)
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
}

func (p *planning) pairWaits(provider schemas.ModelProvider, index int, deployment catalog.Deployment, waits catalog.CallWaits) (catalog.FailureCause, error) {
	if p.run.client.dryRun {
		return catalog.PairFailure, nil // It lists every pair and calls none.
	}
	return p.run.server.pairWaits.refusal(pairWaitKey(p.run.keyConfig, provider, index, deployment.ID, waits))
}

// pairSkipped ranks a pair that the plan refused like a failed call. When the plan refuses every pair,
// it keeps the refusal that the run would.
func (p *planning) pairSkipped(provider schemas.ModelProvider, index int, deployment catalog.Deployment, err error) {
	p.run.noteLocal(err, -1, deployment.ID)
	p.run.skip(err, deployment.ID, p.run.keyConfig.CustomerCredentialID(string(provider), index))
}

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
