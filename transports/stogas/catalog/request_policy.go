package catalog

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/bytedance/sonic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type requestBodyVariant struct {
	exports   *exportconfig.Config
	body      []byte
	fields    map[string]json.RawMessage
	chat      *openaiprovider.OpenAIChatRequest
	responses *openaiprovider.OpenAIResponsesRequest
	estimate  func(Deployment) (int, error)
	summary   *redaction.Summary
	// redaction and restored are what the reply of the request needs: the policy, when it reads
	// responses, and the values that the request's restoring redactions replaced.
	redaction *redaction.Policy
	restored  *redaction.Restorer
	textBytes int
	files     inputfiles.Stats
	// language and hidden are what the policy's classifiers found in the input.
	language string
	hidden   int
}

type requestPolicyResult struct {
	value RequestPolicy
	err   error
}
type credentialCandidate struct {
	provider schemas.ModelProvider
	index    int
}
type requestVariants struct {
	base          RequestPolicy
	load          func(schemas.ModelProvider, int) (RequestPolicy, error)
	requestPolicy *policy.Request
	policies      map[credentialCandidate]requestPolicyResult
	applied       map[*policy.Config]requestPolicyResult
	fields        map[string]json.RawMessage
	route         Route
	selections    []routingSelection
	reserveBody   func(int) error
	inputBytes    int
	// attachments are the request's attachments, where they can narrow the candidates.
	attachments []Attachment
	// files are its inline text files, Office files and PDFs, which stay files where a pair's
	// deployment reads them, unless the pair's policy always extracts them.
	files []Attachment
	// hostedTools are the hosted tools that the request lets the model call, whose data
	// handling joins each candidate's.
	hostedTools []HostedTool
	// providerState is what the request keeps or reads in its provider account.
	providerState ProviderState
	// facts are what policies read about the request's tools and messages.
	facts *requestFacts
	// ruledOut are the deployments that the request's parameters or hosted tools ruled out.
	ruledOut []ruledOut
	// language is the language of the client's newest user message that holds prose, which every
	// pair whose policy classifies languages records.
	languageOnce sync.Once
	language     string
}

func (v *requestVariants) inputLanguage() string {
	v.languageOnce.Do(func() { v.language = newestUserLanguage(v.route, v.fields) })
	return v.language
}

// ruledOutError gives the error of the first deployment that the request's own content ruled
// out and that an available credential reaches, or nil when the credentials reach none.
func (v *requestVariants) ruledOutError(input RequestInput, route Route) error {
	for _, out := range v.ruledOut {
		indexes := []int{0}
		if input.AvailableCredentials != nil {
			indexes = input.AvailableCredentials[string(out.selection.provider)]
		}
		for _, index := range indexes {
			if input.DeploymentEligible == nil || input.DeploymentEligible(out.selection.provider, index, out.selection.deployment.WireRoute(route), out.selection.deployment) {
				return out.err
			}
		}
	}
	return nil
}

// pairChoice is one deployment and credential in routing order.
type pairChoice struct {
	candidate *ResolvedRequest
	index     int
}

// requestPlan hands out the request's deployment and credential pairs in routing
// order. Every pair uses one of 1 + routing.fallbacks slots, whether its provider
// is called or its local preparation fails.
type requestPlan struct {
	input    RequestInput
	variants *requestVariants
	choices  []pairChoice
	slots    int
	// taken is the pair that take handed out last.
	taken pairChoice
	// refused and refusedStatus are the pair that a provider refused last and
	// the status of that refusal.
	refused       pairChoice
	refusedStatus string
	// reached marks, for a simulation, the pairs that the request can reach.
	reached  []bool
	firstErr error
	resolve  func(routingSelection, RequestPolicy) (*ResolvedRequest, error)
}

// FailureReach says which later pairs share the cause of a provider's refusal
// of one pair, so that the same refusal would probably meet them too.
type FailureReach uint8

const (
	// PairFailed says nothing about another pair.
	PairFailed FailureReach = iota
	// DeploymentFailed is a request that does not fit the deployment, such
	// as one beyond its context window, whichever account calls it.
	DeploymentFailed
	// CredentialFailed is a provider that refuses the account, such as a
	// revoked key or a spent quota, whichever deployment it calls.
	CredentialFailed
)

var failureReaches = [...]FailureReach{PairFailed, DeploymentFailed, CredentialFailed}

// shares reports whether choice shares the cause of a refusal of failed.
func (reach FailureReach) shares(failed, choice pairChoice) bool {
	if failed.candidate.Provider != choice.candidate.Provider {
		return false
	}
	switch reach {
	case DeploymentFailed:
		return failed.candidate.Deployment.ID == choice.candidate.Deployment.ID
	case CredentialFailed:
		return failed.index == choice.index
	}
	return false
}

// deferShared moves the pairs that share the cause of a refusal of failed
// behind the others, each part in its order. The request tries first the pairs
// that the refusal says nothing about, and a deferred pair is still tried
// while slots remain, because one account can have a limit that another has
// not.
func deferShared[T any](items []T, choice func(T) pairChoice, failed pairChoice, reach FailureReach) []T {
	if reach == PairFailed || !slices.ContainsFunc(items, func(item T) bool { return reach.shares(failed, choice(item)) }) {
		return items
	}
	ordered := make([]T, 0, len(items))
	for _, shared := range [...]bool{false, true} {
		for _, item := range items {
			if reach.shares(failed, choice(item)) == shared {
				ordered = append(ordered, item)
			}
		}
	}
	return ordered
}

// reachable reports, for each pair in routing order, whether the request can
// reach it: the first pair, and each pair that follows a failure of an earlier
// one, whichever pairs that failure defers. A plan has at most three slots, so
// this walks at most thirteen orders. Each deferral is a stable partition, so
// after several a pair ranks by the refusals that it shares, the latest
// first, then by its place, and a walk finds its next pair by one scan that
// copies nothing.
func (p *requestPlan) reachable() []bool {
	type refusal struct {
		failed int
		reach  FailureReach
	}
	reached := make([]bool, len(p.choices))
	var taken [1 + policy.MaxFallbacks]int
	var refusals [policy.MaxFallbacks]refusal
	var walk func(depth int)
	walk = func(depth int) {
		next, rank := -1, 0
		for i, choice := range p.choices {
			if slices.Contains(taken[:depth], i) {
				continue
			}
			shared := 0
			for at, refused := range refusals[:depth] {
				if refused.reach.shares(p.choices[refused.failed], choice) {
					shared |= 1 << at
				}
			}
			if next < 0 || shared < rank {
				next, rank = i, shared
			}
			if shared == 0 {
				break
			}
		}
		if next < 0 {
			return
		}
		reached[next] = true
		if depth+1 == p.slots {
			return
		}
		taken[depth] = next
		for _, reach := range failureReaches {
			refusals[depth] = refusal{next, reach}
			walk(depth + 1)
		}
	}
	if p.slots > 0 {
		walk(0)
	}
	return reached
}

// capacityError marks a failed memory reservation, which every pair would repeat.
type capacityError struct{ error }

func (e capacityError) Unwrap() error { return e.error }

// stopsPlan reports errors that another pair cannot avoid. A client key that
// fails to open its content must not route the request elsewhere.
func stopsPlan(err error) bool {
	var capacity capacityError
	return errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope) || errors.As(err, &capacity)
}

// Routing examines metadata and complete candidate policies. No body transform,
// token count, or credential decryption is part of catalog enumeration.
func planRequest(input RequestInput, route Route, model string, preference ProviderRoutingPreference, variants *requestVariants) (*requestPlan, error) {
	const maxPairs = 1 + policy.MaxFallbacks
	trace := input.trace
	candidates := routingCandidates{trace: trace, now: input.now, selections: variants.selections}
	credentials := make(map[*ResolvedRequest][]int, len(variants.selections))
	ranks := make(map[credentialCandidate]int)
	var firstErr error
	// attachmentPairs are the pairs that cannot read an attachment of the request.
	var attachmentPairs []attachmentPair
	// fileID is the first attachment that names a provider file, which only the credential of the
	// account that holds the file reads. Credentials of Stogas, which hold no customer's file,
	// leave such a request, and fileIDManaged records that one did.
	var fileID *Attachment
	if i := slices.IndexFunc(variants.attachments, func(attachment Attachment) bool { return attachment.ID != "" }); i >= 0 {
		fileID = &variants.attachments[i]
	}
	fileIDManaged := false
	// Provider state lives in a customer's provider account, so Stogas's credentials leave a
	// request that keeps or reads it, and stateManaged records that one did.
	stateManaged := false
	// keep records why a pair left. A pair whose deployment cannot read an attachment counts as
	// one that cannot read it, since waiting or another policy cannot change that. Otherwise the
	// input's preference keeps one error, as in take.
	keep := func(selection routingSelection, err error) {
		if !deploymentReads(variants.attachments, selection) {
			attachmentPairs = append(attachmentPairs, attachmentPair{selection: selection})
			return
		}
		if firstErr == nil || input.prefers(err, firstErr) {
			firstErr = err
		}
	}
	// When no credential serves any candidate, the request says so. Once one
	// pair passes this check, a policy may be what removed the rest, so the
	// request names the policies whose routing lists or filters removed a pair,
	// and the simulator names each cause.
	targetRemoved, targetPassed := false, false
	var routedOut []routingOrigin
	// A pair whose policy skips missing encryption keys leaves before it
	// takes a place among the deployment's pairs. Its candidate stays pending
	// for later credentials that share its policy.
	var skipped []PlannedPair
	pending := make(map[*ResolvedRequest]*resolvedPolicyValues)
	skips := func(selection routingSelection, index int, config *policy.Config) bool {
		if input.CheckRoots == nil || config == nil || !config.Routing.SkipsMissingKeys() {
			return false
		}
		pair := PlannedPair{Provider: selection.provider, Credential: index, Policy: config}
		err := input.CheckRoots([]PlannedPair{pair}, false)
		if err == nil {
			return false
		}
		skipped = append(skipped, pair)
		if trace != nil {
			entry := RemovedCandidate{Reason: RemovedEncryptionKey}
			if missing := (*customerkey.MissingError)(nil); errors.As(err, &missing) {
				entry.Labels = missing.Labels
			}
			if origin, ok := config.MissingKeysOrigin(); ok {
				entry.Origin = &origin
			}
			trace.removePair(selection, index, nil, entry)
		}
		return true
	}
	for _, selection := range variants.selections {
		template := ResolvedRequest{
			Route: route, Messages: input.messages, messagesContext: input.messagesContext, AnthropicBeta: input.AnthropicBeta,
			policyModel: model, Provider: selection.provider, Deployment: selection.deployment,
			policyTime: input.now, policyBudget: input.policyBudget, policyBodyBytes: len(input.Body),
			hostedTools: variants.hostedTools, policyFacts: variants.facts, providerState: variants.providerState,
		}
		indexes := []int{0}
		if input.AvailableCredentials != nil {
			indexes = input.AvailableCredentials[string(selection.provider)]
		}
		// The credentials of a deployment that share a policy, a kind and account options share one
		// candidate. The kind and options are facts that policies read, so each pair of them has its
		// own values.
		type credentialFacts struct{ kind, options string }
		type pairGroup struct {
			config *policy.Config
			facts  credentialFacts
		}
		groups := make(map[pairGroup]*ResolvedRequest)
		valuesFor := make(map[credentialFacts]*resolvedPolicyValues)
		// retained counts the candidates of each kind and set of options. A sort ranks
		// credentials only by those facts, so those that share them are tried in assignment
		// order, and later ones cannot fit within the request's pairs once they are full.
		retained := make(map[credentialFacts]int)
		for rank, index := range indexes {
			ranks[credentialCandidate{selection.provider, index}] = rank
			kind := CredentialStored
			if input.CredentialKind != nil {
				kind = input.CredentialKind(selection.provider, index)
			}
			byok := kind != CredentialManaged
			if !selection.deployment.ServesWith(byok) {
				trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedCredentialKind})
				continue
			}
			if input.DeploymentEligible != nil && !input.DeploymentEligible(selection.provider, index, selection.deployment.WireRoute(route), selection.deployment) {
				targetRemoved = true
				trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedCredentialTarget})
				continue
			}
			targetPassed = true
			if fileID != nil && !byok {
				fileIDManaged = true
				continue
			}
			if len(variants.providerState.Fields) > 0 && !byok {
				stateManaged = true
				continue
			}
			value, err := variants.policyFor(selection.provider, index)
			if err != nil {
				if errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope) {
					return nil, err
				}
				keep(selection, err)
				if trace != nil {
					trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedCredential, Code: PublicError(err).Code})
				}
				continue
			}
			original := value.Config
			var options []HeldOption
			if input.CredentialOptions != nil {
				options = selection.deployment.AppliedOptions(input.CredentialOptions(selection.provider, index))
			}
			withCredential := template
			withCredential.credentialKind, withCredential.accountOptions = kind, options
			group := pairGroup{original, credentialFacts{kind, optionsKey(options)}}
			if _, found := groups[group]; !found && retained[group.facts] == maxPairs {
				trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedPairLimit})
				continue
			}
			values, found := valuesFor[group.facts]
			if !found {
				values, _ = newResolvedPolicyValues(&withCredential)
				valuesFor[group.facts] = values
			}
			// Policies cannot read a deployment whose nodes the catalog graph lacks.
			if values == nil {
				continue
			}
			if existing, found := groups[group]; found {
				switch {
				case existing == nil:
					trace.removeGrouped(selection, index, original)
				case skips(selection, index, existing.policy):
				case pending[existing] != nil:
					existing.CredentialIndex = index
					candidates.add(existing, pending[existing])
					delete(pending, existing)
					credentials[existing] = []int{index}
					retained[group.facts]++
				case len(credentials[existing]) < maxPairs:
					credentials[existing] = append(credentials[existing], index)
				default:
					trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedPairLimit})
				}
				continue
			}
			groups[group] = nil
			// An undecided condition or a deny period from a matched rule
			// excludes only this candidate, as an unmatched filter does.
			pair := &PlannedPair{Provider: selection.provider, Credential: index}
			value.Config, err = value.Config.Activate(values)
			if errors.Is(err, policy.ErrUnknownCondition) {
				keep(selection, policyEvaluationError(err, original, pair, variants.selections))
				if unknown := (*policy.UnknownConditionError)(nil); trace != nil && errors.As(err, &unknown) {
					trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedCondition, Origin: &unknown.Origin, Expression: unknown.Condition})
				}
				continue
			}
			if err != nil {
				return nil, policyEvaluationError(err, original, pair, variants.selections)
			}
			if !policyAllowsSelection(value.Config, selection) {
				origin := listsOrigin(value.Config, selection.deployment)
				routedOut = appendRoutingOrigin(routedOut, value.Config, origin)
				if trace != nil {
					trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedLists, Origin: origin})
				}
				continue
			}
			failed, known, err := policyFilterFailure(value.Config, values, pair, variants.selections)
			if err != nil {
				return nil, err
			}
			if failed >= 0 {
				var origin *policy.Origin
				if found, ok := value.Config.FilterOrigin(failed); ok {
					origin = &found
				}
				routedOut = appendRoutingOrigin(routedOut, value.Config, origin)
				if trace != nil {
					trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedFilter, Expression: value.Config.Routing.Query.Filters[failed].Source, Unknown: !known, Origin: origin})
				}
				continue
			}
			// A simulation sends no messages, so no pair leaves here without a record.
			if len(variants.attachments) > 0 {
				if pair := newAttachmentPair(selection, value.Config); !pair.reads(variants.attachments) {
					attachmentPairs = append(attachmentPairs, pair)
					continue
				}
			}
			// Nor does it send provider state, whose held content no input check reads, or an inline
			// skill's archive, which none reads either.
			if check := value.Config.InputCheck(); check != "" {
				if held := variants.providerState.Reads; held != "" {
					keep(selection, heldInputCheckRefusal(held, check))
					continue
				}
				if archive := variants.facts.archive; archive != "" {
					keep(selection, attachmentRefusal(archive, " is an inline skill, whose archive "+check+" cannot check"))
					continue
				}
			}
			// A deny period removes only a pair that could otherwise serve the request, so a client
			// that waits for it to end is not refused for another reason afterwards.
			if value.Config.DeniedAt(input.now) {
				keep(selection, ErrScheduleDenied)
				if trace != nil {
					origin, _ := value.Config.DenyOrigin(input.now)
					trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedSchedule, Origin: &origin})
				}
				continue
			}
			// A simulation runs from a dashboard and not from the client that
			// sends the request, so it routes as a client that every access list
			// admits.
			if trace == nil {
				if refusal := value.Config.ClientRefusal(input.Client); refusal != policy.Admitted {
					keep(selection, ClientDenied(input.Client, refusal))
					continue
				}
			}
			// It also routes as a client over every connection mode.
			if trace == nil && value.Config.TransportDenied(input.Transport) {
				keep(selection, TransportDenied(input.Transport))
				continue
			}
			candidate := withCredential
			candidate.CredentialIndex, candidate.policy = index, value.Config
			groups[group] = &candidate
			if skips(selection, index, value.Config) {
				pending[&candidate] = values
				continue
			}
			candidates.add(&candidate, values)
			credentials[&candidate] = []int{index}
			retained[group.facts]++
		}
	}
	// Sending the keys would let a skipped pair serve, so the request names
	// them when nothing else remains.
	if len(candidates.filtered) == 0 && len(skipped) > 0 {
		return nil, input.CheckRoots(skipped, false)
	}
	if len(candidates.filtered) == 0 && firstErr != nil {
		return nil, firstErr
	}
	if len(candidates.filtered) == 0 && len(attachmentPairs) > 0 {
		return nil, attachmentsRefusal(variants.attachments, attachmentPairs)
	}
	if len(candidates.filtered) == 0 && fileIDManaged {
		return nil, ManagedFileIDRefusal(fileID.Path)
	}
	if len(candidates.filtered) == 0 && stateManaged {
		return nil, variants.providerState.ManagedRefusal()
	}
	if fileID != nil {
		if err := fileIDAccounts(*fileID, candidates.filtered, credentials); err != nil {
			return nil, err
		}
	}
	if held := variants.providerState.Reads; held != "" {
		if err := heldStateAccounts(held, candidates.filtered, credentials); err != nil {
			return nil, err
		}
	}
	// Later pairs are prepared with their own checks, which read the attachments in full.
	for _, attachment := range variants.attachments {
		if attachment.extractable.Family != "" {
			variants.files = append(variants.files, attachment)
		}
	}
	variants.attachments = nil
	if len(candidates.filtered) == 0 && targetRemoved && !targetPassed {
		if err := variants.ruledOutError(input, route); err != nil {
			return nil, err
		}
		return nil, ErrByokTargetUnavailable
	}
	if len(candidates.filtered) == 0 && len(routedOut) > 0 {
		return nil, routingRefusal(routedOut)
	}
	ordered, ties, err := candidates.finish(preference)
	if err != nil {
		return nil, err
	}
	// Fallbacks cannot differ between candidates, so any one carries the count.
	plan := &requestPlan{input: input, variants: variants, slots: 1 + policy.DefaultFallbacks}
	if config := candidates.filtered[0].policy; config != nil {
		plan.slots = 1 + config.Routing.Fallbacks
	}
	// starts[g] is the place of group g's first pair.
	starts := make([]int, 0, len(ordered)+1)
	for _, group := range ordered {
		// Equal policies share routing work. Merge their credential choices
		// back into the original preference order for this deployment.
		start := len(plan.choices)
		starts = append(starts, start)
		for _, candidate := range group {
			for _, index := range credentials[candidate] {
				plan.choices = append(plan.choices, pairChoice{candidate, index})
			}
		}
		added := plan.choices[start:]
		sort.SliceStable(added, func(i, j int) bool {
			return ranks[credentialCandidate{added[i].candidate.Provider, added[i].index}] < ranks[credentialCandidate{added[j].candidate.Provider, added[j].index}]
		})
	}
	starts = append(starts, len(plan.choices))
	reached := plan.reachable()
	// A tie that holds a pair the request can reach would let input order
	// choose what the policies left open. Other ties change nothing.
	for g := 1; g < len(ordered); g++ {
		if !ties[g] {
			continue
		}
		first, last := g-1, g
		for last+1 < len(ordered) && ties[last+1] {
			last++
		}
		g = last
		if !slices.Contains(reached[starts[first]:starts[last+1]], true) {
			continue
		}
		err, ids := ambiguousError(ordered[first : last+1])
		if trace != nil {
			trace.ambiguous = ids
		}
		return nil, err
	}
	// A request keeps the pairs up to the last one that it can reach, and a
	// simulation lists them all.
	var tried []pairChoice
	last := 0
	for i, choice := range plan.choices {
		if reached[i] {
			tried, last = append(tried, choice), i
		}
	}
	if trace == nil {
		plan.choices = plan.choices[:last+1]
	} else {
		plan.reached = reached
	}
	// Unless its policy skips it, a pair that needs a root the request did
	// not send fails the request whichever pair it can reach that is, before
	// any provider call, so the outcome does not depend on earlier failures.
	if input.CheckRoots != nil {
		pairs := make([]PlannedPair, len(tried))
		for i, choice := range tried {
			pairs[i] = PlannedPair{Provider: choice.candidate.Provider, Credential: choice.index, Policy: choice.candidate.policy}
		}
		if err := input.CheckRoots(pairs, true); err != nil {
			// A simulation names the policy that keeps the first pair whose
			// root the request lacks.
			if trace == nil || !errors.As(err, new(*customerkey.MissingError)) {
				return nil, err
			}
			for _, pair := range pairs {
				if pair.Policy == nil || input.CheckRoots([]PlannedPair{pair}, false) == nil {
					continue
				}
				if origin, ok := pair.Policy.MissingKeysOrigin(); ok {
					return nil, &MissingKeysError{error: err, Pair: pair, Origin: origin}
				}
				break
			}
			return nil, err
		}
	}
	return plan, nil
}

// MissingKeysError locates, for a simulation, the policy that fails a request
// for a pair whose encryption key the request did not send.
type MissingKeysError struct {
	error
	Pair   PlannedPair
	Origin policy.Origin
}

func (e *MissingKeysError) Unwrap() error { return e.error }

// take resolves the next pair, recording failure as the previous pair's local
// error. A pair that waits, or fails its credential check or body preparation,
// uses its slot. With no pair left, take returns the error that fail kept.
func (p *requestPlan) take(failure error) (*ResolvedRequest, error) {
	if failure != nil && stopsPlan(failure) {
		return nil, failure
	}
	p.fail(failure)
	for p.slots > 0 && len(p.choices) > 0 {
		choice := p.choices[0]
		p.choices, p.slots, p.taken = p.choices[1:], p.slots-1, choice
		candidate := choice.candidate
		if p.input.PairWaits != nil && p.slots > 0 && len(p.choices) > 0 {
			if err := p.input.PairWaits(candidate.Provider, choice.index, candidate.Deployment); err != nil {
				p.skip(err)
				continue
			}
		}
		if p.input.CheckCandidate != nil {
			if err := p.input.CheckCandidate(candidate.Provider, choice.index, candidate.Deployment); err != nil {
				if stopsPlan(err) {
					return nil, err
				}
				p.skip(err)
				continue
			}
		}
		value, _ := p.variants.policyFor(candidate.Provider, choice.index)
		value.Config = candidate.policy
		selection := routingSelection{provider: candidate.Provider, deployment: candidate.Deployment, credential: choice.index}
		p.variants.selections = []routingSelection{selection}
		resolved, err := p.resolve(selection, value)
		if err == nil {
			resolved.plan, resolved.accountOptions = p, candidate.accountOptions
			return resolved, nil
		}
		if stopsPlan(err) {
			return nil, err
		}
		p.skip(err)
	}
	switch {
	case p.firstErr != nil:
		return nil, p.firstErr
	default:
		return nil, ErrModelUnavailable
	}
}

// deferShared applies a provider's refusal of the pair that take handed out
// last to the pairs that remain. A refusal that says nothing by itself says
// more the second time: when the pair before failed the same way on another
// account of the deployment, the deployment is the cause, such as a provider
// without capacity, and when it failed the same way on another deployment of
// the account, the account is.
func (p *requestPlan) deferShared(reach FailureReach, status string) {
	if p.taken.candidate == nil {
		return
	}
	if reach == PairFailed && p.refused.candidate != nil && status == p.refusedStatus {
		for _, shared := range [...]FailureReach{DeploymentFailed, CredentialFailed} {
			if shared.shares(p.refused, p.taken) {
				reach = shared
				break
			}
		}
	}
	p.refused, p.refusedStatus = p.taken, status
	p.choices = deferShared(p.choices, func(choice pairChoice) pairChoice { return choice }, p.taken, reach)
}

// skip records the failure of a pair that the plan refused before its call.
func (p *requestPlan) skip(err error) {
	if p.input.PairSkipped != nil {
		p.input.PairSkipped(err)
	}
	p.fail(err)
}

// fail keeps the first local error, unless the input prefers a later one.
func (p *requestPlan) fail(err error) {
	if p.firstErr == nil || p.input.prefers(err, p.firstErr) {
		p.firstErr = err
	}
}

func (input RequestInput) prefers(err, kept error) bool {
	if input.Prefers != nil {
		return input.Prefers(err, kept)
	}
	return retriesSooner(err, kept)
}

// retriesSooner reports whether waiting ends err before other: a client that
// waits for it can then pass on that pair. An error that waiting cannot end
// never ends sooner.
func retriesSooner(err, other error) bool {
	var wait, otherWait interface{ RetryAfter() time.Duration }
	if !errors.As(err, &wait) {
		return false
	}
	return !errors.As(other, &otherWait) || wait.RetryAfter() < otherWait.RetryAfter()
}

func (v *requestVariants) policyFor(provider schemas.ModelProvider, index int) (RequestPolicy, error) {
	key := credentialCandidate{provider, index}
	if v.load == nil {
		key = credentialCandidate{}
	}
	if result, ok := v.policies[key]; ok {
		return result.value, result.err
	}
	value := v.base
	var err error
	if v.load != nil {
		value, err = v.load(provider, index)
	}
	if err == nil && v.requestPolicy != nil {
		original := value.Config
		if applied, ok := v.applied[original]; ok {
			value.Config, err = applied.value.Config, applied.err
		} else {
			value.Config, err = policy.ApplyRequest(value.Config, v.requestPolicy)
			err = requestPolicyError(err)
			if v.applied == nil {
				v.applied = make(map[*policy.Config]requestPolicyResult)
			}
			v.applied[original] = requestPolicyResult{value, err}
		}
	}
	if v.policies == nil {
		v.policies = make(map[credentialCandidate]requestPolicyResult)
	}
	v.policies[key] = requestPolicyResult{value, err}
	return value, err
}

// reserve marks a failed reservation so the plan stops instead of preparing
// another pair.
func (v *requestVariants) reserve(bytes int) error {
	if err := v.reserveBody(bytes); err != nil {
		return capacityError{err}
	}
	return nil
}

// bodyFor prepares the request's body for a pair: its deployment, which decides which text files,
// Office files and PDFs stay files where extraction is auto, and its policy.
func (v *requestVariants) bodyFor(selection routingSelection, value RequestPolicy) (*requestBodyVariant, error) {
	surface := redaction.SurfaceChat
	if v.route == RouteResponses {
		surface = redaction.SurfaceResponses
	}
	return v.prepareBody(selection, value, surface)
}

func (v *requestVariants) prepareBody(selection routingSelection, value RequestPolicy, surface redaction.Surface) (*requestBodyVariant, error) {
	exports, err := value.Config.ExportConfig()
	if err != nil {
		return nil, requestPolicyError(err)
	}
	compiled := value.RedactionPolicy
	extraction := value.Config.TextExtraction()
	if value.LoadActivePlugins != nil {
		var err error
		var active *policy.ActivePlugins
		active, err = value.LoadActivePlugins(value.Config)
		if err == nil {
			compiled = active.Redaction
			extraction = active.TextExtraction
			exports = active.Export
		}
		if err != nil {
			return nil, err
		}
	} else if value.Config.Activated() {
		var err error
		compiled, err = policy.CompileRedaction(value.Config)
		if err != nil {
			return nil, requestPolicyError(err)
		}
	} else if value.LoadRedactionPolicy != nil {
		var err error
		compiled, err = value.LoadRedactionPolicy()
		if errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope) {
			return nil, err
		}
		if err != nil || compiled == nil {
			return nil, APIError{Code: "gateway_capacity_exceeded", StatusCode: http.StatusServiceUnavailable, Type: "service_unavailable", Message: "Redaction policy is temporarily unavailable"}
		}
	} else if compiled == nil && value.Config != nil {
		var err error
		compiled, err = policy.CompileRedaction(value.Config)
		if err != nil {
			return nil, requestPolicyError(err)
		}
	}
	if v.requestPolicy != nil && value.LoadActivePlugins == nil && !value.Config.Activated() {
		requestRedaction, err := v.requestPolicy.CompileRedaction()
		if err != nil {
			return nil, requestPolicyError(err)
		}
		compiled, err = redaction.CombinePolicies([]*redaction.Policy{compiled, requestRedaction})
		if err != nil {
			return nil, requestPolicyError(err)
		}
	}
	redactor := redaction.NewWithPolicy(compiled)
	classifiers := value.Config.Classification()
	if slices.Contains(classifiers, policy.ClassifierHiddenCharacters) {
		redactor.CountHidden()
	}
	fields := copyRawRequestData(v.fields)
	var reserveExpansion func(int) error
	if v.reserveBody != nil {
		reserveExpansion = func(bytes int) error { return v.reserve(v.inputBytes + bytes) }
	}
	asciiOnly := value.Config != nil && value.Config.Input != nil && value.Config.Input.ASCIIOnly
	// check names the setting that reads all input text, as routing named it.
	check := value.Config.InputCheck()
	if check == "" && compiled.ChangesRequest() {
		check = "plugins.redaction"
	}
	options := inputfiles.Options{Reserve: reserveExpansion}
	options.Extract = extraction.Extracts
	// A text file, Office file or PDF that the deployment reads stays a file, unless the policy
	// always extracts it or the check must read it. fileTexts are the texts of the text files
	// that stay, for the token hold.
	var fileTexts []string
	if check == "" {
		options.File = func(path string) (string, bool) {
			for _, attachment := range v.files {
				switch {
				case attachment.Path != path:
				case extraction.Mode(attachment.extractable) == policy.TextExtractionAlways:
					return "", false
				case attachment.extractable.Family == filetype.Text:
					return textFileDeclaration(selection.provider, selection.deployment, attachment)
				default:
					return "", attachmentError(selection.provider, selection.deployment, attachment, routingSubject) == nil
				}
			}
			return "", false
		}
		options.Text = func(text string) { fileTexts = append(fileTexts, text) }
	}
	if types := value.Config.MediaTypes(); types != nil {
		options.Check = func(path, url string, mediaType inputfiles.MediaType) error {
			return mediaTypeRefusal(types, path, checkedMediaType(selection.provider, selection.deployment, url, mediaType), nil)
		}
	}
	files, err := inputfiles.Process(fields, v.route == RouteResponses, options)
	switch {
	// Another pair would wait for the same readers, or miss the same reader.
	case errors.Is(err, inputfiles.ErrPDFBusy):
		return nil, capacityError{APIError{Code: "gateway_capacity_exceeded", StatusCode: http.StatusServiceUnavailable, Type: "service_unavailable", Message: "PDF text extraction is busy. Try again."}}
	case errors.Is(err, inputfiles.ErrPDFUnavailable):
		return nil, capacityError{err}
	case err != nil:
		public := APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: err.Error()}
		var part *inputfiles.PartError
		if errors.As(err, &part) {
			public.Param = part.Path
		}
		return nil, errors.Join(err, public)
	}
	if files.Opaque != "" && check != "" {
		refusal := PublicError(inputCheckRefusal(files.Opaque, check))
		if i := slices.IndexFunc(v.files, func(file Attachment) bool { return file.Path == files.Opaque }); i >= 0 {
			refusal.Message += textExtractionHint(v.files[i].extractable, extraction)
		}
		return nil, refusal
	}
	// Log probabilities repeat the reply token by token, so they would give back what a
	// redaction of the response replaces.
	if compiled.ChangesResponse() && requestsLogProbs(fields) {
		return nil, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: "logprobs", Message: "Log probabilities are unavailable while a policy redacts responses"}
	}
	if asciiOnly {
		if err := redaction.ValidateASCII(fields, surface); err != nil {
			return nil, piiRedactionError(err)
		}
	}
	if err := redactor.RedactRequestFields(fields, surface, reserveExpansion); err != nil {
		return nil, piiRedactionError(err)
	}
	body, err := sonic.Marshal(fields)
	if err != nil {
		return nil, ErrInvalidJSON
	}
	if v.reserveBody != nil {
		if err := v.reserve(len(body)); err != nil {
			return nil, err
		}
	}
	variant := &requestBodyVariant{exports: exports, body: body, fields: fields, summary: redactor.Summary(), textBytes: redactor.InputTextBytes()}
	variant.restored = redactor.Restorer()
	if compiled.ReadsResponse() {
		variant.redaction = compiled
	}
	variant.files = files
	variant.hidden = redactor.HiddenCharacters()
	if slices.Contains(classifiers, policy.ClassifierLanguage) {
		variant.language = v.inputLanguage()
	}
	// The gateway cannot count an opaque file or content that the provider holds, so the hold
	// covers the deployment's whole input.
	if files.Opaque != "" || v.providerState.Held != "" {
		variant.estimate = func(deployment Deployment) (int, error) { return deployment.MaxInputTokens, nil }
	} else {
		variant.estimate = requestTokenEstimator(fields, fileTexts, v.route, v.selections)
	}
	if v.route == RouteChat {
		variant.chat = &openaiprovider.OpenAIChatRequest{}
		err = variant.chat.UnmarshalJSON(body)
	} else {
		variant.responses = &openaiprovider.OpenAIResponsesRequest{}
		if err = sonic.Unmarshal(body, variant.responses); err == nil {
			claudeBlocksFromOpenRouter(fields["input"], variant.responses.Input.OpenAIResponsesRequestInputArray)
		}
	}
	if err != nil {
		return nil, ErrInvalidJSON
	}
	return variant, nil
}

// requestsLogProbs reports whether a request asks for the log probabilities of its reply:
// logprobs or top_logprobs in either interface, or the Responses include value.
func requestsLogProbs(fields map[string]json.RawMessage) bool {
	var enabled bool
	if json.Unmarshal(fields["logprobs"], &enabled) == nil && enabled {
		return true
	}
	var top int
	if json.Unmarshal(fields["top_logprobs"], &top) == nil && top > 0 {
		return true
	}
	var include []string
	return json.Unmarshal(fields["include"], &include) == nil && slices.Contains(include, "message.output_text.logprobs")
}
