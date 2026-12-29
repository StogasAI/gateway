package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type requestBodyVariant struct {
	exports    *exportconfig.Config
	screenings *screeningconfig.Config
	refusers   refusers
	fields     map[string]json.RawMessage
	chat       *openaiprovider.OpenAIChatRequest
	responses  *openaiprovider.OpenAIResponsesRequest
	estimate   func(Deployment) (int, error)
	summary    *redaction.Summary
	// redaction and restored are what the reply of the request needs: the policy, when it reads
	// responses, and the values that the request's restoring redactions replaced.
	redaction *redaction.Policy
	restored  *redaction.Restorer
	textBytes int
	files     inputfiles.Stats
	// language and hidden are what the policy's classifiers found in the input.
	language string
	hidden   int
	// stay are the parameters of the request's configuration updates that stay in its input.
	stay updatedSettings
	// instructions is the text that the policies put in front of the request's system prompt.
	instructions string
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
	// names are the names of the catalog that the request reads.
	names       *policy.Names
	policies    map[credentialCandidate]requestPolicyResult
	applied     map[*policy.Config]requestPolicyResult
	fields      map[string]json.RawMessage
	route       Route
	selections  []routingSelection
	reserveBody func(body, beside int) error
	// pause and readPDF are RequestInput.Pause and RequestInput.ReadPDF.
	pause   func() error
	readPDF func(func(context.Context)) error
	// pdfTime is the processor time that the PDFs of the request have left. Every pair reads
	// them again, one pair at a time, so the pairs share it.
	pdfTime    time.Duration
	inputBytes int
	// clock adds up the time that the plugins take on each body.
	clock *plugins.Clock
	// attachments are the request's attachments, where they can narrow the candidates.
	attachments []Attachment
	// files are its inline text files, Office files and PDFs, which stay files where a pair's
	// deployment reads them, unless the pair's policy always extracts them.
	files []Attachment
	// tools are the hosted tools that the request lists, lets the model call and lets reach its
	// content, whose data handling joins each candidate's.
	tools hostedToolUse
	// providerState is what the request keeps or reads in its provider account.
	providerState ProviderState
	// settingItems are the input items that the checks of the request do not see.
	settingItems settingItems
	// ciphertexts are what only the pair that wrote it reads (boundCiphertexts).
	ciphertexts []accountCiphertext
	// updates are the configuration updates of a Responses request.
	updates *configurationUpdates
	// params are what the request sets beside its prompt.
	params *requestParams
	// tier is the tier that the request's service_tier names (ResolvedRequest.RequestedTier).
	tier string
	// facts are what policies read about the request's tools and messages.
	facts *requestFacts
	// ruledOut are the deployments that the request's parameters or hosted tools ruled out.
	ruledOut []ruledOut
	// routedOut names the policies that ruled deployments out before the plan (routingQuery.routedOut).
	routedOut func() []billing.RefusedBy
	// language is the language of the client's newest user message that holds prose, which every
	// pair whose policy classifies languages records, and languageTime how long finding it took.
	languageOnce sync.Once
	language     string
	languageTime time.Duration
}

func (v *requestVariants) inputLanguage() (string, time.Duration) {
	v.languageOnce.Do(func() {
		startedAt := time.Now()
		v.language = newestUserLanguage(v.route, v.fields)
		v.languageTime = time.Since(startedAt)
	})
	return v.language, v.languageTime
}

// ruledOutError gives the error of the first deployment that the request's own content ruled
// out and that an available credential reaches, or nil when the credentials reach none.
func (v *requestVariants) ruledOutError(input RequestInput) error {
	for _, out := range v.ruledOut {
		for _, index := range input.credentials(out.selection.provider) {
			if _, removed := input.credentialTarget(out.selection.provider, index, *out.selection.deployment); removed == "" {
				return out.err
			}
		}
	}
	return nil
}

// credentials lists the available credentials of a provider in preference order.
func (input *RequestInput) credentials(provider schemas.ModelProvider) []int {
	if input.AvailableCredentials == nil {
		return []int{0}
	}
	return input.AvailableCredentials[string(provider)]
}

// credentialTarget reports what keeps a credential's account from a deployment, or "" when it
// offers it: its target does not reach it, or its model access leaves it out. It also gives the
// place where the target keeps data at rest, when the target states one.
func (input *RequestInput) credentialTarget(provider schemas.ModelProvider, index int, deployment Deployment) (storage, removed string) {
	if input.CredentialTarget != nil {
		var serves bool
		if storage, serves = input.CredentialTarget(provider, index, deployment); !serves {
			return "", RemovedCredentialTarget
		}
	}
	if input.CredentialAccess == nil {
		return storage, ""
	}
	access := input.CredentialAccess(provider, index)
	if access == nil {
		return storage, ""
	}
	path := deployment.path()
	// Only a plan or a list of served deployments asks, and both set the state.
	if state := input.state; state == nil || !access.Admits(state.policyNames(), &path) {
		return "", RemovedModelAccess
	}
	return storage, ""
}

// credentialReach is what a credential can do for a deployment before any policy reads the pair.
type credentialReach struct {
	// removed names the step that keeps the credential from the deployment, or "".
	removed string
	// missing and missingNames list the account options of which the credential holds none.
	missing, missingNames []string
	// storage is the place where the credential's target keeps data at rest, when it states one,
	// and options are the account options that apply to the pair.
	storage string
	options []string
}

// credentialReach decides whether a credential can serve a deployment at all: Stogas serves the
// deployment with a credential of its kind, the credential's target and model access reach it, and
// the credential holds one of the account options that it requires. Every request's plan and the list of what a
// key serves (ServedDeployments) share this rule.
func (input *RequestInput) credentialReach(provider schemas.ModelProvider, index int, kind string, deployment Deployment) credentialReach {
	if !deployment.ServesWith(kind != CredentialManaged) {
		return credentialReach{removed: RemovedCredentialKind}
	}
	reach := credentialReach{}
	reach.storage, reach.removed = input.credentialTarget(provider, index, deployment)
	if reach.removed != "" || input.CredentialOptions == nil {
		return reach
	}
	reach.options = deployment.AppliedOptions(input.CredentialOptions(provider, index, deployment))
	if ids, names := deployment.missingOptions(reach.options); len(ids) > 0 {
		return credentialReach{removed: RemovedAccountOption, missing: ids, missingNames: names}
	}
	return reach
}

// maxPairs is how many pairs a request can call.
const maxPairs = 1 + policy.MaxFallbacks

// credentialPool holds what a plan reads once about a provider's credentials, of which a key can
// assign thousands. A credential's place is its position in the order that the request tries them.
type credentialPool struct {
	// indexes gives the credential at each place, classes its class, and kinds its kind.
	indexes, classes []int
	kinds            []string
	// byok counts the customer's own credentials.
	byok int
	// all lists every place, and first only those that a deployment can use (firstOfClass).
	all, first []int
	// places gives the place of each credential by its index, or -1. Only holding reads it.
	places []int
}

// pool reads a provider's credentials. A balanced list draws its order once for each request.
func (input *RequestInput) pool(provider schemas.ModelProvider, seed func() uint64) *credentialPool {
	pool := &credentialPool{indexes: input.credentials(provider)}
	if input.OrderCredentials != nil {
		pool.indexes = input.OrderCredentials(provider, pool.indexes, seed)
	}
	pool.all, pool.classes, pool.kinds = make([]int, len(pool.indexes)), make([]int, len(pool.indexes)), make([]string, len(pool.indexes))
	for place, index := range pool.indexes {
		pool.all[place], pool.classes[place], pool.kinds[place] = place, place, CredentialStored
		if input.CredentialClass != nil {
			pool.classes[place] = input.CredentialClass(provider, index)
		}
		if input.CredentialKind != nil {
			pool.kinds[place] = input.CredentialKind(provider, index)
		}
		if pool.kinds[place] != CredentialManaged {
			pool.byok++
		}
	}
	pool.first = firstOfClass(pool.all, func(place int) int { return pool.classes[place] })
	return pool
}

// firstOfClass keeps the first credentials of each class. Routing treats those of a class alike, so
// once the first ones fill a deployment's pairs or cannot serve it, the rest add none.
func firstOfClass[Credential any, Class comparable](credentials []Credential, class func(Credential) Class) []Credential {
	if len(credentials) <= maxPairs {
		return credentials
	}
	var first []Credential
	kept := make(map[Class]int)
	for _, credential := range credentials {
		if class := class(credential); kept[class] < maxPairs {
			kept[class]++
			first = append(first, credential)
		}
	}
	return first
}

// holding lists the places that a deployment can use among the credentials that hold it, and
// reports whether another, of a kind that Stogas serves it with, does not hold it.
func (p *credentialPool) holding(holders []billing.CredentialHolder, deployment Deployment) (places []int, others bool) {
	if p.places == nil {
		p.places = slices.Repeat([]int{-1}, slices.Max(p.indexes)+1)
		for place, index := range p.indexes {
			p.places[index] = place
		}
	}
	served := 0
	if deployment.ServesWith(true) {
		served += p.byok
	}
	if deployment.ServesWith(false) {
		served += len(p.all) - p.byok
	}
	type placed struct{ place, class, target int }
	held := make([]placed, 0, len(holders))
	for _, holder := range holders {
		if holder.Index >= len(p.places) || p.places[holder.Index] < 0 {
			continue
		}
		if place := p.places[holder.Index]; deployment.ServesWith(p.kinds[place] != CredentialManaged) {
			held = append(held, placed{place, p.classes[place], holder.Target})
		}
	}
	slices.SortFunc(held, func(a, b placed) int { return a.place - b.place })
	for _, credential := range firstOfClass(held, func(credential placed) [2]int { return [2]int{credential.class, credential.target} }) {
		places = append(places, credential.place)
	}
	return places, len(held) < served
}

// candidateFacts are what policies read about a pair besides its deployment: its credential's kind
// and account options, with those that apply to the deployment of the request's advisor, and the
// place where the credential's target keeps data.
type candidateFacts struct{ kind, options, advisorOptions, storage string }

// key returns the facts as one string, which is the kind alone for most credentials.
func (f candidateFacts) key() string {
	if f == (candidateFacts{kind: f.kind}) {
		return f.kind
	}
	return strings.Join([]string{f.kind, f.options, f.advisorOptions, f.storage}, "\x00")
}

// factsCandidate is a deployment under one set of these facts, with the values that policies read.
type factsCandidate struct {
	request ResolvedRequest
	values  *resolvedPolicyValues
	// advisor holds the values of the deployment of the request's advisor, or nil.
	advisor *resolvedPolicyValues
	// retained counts its candidates. A sort ranks credentials only by these facts, so those that
	// share them are tried in assignment order, and later ones cannot fit within the request's
	// pairs once they are full.
	retained int
}

// pairChoice is one deployment and credential in routing order.
type pairChoice struct {
	candidate *ResolvedRequest
	index     int
}

// nodeKey names the catalog node whose other pairs wait after one of its pairs fails: a
// deployment of one provider, or a route, provider, model or author.
type nodeKey struct {
	provider schemas.ModelProvider
	id       string
}

// node is the choice's node at the level that the fallback order sets back. The failure order
// sets back deployments, and the credentials order none, so either counts deployments.
func (c pairChoice) node(order string) nodeKey {
	var id string
	switch order {
	case policy.FallbackOrderRoutes:
		id = c.candidate.Deployment.RouteID
	case policy.FallbackOrderProviders:
		id = c.candidate.Deployment.providerID()
	case policy.FallbackOrderModels:
		id = c.candidate.Deployment.ModelID
	case policy.FallbackOrderAuthors:
		id = c.candidate.Deployment.AuthorID
	}
	if id == "" {
		return nodeKey{c.candidate.Provider, c.candidate.Deployment.ID}
	}
	return nodeKey{id: id}
}

// FailureCause says what a failed pair rules out, which decides the pair that follows.
type FailureCause uint8

const (
	// AccountFailure rules out the pair alone: its provider account refused the request for its
	// key, access, credit or rate limit, or the gateway refused the pair before its call. The
	// next pair in routing order follows, which is often the deployment's next credential.
	AccountFailure FailureCause = iota
	// DeploymentFailure is one that any account of the deployment would meet, such as a server
	// error, a timeout or an input that the deployment refuses. The deployment's other pairs
	// wait until no other deployment's pair is left.
	DeploymentFailure
)

// following is the index of the pair that follows among choices: the first whose node at the
// order's level has not failed, else the first.
func following(choices []pairChoice, failed []nodeKey, order string) int {
	for i, choice := range choices {
		if !slices.Contains(failed, choice.node(order)) {
			return i
		}
	}
	return 0
}

// setsBack reports whether a failure of this cause makes the other pairs of the failed pair's
// node wait, under the fallback order that the request's policies set (routing.fallbackOrder).
func setsBack(order string, cause FailureCause) bool {
	switch order {
	case "", policy.FallbackOrderFailure:
		return cause == DeploymentFailure
	case policy.FallbackOrderCredentials:
		return false
	}
	return true
}

// reachable marks the pairs that a request of this many calls reaches after some run of
// failures. Where what failed decides the order, each failure has one of two causes, so a
// request of three calls follows one of four paths; a fixed order leaves one path.
func reachable(choices []pairChoice, slots int, order string) map[pairChoice]bool {
	reached := make(map[pairChoice]bool, len(choices))
	keeps, moves := !setsBack(order, AccountFailure), setsBack(order, DeploymentFailure)
	var walk func(left []pairChoice, failed []nodeKey, slots int)
	walk = func(left []pairChoice, failed []nodeKey, slots int) {
		if slots == 0 || len(left) == 0 {
			return
		}
		i := following(left, failed, order)
		reached[left[i]] = true
		rest := slices.Delete(slices.Clone(left), i, i+1)
		if keeps {
			walk(rest, failed, slots-1)
		}
		if moves {
			walk(rest, append(slices.Clip(failed), left[i].node(order)), slots-1)
		}
	}
	walk(choices, nil, slots)
	return reached
}

// requestPlan hands out the request's deployment and credential pairs. Every pair uses one
// of 1 + routing.fallbacks slots, whether its provider is called or its local preparation
// fails, and the cause of each failure decides the pair that follows.
type requestPlan struct {
	input    RequestInput
	variants *requestVariants
	// choices are the pairs that the request can still reach, in routing order.
	choices []pairChoice
	// taken is the node of the pair handed out last at the order's level, and failed lists
	// those whose failure set their other pairs back.
	taken  nodeKey
	failed []nodeKey
	slots  int
	// order is the routing.fallbackOrder of the request's policies.
	order    string
	firstErr error
	resolve  func(routingSelection, RequestPolicy) (*ResolvedRequest, error)
	// reports are the report-only rules that would have refused the request.
	reports []billing.ReportOnlyRefusal
}

// capacityError marks a failed memory reservation, which every pair would repeat.
type capacityError struct{ error }

func (e capacityError) Unwrap() error { return e.error }

// StopsPlan reports errors that another pair cannot avoid. A client key that
// fails to open its content must not route the request elsewhere, and a caller
// that left, or whose time ran out, gets no other pair.
func StopsPlan(err error) bool {
	var capacity capacityError
	return errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope) || errors.As(err, &capacity) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// Routing examines metadata and complete candidate policies. No body transform,
// token count, or credential decryption is part of catalog enumeration.
func planRequest(input RequestInput, route Route, model []string, preference RoutingPreference, variants *requestVariants) (*requestPlan, error) {
	trace := input.trace
	seed := variants.orderSeed(input.OrderSeed)
	candidates := routingCandidates{trace: trace, state: input.state, seed: seed}
	// credentials gives the places of each candidate's credentials in their provider's pool.
	credentials := make(map[*ResolvedRequest][]int, len(variants.selections))
	pools := make(map[schemas.ModelProvider]*credentialPool)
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
	// Stogas pays for the calls of a hosted tool on its own credentials, so they run only the
	// versions of Claude's web tools that this build knows. A customer's own credential sends a newer
	// one and its provider decides. versionsManaged records that a pair left for one.
	versionsManaged := false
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
	targetRemoved, accessRemoved, targetPassed := false, false, false
	// advisorRemoved says that a credential reaches a deployment and not that of the request's advisor.
	advisorRemoved := false
	// A deployment that its provider serves only to approved accounts leaves the credentials whose
	// accounts hold none of the options that it requires. missingOptions names those options for
	// a request that no credential is left for.
	var missingOptions []string
	var routedOut []billing.RefusedBy
	// A pair whose provider account did not write the request's ciphertext leaves it to the one that did.
	// otherAccount is the refusal of the first, for a request that no credential of that account is left for.
	readers := variants.ciphertexts
	if input.CredentialAccount == nil {
		readers = nil
	}
	var otherAccount error
	// A pair that needs an encryption key the request did not send cannot
	// serve it, so it leaves before it takes a place among the deployment's
	// pairs, as a pair that a filter excludes does. Its candidate stays
	// pending for later credentials that share its policy. A pair whose
	// policies set routing.missingEncryptionKeys to fail also fails the request.
	var skipped, failing []PlannedPair
	pending := make(map[*ResolvedRequest]*resolvedPolicyValues)
	// Report-only rules spend a budget of their own, so they never change what the request's policies
	// decide.
	var reportBudget *policy.CELBudget
	// failedBy is the policy that fails the request for the first of them.
	var failedBy billing.RefusedBy
	skips := func(selection routingSelection, index int, value RequestPolicy) bool {
		if input.CheckRoots == nil {
			return false
		}
		config := value.Config
		pair := PlannedPair{Provider: selection.provider, Credential: index, Policy: config}
		// Any other failure, such as a key that does not open its content,
		// stays with the pair and fails the request when the plan reaches it.
		missing := (*customerkey.MissingError)(nil)
		if !errors.As(input.CheckRoots([]PlannedPair{pair}, false), &missing) {
			return false
		}
		skipped = append(skipped, pair)
		removed := RemovedCandidate{Reason: RemovedEncryptionKey, Labels: missing.Labels}
		if config != nil && config.Routing.RefusesMissingKeys() {
			origin, found := config.MissingEncryptionKeysOrigin()
			if len(failing) == 0 {
				failedBy = value.refusedBy(origin, found)
			}
			failing = append(failing, pair)
			if found {
				removed.Origin = &origin
			}
		}
		trace.removePair(selection, index, nil, removed)
		return true
	}
	for _, selection := range variants.selections {
		if err := variants.step(); err != nil {
			return nil, err
		}
		template := ResolvedRequest{
			Route: route, Messages: input.messages, messagesContext: input.messagesContext, AnthropicBeta: input.AnthropicBeta,
			StandardOnly: input.standardOnly,
			policyModel:  model, Provider: selection.provider, Deployment: *selection.deployment,
			policyTime: input.now, policyBudget: input.policyBudget, policyBodyBytes: input.bodyBytes,
			tools: variants.tools, policyFacts: variants.facts, policyArrival: &input.Arrival,
			providerState: variants.providerState.at(selection.provider, *selection.deployment, route), requestedTier: variants.tier, params: variants.params,
		}
		pool := pools[selection.provider]
		if pool == nil {
			pool = input.pool(selection.provider, seed)
			pools[selection.provider] = pool
		}
		places := pool.all
		// Credentials of one class reach accounts of their own.
		if !trace.recording() && len(readers) == 0 {
			places = pool.first
			if input.CredentialHolders != nil && len(pool.all) > maxPairs {
				if holders, only := input.CredentialHolders(selection.provider, *selection.deployment); only {
					var others bool
					places, others = pool.holding(holders, *selection.deployment)
					targetRemoved = targetRemoved || others
				}
			}
			trace.skip(len(pool.all) - len(places))
		}
		// The credentials of a deployment that share a policy and these facts share one candidate.
		// Policies read the facts, so each set of them has its own values.
		type pairGroup struct {
			config *policy.Config
			facts  candidateFacts
		}
		// candidateGroup is what the first credential of a group found: its candidate, or none when its
		// policies removed it. again then repeats why for each other credential, whose own policy has
		// the same settings.
		type candidateGroup struct {
			candidate *ResolvedRequest
			again     func(RequestPolicy)
		}
		groups := make(map[pairGroup]*candidateGroup)
		byFacts := make(map[candidateFacts]*factsCandidate)
		for _, place := range places {
			index, kind := pool.indexes[place], pool.kinds[place]
			byok := kind != CredentialManaged
			reach := input.credentialReach(selection.provider, index, kind, *selection.deployment)
			if reach.removed != "" {
				targetRemoved = targetRemoved || reach.removed == RemovedCredentialTarget
				accessRemoved = accessRemoved || reach.removed == RemovedModelAccess
				for _, name := range reach.missingNames {
					if !slices.Contains(missingOptions, name) {
						missingOptions = append(missingOptions, name)
					}
				}
				trace.removePair(selection, index, nil, RemovedCandidate{Reason: reach.removed, Options: reach.missing})
				continue
			}
			storage, options := reach.storage, reach.options
			// The provider runs the advisor's model with the same credential.
			var advice credentialReach
			if advisor := selection.deployment.Advisor; advisor != nil {
				if advice = input.credentialReach(selection.provider, index, kind, *advisor); advice.removed != "" {
					advisorRemoved = true
					trace.removePair(selection, index, nil, RemovedCandidate{Reason: advice.removed, Options: advice.missing, Tools: []string{variants.tools.advisorName()}})
					continue
				}
			}
			targetPassed = true
			if len(readers) > 0 {
				pair := template
				pair.SetAccountTag(input.CredentialAccount(selection.provider, index, *selection.deployment))
				if i := slices.IndexFunc(readers, func(ciphertext accountCiphertext) bool {
					_, own := pair.OwnCiphertext(ciphertext.content)
					return !own
				}); i >= 0 {
					if otherAccount == nil {
						otherAccount = pair.checkCiphertext(readers[i])
					}
					continue
				}
			}
			if fileID != nil && !byok {
				fileIDManaged = true
				continue
			}
			if len(variants.providerState.at(selection.provider, *selection.deployment, route).Fields) > 0 && !byok {
				stateManaged = true
				continue
			}
			if len(variants.tools.newVersions) > 0 && !byok {
				versionsManaged = true
				trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedHostedTool, Tools: variants.tools.newVersions})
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
			key := pairGroup{original, candidateFacts{kind, optionsKey(options), optionsKey(advice.options), storage}}
			group, found := groups[key]
			facts := byFacts[key.facts]
			if !found && facts != nil && facts.retained == maxPairs {
				trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedPairLimit})
				continue
			}
			if facts == nil {
				facts = &factsCandidate{request: template}
				facts.request.credentialKind, facts.request.accountOptions = kind, options
				if storage != "" {
					facts.request.Deployment.DataHandling.StorageLocation = storage
				}
				if advisor := facts.request.Deployment.Advisor; advisor != nil {
					advising := facts.request
					advising.Deployment, advising.accountOptions = *advisor, advice.options
					if storage != "" {
						advising.Deployment.DataHandling.StorageLocation = storage
					}
					facts.request.Deployment.Advisor = &advising.Deployment
					facts.advisor = newResolvedPolicyValues(&advising, key.facts.key())
				}
				facts.values = newResolvedPolicyValues(&facts.request, key.facts.key())
				byFacts[key.facts] = facts
			}
			values := facts.values
			if found {
				existing := group.candidate
				if existing != nil {
					value.Config = existing.policy.Config
				}
				switch {
				case existing == nil:
					if group.again != nil {
						group.again(value)
					}
					trace.removeGrouped(selection, index, original)
				case skips(selection, index, value):
				case pending[existing] != nil:
					existing.CredentialIndex, existing.policy = index, value
					candidates.add(existing, pending[existing])
					delete(pending, existing)
					credentials[existing] = []int{place}
					facts.retained++
				case len(credentials[existing]) < maxPairs:
					credentials[existing] = append(credentials[existing], place)
				default:
					trace.removePair(selection, index, nil, RemovedCandidate{Reason: RemovedPairLimit})
				}
				continue
			}
			group = &candidateGroup{}
			groups[key] = group
			// routed records the setting of the policies' routing that removes the pair.
			routed := func(value RequestPolicy, origin *policy.Origin) {
				if origin == nil {
					return
				}
				group.again = func(other RequestPolicy) {
					other.Config = value.Config
					routedOut = appendRefusal(routedOut, other.refusedBy(*origin, true))
				}
				group.again(value)
			}
			// An undecided condition or a deny period from a matched rule
			// excludes only this candidate, as an unmatched filter does.
			pair := &PlannedPair{Provider: selection.provider, Credential: index}
			// activate returns the policy with the rules that match a deployment, or false where the
			// policy leaves that deployment out. others are further deployments that read the request
			// (policy.Config.Activate). A trace names the tools whose own deployment it is.
			activate := func(value RequestPolicy, values *resolvedPolicyValues, others []policy.Values, tools ...string) (RequestPolicy, bool, error) {
				listed := func() bool {
					if values.admits(value.Config) {
						return true
					}
					origin := values.listsOrigin(value.Config)
					routed(value, origin)
					if trace != nil {
						trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedLists, Origin: origin, Tools: tools})
					}
					return false
				}
				// Rules only narrow a policy's lists, so a candidate that the
				// lists leave out stays out whatever its rules match, and their
				// conditions need not run for it.
				if !listed() {
					return value, false, nil
				}
				saved, err := value, error(nil)
				value.Config, err = value.Config.Activate(values, others...)
				if errors.Is(err, policy.ErrUnknownCondition) {
					keep(selection, policyEvaluationError(err, saved, pair))
					if unknown := (*policy.UnknownConditionError)(nil); trace != nil && errors.As(err, &unknown) {
						trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedCondition, Origin: &unknown.Origin, Expression: unknown.Condition, Tools: tools})
					}
					return value, false, nil
				}
				if err != nil {
					return value, false, policyEvaluationError(err, saved, pair)
				}
				if !listed() {
					return value, false, nil
				}
				failed, known, err := policyFilterFailure(value, values, pair)
				if err != nil || failed < 0 {
					return value, err == nil, err
				}
				var origin *policy.Origin
				if found, ok := value.Config.FilterOrigin(failed); ok {
					origin = &found
				}
				routed(value, origin)
				if trace != nil {
					trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedFilter, Expression: value.Config.Routing.Query.Filters[failed].Source, Unknown: !known, Origin: origin, Tools: tools})
				}
				return value, false, nil
			}
			// The model of an advisor reads the request too, so the policy has to admit its deployment,
			// and the rules and limits that match it hold for the request.
			var others []policy.Values
			if facts.advisor != nil {
				if _, admitted, err := activate(value, facts.advisor, nil, variants.tools.advisorName()); err != nil {
					return nil, err
				} else if !admitted {
					continue
				}
				others = []policy.Values{facts.advisor}
			}
			value, admitted, err := activate(value, values, others)
			if err != nil {
				return nil, err
			}
			if !admitted {
				continue
			}
			// A simulation sends no messages, so no pair leaves here without a record.
			if len(variants.attachments) > 0 {
				if pair := newAttachmentPair(selection, value); !pair.reads(variants.attachments) {
					attachmentPairs = append(attachmentPairs, pair)
					group.again = func(other RequestPolicy) {
						pair.policy.Versions = other.Versions
						attachmentPairs = append(attachmentPairs, pair)
					}
					continue
				}
			}
			// Nor does it send provider state, whose held content no input check reads, or an inline
			// skill's archive, which none reads either.
			if check := value.Config.InputCheck(); check != "" {
				by := value.refusedBy(value.Config.InputCheckOrigin())
				if held := template.providerState.Reads; held != "" {
					keep(selection, refusalBy(heldInputCheckRefusal(held, check), by))
					continue
				}
				if archive := variants.facts.archive; archive != "" {
					keep(selection, refusalBy(attachmentRefusal(archive, " is an inline skill, whose archive "+check+" cannot check"), by))
					continue
				}
			}
			// A deny period removes only a pair that could otherwise serve the request, so a client
			// that waits for it to end is not refused for another reason afterwards.
			if refusal, refused := value.ScheduleRefusal(input.now); refused {
				keep(selection, refusal)
				if trace != nil {
					origin, _ := value.Config.DenyOrigin(input.now)
					trace.removePair(selection, index, original, RemovedCandidate{Reason: RemovedSchedule, Origin: &origin})
				}
				continue
			}
			// A simulation runs from a dashboard and not from the client that sends the request,
			// so access lists admit it.
			if trace == nil {
				if refusal, refused := value.AccessRefusal(input.Arrival); refused {
					keep(selection, refusal)
					continue
				}
			}
			candidate := facts.request
			candidate.CredentialIndex, candidate.policy = index, value
			// A simulation shows how a request routes, which report-only rules never change.
			if value.Config != nil && len(value.Config.ReportOnlyRules) > 0 && trace == nil {
				if reportBudget == nil {
					reportBudget = policy.NewCELBudget()
				}
				deployments := []*resolvedPolicyValues{values}
				if facts.advisor != nil {
					deployments = []*resolvedPolicyValues{facts.advisor, values}
				}
				candidate.reportOnlyRefusals, candidate.reportOnlyFailures = reportOnlyRefusals(value.Config.ReportOnlyRules, deployments, reportBudget, input)
			}
			group.candidate = &candidate
			if skips(selection, index, value) {
				pending[&candidate] = values
				continue
			}
			candidates.add(&candidate, values)
			credentials[&candidate] = []int{place}
			facts.retained++
		}
	}
	// A pair that fails a request without its keys fails it only once every candidate is known,
	// so the same mistake of a client fails each of its requests, whatever the order of the
	// pairs and the health of their providers.
	if len(failing) > 0 {
		err := input.CheckRoots(failing, false)
		if origin, ok := failing[0].Policy.MissingEncryptionKeysOrigin(); ok && trace != nil {
			return nil, &MissingKeysError{error: err, Pair: failing[0], Origin: origin}
		}
		return nil, refusalBy(err, failedBy)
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
	if len(candidates.filtered) == 0 && versionsManaged {
		return nil, newVersionsRefusal(variants.tools.newVersions)
	}
	if fileID != nil {
		if err := fileIDAccounts(*fileID, candidates.filtered, credentials); err != nil {
			return nil, err
		}
	}
	if readers := slices.DeleteFunc(slices.Clone(candidates.filtered), func(candidate *ResolvedRequest) bool {
		return candidate.providerState.Reads == ""
	}); len(readers) > 0 {
		if err := heldStateAccounts(readers[0].providerState.Reads, "content that one provider account holds", readers, credentials); err != nil {
			return nil, err
		}
	}
	if tunnel := variants.providerState.Tunnel; tunnel != "" {
		if err := heldStateAccounts(tunnel, "a tunnel that only some provider accounts can use", candidates.filtered, credentials); err != nil {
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
	if len(candidates.filtered) == 0 && advisorRemoved && !targetPassed {
		return nil, hostedToolsUnavailable([]string{variants.tools.advisorName()}, true)
	}
	if len(candidates.filtered) == 0 && len(missingOptions) > 0 && !targetPassed {
		refusal := ErrByokAccountOption
		refusal.Message = fmt.Sprintf(refusal.Message, strings.Join(missingOptions, " or "))
		return nil, refusal
	}
	if len(candidates.filtered) == 0 && (targetRemoved || accessRemoved) && !targetPassed {
		if err := variants.ruledOutError(input); err != nil {
			return nil, err
		}
		if !targetRemoved {
			return nil, ErrByokModelAccess
		}
		return nil, ErrByokTargetUnavailable
	}
	if len(candidates.filtered) == 0 && len(routedOut) > 0 {
		for _, by := range variants.routedOut() {
			routedOut = appendRefusal(routedOut, by)
		}
		return nil, routingRefusal(routedOut)
	}
	if len(candidates.filtered) == 0 && otherAccount != nil {
		return nil, otherAccount
	}
	ordered, ties, err := candidates.finish(preference)
	if err != nil {
		return nil, err
	}
	// The fallback count and order cannot differ between candidates, so any one carries them.
	input.OrderSeed = nil // The order is drawn, and the seed reads the client's body.
	plan := &requestPlan{input: input, variants: variants, slots: 1 + policy.DefaultFallbacks, reports: reportOnlyRefused(candidates.filtered, credentials)}
	if config := candidates.filtered[0].policy.Config; config != nil {
		plan.slots, plan.order = 1+config.Routing.Fallbacks, config.Routing.FallbackOrder
	}
	// The pairs come in routing order: the sort orders the deployments, and a deployment's
	// credential list orders its credentials, which the sort can also rank apart.
	type orderedPair struct {
		pairChoice
		group, place int
	}
	var pairs []orderedPair
	var nodes []nodeKey
	for g, group := range ordered {
		// Equal policies share routing work. Merge their credential choices
		// back into the original preference order for this deployment.
		start := len(pairs)
		for _, candidate := range group {
			for _, place := range credentials[candidate] {
				pairs = append(pairs, orderedPair{pairChoice{candidate, pools[candidate.Provider].indexes[place]}, g, place})
			}
		}
		slices.SortFunc(pairs[start:], func(a, b orderedPair) int { return a.place - b.place })
		if key := (pairChoice{candidate: group[0]}).node(plan.order); !slices.Contains(nodes, key) {
			nodes = append(nodes, key)
		}
		// Once the pairs hold as many nodes of the order's level as the request has calls,
		// every pair that a request can reach is among them: before each call, fewer of those
		// nodes have failed or had a pair called than the pairs hold, and the first pair of one
		// that has neither comes before every pair beyond. A simulation lists the pairs beyond.
		if len(nodes) >= plan.slots && trace == nil {
			break
		}
	}
	choices := make([]pairChoice, len(pairs))
	for i, pair := range pairs {
		choices[i] = pair.pairChoice
	}
	reached := reachable(choices, plan.slots, plan.order)
	// A tie that a request can reach would let input order choose what the
	// policies left open. Ties among deployments that no request reaches change nothing.
	tried := make([]bool, len(ordered))
	for _, pair := range pairs {
		if reached[pair.pairChoice] {
			tried[pair.group] = true
			plan.choices = append(plan.choices, pair.pairChoice)
		}
	}
	if trace != nil {
		trace.reached, plan.choices = reached, choices
	}
	for g := 1; g < len(ordered); g++ {
		if !ties[g] {
			continue
		}
		first, last := g-1, g
		for last+1 < len(ordered) && ties[last+1] {
			last++
		}
		g = last
		if !slices.Contains(tried[first:last+1], true) {
			continue
		}
		err, ids := ambiguousError(ordered[first : last+1])
		if trace != nil {
			trace.ambiguous = ids
		}
		return nil, err
	}
	// The pairs that the request can reach are checked together before any
	// provider call, so a root that fails for another reason than its absence
	// fails the request whichever pair needs it, and the caller learns
	// the roots of the whole plan.
	if input.CheckRoots != nil {
		var pairs []PlannedPair
		for _, choice := range choices {
			if reached[choice] {
				pairs = append(pairs, PlannedPair{Provider: choice.candidate.Provider, Credential: choice.index, Policy: choice.candidate.policy.Config})
			}
		}
		if err := input.CheckRoots(pairs, true); err != nil {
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

// take resolves the pair that follows a failure of the given cause, recording failure as the
// previous pair's local error. A pair that waits, or fails its credential check or body
// preparation, uses its slot. With no pair left, take returns the error that fail kept.
func (p *requestPlan) take(failure error, cause FailureCause) (resolved *ResolvedRequest, err error) {
	taken, fields := p.variants.settingItems, p.variants.fields
	defer func() { err = taken.clientError(err, fields) }()
	if failure != nil && StopsPlan(failure) {
		return nil, failure
	}
	p.fail(failure)
	for {
		if setsBack(p.order, cause) && p.taken != (nodeKey{}) && !slices.Contains(p.failed, p.taken) {
			p.failed = append(p.failed, p.taken)
		}
		if p.slots == 0 || len(p.choices) == 0 {
			break
		}
		i := following(p.choices, p.failed, p.order)
		choice := p.choices[i]
		p.choices, p.slots = slices.Delete(p.choices, i, i+1), p.slots-1
		p.taken = choice.node(p.order)
		candidate := choice.candidate
		if p.input.PairWaits != nil && p.slots > 0 && len(p.choices) > 0 {
			var err error
			if cause, err = p.input.PairWaits(candidate.Provider, choice.index, candidate.Deployment); err != nil {
				p.skip(candidate.Deployment, err)
				continue
			}
		}
		// A credential that cannot serve says nothing about the deployment.
		cause = AccountFailure
		if p.input.CheckCandidate != nil {
			if err := p.input.CheckCandidate(candidate.Provider, choice.index, candidate.Deployment); err != nil {
				if StopsPlan(err) {
					return nil, err
				}
				p.skip(candidate.Deployment, err)
				continue
			}
		}
		value, _ := p.variants.policyFor(candidate.Provider, choice.index)
		value.Config = candidate.policy.Config
		selection := routingSelection{provider: candidate.Provider, deployment: &candidate.Deployment, credential: choice.index}
		resolved, capped, err := (*ResolvedRequest)(nil), []string(nil), error(nil)
		if selection, capped, err = p.variants.params.under(value.Config.OutputCaps(), selection); err == nil {
			p.variants.selections = []routingSelection{selection}
			resolved, err = p.resolve(selection, value)
		}
		if err == nil {
			resolved.plan, resolved.params, resolved.capped = p, selection.params, capped
			resolved.credentialKind, resolved.accountOptions = candidate.credentialKind, candidate.accountOptions
			resolved.dropped = resolved.droppedParams()
			return resolved, nil
		}
		if StopsPlan(err) {
			return nil, err
		}
		// The deployment cannot take the request as its policies leave it.
		p.skip(candidate.Deployment, err)
		cause = DeploymentFailure
	}
	switch {
	case p.firstErr != nil:
		return nil, p.firstErr
	default:
		return nil, ErrModelUnavailable
	}
}

// skip records the failure of a pair that the plan refused before its call.
func (p *requestPlan) skip(deployment Deployment, err error) {
	if p.input.PairSkipped != nil {
		p.input.PairSkipped(deployment, err)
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

// orderSeed returns the value that the request's weighted orders draw from, which its policies'
// routing.affinity chooses, or nil where the input gives no seed. No credential's policy sets the
// affinity, so the saved policies above the credentials and the request's own decide it once.
func (v *requestVariants) orderSeed(seed func(conversation bool) uint64) func() uint64 {
	if seed == nil {
		return nil
	}
	return sync.OnceValue(func() uint64 {
		value := v.base
		// A request policy that its saved policies refuse fails the request when its first
		// pair reads the policy, so the draw keeps conversations together until then.
		config, err := v.applyRequest(value)
		return seed(err != nil || config.Config == nil || config.Config.Routing.Conversation())
	})
}

// applyRequest adds the request's own policy to one candidate's saved policies.
func (v *requestVariants) applyRequest(value RequestPolicy) (RequestPolicy, error) {
	if v.requestPolicy == nil {
		return value, nil
	}
	original := value.Config
	if applied, ok := v.applied[original]; ok {
		value.Config = applied.value.Config
		return value, applied.err
	}
	applied, err := policy.ApplyRequest(original, v.requestPolicy)
	if err == nil {
		err = v.requestPolicy.CheckNames(v.names)
	}
	switch {
	case errors.Is(err, policy.ErrRequestPolicyDenied):
		err = refusalBy(requestPolicyError(err), value.refusedBy(original.RequestOrigin(v.requestPolicy)))
	default:
		err = requestPolicyError(err)
	}
	value.Config = applied
	if v.applied == nil {
		v.applied = make(map[*policy.Config]requestPolicyResult)
	}
	v.applied[original] = requestPolicyResult{value, err}
	return value, err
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
	if err == nil {
		value, err = v.applyRequest(value)
	}
	if v.policies == nil {
		v.policies = make(map[credentialCandidate]requestPolicyResult)
	}
	v.policies[key] = requestPolicyResult{value, err}
	return value, err
}

// step lets other requests run before the next step of the preparation.
func (v *requestVariants) step() error {
	if v.pause == nil {
		return nil
	}
	return v.pause()
}

// reserve marks a failed reservation so the plan stops instead of preparing
// another pair.
func (v *requestVariants) reserve(body, beside int) error {
	if err := v.reserveBody(body, beside); err != nil {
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

// storedMetadata returns the metadata that labels the stored reply at its provider, when a redaction
// leaves some of it out. The request record and the reply keep the client's, from the request's
// fields.
func (v *requestVariants) storedMetadata(redactor *redaction.Redactor, raw json.RawMessage) (metadata *map[string]any, changed bool, err error) {
	if !v.providerState.Store {
		return nil, false, nil
	}
	kept, changed, err := redactor.RedactLabels("metadata", raw)
	if err != nil || len(kept) == 0 {
		return nil, changed, err
	}
	labels := make(map[string]any, len(kept))
	for name, value := range kept {
		labels[name] = value
	}
	return &labels, changed, nil
}

func (v *requestVariants) prepareBody(selection routingSelection, value RequestPolicy, surface redaction.Surface) (*requestBodyVariant, error) {
	exports, err := value.Config.ExportConfig()
	if err != nil {
		return nil, requestPolicyError(err)
	}
	screenings, err := value.Config.ScreeningConfig()
	if err != nil {
		return nil, requestPolicyError(err)
	}
	compiled := value.RedactionPolicy
	extraction := value.Config.TextExtraction()
	// opened are the policies with the plugins that the request's keys open.
	opened := value
	if value.LoadActivePlugins != nil {
		active, err := value.LoadActivePlugins(value.Config)
		if sections := (*policy.SectionsError)(nil); errors.As(err, &sections) && sections.Scope != "" {
			err = refusalBy(err, value.refusedBy(sections.Origin, true))
		}
		if err != nil {
			return nil, err
		}
		compiled, opened.Config = active.Redaction, active.Config
		exports, screenings = active.Export, active.Screening
	} else if value.Config.Activated() {
		var err error
		compiled, err = policy.CompileRedaction(value.Config)
		if err != nil {
			return nil, requestPolicyError(err)
		}
	} else if value.LoadRedactionPolicy != nil {
		var err error
		compiled, err = value.LoadRedactionPolicy()
		if err == nil && compiled == nil {
			err = errors.New("the redaction policy is missing")
		}
		if err != nil {
			return nil, err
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
	fields := copyRawRequestData(selection.params.fields)
	var reserveExpansion func(int) error
	if v.reserveBody != nil {
		reserveExpansion = func(bytes int) error { return v.reserve(v.inputBytes, bytes) }
	}
	asciiOnly := value.Config != nil && value.Config.Input != nil && value.Config.Input.ASCIIOnly
	// check names the setting that reads all input text, as routing named it.
	check := value.Config.InputCheck()
	if check == "" && compiled.ChangesRequest() {
		check = "plugins.redaction"
	}
	options := inputfiles.Options{Reserve: reserveExpansion, ReadPDF: v.readPDF, PDFTime: &v.pdfTime}
	options.Extract = extraction.Extracts
	// A text file, Office file or PDF that the deployment reads stays a file, unless the policy
	// always extracts it or the check must read it. beside are the texts of the text files that
	// stay, for the token hold.
	var beside inputHoldStats
	if check == "" {
		attached := make(map[string]Attachment, len(v.files))
		for _, attachment := range v.files {
			attached[attachment.Path] = attachment
		}
		options.File = func(path string) (string, bool) {
			attachment, found := attached[path]
			switch {
			case !found, extraction.Mode(attachment.extractable) == policy.TextExtractionAlways:
				return "", false
			case attachment.extractable.Family == filetype.Text:
				return textFileDeclaration(selection.provider, *selection.deployment, attachment)
			default:
				return "", attachmentError(selection.provider, *selection.deployment, attachment, routingSubject) == nil
			}
		}
		options.Text = func(text string) { beside.TextFields = append(beside.TextFields, text) }
	}
	stay := v.updates.stay(selection, fields, check != "" || compiled.ReadsRequest() || exports != nil || screenings != nil || len(classifiers) > 0)
	if err := v.updates.refusal(stay); err != nil {
		return nil, err
	}
	v.updates.hold(stay, &beside)
	if value.Config.MediaTypes() != nil {
		options.Check = func(path string, mediaType inputfiles.MediaType) error {
			return value.mediaTypeRefusal(path, checkedMediaType(*selection.deployment, mediaType), nil)
		}
	}
	files, err := inputfiles.Process(fields, v.route == RouteResponses, options)
	v.clock.Add(plugins.TextExtraction, files.ExtractionTime)
	switch {
	case StopsPlan(err):
		return nil, err
	// Another pair would wait for the same readers, or miss the same reader.
	case errors.Is(err, inputfiles.ErrPDFBusy), errors.Is(err, inputfiles.ErrPDFUnavailable):
		return nil, capacityError{err}
	case err != nil:
		return nil, partRefusal(err)
	}
	if files.Opaque != "" && check != "" {
		refusal := PublicError(value.inputCheckRefusal(files.Opaque, check))
		if i := slices.IndexFunc(v.files, func(file Attachment) bool { return file.Path == files.Opaque }); i >= 0 {
			refusal.Message += textExtractionHint(v.files[i].extractable, extraction)
		}
		return nil, refusal
	}
	// Log probabilities repeat the reply token by token, so they would give back what a
	// redaction of the response replaces.
	if compiled.ChangesResponse() && requestsLogProbs(fields) {
		return nil, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: "logprobs", Message: "Log probabilities are unavailable while a policy redacts responses",
			RefusedBy: opened.refusedBy(opened.Config.RedactionOrigin(redaction.PartsOf(redaction.PartResponse)))}
	}
	refusers := opened.refusers()
	if asciiOnly {
		switch err := redaction.ValidateASCII(fields, surface); {
		case errors.Is(err, redaction.ErrNonASCII):
			return nil, APIError{Code: "input_ascii_required", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Policy requires ASCII input text",
				RefusedBy: value.refusedBy(value.Config.ASCIIOrigin())}
		case err != nil:
			return nil, piiRedactionError(err, refusers)
		}
	}
	if err := v.step(); err != nil {
		return nil, err
	}
	if err := redactor.RedactRequestFields(fields, surface, reserveExpansion); err != nil {
		return nil, piiRedactionError(err, refusers)
	}
	if err := redactor.RedactIdentifiers(fields); err != nil {
		return nil, piiRedactionError(err, refusers)
	}
	metadata, relabeled, err := v.storedMetadata(redactor, fields["metadata"])
	if err != nil {
		return nil, piiRedactionError(err, refusers)
	}
	if err := v.step(); err != nil {
		return nil, err
	}
	instructions := opened.Config.Instructions()
	if instructions != "" {
		if !selection.deployment.Capabilities.SystemMessages {
			return nil, APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest,
				Message:   "Policy adds instructions, and deployment " + selection.deployment.ID + " does not take system messages",
				RefusedBy: opened.refusedBy(opened.Config.InstructionsOrigin())}
		}
		if err := addInstructions(fields, v.route, selection.deployment.bridges(v.route), instructions); err != nil {
			return nil, err
		}
	}
	size, restored := fieldsBytes(fields), redactor.Restorer()
	if v.reserveBody != nil {
		if err := v.reserve(size, restored.Bytes()); err != nil {
			return nil, err
		}
	}
	variant := &requestBodyVariant{exports: exports, screenings: screenings, refusers: refusers, fields: fields, summary: redactor.Summary(), textBytes: redactor.InputTextBytes() + len(instructions), stay: stay, instructions: instructions}
	variant.restored = restored
	if compiled.ReadsResponse() {
		variant.redaction = compiled
	}
	variant.files = files
	if summary := variant.summary; summary != nil {
		v.clock.Add(plugins.Redaction, time.Duration(summary.DurationUS)*time.Microsecond)
	}
	var took time.Duration
	variant.hidden, took = redactor.HiddenCharacters()
	v.clock.Add(plugins.Classification, took)
	if slices.Contains(classifiers, policy.ClassifierLanguage) {
		variant.language, took = v.inputLanguage()
		v.clock.Add(plugins.Classification, took)
	}
	if err := v.step(); err != nil {
		return nil, err
	}
	// The gateway cannot count an opaque file or content that the provider holds, so the hold
	// covers the deployment's whole input. An image counts at most what its model's author
	// documents for one, and audio by its length.
	switch {
	case files.Uncounted != "" || v.providerState.Held != "":
		variant.estimate = func(deployment Deployment) (int, error) { return deployment.MaxInputTokens, nil }
	default:
		variant.estimate = withMediaHold(requestTokenEstimator(fields, beside, v.route, v.selections), files)
	}
	if v.route == RouteChat {
		if variant.chat, err = typedChat(fields); err == nil && relabeled {
			variant.chat.ChatParameters.Metadata = metadata
		}
	} else if variant.responses, err = typedResponses(fields); err == nil {
		claudeBlocksFromOpenRouter(fields["input"], variant.responses.Input.OpenAIResponsesRequestInputArray)
		if relabeled {
			variant.responses.ResponsesParameters.Metadata = metadata
		}
	}
	if err != nil {
		// The body is valid JSON, so a value has a type that the request does not take.
		return nil, invalidTypedField(fields, func(part map[string]json.RawMessage) bool {
			if v.route == RouteChat {
				_, err := typedChat(part)
				return err == nil
			}
			_, err := typedResponses(part)
			return err == nil
		})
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
