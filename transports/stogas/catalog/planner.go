package catalog

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// planner finds the pairs of a deployment and a credential that can serve a request as one of its models, as the
// catalog, the request and the policies of each pair say. It reads metadata and complete policies alone: it changes no
// body, counts no tokens and decrypts no credential.
type planner struct {
	input      RequestInput
	route      Route
	model      []string
	preference RoutingPreference
	variants   *requestVariants
	pools      map[schemas.ModelProvider]*credentialPool
	candidates routingCandidates
	// ordered are the candidates in routing order and ties says which of them tie the one before (routingCandidates.finish).
	ordered [][]*ResolvedRequest
	ties    []bool
	// credentials gives the places of each candidate's credentials in their provider's pool.
	credentials map[*ResolvedRequest][]int
	// keyless are the candidates of which every credential so far needs an encryption key that the request did not
	// send. A later credential that shares the policy can still serve.
	keyless map[*ResolvedRequest]*resolvedPolicyValues
	// left is why pairs left, for the refusal of a request that has none.
	left leftPairs
	// fileID is the request's first attachment that names a provider file, which only the credential of the account
	// that holds the file reads.
	fileID *Attachment
	// ciphertexts are what only the account that wrote it reads, where the input knows a credential's account.
	ciphertexts []accountCiphertext
	// reportBudget is what report-only rules spend, so that they never change what the request's policies decide.
	reportBudget *policy.CELBudget
	// forClassifier holds what of each policy applies to a request that classifies another one.
	forClassifier map[*policy.Config]*policy.Config
}

// planRequest finds the deployments and credentials that can serve a request as one of its models, in the order of its
// policies.
func planRequest(input RequestInput, route Route, model []string, preference RoutingPreference, variants *requestVariants) (*planner, error) {
	seed := variants.orderSeed(input.OrderSeed)
	p := &planner{
		input: input, route: route, model: model, preference: preference, variants: variants,
		pools:       make(map[schemas.ModelProvider]*credentialPool),
		candidates:  routingCandidates{state: input.state, seed: seed},
		credentials: make(map[*ResolvedRequest][]int, len(variants.selections)),
		keyless:     make(map[*ResolvedRequest]*resolvedPolicyValues),
	}
	if i := slices.IndexFunc(variants.attachments, func(attachment Attachment) bool { return attachment.ID != "" }); i >= 0 {
		p.fileID = &variants.attachments[i]
	}
	if input.CredentialAccount != nil {
		p.ciphertexts = variants.ciphertexts
	}
	d := plannedDeployment{planner: p, groups: make(map[credentialGroupKey]*credentialGroup), facts: make(map[candidateFacts]*factsCandidate)}
	for _, selection := range variants.selections {
		if err := variants.step(); err != nil {
			return nil, err
		}
		if err := d.examine(selection); err != nil {
			return nil, err
		}
	}
	if err := p.refusal(); err != nil {
		return nil, err
	}
	if err := p.oneAccount(); err != nil {
		return nil, err
	}
	// Later pairs are prepared with their own checks, which read the attachments in full.
	for _, attachment := range variants.attachments {
		if attachment.extractable.Family != "" {
			variants.files = append(variants.files, attachment)
		}
	}
	variants.attachments = nil
	var err error
	p.ordered, p.ties, err = p.candidates.finish(preference)
	return p, err
}

// plannedDeployment examines the credentials of one deployment after another. Those of a deployment that share a policy
// and what policies read about a credential share one candidate, which the first of them decides.
type plannedDeployment struct {
	*planner
	selection routingSelection
	pool      *credentialPool
	// state is what the request keeps or reads in an account of the deployment's provider.
	state  ProviderState
	groups map[credentialGroupKey]*credentialGroup
	facts  map[candidateFacts]*factsCandidate
}

// credentialGroupKey is what the credentials of a group have in common.
type credentialGroupKey struct {
	config *policy.Config
	facts  candidateFacts
}

// credentialGroup is what the first credential of a group found: its candidate, or why its policies leave it out.
type credentialGroup struct {
	facts     *factsCandidate
	candidate *ResolvedRequest
	left      *leftPair
}

// examine examines every credential that can call a deployment.
func (d *plannedDeployment) examine(selection routingSelection) error {
	pool := d.pools[selection.provider]
	if pool == nil {
		pool = d.input.pool(selection.provider, d.candidates.seed)
		d.pools[selection.provider] = pool
	}
	d.selection, d.pool, d.state = selection, pool, d.variants.providerState.at(selection.provider, *selection.deployment, d.route)
	clear(d.groups)
	clear(d.facts)
	for _, place := range d.places() {
		if err := d.credential(place); err != nil {
			return err
		}
	}
	return nil
}

// request returns the request as the deployment gets it, before a credential and its policy are known.
func (d *plannedDeployment) request() ResolvedRequest {
	input, variants := &d.input, d.variants
	return ResolvedRequest{
		Route: d.route, Messages: input.messages, messagesContext: input.messagesContext, AnthropicBeta: input.AnthropicBeta,
		StandardOnly: input.standardOnly,
		policyModel:  d.model, Provider: d.selection.provider, Deployment: *d.selection.deployment,
		policyTime: input.now, policyBudget: input.policyBudget, policyBodyBytes: input.bodyBytes,
		tools: variants.tools.on(d.selection.deployment), policyFacts: variants.facts, policyArrival: &input.Arrival,
		providerState: d.state, requestedTier: variants.tier, params: variants.params,
	}
}

// places lists the credentials to examine. Those of one class do the same, so the first ones stand for the rest, except
// where an account's own ciphertext tells them apart.
func (d *plannedDeployment) places() []int {
	pool := d.pool
	if len(d.ciphertexts) > 0 {
		return pool.all
	}
	places := pool.first
	if d.input.CredentialHolders != nil && len(pool.all) > maxPairs {
		if holders, only := d.input.CredentialHolders(d.selection.provider, *d.selection.deployment); only {
			var others bool
			places, others = pool.holding(holders, *d.selection.deployment)
			d.left.target = d.left.target || others
		}
	}
	return places
}

// credential examines the pair of the deployment and one credential.
func (d *plannedDeployment) credential(place int) error {
	index, kind := d.pool.indexes[place], d.pool.kinds[place]
	reach := d.input.credentialReach(d.selection.provider, index, kind, *d.selection.deployment)
	if reach.removed != "" {
		d.left.unreached(reach)
		return nil
	}
	d.left.reached = true
	if d.writtenElsewhere(index) || kind == CredentialManaged && d.needsCustomerAccount() {
		return nil
	}
	value, err := d.variants.policyFor(d.selection.provider, index)
	if err != nil {
		if errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope) {
			return err
		}
		d.keep(d.selection, err)
		return nil
	}
	key := credentialGroupKey{value.Config, candidateFacts{kind, optionsKey(reach.options), reach.storage}}
	if group := d.groups[key]; group != nil {
		d.join(group, place, value)
		return nil
	}
	facts := d.facts[key.facts]
	if facts == nil {
		facts = &factsCandidate{request: d.request()}
		facts.request.credentialKind, facts.request.accountOptions = kind, reach.options
		if reach.storage != "" {
			facts.request.Deployment.DataHandling.StorageLocation = reach.storage
		}
		facts.values = newResolvedPolicyValues(&facts.request, key.facts.key())
		d.facts[key.facts] = facts
	}
	if facts.retained == maxPairs {
		return nil
	}
	group := &credentialGroup{facts: facts}
	d.groups[key] = group
	return d.first(group, place, value)
}

// writtenElsewhere reports whether another account wrote ciphertext that the request sends back, so that the pair
// leaves the request to a credential of that account.
func (d *plannedDeployment) writtenElsewhere(index int) bool {
	if len(d.ciphertexts) == 0 {
		return false
	}
	pair := d.request()
	pair.SetAccountTag(d.input.CredentialAccount(d.selection.provider, index, *d.selection.deployment))
	i := slices.IndexFunc(d.ciphertexts, func(ciphertext accountCiphertext) bool {
		_, own := pair.OwnCiphertext(ciphertext.content)
		return !own
	})
	if i >= 0 && d.left.otherAccount == nil {
		d.left.otherAccount = pair.checkCiphertext(d.ciphertexts[i])
	}
	return i >= 0
}

// needsCustomerAccount reports whether the request asks for what only a customer's own provider account gives, so that
// the credentials of Stogas leave it: a file of the customer's, what the provider keeps for a request, or a tool that
// the gateway does not know and whose price it does not know either.
func (d *plannedDeployment) needsCustomerAccount() bool {
	switch {
	case d.fileID != nil:
		d.left.managed.file = true
	case len(d.state.Fields) > 0:
		d.left.managed.state = true
	case d.input.unvetted.native != nil:
		d.left.managed.unknown = true
	default:
		return false
	}
	return true
}

// join adds a later credential to what the first one of its group found.
func (d *plannedDeployment) join(group *credentialGroup, place int, value RequestPolicy) {
	index, candidate := d.pool.indexes[place], group.candidate
	if candidate == nil {
		if group.left.again != nil {
			group.left.again(value)
		}
		return
	}
	value.Config = candidate.policy.Config
	switch {
	case d.lacksKey(index, value):
	case d.keyless[candidate] != nil:
		candidate.CredentialIndex, candidate.policy = index, value
		delete(d.keyless, candidate)
		d.add(group, place)
	case len(d.credentials[candidate]) < maxPairs:
		d.credentials[candidate] = append(d.credentials[candidate], place)
	}
}

// first examines the first credential of a group, which finds a candidate or why the group's policies leave it out.
func (d *plannedDeployment) first(group *credentialGroup, place int, value RequestPolicy) error {
	index := d.pool.indexes[place]
	value, left, err := d.examinePolicy(group.facts, value)
	if err != nil {
		return err
	}
	if left != nil {
		group.left = left
		return nil
	}
	candidate := group.facts.request
	candidate.CredentialIndex, candidate.policy = index, value
	// A simulation shows how a request routes, which report-only rules never change.
	if value.Config != nil && len(value.Config.ReportOnlyRules) > 0 && !d.input.simulated {
		if d.reportBudget == nil {
			d.reportBudget = policy.NewCELBudget()
		}
		candidate.reportOnlyRules, candidate.reportOnlyFailures = reportOnlyRules(value.Config.ReportOnlyRules, group.facts.values, d.reportBudget, d.input)
	}
	group.candidate = &candidate
	if d.lacksKey(index, value) {
		d.keyless[&candidate] = group.facts.values
		return nil
	}
	d.add(group, place)
	return nil
}

// add makes a group's candidate one of the plan's, with its first credential.
func (d *plannedDeployment) add(group *credentialGroup, place int) {
	d.candidates.add(group.candidate, group.facts.values)
	d.credentials[group.candidate] = []int{place}
	group.facts.retained++
}

// examinePolicy decides whether a pair's policy lets it serve the request, and returns the policy with the rules that
// match it.
func (d *plannedDeployment) examinePolicy(facts *factsCandidate, value RequestPolicy) (RequestPolicy, *leftPair, error) {
	value, left, err := d.routed(facts.values, value)
	if err != nil || left != nil {
		return value, left, err
	}
	if left = d.exceedsCap(value); left == nil {
		left = d.losesParameter(facts, value)
	}
	if left == nil {
		left = d.cannotRead(value)
	}
	if left == nil {
		left = d.cannotCheck(value)
	}
	// A denied pair could serve the request otherwise, so a client that waits for a deny period to end is not refused
	// for another reason afterwards.
	if left == nil {
		left = d.denied(value)
	}
	return value, left, nil
}

// routed applies the routing of a pair's policy: its lists, its rules and its filters.
func (d *plannedDeployment) routed(values *resolvedPolicyValues, value RequestPolicy) (RequestPolicy, *leftPair, error) {
	unlisted := func(value RequestPolicy) *leftPair {
		if values.admits(value.Config) {
			return nil
		}
		return leftBy(&d.left.routedOut, value, values.listsOrigin(value.Config))
	}
	// Rules only narrow a policy's lists, so a candidate that the lists leave out stays out whatever its rules match, and
	// their conditions need not run for it.
	if left := unlisted(value); left != nil {
		return value, left, nil
	}
	saved := value
	active, err := value.Config.Activate(values)
	value.Config = d.applied(active)
	// A condition that reads what the deployment does not state excludes only this candidate, as a filter does.
	if errors.As(err, new(*policy.UnknownConditionError)) {
		d.keep(d.selection, policyEvaluationError(err, saved))
		return value, &leftPair{}, nil
	}
	if err != nil {
		return value, nil, policyEvaluationError(err, saved)
	}
	if left := unlisted(value); left != nil {
		return value, left, nil
	}
	failed, err := policyFilterFailure(value, values)
	if err != nil || failed < 0 {
		return value, nil, err
	}
	origin, found := value.Config.FilterOrigin(failed)
	if !found {
		return value, &leftPair{}, nil
	}
	return value, leftBy(&d.left.routedOut, value, &origin), nil
}

// applied returns what of a policy with its matching rules applies to the request. Candidates with one policy share the
// result too, and so the request's body that it makes.
func (p *planner) applied(active *policy.Config) *policy.Config {
	if !p.input.Classifier || active == nil {
		return active
	}
	if p.forClassifier[active] == nil {
		if p.forClassifier == nil {
			p.forClassifier = make(map[*policy.Config]*policy.Config)
		}
		p.forClassifier[active] = active.ForClassifier()
	}
	return p.forClassifier[active]
}

// exceedsCap leaves out a pair whose policies refuse a request that asks for more than their caps (output.onExceed).
func (d *plannedDeployment) exceedsCap(value RequestPolicy) *leftPair {
	asked := d.variants.params.above(value.Config.OutputCaps(), d.selection.deployment)
	if asked == (excess{}) {
		return nil
	}
	setting, origin := "output.maxTokens", value.Config.MaxTokensOrigin
	if asked.reasoning {
		setting, origin = "output.maxReasoningEffort", value.Config.MaxReasoningEffortOrigin
	}
	by := value.refusedBy(origin())
	holder, _ := settingHolders([]billing.RefusedBy{by}, setting)
	return d.refused(refusalBy(outputLimitError(asked.field, asked.bound+", as "+holder+" requires"), by))
}

// losesParameter leaves out a pair whose deployment would serve the request without a parameter that must take effect.
func (d *plannedDeployment) losesParameter(facts *factsCandidate, value RequestPolicy) *leftPair {
	missing, origin := facts.request.needed(value.Config, d.preference)
	if len(missing.names) == 0 {
		return nil
	}
	d.left.lacking.add(missing, origin == nil)
	return leftBy(&d.left.lacking.by, value, origin)
}

// cannotRead leaves out a pair that cannot read an attachment of the request.
func (d *plannedDeployment) cannotRead(value RequestPolicy) *leftPair {
	if len(d.variants.attachments) == 0 {
		return nil
	}
	pair := newAttachmentPair(d.selection, value)
	if pair.reads(d.variants.attachments) {
		return nil
	}
	pairs := &d.left.attachments
	left := &leftPair{again: func(other RequestPolicy) {
		pair.policy.Versions = other.Versions
		*pairs = append(*pairs, pair)
	}}
	left.again(value)
	return left
}

// cannotCheck leaves out a pair whose policy reads all of a request that holds something no check can read: content that
// the provider holds, the archive of an inline skill, or what the gateway does not know. A list of media types checks
// the archive by its type, and refuses an unknown part of the conversation, which can hold a file of any type.
func (d *plannedDeployment) cannotCheck(value RequestPolicy) *leftPair {
	if check := value.Config.InputCheck(); check != "" {
		by := value.refusedBy(value.Config.InputCheckOrigin())
		if held := d.state.Reads; held != "" {
			return d.refused(refusalBy(heldInputCheckRefusal(held, check), by))
		}
		if archive := d.variants.facts.archive; archive != "" {
			return d.refused(refusalBy(attachmentRefusal(archive, "is an inline skill, which "+check+" cannot check"), by))
		}
	}
	if value.Config.MediaTypes() != nil && d.variants.facts.archive != "" {
		if err := value.mediaTypeRefusal(d.variants.facts.archive, skillArchive, nil); err != nil {
			return d.refused(err)
		}
	}
	if unknown := d.input.unvetted; unknown.native != nil {
		check, origin, found := value.Config.RequestCheck()
		if check == "" && unknown.content && value.Config.MediaTypes().Refuses("", "") {
			check = "input.mediaTypes"
			origin, found = value.Config.MediaTypesOrigin("", "")
		}
		if check != "" {
			return d.refused(refusalBy(ItemError(unknown.uncheckable(check)), value.refusedBy(origin, found)))
		}
	}
	return nil
}

// denied leaves out a pair whose policy denies the request at this time or from where it comes.
func (d *plannedDeployment) denied(value RequestPolicy) *leftPair {
	if refusal, refused := value.ScheduleRefusal(d.input.now); refused {
		return d.refused(refusal)
	}
	if !d.input.simulated {
		if refusal, refused := value.AccessRefusal(d.input.Arrival); refused {
			return d.refused(refusal)
		}
	}
	return nil
}

// refused leaves a pair out with the refusal that its own request would get.
func (d *plannedDeployment) refused(err error) *leftPair {
	d.keep(d.selection, err)
	return &leftPair{}
}

// lacksKey reports whether a pair needs an encryption key that the request did not send. It cannot serve the request,
// so it leaves before it takes a place among the deployment's pairs, as one that a filter excludes does. A pair whose
// policies set routing.missingEncryptionKeys to fail also fails the request (planner.refusal).
func (d *plannedDeployment) lacksKey(index int, value RequestPolicy) bool {
	if d.input.CheckRoots == nil {
		return false
	}
	config := value.Config
	pair := PlannedPair{Provider: d.selection.provider, Credential: index, Policy: config}
	// Any other failure, such as a key that does not open its content, stays with the pair and fails the request when
	// the plan reaches it.
	missing := (*customerkey.MissingError)(nil)
	if !errors.As(d.input.CheckRoots([]PlannedPair{pair}, false), &missing) {
		return false
	}
	d.left.keyless = append(d.left.keyless, pair)
	if config != nil && config.Routing.BlocksMissingKeys() {
		if len(d.left.failing) == 0 {
			d.left.failedBy = value.refusedBy(config.MissingEncryptionKeysOrigin())
		}
		d.left.failing = append(d.left.failing, pair)
	}
	return true
}

// leftPairs is why the pairs of a plan left, from which a request that none can serve gets its one refusal.
type leftPairs struct {
	// first is the refusal of one pair, which RequestInput.prefers chose.
	first error
	// attachments are the pairs that cannot read an attachment of the request, and lacking why pairs would serve it
	// without a parameter that must take effect.
	attachments []attachmentPair
	lacking     lackedParameters
	// reached says that the account of some credential offers a deployment. When none does, target, access and options
	// say why: the credentials' targets or their model access leave the deployments out, or their accounts hold none of
	// the options, named here, that a deployment requires. Once one does, a policy may be what removed the rest.
	reached, target, access bool
	options                 []string
	// routedOut are the policies whose routing lists or filters removed a pair.
	routedOut []billing.RefusedBy
	// managed says for what the credentials of Stogas left the request (needsCustomerAccount).
	managed struct{ file, state, unknown bool }
	// otherAccount is the refusal of the first pair whose account did not write the request's ciphertext.
	otherAccount error
	// keyless are the pairs that need an encryption key which the request did not send, failing those of them whose
	// policies fail the request for it, and failedBy the policy of the first.
	keyless, failing []PlannedPair
	failedBy         billing.RefusedBy
}

// leftPair says that the policies of a group of credentials leave their pairs out.
type leftPair struct {
	// again records the reason for one of the credentials, whose own policy has the same settings. It is nil where one
	// record is enough.
	again func(RequestPolicy)
}

// leftBy leaves pairs out for the setting of a policy at origin, which joins refusals.
func leftBy(refusals *[]billing.RefusedBy, value RequestPolicy, origin *policy.Origin) *leftPair {
	if origin == nil {
		return &leftPair{}
	}
	left := &leftPair{again: func(other RequestPolicy) {
		other.Config = value.Config
		*refusals = appendRefusal(*refusals, other.refusedBy(*origin, true))
	}}
	left.again(value)
	return left
}

// unreached records why a credential cannot call a deployment whatever its policy says.
func (l *leftPairs) unreached(reach credentialReach) {
	l.target = l.target || reach.removed == RemovedCredentialTarget
	l.access = l.access || reach.removed == RemovedModelAccess
	for _, name := range reach.missingNames {
		if !slices.Contains(l.options, name) {
			l.options = append(l.options, name)
		}
	}
}

// keep records the refusal of one pair. A pair whose deployment cannot read an attachment counts as one that cannot
// read it, since waiting or another policy cannot change that. Otherwise the input's preference keeps one error, as in
// requestPlan.fail.
func (p *planner) keep(selection routingSelection, err error) {
	if !deploymentReads(p.variants.attachments, selection) {
		p.left.attachments = append(p.left.attachments, attachmentPair{selection: selection})
		return
	}
	if p.left.first == nil || p.input.prefers(err, p.left.first) {
		p.left.first = err
	}
}

// refusal is the error of a request that no pair can serve, or that a pair fails without its encryption keys. The
// latter waits until every candidate is known, so that the same mistake of a client fails each of its requests, whatever
// the order of the pairs and the health of their providers.
func (p *planner) refusal() error {
	left := &p.left
	if len(left.failing) > 0 {
		return refusalBy(p.input.CheckRoots(left.failing, false), left.failedBy)
	}
	if len(p.candidates.filtered) > 0 {
		return nil
	}
	return unserved{p.unservedReason()}
}

// unservedReason chooses among the reasons why pairs left the one that helps the client most.
func (p *planner) unservedReason() error {
	left, variants := &p.left, p.variants
	switch {
	// Sending the keys would let a pair serve, so the request names them.
	case len(left.keyless) > 0:
		return p.input.CheckRoots(left.keyless, false)
	case left.first != nil:
		return left.first
	case len(left.lacking.missing.names) > 0:
		return left.lacking.refusal()
	case len(left.attachments) > 0:
		return attachmentsRefusal(variants.attachments, left.attachments)
	case left.managed.file:
		return ManagedFileIDRefusal(p.fileID.Path)
	case left.managed.state:
		return variants.providerState.ManagedRefusal()
	case left.managed.unknown:
		return p.input.unvetted.managedRefusal()
	case len(left.options) > 0 && !left.reached:
		refusal := ErrByokAccountOption
		refusal.Message = fmt.Sprintf(refusal.Message, strings.Join(left.options, " or "))
		return refusal
	case (left.target || left.access) && !left.reached:
		if err := variants.ruledOutError(p.input); err != nil {
			return err
		}
		if left.target {
			return ErrByokTargetUnavailable
		}
		return ErrByokModelAccess
	case len(left.routedOut) > 0:
		for _, by := range variants.routedOut() {
			left.routedOut = appendRefusal(left.routedOut, by)
		}
		return routingRefusal(left.routedOut)
	case left.otherAccount != nil:
		return left.otherAccount
	}
	return ErrModelUnavailable
}

// oneAccount refuses a request that names what one provider account holds when several credentials could serve it,
// because nothing says which of them reaches that account.
func (p *planner) oneAccount() error {
	candidates := p.candidates.filtered
	if p.fileID != nil {
		if err := fileIDAccounts(*p.fileID, candidates, p.credentials); err != nil {
			return err
		}
	}
	readers := slices.DeleteFunc(slices.Clone(candidates), func(candidate *ResolvedRequest) bool { return candidate.providerState.Reads == "" })
	if len(readers) > 0 {
		if err := heldStateAccounts(readers[0].providerState.Reads, "content in one provider account", readers, p.credentials); err != nil {
			return err
		}
	}
	if tunnel := p.variants.providerState.Tunnel; tunnel != "" {
		return heldStateAccounts(tunnel, "a tunnel of one provider account", candidates, p.credentials)
	}
	return nil
}

// orderedPair is a pair in routing order, with the place of its deployment in that order and that of its credential.
type orderedPair struct {
	pairChoice
	deployment, place int
}

// calls returns how many pairs the request can call, and the order of its fallbacks (routing.fallbackOrder). Neither can
// differ between the candidates of a model, so any one carries them. A request that asks for fallbacks gets as many as a
// policy can allow, unless a policy sets their number.
func (p *planner) calls(asks bool) (slots int, order string) {
	set := false
	slots = 1 + policy.DefaultFallbacks
	if config := p.candidates.filtered[0].policy.Config; config != nil {
		slots, order = 1+config.Routing.Fallbacks, config.Routing.FallbackOrder
		_, set = config.FallbacksOrigin()
	}
	if asks && !set {
		slots = maxPairs
	}
	return slots, order
}

// newPlan puts the pairs of a request's models in routing order, one model after the other, and keeps those that the
// request can reach.
func newPlan(models []*planner, slots int, order string) (*requestPlan, error) {
	first := models[0]
	plan := &requestPlan{input: first.input, variants: first.variants}
	plan.input.OrderSeed = nil // The order is drawn, and the seed reads the client's body.
	pairs, candidates, credentials := make([][]orderedPair, len(models)), first.candidates.filtered, first.credentials
	var choices []pairChoice
	for i, p := range models {
		pairs[i] = p.pairs(slots)
		for _, pair := range pairs[i] {
			choices = append(choices, pair.pairChoice)
		}
		if i > 0 {
			candidates = append(candidates, p.candidates.filtered...)
			maps.Copy(credentials, p.credentials)
		}
	}
	plan.reports = reportOnlyRefused(candidates, credentials)
	plan.pairQueue = newPairQueue(choices, slots, order)
	reached := plan.reachable()
	for i, p := range models {
		if err := p.tied(pairs[i], reached); err != nil {
			return nil, err
		}
	}
	kept := slices.DeleteFunc(slices.Clone(choices), func(choice pairChoice) bool { return !reached[choice] })
	if err := first.checkRoots(kept); err != nil {
		return nil, err
	}
	plan.pairQueue = newPairQueue(kept, slots, order)
	return plan, nil
}

// pairs lists the pairs in routing order: the sort orders the deployments, and a deployment's credential list orders
// its credentials, which the sort can also rank apart. A request of one call reaches the first deployment alone.
func (p *planner) pairs(slots int) (pairs []orderedPair) {
	for i, group := range p.ordered {
		if p.preference.OneProvider && group[0].Provider != p.ordered[0][0].Provider {
			continue
		}
		// Equal policies share routing work. Their credentials go back into the preference order of the deployment.
		start := len(pairs)
		for _, candidate := range group {
			for _, place := range p.credentials[candidate] {
				pairs = append(pairs, orderedPair{pairChoice{candidate, p.pools[candidate.Provider].indexes[place], p.variants}, i, place})
			}
		}
		slices.SortFunc(pairs[start:], func(a, b orderedPair) int { return a.place - b.place })
		if slots == 1 {
			break
		}
	}
	return pairs
}

// tied refuses a request that can reach a tie, where the order of its input would choose what the policies left open.
// Ties among deployments that no request reaches change nothing.
func (p *planner) tied(pairs []orderedPair, reached map[pairChoice]bool) error {
	tried := make([]bool, len(p.ordered))
	for _, pair := range pairs {
		tried[pair.deployment] = tried[pair.deployment] || reached[pair.pairChoice]
	}
	for last := 1; last < len(p.ordered); last++ {
		if !p.ties[last] {
			continue
		}
		first := last - 1
		for last+1 < len(p.ordered) && p.ties[last+1] {
			last++
		}
		if !slices.Contains(tried[first:last+1], true) {
			continue
		}
		return ambiguousError(p.ordered[first : last+1])
	}
	return nil
}

// checkRoots checks the encryption keys of every pair that the request can reach before any provider call, so a key
// that fails for another reason than its absence fails the request whichever pair needs it, and the caller learns the
// keys of the whole plan.
func (p *planner) checkRoots(choices []pairChoice) error {
	if p.input.CheckRoots == nil {
		return nil
	}
	pairs := make([]PlannedPair, len(choices))
	for i, choice := range choices {
		pairs[i] = PlannedPair{Provider: choice.candidate.Provider, Credential: choice.index, Policy: choice.candidate.policy.Config}
	}
	return p.input.CheckRoots(pairs, true)
}
