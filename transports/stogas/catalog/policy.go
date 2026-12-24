package catalog

import (
	"errors"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type routingSelection struct {
	deployment *Deployment
	provider   schemas.ModelProvider
	credential int
}

type policyDeploymentData struct {
	ApprovalRequired    bool               `json:"approvalRequired"`
	Capabilities        Capabilities       `json:"capabilities"`
	Companies           []string           `json:"companies"`
	ContextWindowTokens int                `json:"contextWindowTokens"`
	MaxInputTokens      int                `json:"maxInputTokens"`
	DataHandling        policyDataHandling `json:"dataHandling"`
	// InferenceDataHandling is the model call's own data handling, without the hosted tools.
	InferenceDataHandling policyDataHandling  `json:"inferenceDataHandling"`
	DocumentFormats       DocumentFormats     `json:"documentFormats"`
	Hosting               string              `json:"hosting"`
	InputLimits           InputLimits         `json:"inputLimits"`
	InputModalities       []string            `json:"inputModalities"`
	MaxOutputTokens       int                 `json:"maxOutputTokens"`
	ModelID               string              `json:"modelId"`
	OutputModalities      []string            `json:"outputModalities"`
	Pricing               Pricing             `json:"pricing"`
	PromptCacheMinimum    *int                `json:"promptCacheMinimumTokens"`
	Reasoning             string              `json:"reasoning"`
	ReasoningDefault      *string             `json:"reasoningDefault"`
	ReasoningEfforts      []string            `json:"reasoningEfforts"`
	ReasoningMaxTokens    *ReasoningMaxTokens `json:"reasoningMaxTokens"`
	RetirementDate        *string             `json:"retirementDate"`
	Sampling              Sampling            `json:"sampling"`
	Upstream              compiledUpstream    `json:"upstream"`
	WeightPrecision       string              `json:"weightPrecision"`
}

// policyDataHandling is a deployment's data handling as policies read it, with each location's
// places: the location and every place that contains it, so that a policy can name a region.
type policyDataHandling struct {
	DataHandling     `json:",inline"`
	ProcessingWithin []string `json:"processingWithin"`
	StorageWithin    []string `json:"storageWithin"`
}

// policyCredentialData is the pair's credential as policies read it: its kind and the account
// options that apply to the deployment.
type policyCredentialData struct {
	Kind           string   `json:"kind"`
	AccountOptions []string `json:"accountOptions"`
}

type policyRequestData struct {
	Authentication string `json:"authentication"`
	BodyBytes      int    `json:"bodyBytes"`
	// ClientCountry is the client's country as the request's record names it, and ClientWithin
	// lists it with every region that covers it.
	ClientCountry string   `json:"clientCountry"`
	ClientTools   []string `json:"clientTools"`
	ClientWithin  []string `json:"clientWithin"`
	// EstimatedTextTokens reads the request's text only when a policy asks.
	EstimatedTextTokens func() int `json:"estimatedTextTokens"`
	HostedTools         []string   `json:"hostedTools"`
	Interface           string     `json:"interface"`
	KeyExchange         string     `json:"keyExchange"`
	MCPServers          []string   `json:"mcpServers"`
	// MCPServersWithoutApproval lists the servers that can run a call without the client's approval.
	MCPServersWithoutApproval []string `json:"mcpServersWithoutApproval"`
	MCPTools                  []string `json:"mcpTools"`
	// Model lists the terms that the request's model field names.
	Model []string `json:"model"`
	// Store reports whether the request asks its provider to keep its content: store,
	// conversation or a container.
	Store bool `json:"store"`
	// StoredInput reports whether the model reads input that the provider holds and the gateway
	// never sees: previous_response_id, conversation, a file search's vector stores, or a
	// container's files and skills.
	StoredInput bool `json:"storedInput"`
	// SystemMessages reads the request's messages only when a policy asks.
	SystemMessages func() bool `json:"systemMessages"`
	Transport      string      `json:"transport"`
}

// resolvedPolicyValues are the facts that policies read about one candidate. Most expressions of a
// request take what an earlier candidate gave for the same records, so each value is made when an
// expression first reads it.
type resolvedPolicyValues struct {
	context policy.Context
	// state is the catalog state that the facts come from.
	state *snapshot
	// candidate is the deployment and the credential that the facts are of, or nil for the facts of a
	// model alone.
	candidate *ResolvedRequest
	nodes     map[string]policyNode
	fields    map[string]cachedPolicyValue
	blends    map[policy.BlendedPrice]cachedPolicyValue
}

type cachedPolicyValue struct {
	value policy.Value
	ok    bool
}

type policyNode struct {
	id     string
	fields any
}

// routingQuery is what a request selects deployments by: its interface, its model field, the
// variant that it asks for, the credentials that it can use and the policy that applies to it.
type routingQuery struct {
	now time.Time
	// state is the catalog state that the request reads.
	state   *snapshot
	route   Route
	model   string
	variant variant
	// throughResponses, which may be nil, reports a Chat Completions request that a deployment with
	// both interfaces serves through Responses, from its route on each (chatThroughResponses).
	throughResponses func(deployment string, chat, responses compiledRoute) bool
	// credentials holds the credentials of each provider, or is nil for a request that any serves.
	credentials map[string][]int
	policy      *policy.Config
	// versions names the resources of policy (RequestPolicy.Versions).
	versions *billing.PolicyVersions
	budget   *policy.CELBudget
	trace    *routingTrace
}

// selection reads the query's model field in the request's catalog state.
func (q routingQuery) selection() (*snapshot, modelSelection, error) {
	if q.state == nil {
		return nil, modelSelection{}, ErrCatalogUnavailable
	}
	selection, err := q.state.parseModelSelection(q.model)
	return q.state, selection, err
}

// lists returns the routing lists of the query's policy, which admit every record without one.
func (q routingQuery) lists() *policy.Routing {
	if q.policy == nil {
		return &policy.Routing{}
	}
	return &q.policy.Routing
}

// refusingFilter returns the first of the policy's filters that is false for a model whatever
// deployment serves it, or -1.
func (q routingQuery) refusingFilter(snap *snapshot, modelID string) int {
	if q.policy == nil {
		return -1
	}
	return q.policy.Routing.Query.Refuses(func() policy.Values {
		return &resolvedPolicyValues{context: snap.policyContext(q.now, q.budget, policy.Records{Model: modelID}), state: snap}
	})
}

// selections returns the deployments that the query reaches, without those that the policy's lists
// or a model's own facts rule out, and the model field's terms as policies read them. It returns
// no deployment when the variant, a credential, the interface or the policy leaves none, and the
// caller names which.
func (q routingQuery) selections() ([]routingSelection, []string, error) {
	snap, selection, err := q.selection()
	if err != nil {
		return nil, nil, err
	}
	selections, err := snap.routingSelections(q, selection)
	if err == nil && len(selections) == 0 {
		err = snap.unservedSelection(selection, q.now)
	}
	if err != nil {
		return nil, nil, err
	}
	return selections, selection.terms(), nil
}

// tiers returns the service tiers of the deployments that the query would reach in a reasoning
// mode, whatever tier it asks for.
func (q routingQuery) tiers(mode string) []string {
	snap, selection, err := q.selection()
	if err != nil {
		return nil
	}
	reached := make(map[string]bool, len(tierOrder))
	for _, tier := range tierOrder {
		q.variant, q.trace = variant{tier: tier, mode: mode}, nil
		for _, id := range snap.candidates(q, selection) {
			reached[snap.graph.Deployments[id].Upstream.ServiceTier] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(tierOrder), func(tier string) bool { return !reached[tier] })
}

// interfaceRefusal is the error for a request that neither a variant nor a policy explains. Chat
// Completions and Responses reach the same deployments, and Messages only those of its own
// interface, so a Messages request can select what only the other two serve.
func (q routingQuery) interfaceRefusal() error {
	refusal := ErrModelUnavailable
	if q.route == RouteMessages {
		q.route = RouteResponses
		if len(q.tiers(q.variant.mode)) > 0 {
			refusal.Message = "Your key can use the model only through Chat Completions and Responses, and not through Messages."
		}
	}
	return refusal
}

// routedOut names the policies whose lists and filters rule out deployments that the query would
// reach without them.
func (q routingQuery) routedOut() []billing.RefusedBy {
	snap, selection, err := q.selection()
	if err != nil || q.policy == nil {
		return nil
	}
	open := q
	open.policy, open.trace = nil, nil
	var refusals []billing.RefusedBy
	value := RequestPolicy{Config: q.policy, Versions: q.versions}
	filters := make(map[string]int)
	for routeNode, id := range snap.candidates(open, selection) {
		modelID := snap.graph.Deployments[id].ModelID
		if origin, ok := q.policy.ListsOrigin(snap.index.policyNames, snap.candidateIDs(id, routeNode.ID)); ok {
			refusals = appendRefusal(refusals, value.refusedBy(origin, ok))
			continue
		}
		filter, found := filters[modelID]
		if !found {
			filter = q.refusingFilter(snap, modelID)
			filters[modelID] = filter
		}
		if filter >= 0 {
			refusals = appendRefusal(refusals, value.refusedBy(q.policy.FilterOrigin(filter)))
		}
	}
	return refusals
}

// Strict provider choices are eligibility filters. Ordering is applied after
// every candidate's credential policy has been intersected.
func filterProviderSelections(snap *snapshot, selections []routingSelection, preference RoutingPreference) ([]routingSelection, error) {
	only, err := snap.resolveProviderPreferences(preference.Only)
	if err != nil {
		return nil, err
	}
	if _, err := snap.resolveProviderPreferences(preference.Order); err != nil {
		return nil, err
	}
	if len(only) == 0 {
		return selections, nil
	}
	kept := selections[:0]
	for _, selection := range selections {
		if providerInList(selection.provider, only) {
			kept = append(kept, selection)
		}
	}
	if len(kept) == 0 {
		return nil, ErrProviderSelection
	}
	return kept, nil
}

func policyAllowsSelection(config *policy.Config, selection routingSelection) bool {
	if config == nil || !config.Routing.HasLists() {
		return true
	}
	deployment := selection.deployment
	return config.Routing.Admits(deployment.snapshot.policyNames(), deployment.snapshot.candidateIDs(deployment.ID, deployment.RouteID))
}

// candidateIDs returns the records that policies can name a deployment on a route by.
func (s *snapshot) candidateIDs(deploymentID, routeID string) policy.CandidateIDs {
	modelID := s.graph.Deployments[deploymentID].ModelID
	model := s.graph.Models[modelID]
	return policy.CandidateIDs{
		Author: model.AuthorID, Groups: model.GroupIDs, Model: modelID,
		Deployment: deploymentID, Route: routeID, Provider: s.graph.Routes[routeID].ProviderID,
	}
}

// policyNames returns the names that policies give the records of the catalog.
func (s *snapshot) policyNames() *policy.Names {
	if s == nil || s.index == nil {
		return nil
	}
	return s.index.policyNames
}

// policyContext returns the context in which a request evaluates the facts of these records.
func (s *snapshot) policyContext(now time.Time, budget *policy.CELBudget, records policy.Records) policy.Context {
	context := policy.Context{Time: now, Budget: budget, Names: s.policyNames(), Records: records}
	if s != nil && s.policyResults != nil {
		context.Results = s.policyResults()
	}
	return context
}

// authorID returns the ID of the author of the deployment's model.
func (d *Deployment) authorID() string {
	if d.snapshot == nil {
		return ""
	}
	return d.snapshot.graph.Models[d.ModelID].AuthorID
}

// providerID returns the ID of the provider of the deployment's route.
func (d *Deployment) providerID() string {
	if d.snapshot == nil {
		return ""
	}
	return d.snapshot.graph.Routes[d.RouteID].ProviderID
}

// WorkLimitError is the refusal of a request whose policies exceeded a work
// limit, with the policy that it names for a simulation.
type WorkLimitError struct {
	APIError
	Origin policy.Origin
	// Pair is the candidate whose policies Origin counts, or nil for the
	// key's own policies, which order every candidate.
	Pair *PlannedPair
}

func (e *WorkLimitError) Unwrap() error { return e.APIError }

// policyEvaluationError makes an evaluation failure of value's policies a public error.
// A work limit names the policy to simplify, unless that is the policy of a
// credential that value does not hold.
func policyEvaluationError(err error, value RequestPolicy, pair *PlannedPair) error {
	public := APIError{StatusCode: 400, Type: ErrorTypeInvalidRequest, Code: "invalid_request", Message: err.Error()}
	if unknown := (*policy.UnknownConditionError)(nil); value.Config != nil && errors.As(err, &unknown) {
		public.RefusedBy = value.refusedBy(unknown.Origin, true)
	}
	var limit *policy.WorkLimitError
	if !errors.As(err, &limit) {
		return public
	}
	public.Code = "policy_work_limit_exceeded"
	origin, scope, named := value.Config.WorkLimitOrigin(err)
	switch {
	case !named:
		public.Message = "The policies of this key and its credentials exceeded their limit of 3,900,000 work units together. Simplify the credential policies, or assign fewer credentials that have their own."
		return public
	case limit.Total:
		public.Message = fmt.Sprintf("The policies of this request exceeded their limit of 3,900,000 work units together. Simplify the %s policy, which used the most.", scope)
	default:
		public.Message = fmt.Sprintf("The %s policy exceeded its limit of 100,000 work units. Simplify its expressions.", scope)
	}
	public.RefusedBy = value.refusedBy(origin, true)
	return &WorkLimitError{APIError: public, Origin: origin, Pair: pair}
}

// reportOnlyRefusal is a report-only rule that would have removed a candidate, with the code of the
// refusal.
type reportOnlyRefusal struct {
	origin policy.Origin
	code   string
}

// reportOnlyRefusals returns the report-only rules of a candidate's policies that would have removed it,
// each with the code of the refusal that its settings give, and those of them whose expression
// failed. They run the checks that the candidate's own policies passed, in the same order, with a
// CEL budget of their own, so a report rule never changes what the request's policies decide. An
// unknown condition removes the candidate, as a required rule's would. An expression that fails,
// or that uses up what is left of its policy's allowance, would have refused the request, as a
// required rule's does. The expressions that then cannot run list nothing, so the record names
// the rule to change.
func reportOnlyRefusals(rules []policy.ReportOnlyRule, values *resolvedPolicyValues, budget *policy.CELBudget, selection routingSelection, input RequestInput) (refusals, failures []reportOnlyRefusal) {
	reported := *values
	reported.context.Budget = budget
	// A policy that is saved at two scopes gives each of its rules twice, and
	// both list with what the rule gave once.
	type result struct {
		code   string
		failed bool
	}
	results := map[*policy.Config]result{}
	for _, rule := range rules {
		outcome, checked := results[rule.Config]
		if !checked {
			outcome.code, outcome.failed = reportRule(rule, &reported, selection, input)
			results[rule.Config] = outcome
		}
		if outcome.code == "" {
			continue
		}
		refusal := reportOnlyRefusal{rule.Origin, outcome.code}
		refusals = append(refusals, refusal)
		if outcome.failed {
			failures = append(failures, refusal)
		}
	}
	return refusals, failures
}

// reportRule returns the code of the refusal that a report-only rule would give a candidate, or
// nothing when it admits the candidate or does not apply, and whether an expression of its failed.
func reportRule(rule policy.ReportOnlyRule, values *resolvedPolicyValues, selection routingSelection, input RequestInput) (code string, failed bool) {
	if rule.When != nil {
		known, matched, _, err := rule.When.Evaluate(values)
		switch {
		case policy.Unstarted(err):
			return "", false
		case err != nil:
			return evaluationCode(err), true
		case !known:
			return evaluationCode(policy.ErrUnknownCondition), false
		case !matched:
			return "", false
		}
	}
	return reportCheck(rule.Config, values, selection, input)
}

// reportCheck returns the code of the refusal that a report-only rule's settings would give a
// candidate, or nothing when they admit it, and whether an expression of theirs failed.
func reportCheck(config *policy.Config, values *resolvedPolicyValues, selection routingSelection, input RequestInput) (code string, failed bool) {
	if !policyAllowsSelection(config, selection) {
		return ErrModelUnavailable.Code, false
	}
	if config.Routing.Query != nil {
		at, _, err := config.Routing.Query.FirstFailure(values)
		if policy.Unstarted(err) {
			return "", false
		}
		if err != nil {
			return evaluationCode(err), true
		}
		if at >= 0 {
			return ErrModelUnavailable.Code, false
		}
	}
	if config.DeniedAt(input.now) {
		return ErrScheduleDenied.Code, false
	}
	if refusal, refused := (RequestPolicy{Config: config}).AccessRefusal(input.Arrival); refused {
		return refusal.Code, false
	}
	return "", false
}

// evaluationCode is the code of the refusal that an expression failure gives a request.
func evaluationCode(err error) string {
	return PublicError(policyEvaluationError(err, RequestPolicy{}, nil)).Code
}

// reportOnlyRefused returns the report-only rules that would have refused the request. The first are
// those whose expression failed for any candidate, which refuses a request whatever its other
// candidates do. The others would have removed every candidate that the request's own policies
// left: a rule that only some candidates' policies hold, such as a credential's, leaves the others
// to serve. Credentials with equal policies share a candidate, which names the first one's policy, so
// a rule of that policy leaves the others too. Each of those keeps the refusal of the first
// candidate, and the first billing.MaxReportOnlyRefusals are kept.
func reportOnlyRefused(candidates []*ResolvedRequest, credentials map[*ResolvedRequest][]int) []billing.ReportOnlyRefusal {
	if len(candidates) == 0 {
		return nil
	}
	var refused []billing.ReportOnlyRefusal
	named := func(candidate *ResolvedRequest, refusals []reportOnlyRefusal) []billing.ReportOnlyRefusal {
		list := make([]billing.ReportOnlyRefusal, len(refusals))
		for i, refusal := range refusals {
			by := candidate.policy.refusedBy(refusal.origin, true)
			list[i] = billing.ReportOnlyRefusal{Scope: by.Policy.Scope, ID: by.Policy.ID, Rule: by.Rule, Code: refusal.code}
		}
		return list
	}
	holds := func(list []billing.ReportOnlyRefusal, refusal billing.ReportOnlyRefusal) bool {
		return slices.ContainsFunc(list, func(other billing.ReportOnlyRefusal) bool {
			return other.Scope == refusal.Scope && other.ID == refusal.ID && other.Rule == refusal.Rule
		})
	}
	for _, candidate := range candidates {
		for _, failure := range named(candidate, candidate.reportOnlyFailures) {
			if !holds(refused, failure) && len(refused) < billing.MaxReportOnlyRefusals {
				refused = append(refused, failure)
			}
		}
	}
	lists := make([][]billing.ReportOnlyRefusal, len(candidates))
	for i, candidate := range candidates {
		lists[i] = named(candidate, candidate.reportOnlyRefusals)
	}
	for _, refusal := range lists[0] {
		every := !holds(refused, refusal)
		for i, candidate := range candidates {
			every = every && holds(lists[i], refusal) && (refusal.Scope != policy.CredentialScope || len(credentials[candidate]) == 1)
		}
		if every && len(refused) < billing.MaxReportOnlyRefusals {
			refused = append(refused, refusal)
		}
	}
	return refused
}

// appendRefusal adds the policy that refused a pair, once.
func appendRefusal(refusals []billing.RefusedBy, by billing.RefusedBy) []billing.RefusedBy {
	if by == (billing.RefusedBy{}) || slices.Contains(refusals, by) {
		return refusals
	}
	return append(refusals, by)
}

// together names what refused every one of a request's pairs: the policy with its rule, the policy
// alone when several of its settings did, or nothing when several policies did or a pair left for
// another reason, which an empty refusal stands for.
func together(refusals []billing.RefusedBy) billing.RefusedBy {
	if len(refusals) == 0 {
		return billing.RefusedBy{}
	}
	by := refusals[0]
	for _, other := range refusals[1:] {
		switch {
		case other.Policy != by.Policy:
			return billing.RefusedBy{}
		case other != by:
			by = billing.RefusedBy{Policy: by.Policy}
		}
	}
	return by
}

// routingRefusal is the error for a request whose every pair the routing lists or filters of
// policies removed. It names their scopes and a rule that did it alone, so the client knows that a
// policy, not the model or a credential, left nothing. Key readers see these policies' routing in
// plain text, rule names included, so naming them reveals nothing new. The record names the policy
// that did it alone.
func routingRefusal(refusals []billing.RefusedBy) APIError {
	public := ErrModelUnavailable
	public.RefusedBy = together(refusals)
	if rule := public.RefusedBy.Rule; rule != "" {
		public.Message = fmt.Sprintf("Rule %q of the %s policy leaves no deployment for this request. Change the request or the rule.", rule, public.RefusedBy.Policy.Scope)
		return public
	}
	// Scopes read in the order that they compose, from the organization's policy to the request's.
	order := []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.RoleScope, policy.MemberScope, policy.CredentialScope, policy.KeyScope, policy.RequestScope}
	var scopes []string
	for _, scope := range order {
		if slices.ContainsFunc(refusals, func(by billing.RefusedBy) bool { return by.Policy.Scope == scope }) {
			scopes = append(scopes, string(scope))
		}
	}
	if public.RefusedBy != (billing.RefusedBy{}) {
		public.Message = fmt.Sprintf("The routing lists and filters of the %s policy leave no deployment for this request. Change the request or the policy.", scopes[0])
		return public
	}
	public.Message = fmt.Sprintf("The routing lists and filters of the %s policies leave no deployment for this request. Change the request or the policies.", enumerated(scopes, "and"))
	return public
}

// enumerated lists names in a sentence, with the conjunction before the last one.
func enumerated(names []string, conjunction string) string {
	if last := len(names) - 1; last > 0 {
		return strings.Join(names[:last], ", ") + " " + conjunction + " " + names[last]
	}
	return strings.Join(names, "")
}

type routingCandidates struct {
	filtered []*ResolvedRequest
	values   map[*ResolvedRequest]*resolvedPolicyValues
	trace    *routingTrace
	// state is the catalog state that the request reads.
	state *snapshot
	// seed is RequestInput.OrderSeed, which random() follows.
	seed func() uint64
}

// policyFilterFailure returns the index of the first routing filter that
// removes a candidate, or -1, and whether that filter read only stated facts.
func policyFilterFailure(value RequestPolicy, values *resolvedPolicyValues, pair *PlannedPair) (int, bool, error) {
	if value.Config == nil || value.Config.Routing.Query == nil {
		return -1, true, nil
	}
	index, known, err := value.Config.Routing.Query.FirstFailure(values)
	if err != nil {
		return index, known, policyEvaluationError(err, value, pair)
	}
	return index, known, nil
}

func (r *routingCandidates) add(candidate *ResolvedRequest, values *resolvedPolicyValues) {
	if r.values == nil {
		r.values = make(map[*ResolvedRequest]*resolvedPolicyValues)
	}
	r.filtered = append(r.filtered, candidate)
	r.values[candidate] = values
}

// finish returns the candidates in routing order, grouped by deployment and
// provider, and whether each group ties the one before it. Only policies and
// the request order candidates: the required sort criteria, then the request's
// provider order, then the deployments at the request's preferred tier, then
// the default criteria. Only the organization, folder, key and
// request policies set criteria, never in a conditional rule, so every
// candidate carries the same ones. Tied candidates keep their input order,
// which keeps each deployment's credential order.
func (r *routingCandidates) finish(preference RoutingPreference) ([][]*ResolvedRequest, []bool, error) {
	filtered, values := r.filtered, r.values
	if len(filtered) == 0 {
		return nil, nil, ErrModelUnavailable
	}
	var query *policy.Query
	required := 0
	if config := filtered[0].policy.Config; config != nil {
		query, required = config.Routing.Query, config.RequiredSorts()
	}
	if len(preference.Order) > 0 {
		providers, err := r.state.resolveProviderPreferences(preference.Order)
		if err != nil {
			return nil, nil, err
		}
		ids := make([]string, len(providers))
		for i, provider := range providers {
			ids[i] = string(provider)
		}
		query = query.WithSort(required, policy.ProviderOrder(ids))
		required++
	}
	if preference.Tier != "" {
		var ids []string
		for _, candidate := range filtered {
			if candidate.Deployment.Upstream.ServiceTier == preference.Tier {
				ids = append(ids, candidate.Deployment.ID)
			}
		}
		if len(ids) > 0 {
			query = query.WithSort(required, policy.DeploymentsFirst(ids))
		}
	}
	candidates := make([]policy.Values, len(filtered))
	for i, candidate := range filtered {
		candidates[i] = values[candidate]
	}
	indexes, ties, err := query.Sort(candidates, r.seed)
	if err != nil {
		return nil, nil, policyEvaluationError(err, filtered[0].policy, nil)
	}
	groups := make([][]*ResolvedRequest, 0, len(filtered))
	groupTies := make([]bool, 0, len(filtered))
	for i, index := range indexes {
		candidate := filtered[index]
		// Candidates of one deployment differ in their credentials. The credential list orders
		// those that the sort leaves equal, and never those that it ranks.
		if last := len(groups) - 1; last >= 0 && ties[i] && groups[last][0].Deployment.ID == candidate.Deployment.ID && groups[last][0].Provider == candidate.Provider {
			groups[last] = append(groups[last], candidate)
			continue
		}
		groups = append(groups, []*ResolvedRequest{candidate})
		groupTies = append(groupTies, ties[i])
	}
	return groups, groupTies, nil
}

// maxNamedIDs bounds the IDs that an error names, so a request cannot list the catalog through
// it.
const maxNamedIDs = 3

// namedIDs names the first of the sorted ids and counts the rest.
func namedIDs(ids []string) string {
	named := strings.Join(ids[:min(len(ids), maxNamedIDs)], ", ")
	if more := len(ids) - maxNamedIDs; more > 0 {
		named += fmt.Sprintf(" and %d more", more)
	}
	return named
}

// ambiguousError names what tied groups differ in: their models when they
// span several, otherwise their deployments. It names the first few in ID
// order and counts the rest, and returns every ID for a simulation.
func ambiguousError(groups [][]*ResolvedRequest) (APIError, []string) {
	models, deployments := map[string]bool{}, map[string]bool{}
	for _, group := range groups {
		models[group[0].Deployment.ModelID] = true
		deployments[group[0].Deployment.ID] = true
	}
	base, set := ErrDeploymentAmbiguous, deployments
	if len(models) > 1 {
		base, set = ErrModelAmbiguous, models
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	base.Message = fmt.Sprintf(base.Message, namedIDs(ids))
	return base, ids
}

// validatePolicyVocabulary rejects a value of a changed node that policies read but cannot name,
// because a policy that compares a field with a value outside its vocabulary fails at save. A
// deployment's values differ by route. Requests set the request fields.
func validatePolicyVocabulary(state *snapshot, changed compiledGraph, checks *valueChecks) error {
	paths := make(map[string][]string)
	for _, path := range policy.VocabularyPaths() {
		root, _, _ := strings.Cut(path, ".")
		paths[root] = append(paths[root], path)
	}
	if err := validateNodeVocabulary("author", changed.Authors, paths["author"], checks); err != nil {
		return err
	}
	if err := validateNodeVocabulary("model", changed.Models, paths["model"], checks); err != nil {
		return err
	}
	if err := validateNodeVocabulary("provider", changed.Providers, paths["provider"], checks); err != nil {
		return err
	}
	if err := validateNodeVocabulary("route", changed.Routes, paths["route"], checks); err != nil {
		return err
	}
	for _, deploymentID := range slices.Sorted(maps.Keys(changed.Deployments)) {
		for _, routeID := range sortedRouteIDs(changed.Deployments[deploymentID]) {
			deployment, _ := state.deploymentFromCompiledAt(deploymentID, state.graph.Routes[routeID], time.Time{})
			values := newResolvedPolicyValues(&ResolvedRequest{Deployment: deployment}, "")
			if err := validateVocabulary("deployment "+deploymentID+" route "+routeID, values, paths["deployment"], checks); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateNodeVocabulary[T any](root string, nodes map[string]T, paths []string, checks *valueChecks) error {
	for _, id := range slices.Sorted(maps.Keys(nodes)) {
		values := &resolvedPolicyValues{nodes: map[string]policyNode{root: {id: id, fields: nodes[id]}}}
		if err := validateVocabulary(root+" "+id, values, paths, checks); err != nil {
			return err
		}
	}
	return nil
}

func validateVocabulary(owner string, values *resolvedPolicyValues, paths []string, checks *valueChecks) error {
	for _, path := range paths {
		value, ok := values.resolveField(path)
		if !ok {
			continue
		}
		items := value.Strings
		if value.Type == "string" {
			items = []string{value.String}
		}
		if item, invalid := checks.field(path, items); invalid {
			return fmt.Errorf("%s has %s %q outside the policy vocabulary", owner, path, item)
		}
	}
	return nil
}

// newResolvedPolicyValues returns the facts of a candidate. credential stands for the facts of its
// credential (candidateFacts.key).
func newResolvedPolicyValues(candidate *ResolvedRequest, credential string) *resolvedPolicyValues {
	deployment := &candidate.Deployment
	if use := candidate.contentUse().key(); use != "" {
		credential += "\x00" + use
	}
	records := policy.Records{Model: deployment.ModelID, Deployment: deployment.ID, Route: deployment.RouteID, Account: credential}
	return &resolvedPolicyValues{context: deployment.snapshot.policyContext(candidate.policyTime, candidate.policyBudget, records), state: deployment.snapshot, candidate: candidate}
}

// readNode returns the value that expressions read fields from by this name. The facts of a model
// alone hold only the model and its author.
func (v *resolvedPolicyValues) readNode(name string) (policyNode, bool) {
	graph, records := &v.state.graph, &v.context.Records
	switch name {
	case "author":
		id := graph.Models[records.Model].AuthorID
		return policyNode{id: id, fields: graph.Authors[id]}, true
	case "model":
		return policyNode{id: records.Model, fields: graph.Models[records.Model]}, true
	}
	if v.candidate == nil {
		return policyNode{}, false
	}
	switch name {
	case "deployment":
		return policyNode{id: records.Deployment, fields: v.candidate.policyDeploymentData()}, true
	case "route":
		return policyNode{id: records.Route, fields: graph.Routes[records.Route]}, true
	case "provider":
		id := graph.Routes[records.Route].ProviderID
		return policyNode{id: id, fields: graph.Providers[id]}, true
	case "credential":
		return policyNode{fields: policyCredentialData{Kind: v.candidate.credentialKind, AccountOptions: append([]string{}, v.candidate.accountOptions...)}}, true
	}
	return policyNode{fields: v.candidate.policyRequestData()}, true
}

// policyDeploymentData is the candidate's deployment as policies read it.
func (r *ResolvedRequest) policyDeploymentData() policyDeploymentData {
	deployment, graph := &r.Deployment, &r.Deployment.snapshot.graph
	compiled := graph.Deployments[deployment.ID]
	// The record of the route that the candidate serves holds its limits and sampling.
	served := compiled.Routes[deployment.RouteID]
	// A hosted tool that the request lets the model call can send its content further, so the
	// policy reads the deployment's data handling joined with the tools', and the model call's own
	// beside it, which lets a policy accept a tool by name.
	dataHandling, inference := r.EffectiveDataHandling(), r.InferenceDataHandling()
	return policyDeploymentData{
		Capabilities:        deployment.Capabilities,
		ContextWindowTokens: deployment.ContextWindowTokens,
		MaxInputTokens:      deployment.MaxInputTokens,
		DataHandling: policyDataHandling{
			DataHandling:     dataHandling,
			ProcessingWithin: deployment.Locations.Containing(dataHandling.ProcessingLocation),
			StorageWithin:    deployment.Locations.Containing(dataHandling.StorageLocation),
		},
		InferenceDataHandling: policyDataHandling{
			DataHandling:     inference,
			ProcessingWithin: deployment.Locations.Containing(inference.ProcessingLocation),
			StorageWithin:    deployment.Locations.Containing(inference.StorageLocation),
		},
		DocumentFormats:    served.DocumentFormats,
		Hosting:            deployment.Hosting,
		InputLimits:        served.InputLimits,
		InputModalities:    deployment.InputModalities,
		MaxOutputTokens:    deployment.MaxOutputTokens,
		ModelID:            deployment.ModelID,
		OutputModalities:   deployment.OutputModalities,
		Pricing:            deployment.Pricing,
		PromptCacheMinimum: compiled.PromptCacheMinimumTokens,
		Reasoning:          deployment.Reasoning,
		ReasoningDefault:   compiled.ReasoningDefault,
		ReasoningEfforts:   deployment.ReasoningEfforts,
		ReasoningMaxTokens: deployment.ReasoningMaxTokens,
		RetirementDate:     compiled.RetirementDate,
		Upstream:           compiled.Upstream,
		Companies:          receivingCompanies(graph.Providers[graph.Routes[deployment.RouteID].ProviderID].CompanyID, deployment.Hosting, dataHandling.SharedWith),
		ApprovalRequired:   len(deployment.RequiredAccountOptions) > 0,
		Sampling:           served.Sampling,
		WeightPrecision:    deployment.WeightPrecision,
	}
}

// receivingCompanies lists each company that receives a request once: the provider's, the
// hosting, and each one that the request is shared with, which a hosted tool can add to.
func receivingCompanies(provider, hosting string, sharedWith []string) []string {
	companies := []string{provider}
	for _, company := range append([]string{hosting}, sharedWith...) {
		if !slices.Contains(companies, company) {
			companies = append(companies, company)
		}
	}
	return companies
}

// policyRequestData is the request as policies read it. A candidate without a request, as when
// the catalog checks its values, reads no request facts.
func (r *ResolvedRequest) policyRequestData() policyRequestData {
	hostedTools := make([]string, len(r.tools.enabled))
	for i, tool := range r.tools.enabled {
		hostedTools[i] = string(tool)
	}
	data := policyRequestData{
		BodyBytes: r.policyBodyBytes, HostedTools: hostedTools, Interface: r.Interface(),
		Model: r.policyModel, Store: r.keeps(), StoredInput: r.providerState.Reads != "",
	}
	if facts := r.policyFacts; facts != nil {
		data.ClientTools, data.MCPServers, data.MCPTools, data.SystemMessages = facts.clientTools, facts.mcpServers, facts.mcpTools, facts.systemMessages
		data.MCPServersWithoutApproval, data.EstimatedTextTokens = facts.mcpUnattended, facts.estimatedTextTokens
	}
	if arrival := r.policyArrival; arrival != nil {
		data.ClientCountry, data.ClientWithin = arrival.Client.RecordedCountry(), arrival.Client.Within()
		data.Transport, data.KeyExchange, data.Authentication = arrival.Transport, arrival.KeyExchange, arrival.Authentication
	}
	return data
}

func (v *resolvedPolicyValues) PolicyContext() *policy.Context { return &v.context }

// node returns the value that expressions read fields from by this name, which it reads once.
func (v *resolvedPolicyValues) node(name string) (policyNode, bool) {
	node, held := v.nodes[name]
	if held || v.state == nil {
		return node, held
	}
	node, held = v.readNode(name)
	if held {
		if v.nodes == nil {
			v.nodes = make(map[string]policyNode)
		}
		v.nodes[name] = node
	}
	return node, held
}

func (v *resolvedPolicyValues) PolicyValue(path string) (policy.Value, bool) {
	if v == nil {
		return policy.Value{}, false
	}
	if cached, exists := v.fields[path]; exists {
		return cached.value, cached.ok
	}
	value, ok := v.resolveField(path)
	if v.fields == nil {
		v.fields = make(map[string]cachedPolicyValue)
	}
	v.fields[path] = cachedPolicyValue{value, ok}
	return value, ok
}

// A candidate view belongs to one routing pass and is immutable. Cache missing
// values too; repeated predicates and sorting must not reparse catalog prices.
func (v *resolvedPolicyValues) PolicyBlendedPrice(blend policy.BlendedPrice) (policy.Value, bool) {
	if cached, exists := v.blends[blend]; exists {
		return cached.value, cached.ok
	}
	value, ok := blend.Value(v)
	if v.blends == nil {
		v.blends = make(map[policy.BlendedPrice]cachedPolicyValue)
	}
	v.blends[blend] = cachedPolicyValue{value, ok}
	return value, ok
}

func (v *resolvedPolicyValues) PolicyTokenPrice(meter string, promptTokens int64) (policy.Value, bool) {
	if v.candidate == nil {
		return policy.Value{}, false
	}
	rates := v.candidate.Deployment.Pricing[meter]
	return policy.DecimalValue(rates[billing.TokenRateKey(rates, int(promptTokens))])
}

func (v *resolvedPolicyValues) resolveField(path string) (policy.Value, bool) {
	fieldType, ok := policy.FieldType(path)
	if v == nil || !ok {
		return policy.Value{}, false
	}
	root, rest, _ := strings.Cut(path, ".")
	node, ok := v.node(root)
	if !ok {
		return policy.Value{}, false
	}
	if rest == "id" {
		return policy.Value{Type: fieldType, String: node.id}, true
	}
	current := reflect.ValueOf(node.fields)
	for name := range strings.SplitSeq(rest, ".") {
		if current, ok = policyChild(current, name); !ok {
			return policy.Value{}, false
		}
	}
	return typedPolicyValue(current, fieldType, path)
}

func policyChild(value reflect.Value, name string) (reflect.Value, bool) {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return reflect.Value{}, false
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return reflect.Value{}, false
	}
	switch value.Kind() {
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String {
			return reflect.Value{}, false
		}
		child := value.MapIndex(reflect.ValueOf(name))
		return child, child.IsValid()
	case reflect.Struct:
		if index, ok := policyFields(value.Type())[name]; ok {
			return value.FieldByIndex(index), true
		}
	}
	return reflect.Value{}, false
}

var policyFieldIndexes sync.Map // reflect.Type -> immutable map of JSON names to field index paths

// policyFields indexes the fields of a struct type by JSON name, so policies parse each type's
// tags once rather than on every read. The fields of an inline struct read as the struct's own.
func policyFields(shape reflect.Type) map[string][]int {
	if fields, ok := policyFieldIndexes.Load(shape); ok {
		return fields.(map[string][]int)
	}
	fields := make(map[string][]int, shape.NumField())
	for index := range shape.NumField() {
		field := shape.Field(index)
		if field.PkgPath != "" {
			continue
		}
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if field.Anonymous && options == "inline" {
			for inner, path := range policyFields(field.Type) {
				fields[inner] = append([]int{index}, path...)
			}
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[name] = []int{index}
	}
	stored, _ := policyFieldIndexes.LoadOrStore(shape, fields)
	return stored.(map[string][]int)
}

func typedPolicyValue(value reflect.Value, fieldType string, path string) (policy.Value, bool) {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer || value.Kind() == reflect.Func) {
		if value.IsNil() {
			return policy.Value{}, false
		}
		// A function field computes its value when a policy reads it.
		if value.Kind() == reflect.Func {
			value = value.Call(nil)[0]
			continue
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return policy.Value{}, false
	}
	switch fieldType {
	case "boolean":
		if value.Kind() != reflect.Bool {
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, Boolean: value.Bool()}, true
	case "decimal":
		if value.Kind() != reflect.String {
			return policy.Value{}, false
		}
		return policy.DecimalValue(value.String())
	case "integer":
		var integer *big.Int
		switch value.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			integer = big.NewInt(value.Int())
		case reflect.String:
			var valid bool
			integer, valid = new(big.Int).SetString(value.String(), 10)
			if !valid {
				return policy.Value{}, false
			}
		default:
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, Integer: integer}, true
	case "string":
		if value.Kind() != reflect.String || value.String() == "" {
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, String: value.String()}, true
	case "string_list":
		if value.Kind() != reflect.Slice || value.IsNil() {
			return policy.Value{}, false
		}
		stringsValue, ok := value.Interface().([]string)
		if !ok {
			return policy.Value{}, false
		}
		return policy.Value{Type: fieldType, Strings: stringsValue}, true
	default:
		return policy.Value{}, false
	}
}
