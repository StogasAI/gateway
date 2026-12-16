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
	deployment Deployment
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
	BodyBytes   int      `json:"bodyBytes"`
	ClientTools []string `json:"clientTools"`
	// EstimatedTextTokens reads the request's text only when a policy asks.
	EstimatedTextTokens func() int `json:"estimatedTextTokens"`
	HostedTools         []string   `json:"hostedTools"`
	Interface           string     `json:"interface"`
	MCPServers          []string   `json:"mcpServers"`
	// MCPServersWithoutApproval lists the servers that can run a call without the client's approval.
	MCPServersWithoutApproval []string `json:"mcpServersWithoutApproval"`
	MCPTools                  []string `json:"mcpTools"`
	Model                     string   `json:"model"`
	// Store reports whether the request asks its provider to keep its content: store,
	// conversation or a container.
	Store bool `json:"store"`
	// StoredInput reports whether the model reads input that the provider holds and the gateway
	// never sees: previous_response_id, conversation, a file search's vector stores, or a
	// container's files and skills.
	StoredInput bool `json:"storedInput"`
	// SystemMessages reads the request's messages only when a policy asks.
	SystemMessages func() bool `json:"systemMessages"`
}

type resolvedPolicyValues struct {
	now     time.Time
	budget  *policy.CELBudget
	names   *policy.Names
	pricing Pricing
	root    map[string]policyNode
	fields  map[string]cachedPolicyValue
	blends  map[policy.BlendedPrice]cachedPolicyValue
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
	now     time.Time
	route   Route
	model   string
	variant variant
	// throughResponses, which may be nil, reports a Chat Completions request that deployments with
	// both interfaces serve through Responses (chatThroughResponses).
	throughResponses func() bool
	// credentials holds the credentials of each provider, or is nil for a request that any serves.
	credentials map[string][]int
	policy      *policy.Config
	budget      *policy.CELBudget
	trace       *routingTrace
}

// selection reads the query's model field in the catalog state in effect at its time.
func (q routingQuery) selection() (*snapshot, modelSelection, error) {
	snap := stateAt(q.now)
	if snap == nil {
		return nil, modelSelection{}, ErrCatalogUnavailable
	}
	selection, err := snap.parseModelSelection(q.model)
	return snap, selection, err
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
		model := snap.graph.Models[modelID]
		return &resolvedPolicyValues{now: q.now, budget: q.budget, names: snap.index.policyNames, root: map[string]policyNode{
			"author": {id: model.AuthorID, fields: snap.graph.Authors[model.AuthorID]},
			"model":  {id: modelID, fields: model},
		}}
	})
}

// selections returns the deployments that the query reaches, without those that the policy's lists
// or a model's own facts rule out, and the model field's selection as policies read it. It returns
// no deployment when the variant, a credential, the interface or the policy leaves none, and the
// caller names which.
func (q routingQuery) selections() ([]routingSelection, string, error) {
	snap, selection, err := q.selection()
	if err != nil {
		return nil, "", err
	}
	selections, err := snap.routingSelections(q, selection)
	if err == nil && len(selections) == 0 {
		err = snap.unservedSelection(selection, q.now)
	}
	if err != nil {
		return nil, "", err
	}
	return selections, selection.String(), nil
}

// reaches says whether the query reaches a deployment at another variant.
func (q routingQuery) reaches(other variant) bool {
	q.variant, q.trace = other, nil
	snap, selection, err := q.selection()
	if err != nil {
		return false
	}
	for range snap.candidates(q, selection) {
		return true
	}
	return false
}

// routedOut names the policies whose lists and filters rule out deployments that the query would
// reach without them.
func (q routingQuery) routedOut() []routingOrigin {
	snap, selection, err := q.selection()
	if err != nil || q.policy == nil {
		return nil
	}
	open := q
	open.policy, open.trace = nil, nil
	var origins []routingOrigin
	filters := make(map[string]int)
	for routeNode, id := range snap.candidates(open, selection) {
		modelID := snap.graph.Deployments[id].ModelID
		if origin, ok := q.policy.ListsOrigin(snap.index.policyNames, snap.graph.Models[modelID].AuthorID, modelID, id, routeNode.ID, routeNode.ProviderID); ok {
			origins = appendRoutingOrigin(origins, q.policy, &origin)
			continue
		}
		filter, found := filters[modelID]
		if !found {
			filter = q.refusingFilter(snap, modelID)
			filters[modelID] = filter
		}
		if origin, ok := q.policy.FilterOrigin(filter); filter >= 0 && ok {
			origins = appendRoutingOrigin(origins, q.policy, &origin)
		}
	}
	return origins
}

// Strict provider choices are eligibility filters. Ordering is applied after
// every candidate's credential policy has been intersected.
func filterProviderSelections(now time.Time, selections []routingSelection, preference RoutingPreference) ([]routingSelection, error) {
	snap := stateAt(now)
	if snap == nil {
		return nil, ErrCatalogUnavailable
	}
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
	ids := candidatePolicyIDs(&ResolvedRequest{Deployment: selection.deployment})
	return config.Routing.Admits(policyNames(selection.deployment), ids.author, ids.model, ids.deployment, ids.route, ids.provider)
}

// policyNames returns the names that policies give the records of the deployment's catalog.
func policyNames(deployment Deployment) *policy.Names {
	if deployment.snapshot == nil || deployment.snapshot.index == nil {
		return nil
	}
	return deployment.snapshot.index.policyNames
}

// WorkLimitError is the refusal of a request whose policy used up its
// expression allowance, with the policy that it names for a simulation.
type WorkLimitError struct {
	APIError
	Origin policy.Origin
	// Pair is the candidate whose policies Origin counts, or nil for the
	// key's own policies, which order every candidate.
	Pair *PlannedPair
}

func (e *WorkLimitError) Unwrap() error { return e.APIError }

// policyEvaluationError makes an evaluation failure of config a public
// error. Each policy has its own expression allowance, so a work limit names
// the one that used its up, which is the one to change. Filters and sort
// expressions run once for each deployment that the request reaches, so the
// refusal names their number, and tells a group's caller that one of its models
// reaches fewer.
func policyEvaluationError(err error, config *policy.Config, pair *PlannedPair, selections []routingSelection) error {
	public := APIError{StatusCode: 400, Type: ErrorTypeInvalidRequest, Code: "invalid_request", Message: err.Error()}
	if !errors.Is(err, policy.ErrPolicyWorkLimit) {
		return public
	}
	public.Code = "policy_work_limit_exceeded"
	origin, scope, ok := config.WorkLimitOrigin(err)
	if !ok {
		public.Message = "The policies of this key and its credentials exceeded their expression work limit together. Reduce the cost of the credential policies' conditions, filters and sort expressions, or assign fewer credentials with policies of their own."
		return public
	}
	deployments, models := make(map[string]bool), make(map[string]bool)
	for _, selection := range selections {
		deployments[selection.deployment.ID], models[selection.deployment.ModelID] = true, true
	}
	public.Message = fmt.Sprintf("The %s policy exceeded its expression work limit on this request. Reduce the cost of its conditions, filters and sort expressions.", scope)
	if len(deployments) > 1 {
		public.Message = fmt.Sprintf("The %s policy exceeded its expression work limit on the %d deployments that can serve this request. Reduce the cost of its conditions, filters and sort expressions.", scope, len(deployments))
	}
	if len(models) > 1 {
		public.Message = fmt.Sprintf("The %s policy exceeded its expression work limit on the %d deployments of the %d models that can serve this request. Request one of the models, or reduce the cost of the policy's conditions, filters and sort expressions.", scope, len(deployments), len(models))
	}
	return &WorkLimitError{APIError: public, Origin: origin, Pair: pair}
}

// reportOnlyRefusals returns the report-only rules of a candidate's policies that would have removed it,
// each with the code of the refusal that its settings give, and those of them whose expression
// failed. They run the checks that the candidate's own policies passed, in the same order, with a
// CEL budget of their own, so a report rule never changes what the request's policies decide. An
// unknown condition removes the candidate, as a required rule's would. An expression that fails,
// or that uses up what is left of its policy's allowance, would have refused the request, as a
// required rule's does. The expressions that then cannot run list nothing, so the record names
// the rule to change.
func reportOnlyRefusals(rules []policy.ReportOnlyRule, values *resolvedPolicyValues, budget *policy.CELBudget, selection routingSelection, input RequestInput) (refusals, failures []billing.ReportOnlyRefusal) {
	reported := *values
	reported.budget = budget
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
		refusal := billing.ReportOnlyRefusal{Scope: rule.Scope, ID: rule.ID, Rule: rule.Name, Code: outcome.code}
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
		known, matched, _, err := rule.When.Evaluate(values, values.now)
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
	if refusal := config.ClientRefusal(input.Client); refusal != policy.Admitted {
		return ClientDenied(input.Client, refusal).Code, false
	}
	if config.TransportDenied(input.Transport) {
		return TransportDenied(input.Transport).Code, false
	}
	if config.KeyExchangeDenied(input.KeyExchange) {
		return KeyExchangeDenied(input.KeyExchange).Code, false
	}
	if refusal, refused := AuthenticationRefusal(config, input.Authentication, input.WorkloadIssuer); refused {
		return refusal.Code, false
	}
	return "", false
}

// evaluationCode is the code of the refusal that an expression failure gives a request.
func evaluationCode(err error) string {
	return PublicError(policyEvaluationError(err, nil, nil, nil)).Code
}

// reportOnlyRefused returns the report-only rules that would have refused the request. The first are
// those whose expression failed for any candidate, which refuses a request whatever its other
// candidates do. The others would have removed every candidate that the request's own policies
// left: a rule that only some candidates' policies hold, such as a credential's, leaves the others
// to serve. Each of those keeps the refusal of the first candidate, and the first
// billing.MaxReportOnlyRefusals are kept.
func reportOnlyRefused(candidates []*ResolvedRequest) []billing.ReportOnlyRefusal {
	if len(candidates) == 0 {
		return nil
	}
	var refused []billing.ReportOnlyRefusal
	holds := func(list []billing.ReportOnlyRefusal, refusal billing.ReportOnlyRefusal) bool {
		return slices.ContainsFunc(list, func(other billing.ReportOnlyRefusal) bool {
			return other.Scope == refusal.Scope && other.ID == refusal.ID && other.Rule == refusal.Rule
		})
	}
	for _, candidate := range candidates {
		for _, failure := range candidate.reportOnlyFailures {
			if !holds(refused, failure) && len(refused) < billing.MaxReportOnlyRefusals {
				refused = append(refused, failure)
			}
		}
	}
	for _, refusal := range candidates[0].reportOnlyRefusals {
		every := !holds(refused, refusal)
		for _, candidate := range candidates[1:] {
			every = every && holds(candidate.reportOnlyRefusals, refusal)
		}
		if every && len(refused) < billing.MaxReportOnlyRefusals {
			refused = append(refused, refusal)
		}
	}
	return refused
}

// routingOrigin names a policy, and the rule in it, whose routing lists or filters removed a pair.
type routingOrigin struct {
	scope policy.Scope
	rule  string
}

func appendRoutingOrigin(origins []routingOrigin, config *policy.Config, origin *policy.Origin) []routingOrigin {
	if origin == nil {
		return origins
	}
	entry := routingOrigin{config.OriginScope(*origin), origin.Rule}
	if slices.Contains(origins, entry) {
		return origins
	}
	return append(origins, entry)
}

// routingRefusal is the error for a request whose every pair the routing lists or filters of
// policies removed. It names them, so the client knows that a policy, not the model or a
// credential, left nothing. Key readers see these policies' routing in plain text, rule names
// included, so naming them reveals nothing new.
func routingRefusal(origins []routingOrigin) APIError {
	public := ErrModelUnavailable
	if len(origins) == 1 && origins[0].rule != "" {
		public.Message = fmt.Sprintf("Rule %q of the %s policy leaves no deployment for this request. Change the request or the rule.", origins[0].rule, origins[0].scope)
		return public
	}
	// Scopes read in the order that they compose, from the organization's policy to the request's.
	order := []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.RoleScope, policy.MemberScope, policy.CredentialScope, policy.KeyScope, policy.RequestScope}
	var scopes []string
	for _, scope := range order {
		if slices.ContainsFunc(origins, func(origin routingOrigin) bool { return origin.scope == scope }) {
			scopes = append(scopes, string(scope))
		}
	}
	for _, origin := range origins {
		if !slices.Contains(scopes, string(origin.scope)) {
			scopes = append(scopes, string(origin.scope))
		}
	}
	if len(scopes) == 1 {
		public.Message = fmt.Sprintf("The routing lists and filters of the %s policy leave no deployment for this request. Change the request or the policy.", scopes[0])
		return public
	}
	named := strings.Join(scopes[:len(scopes)-1], ", ") + " and " + scopes[len(scopes)-1]
	public.Message = fmt.Sprintf("The routing lists and filters of the %s policies leave no deployment for this request. Change the request or the policies.", named)
	return public
}

type routingCandidates struct {
	filtered []*ResolvedRequest
	values   map[*ResolvedRequest]*resolvedPolicyValues
	trace    *routingTrace
	// now is when the request started.
	now time.Time
	// selections are the deployments that the request reaches, which a work limit refusal names.
	selections []routingSelection
	// seed is RequestInput.OrderSeed, which random() follows.
	seed func() uint64
}

// policyFilterFailure returns the index of the first routing filter that
// removes a candidate, or -1, and whether that filter read only stated facts.
func policyFilterFailure(config *policy.Config, values *resolvedPolicyValues, pair *PlannedPair, selections []routingSelection) (int, bool, error) {
	if config == nil || config.Routing.Query == nil {
		return -1, true, nil
	}
	index, known, err := config.Routing.Query.FirstFailure(values)
	if err != nil {
		return index, known, policyEvaluationError(err, config, pair, selections)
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
	if config := filtered[0].policy; config != nil {
		query, required = config.Routing.Query, config.RequiredSorts()
	}
	if len(preference.Order) > 0 {
		snap := stateAt(r.now)
		if snap == nil {
			return nil, nil, ErrCatalogUnavailable
		}
		providers, err := snap.resolveProviderPreferences(preference.Order)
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
		return nil, nil, policyEvaluationError(err, filtered[0].policy, nil, r.selections)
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

type policyIDs struct {
	author     string
	deployment string
	model      string
	provider   string
	route      string
}

func candidatePolicyIDs(candidate *ResolvedRequest) policyIDs {
	if candidate == nil || candidate.Deployment.snapshot == nil {
		return policyIDs{}
	}
	snap := candidate.Deployment.snapshot
	model, ok := snap.graph.Models[candidate.Deployment.ModelID]
	if !ok {
		return policyIDs{}
	}
	routeID := candidate.Deployment.RouteID
	route, ok := snap.graph.Routes[routeID]
	if !ok {
		return policyIDs{}
	}
	return policyIDs{
		author:     model.AuthorID,
		deployment: candidate.Deployment.ID,
		model:      candidate.Deployment.ModelID,
		provider:   route.ProviderID,
		route:      routeID,
	}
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
			values, ok := newResolvedPolicyValues(&ResolvedRequest{Deployment: deployment})
			if !ok {
				return fmt.Errorf("deployment %s route %s is not readable by policies", deploymentID, routeID)
			}
			if err := validateVocabulary("deployment "+deploymentID+" route "+routeID, values, paths["deployment"], checks); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateNodeVocabulary[T any](root string, nodes map[string]T, paths []string, checks *valueChecks) error {
	for _, id := range slices.Sorted(maps.Keys(nodes)) {
		values := &resolvedPolicyValues{root: map[string]policyNode{root: {id: id, fields: nodes[id]}}}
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

func newResolvedPolicyValues(candidate *ResolvedRequest) (*resolvedPolicyValues, bool) {
	ids := candidatePolicyIDs(candidate)
	if candidate == nil || ids.author == "" || ids.model == "" || ids.deployment == "" || ids.route == "" || ids.provider == "" {
		return nil, false
	}
	snap := candidate.Deployment.snapshot
	author, authorOK := snap.graph.Authors[ids.author]
	model, modelOK := snap.graph.Models[ids.model]
	compiledDeployment, deploymentOK := snap.graph.Deployments[ids.deployment]
	route, routeOK := snap.graph.Routes[ids.route]
	provider, providerOK := snap.graph.Providers[ids.provider]
	if !authorOK || !modelOK || !deploymentOK || !routeOK || !providerOK {
		return nil, false
	}
	deployment := candidate.Deployment
	// The record of the route that the candidate serves holds its limits and sampling.
	served := compiledDeployment.Routes[ids.route]
	// A hosted tool that the request lets the model call can send its content further, so the
	// policy reads the deployment's data handling joined with the tools', and the model call's own
	// beside it, which lets a policy accept a tool by name.
	dataHandling, inference := candidate.EffectiveDataHandling(), candidate.InferenceDataHandling()
	hostedTools := make([]string, len(candidate.tools.enabled))
	for i, tool := range candidate.tools.enabled {
		hostedTools[i] = string(tool)
	}
	accountOptions := append([]string{}, candidate.accountOptions...)
	return &resolvedPolicyValues{now: candidate.policyTime, budget: candidate.policyBudget, names: policyNames(deployment), pricing: deployment.Pricing, root: map[string]policyNode{
		"author": {id: ids.author, fields: author},
		"deployment": {
			id: ids.deployment,
			fields: policyDeploymentData{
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
				PromptCacheMinimum: compiledDeployment.PromptCacheMinimumTokens,
				Reasoning:          deployment.Reasoning,
				ReasoningDefault:   compiledDeployment.ReasoningDefault,
				ReasoningEfforts:   deployment.ReasoningEfforts,
				ReasoningMaxTokens: deployment.ReasoningMaxTokens,
				RetirementDate:     compiledDeployment.RetirementDate,
				Upstream:           compiledDeployment.Upstream,
				Companies:          receivingCompanies(provider.CompanyID, deployment.Hosting, dataHandling.SharedWith),
				ApprovalRequired:   len(deployment.RequiredAccountOptions) > 0,
				Sampling:           served.Sampling,
				WeightPrecision:    deployment.WeightPrecision,
			},
		},
		"credential": {fields: policyCredentialData{Kind: candidate.credentialKind, AccountOptions: accountOptions}},
		"model":      {id: ids.model, fields: model},
		"provider":   {id: ids.provider, fields: provider},
		"request":    {fields: candidate.policyRequestData(hostedTools)},
		"route":      {id: ids.route, fields: route},
	}}, true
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
func (r *ResolvedRequest) policyRequestData(hostedTools []string) policyRequestData {
	data := policyRequestData{
		BodyBytes: r.policyBodyBytes, HostedTools: hostedTools, Interface: r.Interface(), Model: r.policyModel,
		Store: r.keeps(), StoredInput: r.providerState.Reads != "",
	}
	if facts := r.policyFacts; facts != nil {
		data.ClientTools, data.MCPServers, data.MCPTools, data.SystemMessages = facts.clientTools, facts.mcpServers, facts.mcpTools, facts.systemMessages
		data.MCPServersWithoutApproval, data.EstimatedTextTokens = facts.mcpUnattended, facts.estimatedTextTokens
	}
	return data
}

func (v *resolvedPolicyValues) PolicyTime() time.Time              { return v.now }
func (v *resolvedPolicyValues) PolicyCELBudget() *policy.CELBudget { return v.budget }
func (v *resolvedPolicyValues) PolicyNames() *policy.Names         { return v.names }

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
	rates := v.pricing[meter]
	return policy.DecimalValue(rates[billing.TokenRateKey(rates, int(promptTokens))])
}

func (v *resolvedPolicyValues) resolveField(path string) (policy.Value, bool) {
	fieldType, ok := policy.FieldType(path)
	if v == nil || !ok {
		return policy.Value{}, false
	}
	root, rest, _ := strings.Cut(path, ".")
	node, ok := v.root[root]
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
