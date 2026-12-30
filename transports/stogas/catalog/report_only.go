package catalog

import (
	"slices"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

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
func reportOnlyRefusals(rules []policy.ReportOnlyRule, values *resolvedPolicyValues, budget *policy.CELBudget, input RequestInput) (refusals, failures []reportOnlyRefusal) {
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
			outcome.code, outcome.failed = reportRule(rule, &reported, input)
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
func reportRule(rule policy.ReportOnlyRule, values *resolvedPolicyValues, input RequestInput) (code string, failed bool) {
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
	return reportCheck(rule.Config, values, input)
}

// reportCheck returns the code of the refusal that a report-only rule's settings would give a
// candidate, or nothing when they admit it, and whether an expression of theirs failed.
func reportCheck(config *policy.Config, values *resolvedPolicyValues, input RequestInput) (code string, failed bool) {
	if !values.admits(config) {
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
	if setting := config.DropParameters(); setting != nil && len(setting.Refuses(values.candidate.droppedParams())) > 0 {
		return ErrUnsupportedParameter.Code, false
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
