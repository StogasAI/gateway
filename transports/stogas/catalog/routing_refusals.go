package catalog

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// routingRefusal is the error for a request whose every pair the routing lists or filters of
// policies removed. It names their scopes and a rule that did it alone, so the client knows that a
// policy, not the model or a credential, left nothing. Key readers see these policies' routing in
// plain text, rule names included, so naming them reveals nothing new. The record names the policy
// that did it alone.
func routingRefusal(refusals []billing.RefusedBy) APIError {
	public := ErrModelUnavailable
	public.RefusedBy = together(refusals)
	name, holder := settingHolders(refusals, "the routing lists and filters")
	leave := "leave"
	if holder == "rule" {
		leave = "leaves"
	}
	public.Message = fmt.Sprintf("%s %s no deployment for this request. Change the request or the %s.", strings.ToUpper(name[:1])+name[1:], leave, holder)
	return public
}

// settingHolders names the settings that refused a request's pairs, and whether a rule, one policy or several hold them:
// the rule that did it alone, or else the settings of the policies by their scopes, which read in the order that they
// compose, from the organization's policy to the request's.
func settingHolders(refusals []billing.RefusedBy, settings string) (name, holder string) {
	by := together(refusals)
	if by.Rule != "" {
		return fmt.Sprintf("rule %q of the %s policy", by.Rule, by.Policy.Scope), "rule"
	}
	order := []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.RoleScope, policy.MemberScope, policy.CredentialScope, policy.KeyScope, policy.RequestScope}
	var scopes []string
	for _, scope := range order {
		if slices.ContainsFunc(refusals, func(by billing.RefusedBy) bool { return by.Policy.Scope == scope }) {
			scopes = append(scopes, string(scope))
		}
	}
	if holder = "policies"; by != (billing.RefusedBy{}) {
		holder = "policy"
	}
	return fmt.Sprintf("%s of the %s %s", settings, policy.Enumerated(scopes, "and"), holder), holder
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

// appendRefusal adds the policy that refused a pair, once.
func appendRefusal(refusals []billing.RefusedBy, by billing.RefusedBy) []billing.RefusedBy {
	if by == (billing.RefusedBy{}) || slices.Contains(refusals, by) {
		return refusals
	}
	return append(refusals, by)
}

// lackedParameters are why no deployment serves a request without leaving out a parameter that must take effect.
type lackedParameters struct {
	// missing are those that the deployment with the fewest of them lacks, so a request without them has one.
	missing missingParameters
	// by are the policies that keep what a deployment lacks, and byRequest says that the request's own
	// provider.require_parameters keeps what another one does.
	by        []billing.RefusedBy
	byRequest bool
}

// missingParameters are parameters that must take effect and that a deployment lacks, with what they stand for in the
// client's own request (ResolvedRequest.droppedFields).
type missingParameters struct{ names, known, unknown []string }

// needed returns the parameters that a deployment may not leave out: those that the request's policies keep
// (routing.dropParameters), and with provider.require_parameters every one that the gateway knows.
func (r *ResolvedRequest) needed(config *policy.Config, preference RoutingPreference) (missing missingParameters, origin *policy.Origin) {
	setting := config.DropParameters()
	if setting == nil && !preference.RequireParameters {
		return missing, nil
	}
	under := *r
	under.checked = checksRequest(config)
	dropped := under.droppedParams()
	names := setting.Refuses(dropped)
	if len(names) > 0 {
		if found, ok := config.DropParametersOrigin(names); ok {
			origin = &found
		}
	}
	if preference.RequireParameters {
		names = slices.DeleteFunc(dropped, func(name string) bool { return name == policy.UnknownFields && !slices.Contains(names, name) })
	}
	missing.names = names
	for _, name := range names {
		fields := under.droppedFields(name)
		switch {
		case name == policy.UnknownFields:
			missing.unknown = fields
		case fields == nil:
			missing.known = append(missing.known, name)
		default:
			missing.known = append(missing.known, fields...)
		}
	}
	return missing, origin
}

// add records the parameters that one deployment lacks, and whether no policy keeps one of them.
func (l *lackedParameters) add(missing missingParameters, byRequest bool) {
	if l.missing.names == nil || len(missing.names) < len(l.missing.names) {
		l.missing = missing
	}
	l.byRequest = l.byRequest || byRequest
}

// refusal is the error for such a request, which begins as OpenAI's does.
func (l *lackedParameters) refusal() APIError {
	public := ErrUnsupportedParameter
	if !l.byRequest {
		public.RefusedBy = together(l.by)
	}
	known, unknown := l.missing.known, l.missing.unknown
	sentence := func(kind string, names []string) string {
		if len(names) > 1 {
			kind += "s"
		}
		return kind + ": '" + strings.Join(names, "', '") + "'. "
	}
	if len(known) > 0 {
		public.Message = sentence("Unsupported parameter", known)
	}
	if len(unknown) > 0 {
		public.Message += sentence("Unknown parameter", unknown)
	}
	public.Param = slices.Concat(known, unknown)[0]
	var settings []string
	if len(l.by) > 0 {
		setting, _ := settingHolders(l.by, "routing.dropParameters")
		settings = append(settings, setting)
	}
	if l.byRequest {
		settings = append(settings, "provider.require_parameters")
	}
	require := " requires."
	if len(settings) > 1 {
		require = " require."
	}
	public.Message += "No deployment for this request takes all the parameters that " + strings.Join(settings, " and ") + require
	return public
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
