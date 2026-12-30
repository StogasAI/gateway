package stogashttp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const policySimulationPath = "/v1/policies/simulate"

type simulationOrigin struct {
	Scope policy.Scope `json:"scope"`
	ID    string       `json:"id"`
	Rule  string       `json:"rule,omitempty"`
	Limit string       `json:"limit,omitempty"`
}

type simulationPair struct {
	Provider   schemas.ModelProvider `json:"provider"`
	Deployment string                `json:"deployment"`
	// Chain is the hash of the catalog chain that the pair calls through, as a
	// request log names each attempt's.
	Chain      string `json:"chain"`
	Model      string `json:"model"`
	Credential int    `json:"credential"`
	// Reached marks a pair that a request calls after some run of failures, within its
	// fallbacks.
	Reached bool `json:"reached"`
	Retries int  `json:"retries"`
	// ReplacedDefaults is set on each pair that a request reaches, and lists
	// the settings of its matched default rules that a requirement or a nearer default replaces.
	ReplacedDefaults []simulationReplacedDefault `json:"replacedDefaults,omitzero"`
}

// simulationReplacedDefault is a default rule's setting that another setting
// replaces on one pair, with the first requirement in the pair's policy chain
// that does, or else the nearest default, and how many others do too.
type simulationReplacedDefault struct {
	Setting string           `json:"setting"`
	Default simulationOrigin `json:"default"`
	By      simulationOrigin `json:"by"`
	Others  int              `json:"others,omitempty"`
}

type simulationRemoval struct {
	Reason     string                `json:"reason"`
	Provider   schemas.ModelProvider `json:"provider"`
	Deployment string                `json:"deployment,omitempty"`
	Model      string                `json:"model,omitempty"`
	Credential *int                  `json:"credential,omitempty"`
	Origin     *simulationOrigin     `json:"origin,omitempty"`
	Expression string                `json:"expression,omitempty"`
	Unknown    bool                  `json:"unknown,omitempty"`
	Code       string                `json:"code,omitempty"`
	Message    string                `json:"message,omitempty"`
	Labels     []string              `json:"labels,omitempty"`
	Tools      []string              `json:"tools,omitempty"`
	Parameters []string              `json:"parameters,omitempty"`
	// AccountOptions are the IDs of the account options that the deployment requires and the
	// credential does not hold.
	AccountOptions []string `json:"accountOptions,omitempty"`
}

type simulationCredential struct {
	Mode            string `json:"mode"`
	ID              string `json:"id,omitempty"`
	EncryptionKeyID string `json:"encryptionKeyId,omitempty"`
	Weight          *int   `json:"weight"`
}

type simulationError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Origin locates the deny period of a schedule_denied error, or the
	// policy that fails a request without an encryption key it needs.
	Origin *simulationOrigin `json:"origin,omitempty"`
}

// newSimulationError returns the code and the message of the error that a request gets.
func newSimulationError(code string, status int, message string) *simulationError {
	return &simulationError{Code: billing.NormalizeStogasErrorCode(code, status), Message: message}
}

// policySimulation answers what a request with these settings, encryption keys
// and arrival would try, and what removed every other candidate.
type policySimulation struct {
	Draft           string            `json:"draft,omitempty"`
	Pairs           []simulationPair  `json:"pairs"`
	Fallbacks       int               `json:"fallbacks"`
	FallbacksOrigin *simulationOrigin `json:"fallbacksOrigin"`
	// FallbackOrder is the routing.fallbackOrder that applies, failure when no policy sets one.
	FallbackOrder       string                            `json:"fallbackOrder"`
	FallbackOrderOrigin *simulationOrigin                 `json:"fallbackOrderOrigin"`
	Order               *simulationOrigin                 `json:"order"`
	Sort                []simulationCriterion             `json:"sort"`
	Removed             []simulationRemoval               `json:"removed"`
	Truncated           int                               `json:"truncated"`
	Ambiguous           []string                          `json:"ambiguous"`
	Credentials         map[string][]simulationCredential `json:"credentials"`
	Error               *simulationError                  `json:"error"`
}

// simulationCriterion is one routing.sort criterion that the key's policies
// combine, in the order that they apply, with the policy that sets it.
type simulationCriterion struct {
	Criterion policy.Sort       `json:"criterion"`
	Origin    *simulationOrigin `json:"origin"`
}

type simulationCandidate struct {
	provider schemas.ModelProvider
	index    int
}

// simulatePolicy runs routing for a key that a dashboard user can see, with a
// policy draft in place of its saved policy. It prepares no credential and
// calls no provider.
func (s *Server) simulatePolicy(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if credential.Token == nil || credential.Token.WorkloadIdentityID != "" {
		s.writeError(ctx, http.StatusForbidden, map[string]any{"error": map[string]any{"code": "permission_denied", "message": "Routing simulations need a dashboard session", "type": "permission_denied"}})
		return
	}
	fields, ok := s.decodeBody(ctx, credential)
	if !ok {
		return
	}
	defer func() { ctx.share.leave() }()
	var input struct {
		Interface string
		// Request is a body of the interface without its prompt and its encryption keys.
		Request map[string]json.RawMessage
		Policy  *billing.PolicyValidationSource
		// EncryptionKeys lists the labels of the keys that the simulated
		// request sends. Without it, the request sends every registered key.
		EncryptionKeys *[]string
	}
	valid := ctx.request.URL.RawQuery == ""
	for name, raw := range fields {
		var target any
		switch name {
		case "interface":
			target = &input.Interface
		case "request":
			target = &input.Request
		case "policy":
			target = &input.Policy
		case "encryptionKeys":
			target = &input.EncryptionKeys
		default:
			valid = false
			continue
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		valid = valid && decoder.Decode(target) == nil
	}
	route, known := catalog.RouteForInterface(input.Interface)
	for _, field := range append(route.PromptFields(), "encryption_keys") {
		_, sent := input.Request[field]
		valid = valid && !sent
	}
	if !valid || !known ||
		input.Policy != nil && (!input.Policy.Scope.Valid() || input.Policy.ID == "" || len(input.Policy.ID) > 64 || len(input.Policy.Config) == 0) {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "Provide interface as chat_completions, responses or messages, an optional request as a body of that interface without its prompt and encryption_keys, optional encryptionKeys as a list of registered labels and an optional policy with scope, id and config", "type": "invalid_request_error"}})
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	ctx.share.leave()
	config, applied, err := s.runtime.Billing().SimulationConfig(ctx.request.Context(), credential.Token, input.Policy)
	if errors.Is(err, billing.ErrInvalidAPIKey) || errors.Is(err, billing.ErrDashboardKeyDenied) || errors.Is(err, billing.ErrRateLimit) ||
		errors.Is(err, billing.ErrGatewayUnavailable) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		s.writeBillingError(ctx, err)
		return
	}
	result := policySimulation{Pairs: []simulationPair{}, Removed: []simulationRemoval{}, Sort: []simulationCriterion{}, Ambiguous: []string{}, Credentials: map[string][]simulationCredential{},
		FallbackOrder: policy.FallbackOrderFailure}
	if input.Policy != nil {
		result.Draft = "not_applicable"
		if applied {
			result.Draft = "applied"
		}
	}
	// Requests get the same error, so it is the simulation's result.
	if err != nil {
		public := stogas.PublicBillingErrorFor(err)
		result.Error = newSimulationError(public.Code, public.StatusCode, public.Message)
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	ctx.claims = config.Claims
	if !s.enterShare(ctx, shareOrganization(credential, config)) {
		return
	}
	if input.EncryptionKeys != nil {
		seen := make(map[string]bool, len(*input.EncryptionKeys))
		for _, label := range *input.EncryptionKeys {
			if seen[label] {
				s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_request", "message": "List each encryption key label once", "type": "invalid_request_error"}})
				return
			}
			seen[label] = true
		}
		// A request that sends a key under a label that the organization
		// does not register fails, so the simulated one does too.
		for label := range seen {
			if _, registered := config.EncryptionKeys[label]; !registered {
				public := stogas.PublicBillingErrorFor(customerkey.ErrKey)
				result.Error = newSimulationError(public.Code, public.StatusCode, public.Message)
				s.writeJSON(ctx, http.StatusOK, result)
				return
			}
		}
	}
	for provider, selections := range config.Credentials {
		list := make([]simulationCredential, len(selections))
		for i, selection := range selections {
			list[i] = simulationCredential{Mode: selection.Mode, ID: selection.ID, Weight: selection.Weight}
			if selection.Mode == "encrypted" && selection.Credential != nil {
				list[i].EncryptionKeyID = selection.Credential.EncryptionKeyID
			}
		}
		result.Credentials[provider] = list
	}
	now := time.Now().UTC()
	if config.Config.DeniedAt(now) {
		public := catalog.PublicError(catalog.ErrScheduleDenied)
		result.Error = newSimulationError(public.Code, public.StatusCode, public.Message)
		if origin, ok := config.Config.DenyOrigin(now); ok {
			result.Error.Origin, _ = originFor(&origin, config.Versions, input.Policy)
		}
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	chains := map[simulationCandidate]*billing.PolicyVersions{}
	routing := keyRoutingInput(config, now, chains)
	// A simulation runs from a dashboard and not from the client that sends the request, so
	// access lists admit it, and conditions read this request's own country and connection, and
	// the key's secret as the method.
	routing.Arrival, routing.Pause = s.arrival(ctx, credential), ctx.share.pause
	routing.Arrival.Authentication = policy.AuthenticationSecret
	// A balanced list draws for each request, so the simulation shows its credentials by weight,
	// the one that most often comes first at the top.
	routing.OrderCredentials = func(provider schemas.ModelProvider, indexes []int, _ func() uint64) []int {
		selections := config.Credentials[string(provider)]
		weight := func(index int) int {
			if index < len(selections) && selections[index].Weight != nil {
				return *selections[index].Weight
			}
			return 0
		}
		ordered := slices.Clone(indexes)
		slices.SortStableFunc(ordered, func(a, b int) int { return cmp.Compare(weight(b), weight(a)) })
		return ordered
	}
	routing.CheckRoots = func(pairs []catalog.PlannedPair, _ bool) error {
		ids, err := neededRoots(config, pairs)
		if err == nil && input.EncryptionKeys != nil {
			err = customerkey.MissingLabels(config.EncryptionKeys, *input.EncryptionKeys, ids...)
		}
		if err != nil {
			return publicCatalogError(err)
		}
		return nil
	}
	routing.Body = fields["request"]
	if input.Request == nil {
		routing.Body = []byte("{}")
	}
	simulation := catalog.SimulateRouting(routing, route)
	if cancelledLocally(simulation.Err) {
		return
	}
	for _, removed := range simulation.Removed {
		versions := config.Versions
		if removed.Credential != nil {
			versions = chains[simulationCandidate{removed.Provider, *removed.Credential}]
		}
		entry := simulationRemoval{Reason: removed.Reason, Provider: removed.Provider, Deployment: removed.Deployment, Model: removed.Model,
			Credential: removed.Credential, Expression: removed.Expression, Unknown: removed.Unknown, Code: removed.Code, Message: removed.Message, Labels: removed.Labels,
			Tools: removed.Tools, Parameters: removed.Parameters, AccountOptions: removed.Options}
		var hidden bool
		if entry.Origin, hidden = originFor(removed.Origin, versions, input.Policy); hidden {
			entry.Expression = ""
		}
		result.Removed = append(result.Removed, entry)
	}
	result.Truncated = simulation.Truncated
	// The key's policy chain sets every criterion.
	for _, criterion := range simulation.Sort {
		origin, _ := originFor(&criterion.Origin, config.Versions, input.Policy)
		result.Sort = append(result.Sort, simulationCriterion{Criterion: criterion.Sort, Origin: origin})
	}
	result.Order, _ = originFor(simulation.Order, config.Versions, input.Policy)
	if simulation.Ambiguous != nil {
		result.Ambiguous = simulation.Ambiguous
	}
	if simulation.Err != nil {
		public := catalog.PublicError(simulation.Err)
		result.Error = newSimulationError(public.Code, public.StatusCode, public.Message)
		if limit := (*catalog.WorkLimitError)(nil); errors.As(simulation.Err, &limit) {
			versions := config.Versions
			if limit.Pair != nil {
				versions = chains[simulationCandidate{limit.Pair.Provider, limit.Pair.Credential}]
			}
			result.Error.Origin, _ = originFor(&limit.Origin, versions, input.Policy)
		}
		if missing := (*catalog.MissingKeysError)(nil); errors.As(simulation.Err, &missing) {
			result.Error.Origin, _ = originFor(&missing.Origin, chains[simulationCandidate{missing.Pair.Provider, missing.Pair.Credential}], input.Policy)
		}
		s.writeJSON(ctx, http.StatusOK, result)
		return
	}
	for _, pair := range simulation.Pairs {
		entry := simulationPair{Provider: pair.Provider, Deployment: pair.Deployment.ID, Chain: pair.Deployment.ChainHash, Model: pair.Deployment.ModelID, Credential: pair.Credential, Reached: pair.Reached, Retries: pair.Retries}
		if pair.Reached {
			chain := chains[simulationCandidate{pair.Provider, pair.Credential}]
			entry.ReplacedDefaults = []simulationReplacedDefault{}
			for _, replaced := range pair.ReplacedDefaults {
				defaults, _ := originFor(&replaced.Default, chain, input.Policy)
				by, _ := originFor(&replaced.By, chain, input.Policy)
				if defaults != nil && by != nil {
					entry.ReplacedDefaults = append(entry.ReplacedDefaults, simulationReplacedDefault{Setting: replaced.Setting, Default: *defaults, By: *by, Others: replaced.Others})
				}
			}
		}
		result.Pairs = append(result.Pairs, entry)
	}
	first := chains[simulationCandidate{simulation.Pairs[0].Provider, simulation.Pairs[0].Credential}]
	result.Fallbacks = simulation.Fallbacks
	result.FallbacksOrigin, _ = originFor(simulation.FallbacksOrigin, first, input.Policy)
	result.FallbackOrder = simulation.FallbackOrder
	result.FallbackOrderOrigin, _ = originFor(simulation.FallbackOrderOrigin, first, input.Policy)
	s.writeJSON(ctx, http.StatusOK, result)
}

// keyRoutingInput is the routing input of a key's simulated requests at now: its credentials in
// assignment order, their kinds, targets and account options, and the policy that each credential
// adds, whose chain it records in chains when chains is not nil.
func keyRoutingInput(config *billing.KeyConfigSnapshot, now time.Time, chains map[simulationCandidate]*billing.PolicyVersions) catalog.RequestInput {
	available := map[string][]int{}
	for provider, selections := range config.Credentials {
		for index := range selections {
			available[provider] = append(available[provider], index)
		}
	}
	return catalog.RequestInput{
		Policy:               config.Config,
		PolicyVersions:       config.Versions,
		AvailableCredentials: available,
		CredentialTarget:     stogas.CredentialTarget(config),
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
		CredentialPolicy: func(provider schemas.ModelProvider, index int) (catalog.RequestPolicy, error) {
			selected, err := config.SimulatedPolicyForCredential(string(provider), index, now)
			if err != nil {
				return catalog.RequestPolicy{}, publicCatalogError(err)
			}
			if chains != nil {
				chains[simulationCandidate{provider, index}] = selected.Versions
			}
			return catalog.RequestPolicy{Config: selected.Config, Versions: selected.Versions}, nil
		},
	}
}

// publicCatalogError gives routing a billing error with the public error that requests get.
func publicCatalogError(err error) error {
	public := stogas.PublicBillingErrorFor(err)
	return errors.Join(err, catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message, RefusedBy: refusedBy(err)})
}

// originFor names the policy that holds a setting. A key's viewer may not
// see the policies of its credentials, so originFor hides a credential
// policy's rules and limits and reports that its expressions are hidden too, unless the
// caller sent that policy as the draft.
func originFor(origin *policy.Origin, versions *billing.PolicyVersions, draft *billing.PolicyValidationSource) (*simulationOrigin, bool) {
	if origin == nil || versions == nil || origin.Source < 0 || origin.Source >= len(*versions) {
		return nil, false
	}
	version := (*versions)[origin.Source]
	if version.Scope == policy.CredentialScope && (draft == nil || draft.Scope != version.Scope || draft.ID != version.ID) {
		return &simulationOrigin{Scope: version.Scope, ID: version.ID}, true
	}
	return &simulationOrigin{Scope: version.Scope, ID: version.ID, Rule: origin.Rule, Limit: origin.Limit}, false
}
