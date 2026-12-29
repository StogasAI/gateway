package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

const (
	ErrorTypeInvalidRequest = "invalid_request_error"
	ErrorTypeInternal       = "internal_error"
	maxProviderRoutingItems = 32
	maxProviderNameBytes    = 64
)

var (
	ErrCatalogUnavailable = APIError{Code: "catalog_unavailable", StatusCode: http.StatusInternalServerError, Type: ErrorTypeInternal, Message: "Catalog unavailable"}
	ErrInvalidJSON        = APIError{Code: "invalid_json", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Invalid JSON body"}
	// The ambiguity errors fill in the tied IDs.
	ErrModelAmbiguous        = APIError{Code: "model_ambiguous", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Models %s tie in the routing order. Name one model, or add a routing.sort criterion that orders them."}
	ErrDeploymentAmbiguous   = APIError{Code: "deployment_ambiguous", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Deployments %s tie in the routing order. Add a routing.sort criterion that orders them, such as {\"by\": \"random()\"}."}
	ErrByokTargetUnavailable = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "No assigned BYOK credential provides a deployment of this model. Check each credential's Region, hostings, model access and Azure deployments."}
	// ErrByokModelAccess is the refusal when nothing but the model access left out every credential.
	ErrByokModelAccess = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "The model access of this key's BYOK credentials leaves this model out. Add the model there if the provider account can call it."}
	// ErrByokAccountOption fills in the provider's names of the options.
	ErrByokAccountOption        = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This model needs a BYOK credential whose provider account holds %s. Turn the option on in the credential's account options."}
	ErrModelUnavailable         = APIError{Code: "model_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "No deployment is available for this request. Check the model, provider credentials and routing policies."}
	ErrProviderUnavailable      = APIError{Code: "provider_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Provider is not available"}
	ErrScheduleDenied           = APIError{Code: "schedule_denied", StatusCode: http.StatusForbidden, Type: "permission_denied", Message: "Request is not allowed at this time"}
	ErrRouteUnavailable         = APIError{Code: "route_not_found", StatusCode: http.StatusNotFound, Type: ErrorTypeInvalidRequest, Message: "Route not found"}
	ErrUnsupportedMethod        = APIError{Code: "method_not_allowed", StatusCode: http.StatusMethodNotAllowed, Type: ErrorTypeInvalidRequest, Message: "Method is not supported for this route"}
	ErrUnsupportedRequest       = APIError{Code: "unsupported_request", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Unsupported request type"}
	ErrParameterTooLarge        = APIError{Code: "parameter_limit_exceeded", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Parameter exceeds catalog limit"}
	ErrProviderSelection        = APIError{Code: "provider_not_allowed", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Model is not available for the requested provider"}
	ErrServiceTierUnavailable   = APIError{Code: "service_tier_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Your key can use the model only at %s %s."}
	ErrReasoningModeUnavailable = APIError{Code: "reasoning_mode_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Your key can use the model only with reasoning.mode %s."}
	ErrUnsupportedTool          = APIError{Code: "unsupported_tool", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Tool is not supported"}
	ErrUnsupportedServiceTier   = APIError{Code: "unsupported_service_tier", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "service_tier must be auto, default, standard, flex, fast, priority, or ultrafast"}
	ErrUnsupportedReasoningMode = APIError{Code: "unsupported_reasoning_mode", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "reasoning.mode must be standard or pro"}
)

// modelRetired is the error for a request whose model field names what has retired: a model, a
// deployment, or the group, route, provider or author of deployments that have all retired.
func modelRetired(date string) APIError {
	return APIError{Code: "model_retired", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "The requested model retired on " + date + ". Choose another model."}
}

// modelUnsupported is the error for a request whose model field names only what the catalog lists
// but Stogas does not serve, or nobody offers. No deployment can serve it, as for an ID that the
// catalog does not list.
func modelUnsupported() APIError {
	return APIError{
		StatusCode: http.StatusBadRequest, Code: ErrModelUnavailable.Code, Type: ErrorTypeInvalidRequest, Param: "model",
		Message: "Stogas does not serve the requested model. Choose another model.",
	}
}

type APIError struct {
	StatusCode int
	Code       string
	Type       string
	Message    string
	// Param names the request field that caused the error, when known.
	Param string
	// RefusedBy names the policy that refused the request, if one alone did.
	RefusedBy billing.RefusedBy
}

// refusalBy gives a refusal the policy that decided it.
func refusalBy(err error, by billing.RefusedBy) error {
	public := PublicError(err)
	public.RefusedBy = by
	if _, plain := err.(APIError); plain {
		return public
	}
	return errors.Join(public, err)
}

// unknownParameter refuses a top-level field outside the route's contract,
// with OpenAI's wording.
func unknownParameter(name string) APIError {
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Message: "Unknown parameter: '" + name + "'.", Param: name}
}

func (e APIError) Error() string {
	return e.Message
}

// ScheduleRefusal returns the refusal that the access schedules of the policies give a request at
// now, or false when they admit it.
func (p RequestPolicy) ScheduleRefusal(now time.Time) (APIError, bool) {
	if !p.Config.DeniedAt(now) {
		return APIError{}, false
	}
	denied := ErrScheduleDenied
	denied.RefusedBy = p.refusedBy(p.Config.DenyOrigin(now))
	return denied, true
}

// AccessRefusal returns the refusal that the access lists of the policies give an arrival, or
// false when they admit it. The message names what the gateway saw.
func (p RequestPolicy) AccessRefusal(arrival policy.Arrival) (APIError, bool) {
	list, refusal := p.Config.Refuses(arrival)
	var denied APIError
	switch list {
	case 0:
		return APIError{}, false
	case policy.AccessNetworks:
		denied = APIError{Code: "network_denied", Message: "Request is not allowed " + clientOrigin(arrival.Client, refusal)}
	case policy.AccessCountries:
		denied = APIError{Code: "country_denied", Message: "Request is not allowed " + clientOrigin(arrival.Client, refusal)}
	case policy.AccessTransports:
		denied = APIError{Code: "transport_denied", Message: "Request is not allowed over " + transportNames[arrival.Transport]}
	case policy.AccessKeyExchanges:
		denied = APIError{Code: "key_exchange_denied", Message: "Request is not allowed with the key exchange " + arrival.KeyExchange}
		// Only a local gateway accepts a connection without TLS.
		if arrival.KeyExchange == "" {
			denied.Message = "Request is not allowed without a key exchange"
		}
	case policy.AccessAuthentication:
		denied = APIError{Code: "authentication_denied", Message: "Request is not allowed with " + authenticationNames[arrival.Authentication]}
	case policy.AccessWorkloadIssuers:
		denied = APIError{Code: "workload_issuer_denied", Message: "Request is not allowed with a workload identity of the issuer " + arrival.WorkloadIssuer}
	}
	denied.StatusCode, denied.Type = http.StatusForbidden, "permission_denied"
	denied.RefusedBy = p.refusedBy(p.Config.AccessOrigin(arrival, list))
	return denied, true
}

// clientOrigin says where a refused client came from: its address, which is the one to allow or
// to take off a deny list, and the fact about it that a list refused.
func clientOrigin(client policy.Client, refusal policy.Refusal) string {
	from := "from this network"
	switch {
	case client.Onion:
		from = "through the onion service"
	case client.Address.IsValid():
		from = "from " + client.Address.String()
	case client.Country != "":
		// A simulation states a country without an address.
		return "from " + client.Country
	}
	as := "AS" + strconv.FormatUint(uint64(client.AS), 10)
	switch refusal {
	case policy.RefusedAS:
		return from + " in " + as
	case policy.RefusedTorExit:
		return from + ", a Tor exit relay"
	case policy.RefusedVPN:
		return from + " in " + as + ", a VPN provider's network"
	case policy.RefusedHosting:
		return from + " in " + as + ", a hosting provider's network"
	case policy.RefusedCountry:
		switch {
		case client.Country != "":
			return from + " in " + client.Country
		case client.Address.IsValid():
			return from + ", which is in no known country"
		}
		return from + ", which has no country"
	}
	return from
}

// transportNames spell each connection mode as the docs do.
var transportNames = map[string]string{
	policy.TransportHTTPS: "ordinary HTTPS", policy.TransportAttestedTLS: "attested TLS", policy.TransportE2EE: "E2EE",
}

// authenticationNames spell each way that a request proves its key as errors do.
var authenticationNames = map[string]string{
	policy.AuthenticationSecret: "the key's secret", policy.AuthenticationWorkload: "a workload identity", policy.AuthenticationDashboard: "a dashboard session",
}

func PublicError(err error) APIError {
	if err == nil {
		return APIError{}
	}
	if apiErr, ok := errors.AsType[APIError](err); ok {
		return apiErr
	}
	return APIError{StatusCode: http.StatusInternalServerError, Type: ErrorTypeInternal, Message: "Internal server error"}
}

type RequestInput struct {
	now time.Time
	// state is the catalog state in effect at now, which every step reads, whatever is installed
	// meanwhile.
	state        *snapshot
	policyBudget *policy.CELBudget
	// clock adds up the time that the request's plugins take, for every pair.
	clock *plugins.Clock
	trace *routingTrace
	// messages marks a request on Anthropic's Messages API, which planning reads in its Responses
	// form, and messagesContext holds what core's conversion of it keeps on its context
	// (messagesToResponses).
	messages        bool
	messagesContext map[any]any
	// standardOnly marks a Messages request that sends service_tier standard_only (StandardOnly).
	standardOnly bool
	// responseHealing marks a request that turns on the response-healing plugin.
	responseHealing bool
	// AnthropicBeta holds the anthropic-beta values that a Messages request carries to the hostings
	// that take them, and UnknownFields what the request's headers and body name that the gateway does
	// not know, which the request goes on without (Betas, unknownFields).
	AnthropicBeta []string
	UnknownFields []string
	Body          []byte
	// Fields, when supplied, must come from DecodeRequestBody for this Body. The Messages route
	// replaces both with the request's Responses form.
	Fields map[string]json.RawMessage
	// bodyBytes is the size of the body that the client sent.
	bodyBytes int
	Method    string
	Path      string
	// Arrival is how the request reached the gateway and proved its key.
	Arrival policy.Arrival
	Policy  *policy.Config
	// PolicyVersions names the resources of Policy (RequestPolicy.Versions).
	PolicyVersions      *billing.PolicyVersions
	RedactionPolicy     *redaction.Policy
	LoadRedactionPolicy func() (*redaction.Policy, error)
	CredentialPolicy    func(schemas.ModelProvider, int) (RequestPolicy, error)
	// AvailableCredentials lists eligible assignment indexes in preference order.
	// Nil leaves provider eligibility to the caller; an empty map denies all.
	AvailableCredentials map[string][]int
	// OrderSeed gives the value that the request's weighted orders follow, which the same request
	// always gets: random() in a routing sort and a balanced credential list. conversation is
	// whether the request's policies keep the requests of one conversation together
	// (routing.affinity). Nil, as in a simulation, orders random() by weight.
	OrderSeed func(conversation bool) uint64
	// OrderCredentials orders the available indexes of a provider, which a balanced list ranks by
	// the request's seed. Nil keeps the preference order.
	OrderCredentials func(provider schemas.ModelProvider, indexes []int, seed func() uint64) []int
	// CredentialTarget reads a credential's cached target metadata without secrets: whether its
	// target serves the deployment, and the place where the target keeps data at rest when it
	// states one, as an Azure resource keeps it in its geography, or "". That place narrows the
	// deployment's storage for the pair. Nil serves every deployment from the deployment's own
	// places.
	CredentialTarget func(schemas.ModelProvider, int, Deployment) (storage string, serves bool)
	// CredentialAccount gives the tag of the provider account that a credential reaches for a deployment,
	// to which the gateway binds what only that account reads (BindCiphertext). Nil leaves the account to
	// the checks of each pair.
	CredentialAccount func(schemas.ModelProvider, int, Deployment) string
	// CredentialAccess gives the models that a credential's owner says its account can call, or
	// nil for every model. A credential serves no deployment that its access leaves out, as it
	// serves none outside its target. Nil means that no credential states an access.
	CredentialAccess func(schemas.ModelProvider, int) *policy.NodeLists
	// CredentialClass numbers the class of a credential. Credentials of one class have the same
	// kind, account options, encryption key and policy, and the same target where the provider has
	// no holders, so the first ones of a class show what the others could do. Nil puts each in a
	// class of its own.
	CredentialClass func(schemas.ModelProvider, int) int
	// CredentialHolders lists the only credentials whose targets can serve a deployment, for a
	// provider whose accounts hold deployments of their own, and reports false for any other. Nil
	// asks CredentialTarget about every credential.
	CredentialHolders func(schemas.ModelProvider, Deployment) (holders []billing.CredentialHolder, only bool)
	// CredentialKind gives a credential's kind, which policies read as credential.kind:
	// CredentialManaged for Stogas's own, or stored or encrypted for a customer's own. Routing
	// pairs each credential only with the deployments that Stogas serves with its kind, and only a
	// customer's own reads provider file IDs, so a request that sends one skips the other pairs.
	// Nil counts every credential as a customer's stored one.
	CredentialKind func(schemas.ModelProvider, int) string
	// CredentialOptions gives the account options that a credential holds for requests to a
	// deployment. Nil means that no credential holds an option that changes a fact, and leaves
	// the options that a deployment requires to the caller.
	CredentialOptions    func(schemas.ModelProvider, int, Deployment) []string
	CompileRequestPolicy func([]byte) (*policy.Request, error)
	// CheckCandidate prepares local credential prerequisites after metadata
	// routing. An explicit fallback allowance permits another candidate only for
	// non-cryptographic failures. Invalid encryption keys or content are terminal.
	// It runs before any redaction or tokenization and must not place a hold.
	CheckCandidate func(schemas.ModelProvider, int, Deployment) error
	// PairWaits refuses a planned pair whose provider asked callers to wait, with the cause of
	// the failure that started the wait. The plan asks only while another pair remains, and
	// the refusal uses the pair's place, so the request's last pair still gets its call.
	PairWaits func(schemas.ModelProvider, int, Deployment) (FailureCause, error)
	// PairSkipped receives, in order, each failure of a planned pair before
	// its call: a credential check or preparation that refused it. The caller
	// ranks these with its calls' failures.
	PairSkipped func(Deployment, error)
	// Prefers reports whether a caller does better to get err than kept, an
	// earlier pair's failure. Nil prefers an error whose wait ends sooner.
	Prefers func(err, kept error) bool
	// CheckRoots receives pairs before any is prepared and fails, naming the
	// labels, when one needs a root the request did not send. Planning leaves
	// out each pair that lacks one, and then passes it every pair that the
	// request may try, with plan set. Only that check covers the whole plan;
	// planning that fails earlier never makes it.
	CheckRoots func(pairs []PlannedPair, plan bool) error
	// ReserveBody accounts for a body of so many bytes before it is decoded, and for the bytes that
	// stand beside it, such as the text of a file that it holds and the values that a redaction
	// keeps for the reply. Each call replaces the last one's amounts.
	ReserveBody func(body, beside int) error
	// Pause lets other requests run between two steps of the preparation, where it holds no lock.
	// Its error, such as that the caller left, ends the request. Nil never pauses.
	Pause func() error
	// ReadPDF calls read, which waits for a separate program to read a PDF, once the gateway has
	// room for one more. Its error ends the request. Nil calls read at once.
	ReadPDF func(read func(context.Context)) error
}

// PlannedPair is a deployment and credential pair the request may try, with
// its activated policy.
type PlannedPair struct {
	Provider   schemas.ModelProvider
	Credential int
	Policy     *policy.Config
}

// RequestPolicy is an immutable policy prepared from the key's cached sources.
// The selected policy transforms input exactly once, after routing finishes.
type RequestPolicy struct {
	Config *policy.Config
	// Versions names the resource of each saved policy of Config, by its position. Config names
	// none, because keys with equal policies share it.
	Versions            *billing.PolicyVersions
	RedactionPolicy     *redaction.Policy
	LoadRedactionPolicy func() (*redaction.Policy, error)
	LoadActivePlugins   func(*policy.Config) (*policy.ActivePlugins, error)
}

// refusedBy names the policy at origin with the rule or the limit in it, or nothing when no policy
// was found.
func (p RequestPolicy) refusedBy(origin policy.Origin, found bool) billing.RefusedBy {
	if !found {
		return billing.RefusedBy{}
	}
	by := billing.RefusedBy{Policy: billing.PolicyName{Scope: p.Config.OriginScope(origin)}, Rule: origin.Rule, Limit: origin.Limit}
	// The request's own policy stands after the saved ones and has no ID.
	if p.Versions != nil && origin.Source < len(*p.Versions) {
		by.Policy.ID = (*p.Versions)[origin.Source].ID
	}
	return by
}

// refuser is a plugin's setting that can refuse the request or its reply (policy.RefusingPlugin),
// with the policy that holds it.
type refuser struct {
	settings [64]byte
	by       billing.RefusedBy
}

// refusers lists such settings in the order of their policies.
type refusers []refuser

func (p RequestPolicy) refusers() refusers {
	var list refusers
	for _, plugin := range p.Config.RefusingPlugins() {
		list = append(list, refuser{plugin.Settings, p.refusedBy(plugin.Origin, true)})
	}
	return list
}

// first names the first policy that holds one of the settings.
func (r refusers) first(settings ...[64]byte) billing.RefusedBy {
	for _, refuser := range r {
		if slices.Contains(settings, refuser.settings) {
			return refuser.by
		}
	}
	return billing.RefusedBy{}
}

type ResolvedRequest struct {
	policyBodyBytes int
	policyTime      time.Time
	policyBudget    *policy.CELBudget
	// policyModel lists the terms of the request's model field, as request.model reads them.
	policyModel []string
	// policyFacts are what policies read about the request's tools and messages.
	policyFacts *requestFacts
	// policyArrival is how the request arrived, or nil for a candidate without a request.
	policyArrival *policy.Arrival
	Route         Route
	// Messages marks a request on Anthropic's Messages API, which the gateway checks in its
	// Responses form: Route is RouteResponses, and policies and records name the interface
	// messages (Interface).
	Messages bool
	// ResponseHealing marks a request that asks the gateway to repair the JSON text of a whole
	// reply (takeRequestPlugins).
	ResponseHealing bool
	// messagesContext holds what core's conversion of a Messages request keeps on its context to
	// write the client's thinking, effort and tools back into each hosting's body. ToBifrost gives
	// it to each provider call.
	messagesContext map[any]any
	// AnthropicBeta holds the anthropic-beta values that a Messages request carries to the hostings
	// that take them.
	AnthropicBeta []string
	// StandardOnly marks a Messages request that sends service_tier standard_only, which keeps
	// Claude off a Priority Tier commitment of the account that a Standard request runs on first.
	StandardOnly    bool
	RequestType     schemas.RequestType
	Provider        schemas.ModelProvider
	CredentialIndex int
	Model           string
	// Deployment is the catalog's deployment with its storage in the place where the pair's
	// credential target keeps data at rest (RequestInput.CredentialTarget).
	Deployment   Deployment
	ExportConfig *exportconfig.Config
	// ScreeningConfig names the services that must allow the request before the pair's provider
	// gets it.
	ScreeningConfig *screeningconfig.Config

	// The catalog model that Model named before SetWireModel bound a customer's deployment.
	reportedModel string
	// accountTag names the provider account that the pair's credential reaches (SetAccountTag).
	accountTag string
	// boundArguments are the ciphertexts that BindArguments bound in the calls of the reply.
	boundArguments []string
	// tools are the hosted tools that the request lists, lets the model call and lets reach its
	// content.
	tools hostedToolUse
	// clientCalls reports whether the request's input holds a call of a function or a custom tool.
	clientCalls bool
	// accountOptions are the account options of the pair's credential that apply to the deployment.
	accountOptions []string
	// credentialKind is the kind of the pair's credential (RequestInput.CredentialKind).
	credentialKind string
	// providerState is what the request keeps or reads in its provider account.
	providerState ProviderState
	// requestedTier is the tier that the request's service_tier names, or empty when the request
	// leaves the tier to the model. Fast and Ultrafast run lower where a route lacks them
	// (servingTiers), so the deployment can name another tier.
	requestedTier string
	// params are what the request sets beside its prompt, or nil where no request is served. dropped are those that
	// the deployment serves it without, and droppedHistory the kinds of the conversation's items (DroppedParams).
	params                  *requestParams
	dropped, droppedHistory []string
	// capped are the parameters that a policy's cap lowered (CappedParams), and instructions the text that the
	// policies put in front of the request's system prompt.
	capped       []string
	instructions string

	chat               *openaiprovider.OpenAIChatRequest
	inputTokenLimit    int
	inputTokenEstimate *int
	inputTextBytes     *int
	inputFiles         inputfiles.Stats
	outputTokenLimit   int
	pricing            requestPricingContext
	redactionSummary   *redaction.Summary
	replyRedaction     *redaction.Policy
	restored           *redaction.Restorer
	// classifiers are the classifiers that the pair's policy runs, and inputLanguage and
	// inputHidden what they found in the input.
	classifiers   []string
	inputLanguage string
	inputHidden   int
	// clock adds up the time that the request's plugins take, which every pair shares.
	clock     *plugins.Clock
	responses *openaiprovider.OpenAIResponsesRequest
	// settingItems are the input items that the checks of the request do not see.
	settingItems settingItems
	// updates are the configuration updates of a Responses request, and ownSettings the settings that
	// its provider gets at the top where it gets the updates in the input.
	updates     *configurationUpdates
	ownSettings *ownSettings
	// wireBody is the body of a bridged request on the interface that its provider takes, and wire
	// is the request as its provider gets it, which alone is translated. Translate makes both.
	wireBody   map[string]json.RawMessage
	wire       *ResolvedRequest
	translated bool
	// clientTools holds what a Responses request's tools became on Chat Completions (ClientTools).
	clientTools *schemas.BifrostResponsesRequest
	// policy is the candidate's activated policy, and refusers its plugins that can refuse the
	// request or its reply.
	policy         RequestPolicy
	refusers       refusers
	activeLimits   []policy.LimitMatch
	retries        int
	policyTimeouts *policy.Timeouts
	pacing         policy.Pacing
	promptCaching  string
	plan           *requestPlan
	// reportOnlyRefusals are the report-only rules of the candidate's policies that would have removed
	// it, and reportOnlyFailures those of them whose expression failed.
	reportOnlyRefusals, reportOnlyFailures []reportOnlyRefusal
}

// CredentialManaged is the kind of Stogas's own credentials, and CredentialStored the kind of a
// customer's own credential that Stogas stores. A customer's credential can also be encrypted with
// the customer's encryption key.
const (
	CredentialManaged = "managed"
	CredentialStored  = "stored"
)

// HostedTools lists, in canonical order, the hosted tools that the request lets the model call,
// with every remote MCP server, code interpreter and hosted shell that it lists.
func (r *ResolvedRequest) HostedTools() []HostedTool {
	if r == nil {
		return nil
	}
	return r.tools.enabled
}

// ReachedHostedTools lists, in canonical order, the hosted tools that the request's content can
// reach, whose data handling EffectiveDataHandling joins.
func (r *ResolvedRequest) ReachedHostedTools() []HostedTool {
	if r == nil {
		return nil
	}
	return r.tools.reached
}

// AccountOptions lists, in the provider's order, the account options of the pair's credential
// that apply to the deployment.
func (r *ResolvedRequest) AccountOptions() []string {
	if r == nil {
		return nil
	}
	return r.accountOptions
}

// EffectiveDataHandling is the deployment's data handling with the facts that the credential's
// account options set, joined with that of each hosted tool that the request's content can reach.
func (r *ResolvedRequest) EffectiveDataHandling() DataHandling {
	use := r.contentUse()
	return r.Deployment.EffectiveDataHandling(r.accountOptions, use.tools, use.keeps, use.unknown)
}

// InferenceDataHandling is the data handling of the model call alone: the deployment's with the
// facts that the credential's account options set and a reply or conversation that the provider
// keeps, without any hosted tool, the container that one runs or the network that it reaches.
func (r *ResolvedRequest) InferenceDataHandling() DataHandling {
	return r.Deployment.EffectiveDataHandling(r.accountOptions, nil, r.contentUse().inferenceKeeps, false)
}

// contentUse is what a request makes a deployment do with its content besides running the model.
// Together with the credential's facts it decides the request's data handling at a deployment.
type contentUse struct {
	// tools are the hosted tools that the content reaches.
	tools []HostedTool
	// keeps reports whether the provider keeps the content after the call, and inferenceKeeps
	// whether the model call alone makes it do so.
	keeps, inferenceKeeps bool
	// unknown reports whether the content can reach a place that no record describes.
	unknown bool
	// advisor is the deployment of the request's advisor, whose rules hold for the content too.
	advisor string
}

func (r *ResolvedRequest) contentUse() contentUse {
	use := contentUse{tools: r.tools.reached, keeps: r.keeps(), inferenceKeeps: r.providerState.Keeps,
		unknown: r.providerState.Network != "" && r.tools.codeRuns || len(r.tools.newVersions) > 0}
	if r.Deployment.Advisor != nil {
		use.advisor = r.Deployment.Advisor.ID
	}
	return use
}

// key returns the use as one string, which is empty for most requests.
func (u contentUse) key() string {
	if len(u.tools) == 0 && !u.keeps && !u.inferenceKeeps && !u.unknown {
		return ""
	}
	return fmt.Sprint(u)
}

// keeps reports whether the provider keeps the request's content after the call: it stores the
// reply, adds the turn to a conversation, or runs a container that the request's content reaches,
// which keeps the files that its tool mounts and its code writes until it expires.
func (r *ResolvedRequest) keeps() bool {
	return r.providerState.Keeps || r.providerState.Container != "" &&
		(slices.Contains(r.tools.reached, HostedToolCodeInterpreter) || slices.Contains(r.tools.reached, HostedToolShell))
}

// CalledDataHandling is the data handling of what a whole reply shows that the request did: the
// facts of EffectiveDataHandling with only the reached tools that the reply called or whose calls
// ran before the model wrote, and a container that got files or skills. A container keeps content
// and its code can reach the network only when the reply ran code in it. Policies read
// EffectiveDataHandling before the call, since nothing tells which tools the model will call.
func (r *ResolvedRequest) CalledDataHandling(called func(HostedTool) bool) DataHandling {
	code := called(HostedToolCodeInterpreter) || called(HostedToolShell)
	var tools []HostedTool
	for _, tool := range r.tools.reached {
		if called(tool) || slices.Contains(r.tools.first, tool) || r.tools.filled && (tool == HostedToolCodeInterpreter || tool == HostedToolShell) {
			tools = append(tools, tool)
		}
	}
	keeps := r.providerState.Keeps || r.providerState.Container != "" && (code || r.tools.filled)
	return r.Deployment.EffectiveDataHandling(r.accountOptions, tools, keeps, r.providerState.Network != "" && code || len(r.tools.newVersions) > 0)
}

// RequestedTier is the tier that the request's service_tier names, or "" when the request leaves
// the tier to the model.
func (r *ResolvedRequest) RequestedTier() string {
	if r == nil {
		return ""
	}
	return r.requestedTier
}

// ProviderState is what the request keeps or reads in its provider account.
func (r *ResolvedRequest) ProviderState() ProviderState {
	if r == nil {
		return ProviderState{}
	}
	return r.providerState
}

// ActiveLimits names the limits that count the request because its candidate matches them.
// Source indexes refer to the selected credential's immutable policy snapshot.
func (r *ResolvedRequest) ActiveLimits() []policy.LimitMatch {
	if r == nil {
		return nil
	}
	return r.activeLimits
}

// RefusedBy names the first of the pair's policies that holds one of the plugin settings that
// refused the request or its reply (policy.RefusingPlugin).
func (r *ResolvedRequest) RefusedBy(settings ...[64]byte) billing.RefusedBy {
	if r == nil {
		return billing.RefusedBy{}
	}
	return r.refusers.first(settings...)
}

// Inference retains the names of the selected limits, not the source graph, plugin
// dictionaries or unused credential policies that were needed for selection.
func (r *ResolvedRequest) retainPolicyDecision(config *policy.Config) {
	if config != nil {
		r.activeLimits = append([]policy.LimitMatch(nil), config.ActiveLimits...)
		r.policyTimeouts = config.Timeouts
		r.pacing = config.Pacing()
		r.retries = config.Routing.Retries
		r.promptCaching = config.PromptCaching()
		r.classifiers = config.Classification()
	}
}

func (r *ResolvedRequest) retainVariant(variant *requestBodyVariant, config *policy.Config, input RequestInput) {
	textBytes := variant.textBytes
	r.inputTextBytes = &textBytes
	r.inputFiles = variant.files
	r.redactionSummary = variant.summary
	r.replyRedaction, r.restored = variant.redaction, variant.restored
	r.instructions = variant.instructions
	r.inputLanguage, r.inputHidden = variant.language, variant.hidden
	r.clock = input.clock
	r.ExportConfig, r.ScreeningConfig, r.refusers = variant.exports, variant.screenings, variant.refusers
	r.retainPolicyDecision(config)
	r.policyTime, r.policyBudget = input.now, input.policyBudget
	r.policyBodyBytes = input.bodyBytes
	r.Messages, r.messagesContext, r.AnthropicBeta = input.messages, input.messagesContext, input.AnthropicBeta
	r.StandardOnly = input.standardOnly
	r.ResponseHealing = input.responseHealing
}

type requestPricingContext struct {
	Route               Route
	HasWebSearchOptions bool
	SearchContextSize   string
	ToolsParseFailed    bool
	RawBody             map[string]json.RawMessage
	RawTools            []map[string]json.RawMessage
	// LoadedTools are the tools that the tool_search_output items of a Responses input load.
	LoadedTools []map[string]json.RawMessage
	// ToolTypes are the types of the tools that the model may call, those of RawTools and
	// LoadedTools, with the tools of each namespace in its place.
	ToolTypes []string
}

// RoutingPreference is what a request asks of routing: the providers of its provider field and
// the service tier that it prefers.
type RoutingPreference struct {
	Only  []string
	Order []string
	// Tier is a requested tier above Standard, which ranks the deployments that run at it first.
	Tier string
}

type requestWithSettableExtraParams interface {
	SetExtraParams(params map[string]any)
}

// ResolveRequest selects a deployment and credential, then redacts and counts
// the request once. Input-dependent failures never restart deployment selection.
func ResolveRequest(input RequestInput) (*ResolvedRequest, error) {
	input.now = time.Now().UTC()
	input.state = stateAt(input.now)
	input.policyBudget = policy.NewCELBudget()
	input.clock = &plugins.Clock{}
	input.bodyBytes = len(input.Body)

	route, ok, methodOK := routeForInput(input)
	if !ok {
		return nil, ErrRouteUnavailable
	}
	if !methodOK {
		return nil, ErrUnsupportedMethod
	}

	switch route {
	case RouteChat:
		return resolveChatRequests(input, route)
	case RouteResponses:
		return resolveResponsesRequests(input, route)
	case RouteMessages:
		return resolveMessagesRequests(input)
	default:
		return nil, ErrUnsupportedRequest
	}
}

// resolveMessagesRequests plans a Messages request in its Responses form, on the deployments whose
// routes list the messages interface.
func resolveMessagesRequests(input RequestInput) (*ResolvedRequest, error) {
	var err error
	if input.Fields == nil {
		if input.Fields, err = DecodeRequestBody(input.Body, nil); err != nil {
			return nil, err
		}
	}
	if input, err = input.inResponsesForm(); err != nil {
		return nil, err
	}
	return resolveResponsesRequests(input, RouteResponses)
}

// inResponsesForm is the input of a Messages request with its fields in their Responses form.
func (input RequestInput) inResponsesForm() (RequestInput, error) {
	responses, values, err := messagesToResponses(input.Fields)
	if err != nil {
		return input, err
	}
	unknown, _ := values[unknownFieldsKey{}].([]string)
	if refused := input.goWithout(unknown); refused != "" {
		return input, messagesError(refused, unknownInput)
	}
	input.standardOnly = rawStringValue(input.Fields["service_tier"]) == "standard_only"
	// Nothing reads the client's form again, so the plan keeps one copy of the request.
	input.Body, input.Fields = nil, responses
	input.messages, input.messagesContext = true, values
	return input, nil
}

// Interface is the interface that the client called, as policies and records name it.
func (r *ResolvedRequest) Interface() string {
	switch {
	case r == nil:
		return ""
	case r.Messages:
		return RouteMessages.Interface()
	}
	return r.Route.Interface()
}

// modelFamilies are core's words for the authors whose models get a form of their own, by the author's ID.
// Core tells the family of any other model by its name.
var modelFamilies = map[string]schemas.ModelFamily{
	"anthropic":  schemas.ModelFamilyAnthropic,
	"mistral-ai": schemas.ModelFamilyMistral,
	"openai":     schemas.ModelFamilyOpenAI,
}

// NameModel tells core which model the calls of ctx run, and whose it is. Core judges by both what a model
// takes, and a body can name a deployment instead, as Azure's does with the name that its owner chose.
func (r *ResolvedRequest) NameModel(ctx *schemas.BifrostContext) {
	name := r.Deployment.ModelID
	config := schemas.AliasConfig{ModelID: r.Model, ModelName: &name}
	if family, known := modelFamilies[r.Deployment.AuthorID]; known {
		config.ModelFamily = &family
	}
	ctx.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{Key: r.Model, Config: &config})
}

func (r *ResolvedRequest) ToBifrost(ctx *schemas.BifrostContext) (*schemas.BifrostRequest, error) {
	if r == nil {
		return nil, ErrUnsupportedRequest
	}
	if ctx != nil {
		r.NameModel(ctx)
	}
	switch {
	case r.Bridged() && r.wire == nil:
		// Translate has not run on a request that its deployment serves on the other interface.
		return nil, ErrUnsupportedRequest
	case r.chat != nil:
		body := r.readableChat(ctx, r.chat.ToBifrostChatRequest(ctx))
		if body == nil {
			return nil, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Invalid chat completion request"}
		}
		body.Provider = r.CoreProvider()
		body.Model = r.Model
		body.Fallbacks = nil
		body.Params = new(*body.Params) // Not the typed request's own, which a second conversion reads.
		return &schemas.BifrostRequest{RequestType: r.WireRequestType(), ChatRequest: body}, nil
	case r.responses != nil:
		body := r.readableResponses(ctx, r.responses.ToBifrostResponsesRequest(ctx))
		if body == nil {
			return nil, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Invalid responses request"}
		}
		if ctx != nil {
			for key, value := range r.messagesContext {
				ctx.SetValue(key, value)
			}
			anthropicprovider.KeepNativeThinking(ctx, r.Deployment.NearestReasoningEffort)
		}
		body.Provider = r.CoreProvider()
		body.Model = r.Model
		body.Fallbacks = nil
		body.Params = new(*body.Params) // As for Chat Completions.
		body.Params.Reasoning, body.Params.Text = r.ownSettings.replace(body.Params.Reasoning, body.Params.Text)
		if tier := body.Params.ServiceTier; r.StandardOnly && tier != nil && *tier == schemas.BifrostServiceTierAuto {
			body.Params.ServiceTier = new(schemas.BifrostServiceTierDefault)
		}
		return &schemas.BifrostRequest{RequestType: r.WireRequestType(), ResponsesRequest: body}, nil
	default:
		return nil, ErrUnsupportedRequest
	}
}

// CoreProvider is the core provider that runs the request: Provider, or for a cloud route that
// serves models other than Claude in another format, the core provider of that format on the cloud,
// which has the name of its route on Google Cloud.
func (r *ResolvedRequest) CoreProvider() schemas.ModelProvider {
	return coreProvider(r.Provider, r.Deployment.RouteID)
}

func coreProvider(provider schemas.ModelProvider, routeID string) schemas.ModelProvider {
	if route, ok := bedrockRoutes[routeID]; ok {
		return route.core
	}
	switch core := schemas.ModelProvider(routeID); core {
	case CoreProviderGoogleCloudGenerateContent, CoreProviderGoogleCloudChatCompletions,
		CoreProviderGoogleCloudMetaResponses, CoreProviderGoogleCloudOpenAIResponses:
		return core
	}
	return provider
}

// takesPromptCacheKey reports whether the deployment takes a prompt cache key, which selects the
// cache that the provider looks a request's prefix up in: a deployment that caches implicitly on
// OpenAI, on Azure in a model format that was measured to keep one cache for each key, one of
// OpenAI's models on another cloud, or one of Meta's Muse models, whose requests with one key Meta
// sends to the servers that hold their prefix (capture google-cloud/responses-caching). Claude
// caches only what a request marks, and no other provider documents a key.
func (r *ResolvedRequest) takesPromptCacheKey() bool {
	if !r.Deployment.Capabilities.ImplicitPromptCaching {
		return false
	}
	if r.Provider == schemas.Azure {
		format := r.Deployment.Upstream.ModelFormat
		return format == "OpenAI" || format == "DeepSeek"
	}
	return r.Provider == schemas.OpenAI || r.RunsMetaModel() || r.RunsOpenAIOnCloud()
}

// UsesClaudeWire reports whether the deployment takes Anthropic's Messages API, whatever the request's own
// interface is.
func (r *ResolvedRequest) UsesClaudeWire() bool {
	return r != nil && r.Deployment.UsesClaudeWire(r.Provider)
}

// RunsOpenAIModel reports whether the deployment runs one of OpenAI's own models: on OpenAI, on
// Azure in the OpenAI model format, or on the route of Bedrock or Agent Platform to OpenAI's Responses
// API.
func (r *ResolvedRequest) RunsOpenAIModel() bool {
	return r.Provider == schemas.OpenAI || r.Provider == schemas.Azure && r.Deployment.Upstream.ModelFormat == "OpenAI" ||
		r.RunsOpenAIOnCloud()
}

// RunsOpenAIOnCloud reports whether the deployment runs one of OpenAI's GPT models on Bedrock or on
// Agent Platform, which serve them OpenAI's Responses API without OpenAI's hosted tools and stored
// state.
func (r *ResolvedRequest) RunsOpenAIOnCloud() bool {
	return r.runsOpenAIOnBedrock() || r != nil && r.CoreProvider() == CoreProviderGoogleCloudOpenAIResponses
}

// runsOpenAIOnBedrock reports whether the deployment runs one of OpenAI's GPT models on Bedrock.
func (r *ResolvedRequest) runsOpenAIOnBedrock() bool {
	return r != nil && r.CoreProvider() == CoreProviderAWSOpenAIResponses
}

// RunsGeminiModel reports whether the deployment runs Gemini, which takes Gemini's own API.
func (r *ResolvedRequest) RunsGeminiModel() bool {
	return r.Deployment.runsGemini()
}

// RunsMetaModel reports whether the deployment runs one of Meta's Muse models, which take Meta's
// Responses API.
func (r *ResolvedRequest) RunsMetaModel() bool {
	return r != nil && r.CoreProvider() == CoreProviderGoogleCloudMetaResponses
}

// Retries is how many more times this pair may be called after a failure
// another call can fix.
func (r *ResolvedRequest) Retries() int {
	if r == nil {
		return 0
	}
	return r.retries
}

// NextPair resolves the deployment and credential pair that follows a failure of this pair.
// failure is the local error that stopped this pair before its provider call, or nil after a
// provider failure, and cause is what the failure rules out. With no pair left, it returns the
// request's first local error, or a later one that ends sooner by waiting, or an error no other
// pair can avoid.
func (r *ResolvedRequest) NextPair(failure error, cause FailureCause) (*ResolvedRequest, error) {
	if r == nil || r.plan == nil {
		if failure == nil {
			failure = ErrModelUnavailable
		}
		return nil, failure
	}
	return r.plan.take(failure, cause)
}

// TakeEveryPair lets NextPair hand out every pair that the request can reach, in routing order
// when each failure is an AccountFailure, so that a dry run shows each body that the request
// could send.
func (r *ResolvedRequest) TakeEveryPair() {
	if r != nil && r.plan != nil {
		r.plan.slots = len(r.plan.choices)
	}
}

// HasNextPair reports whether NextPair can still resolve another pair. Only
// the request's owner calls NextPair, so the answer holds until it does.
func (r *ResolvedRequest) HasNextPair() bool {
	return r != nil && r.plan != nil && r.plan.slots > 0 && len(r.plan.choices) > 0
}

// ReportOnlyRefusals returns the report-only rules that would have refused the request. It reads the plan,
// so it answers only until ReleasePlan.
func (r *ResolvedRequest) ReportOnlyRefusals() []billing.ReportOnlyRefusal {
	if r == nil || r.plan == nil {
		return nil
	}
	return r.plan.reports
}

// ReleasePlan drops the decoded input and routing state kept for later pairs.
// Every pair from the same plan shares it.
func (r *ResolvedRequest) ReleasePlan() {
	if r == nil || r.plan == nil {
		return
	}
	*r.plan = requestPlan{}
	r.plan = nil
}

// Pacing returns how the request's policies pace its stream (plugins.pacing).
func (r *ResolvedRequest) Pacing() policy.Pacing {
	if r == nil {
		return policy.Pacing{}
	}
	return r.pacing
}

func (r *ResolvedRequest) RequestTimeouts() *policy.Timeouts {
	if r == nil {
		return nil
	}
	return r.policyTimeouts
}

func (r *ResolvedRequest) CatalogIdentity() Identity {
	if r == nil || r.Deployment.snapshot == nil {
		return Identity{}
	}
	return r.Deployment.snapshot.identity
}

func (r *ResolvedRequest) InputTokenLimit() int {
	if r == nil {
		return 0
	}
	return r.inputTokenLimit
}

// EstimatedInputTokens is the local buffered, context-capped estimate taken
// after redaction, before provider preparation can change the reservation.
// Opaque reasoning contributes a conservative byte-based estimate.
func (r *ResolvedRequest) EstimatedInputTokens() (int, bool) {
	if r == nil || r.inputTokenEstimate == nil {
		return 0, false
	}
	return *r.inputTokenEstimate, true
}

// InputTextBytes is decoded UTF-8 request text after redaction and before
// provider conversion. It excludes framing and opaque reasoning replay.
func (r *ResolvedRequest) InputTextBytes() (int, bool) {
	if r == nil || r.inputTextBytes == nil {
		return 0, false
	}
	return *r.inputTextBytes, true
}

func (r *ResolvedRequest) InputFiles() inputfiles.Stats {
	if r == nil {
		return inputfiles.Stats{}
	}
	return r.inputFiles
}

func (r *ResolvedRequest) OutputTokenLimit() int {
	if r == nil {
		return 0
	}
	return r.outputTokenLimit
}

// HeldOutputTokens is the most output that the request can produce. SpaceXSI's reasoning models
// apply max_tokens and max_completion_tokens to the answer alone and reason past them, wherever
// they run: on Azure, Grok 4.6 and 4.7 reasoned for thousands of tokens beside an answer limited
// to 12 (capture azure/other-model-formats-output-limits), and on Google Cloud, Grok 4.20
// Reasoning for hundreds beside one limited to 16 (capture google-cloud/chat-completions-grok).
// Their requests can therefore produce the deployment's maximum output whatever limit they set.
func (r *ResolvedRequest) HeldOutputTokens() int {
	if r == nil {
		return 0
	}
	if r.Deployment.Reasoning != "unsupported" && r.Deployment.AuthorID == "spacex" {
		return r.Deployment.MaxOutputTokens
	}
	// OpenAI generates nothing for a prewarm (capture openai/prompt-cache-prewarm).
	if r.Prewarms() {
		return 0
	}
	// Only Claude answers a limit of 0 with nothing, to write its prompt cache. Others refuse it, or read it as
	// none, as Chutes does.
	if r.outputTokenLimit == 0 && !r.UsesClaudeWire() {
		return r.Deployment.MaxOutputTokens
	}
	return r.outputTokenLimit
}

// Prewarms reports whether the request only writes the prompt cache and generates nothing:
// prompt_cache_options.prewarm on Responses, which reaches only a deployment that takes it
// (filterRequestParameters).
func (r *ResolvedRequest) Prewarms() bool {
	if r == nil || r.responses == nil {
		return false
	}
	options := r.responses.PromptCacheOptions
	return options != nil && options.Prewarm != nil && *options.Prewarm
}

func (r *ResolvedRequest) StructuredPIIRedactionSummary() *redaction.Summary {
	if r == nil {
		return nil
	}
	return r.redactionSummary
}

// ReplyRedactor returns the redactor of the response that answers the request, or nil when no
// policy changes it: the request's redactions restore no value and none reads responses. It leaves
// ciphertext in the arguments of a call as it is, because the agent that it is for would lose its
// message, and its provider account alone reads it.
func (r *ResolvedRequest) ReplyRedactor() *redaction.Redactor {
	if r == nil {
		return nil
	}
	redactor := redaction.NewReply(r.replyRedaction, r.restored)
	redactor.LeaveSealed(func(text []byte) bool {
		return len(r.boundArguments) > 0 && slices.Contains(r.boundArguments, string(text))
	})
	return redactor
}

// Classifiers are the classifiers that the pair's policy runs, sorted.
func (r *ResolvedRequest) Classifiers() []string {
	if r == nil {
		return nil
	}
	return r.classifiers
}

// InputClassification returns what the classifiers found in the input: the language of the
// newest user message that holds prose, or "" without one, and the hidden characters of the
// input text, with the time that the classifiers took on the input. The hidden characters are
// counted in the scan of the request's text that every request runs.
func (r *ResolvedRequest) InputClassification() (language string, hidden int) {
	if r == nil {
		return "", 0
	}
	return r.inputLanguage, r.inputHidden
}

// PluginClock adds up the time that the request's plugins take, for every pair.
func (r *ResolvedRequest) PluginClock() *plugins.Clock {
	if r == nil {
		return nil
	}
	return r.clock
}

// SetWireModel binds the already authorized catalog deployment to the exact
// customer deployment name used on the provider request. It does not change
// the catalog deployment, pricing, receipt identity or the model that the
// provider must report.
func (r *ResolvedRequest) SetWireModel(model string) error {
	if r == nil {
		return ErrUnsupportedRequest
	}
	model = strings.TrimSpace(model)
	if model == "" || len(model) > 256 || strings.ContainsAny(model, "\x00\r\n") {
		return ErrModelUnavailable
	}
	if r.reportedModel == "" {
		r.reportedModel = r.Model
	}
	r.Model = model
	return nil
}

// ReportedModel is the model that the provider must report serving: the catalog's upstream
// model, also once the wire names a customer's deployment. Agent Platform reports Meta's models
// under their publisher, as meta/muse-spark-1.3 (capture google-cloud/responses-reasoning).
func (r *ResolvedRequest) ReportedModel() string {
	if r == nil {
		return ""
	}
	if r.reportedModel != "" {
		return r.reportedModel
	}
	if r.RunsMetaModel() {
		return "meta/" + r.Model
	}
	return r.Model
}

// BareModel is a model's name, as we send it or as a reply reports it, without the prefixes that a
// provider's APIs repeat in some replies and leave out of others. No reply of OpenAI's models on Agent
// Platform has been recorded, so theirs may arrive as gpt-6.3-astra or as openai/gpt-6.3-astra. On
// Bedrock, Chat Completions repeats the geography of the inference profile, while the Messages API
// leaves it out, as anthropic.claude-haiku-4-5-20251001-v1:0 for
// us.anthropic.claude-haiku-4-5-20251001-v1:0 (capture aws/automatic-prompt-caching), and at
// bedrock-mantle the publisher too, as claude-opus-5-5 for anthropic.claude-opus-5-5. Other gateways
// saw OpenAI's GPT models there as openai.gpt-5.5, and as global.openai.gpt-6-astra through a profile,
// and theirs may leave the publisher out as Claude's do.
func (r *ResolvedRequest) BareModel(name string) string {
	switch {
	case r.Deployment.Hosting == CompanyAmazon:
		publisher := "anthropic."
		if r.runsOpenAIOnBedrock() {
			publisher = "openai."
		}
		return strings.TrimPrefix(strings.TrimPrefix(name, r.Deployment.Upstream.InferenceGeo+"."), publisher)
	case r.RunsOpenAIOnCloud():
		return strings.TrimPrefix(name, "openai/")
	}
	return name
}

func (r *ResolvedRequest) HasWebSearchOptions() bool {
	return r != nil && r.pricing.HasWebSearchOptions
}

func (r *ResolvedRequest) SearchContextSize() string {
	if r == nil {
		return ""
	}
	return r.pricing.SearchContextSize
}

func (r *ResolvedRequest) ToolsParseFailed() bool {
	return r != nil && r.pricing.ToolsParseFailed
}

func (r *ResolvedRequest) RawBody() map[string]json.RawMessage {
	if r == nil {
		return nil
	}
	return r.pricing.RawBody
}

// ReleaseInput drops the request's input once its provider body is final. What reads the reply and
// settles the request keeps copies of the other fields, which no longer refer to the client's body.
// The plan keeps that body for the pairs that may follow (ReleasePlan).
func (r *ResolvedRequest) ReleaseInput() {
	if r == nil {
		return
	}
	r.chat, r.responses, r.ownSettings, r.params = nil, nil, nil, nil
	r.pricing, r.updates = r.pricing.withoutInput(), r.updates.withoutItems()
	// Only a reply of Claude's holds the results of calls that the input left waiting. The first
	// call reads them and lets go of the input.
	if r.tools.waiting != nil && r.UsesClaudeWire() {
		r.tools.waiting()
	} else {
		r.tools.waiting = nil
	}
	if r.wire != nil {
		r.wireBody = cloneParameters(r.wireBody)
		r.wire = r.wireView()
	}
}

// KeptJSON is the size of the JSON that the request keeps after ReleaseInput, and the number of the
// values that it keeps apart and of the objects among them: the fields of the client's request and
// of the one that its provider takes, without the input, with each tool's own fields, the format that
// a configuration update replaced, and the typed parameters that the provider's call keeps, without
// the tools.
func (r *ResolvedRequest) KeptJSON() (bytes, values, objects int) {
	decoded := func(value []byte) {
		inside, maps := rawjson.Values(value)
		bytes, values, objects = bytes+len(value), values+inside, objects+maps
	}
	// The smallest map of Go takes more than the fields of a small tool.
	split := func(tools []map[string]json.RawMessage) {
		for _, tool := range tools {
			values += 2 + len(tool)
		}
	}
	sent := r.pricing.RawBody
	bytes, values = fieldsBytes(sent), len(sent)
	split(r.pricing.RawTools)
	for _, tool := range r.pricing.LoadedTools {
		bytes += fieldsBytes(tool)
	}
	split(r.pricing.LoadedTools)
	if r.wire != nil {
		sent = r.wireBody
		bytes, values = bytes+fieldsBytes(sent), values+len(sent)
		split(r.wire.RawTools())
	}
	for name, value := range sent {
		if name != "tools" {
			decoded(value)
		}
	}
	if r.updates != nil {
		decoded(r.updates.ownFormat)
	}
	return bytes, values, objects
}

// RestoredBytes is the memory of the values that go back into the request's reply.
func (r *ResolvedRequest) RestoredBytes() int { return r.restored.Bytes() }

// PlanBytes is the memory of the JSON that the request's plan keeps for the pairs that may follow.
// The fields of a Messages request are not parts of its body, but have buffers of their own, which
// can be longer than what they hold.
func (r *ResolvedRequest) PlanBytes() (bytes int) {
	if r != nil && r.plan != nil {
		for _, value := range r.plan.variants.fields {
			bytes += cap(value)
		}
	}
	return bytes
}

// withoutInput is the context of the same request in memory of its own, without the input.
func (c requestPricingContext) withoutInput() requestPricingContext {
	kept := requestPricingContextForRaw(c.Route, cloneParameters(c.RawBody))
	if len(c.LoadedTools) == 0 {
		return kept
	}
	for _, tool := range c.LoadedTools {
		kept.LoadedTools = append(kept.LoadedTools, cloneFields(tool))
	}
	kept.listToolTypes()
	return kept
}

// cloneParameters copies a request's fields except the one that holds its input.
func cloneParameters(fields map[string]json.RawMessage) map[string]json.RawMessage {
	parameters := maps.Clone(fields)
	delete(parameters, "messages")
	delete(parameters, "input")
	return cloneFields(parameters)
}

func cloneFields(fields map[string]json.RawMessage) map[string]json.RawMessage {
	clone := make(map[string]json.RawMessage, len(fields))
	for name, value := range fields {
		clone[strings.Clone(name)] = bytes.Clone(value)
	}
	return clone
}

func (r *ResolvedRequest) RawTools() []map[string]json.RawMessage {
	if r == nil {
		return nil
	}
	return r.pricing.RawTools
}

// HoldsClientCalls reports whether the conversation holds a call of a function or a custom tool, or can hold
// one in the turns that its provider keeps.
func (r *ResolvedRequest) HoldsClientCalls() bool {
	return r != nil && (r.clientCalls || r.providerState.Held != "")
}

// CallableTools lists the tools that the model may call, with the tools of each namespace in its
// place: the request's own tools, then those that a tool search in its input loaded.
func (r *ResolvedRequest) CallableTools() []NamespacedTool {
	if r == nil {
		return nil
	}
	return ResponsesToolList(append(slices.Clip(r.pricing.RawTools), r.pricing.LoadedTools...))
}

func (r *ResolvedRequest) ToolTypes() []string {
	if r == nil {
		return nil
	}
	return r.pricing.ToolTypes
}

// SanitizeClientMetadata keeps the client's metadata from the provider, which reads it only to
// label what it stores, so a request that stores keeps it.
func (r *ResolvedRequest) SanitizeClientMetadata() {
	if r == nil || r.providerState.Store {
		return
	}
	if r.chat != nil {
		r.chat.ChatParameters.Metadata = nil
	}
	if r.responses != nil {
		r.responses.ResponsesParameters.Metadata = nil
	}
}

func (r *ResolvedRequest) RequireUpstreamUsage() {
	if r == nil || r.chat == nil || !r.chat.IsStreamingRequested() {
		return
	}
	if r.chat.ChatParameters.StreamOptions == nil {
		r.chat.ChatParameters.StreamOptions = &schemas.ChatStreamOptions{}
	}
	r.chat.ChatParameters.StreamOptions.IncludeUsage = new(true)
}

func (r *ResolvedRequest) ApplyProviderSamplingParameters() {
	if r == nil {
		return
	}
	if topK, ok := rawIntValue(r.pricing.RawBody["top_k"]); ok {
		if r.chat != nil {
			r.chat.ChatParameters.TopK = &topK
		} else if r.responses != nil {
			r.SetExtraParam("top_k", topK)
		}
	}
	if stopSequences, ok := rawStringListValue(r.pricing.RawBody["stop_sequences"]); ok && r.responses != nil {
		r.SetExtraParam("stop", stopSequences)
	}
}

func (r *ResolvedRequest) SetSpeed(speed string) {
	if r == nil {
		return
	}
	normalized := strings.ToLower(strings.TrimSpace(speed))
	if r.chat != nil {
		if normalized == "fast" {
			r.chat.ChatParameters.Speed = &normalized
		} else {
			r.chat.ChatParameters.Speed = nil
		}
	}
	if r.responses != nil {
		params := copyStringAnyMap(r.responses.ExtraParams)
		if normalized == "fast" {
			params["speed"] = normalized
		} else {
			delete(params, "speed")
		}
		r.responses.SetExtraParams(params)
	}
}

// CapHostedToolUses lowers the max_uses of each hosted tool of the given types to most, the cap that the
// client set for the whole request, which the hold then reserves.
func (r *ResolvedRequest) CapHostedToolUses(most int, toolTypes ...schemas.ResponsesToolType) {
	if r == nil || r.responses == nil {
		return
	}
	lowered := func(uses *int) *int {
		if uses != nil && *uses <= most {
			return uses
		}
		return &most
	}
	for i := range r.responses.ResponsesParameters.Tools {
		tool := &r.responses.ResponsesParameters.Tools[i]
		if !slices.Contains(toolTypes, tool.Type) {
			continue
		}
		switch tool.Type {
		case schemas.ResponsesToolTypeWebSearch:
			if tool.ResponsesToolWebSearch == nil {
				tool.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
			}
			tool.ResponsesToolWebSearch.MaxUses = lowered(tool.ResponsesToolWebSearch.MaxUses)
		case schemas.ResponsesToolTypeWebFetch:
			if tool.ResponsesToolWebFetch == nil {
				tool.ResponsesToolWebFetch = &schemas.ResponsesToolWebFetch{}
			}
			tool.ResponsesToolWebFetch.MaxUses = lowered(tool.ResponsesToolWebFetch.MaxUses)
		case schemas.ResponsesToolTypeAdvisor:
			tool.ResponsesToolAdvisor.MaxUses = lowered(tool.ResponsesToolAdvisor.MaxUses)
		}
	}
	for _, tool := range r.pricing.RawTools {
		if !slices.Contains(toolTypes, CanonicalResponsesToolType(rawjson.NormalizedStringField(tool, "type"))) {
			continue
		}
		if uses, set := rawIntValue(tool["max_uses"]); !set || uses > most {
			tool["max_uses"] = json.RawMessage(strconv.Itoa(most))
		}
	}
}

// nameAdvisor gives the request's advisor the name that the provider has for its model, because a request can
// name the model as the catalog does.
func (r *ResolvedRequest) nameAdvisor() {
	advisor := r.Deployment.Advisor
	if advisor == nil {
		return
	}
	for i := range r.responses.ResponsesParameters.Tools {
		if tool := &r.responses.ResponsesParameters.Tools[i]; tool.ResponsesToolAdvisor != nil {
			named := *tool.ResponsesToolAdvisor
			named.Model = advisor.Upstream.Model
			tool.ResponsesToolAdvisor = &named
		}
	}
}

// keepClaudeToolVersions gives each parsed web search, web fetch and code interpreter the version of
// Claude's tool that its type names, such as web_fetch_20260209. Core reads every dated type as the
// unversioned tool and would pick a version of its own for it.
func (r *ResolvedRequest) keepClaudeToolVersions() {
	versions := map[schemas.ResponsesToolType][]*string{}
	for _, tool := range r.pricing.RawTools {
		rawType := rawjson.NormalizedStringField(tool, "type")
		kind := CanonicalResponsesToolType(rawType)
		var version *string
		if ClaudeToolDate(rawType) != "" {
			version = &rawType
		}
		versions[kind] = append(versions[kind], version)
	}
	for i := range r.responses.ResponsesParameters.Tools {
		tool := &r.responses.ResponsesParameters.Tools[i]
		listed := versions[tool.Type]
		if len(listed) == 0 {
			continue
		}
		version := listed[0]
		versions[tool.Type] = listed[1:]
		switch {
		case version == nil:
		case tool.Type == schemas.ResponsesToolTypeWebSearch:
			if tool.ResponsesToolWebSearch == nil {
				tool.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
			}
			tool.ResponsesToolWebSearch.Version = version
		case tool.Type == schemas.ResponsesToolTypeWebFetch:
			if tool.ResponsesToolWebFetch == nil {
				tool.ResponsesToolWebFetch = &schemas.ResponsesToolWebFetch{}
			}
			tool.ResponsesToolWebFetch.Version = version
		case tool.Type == schemas.ResponsesToolTypeCodeInterpreter:
			if tool.ResponsesToolCodeInterpreter == nil {
				tool.ResponsesToolCodeInterpreter = &schemas.ResponsesToolCodeInterpreter{}
			}
			tool.ResponsesToolCodeInterpreter.Version = version
		}
	}
}

func (r *ResolvedRequest) SetExtraParam(name string, value any) {
	if r == nil {
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if r.chat != nil {
		params := copyStringAnyMap(r.chat.ExtraParams)
		params[name] = value
		r.chat.SetExtraParams(params)
		return
	}
	if r.responses != nil {
		params := copyStringAnyMap(r.responses.ExtraParams)
		params[name] = value
		r.responses.SetExtraParams(params)
	}
}

func rawIntValue(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var value int
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return 0, false
	}
	return value, true
}

func rawStringListValue(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	var values []string
	if err := sonic.Unmarshal(raw, &values); err != nil {
		return nil, false
	}
	return values, true
}

func copyRawRequestData(source map[string]json.RawMessage) map[string]json.RawMessage {
	if source == nil {
		return nil
	}
	copy := make(map[string]json.RawMessage, len(source))
	maps.Copy(copy, source)
	return copy
}

// requestPolicyError answers a request whose `policy` field cannot compile or apply. Saved policies
// pass the same checks when they load, so a compile error here comes from the request's policy, and
// the message names it.
func requestPolicyError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, policy.ErrRequestPolicyDenied) {
		message := "The policies of this API key do not allow request policies."
		if denied := (*policy.RequestDeniedError)(nil); errors.As(err, &denied) {
			message = "The policies of this API key do not let a request policy set " + policy.Enumerated(denied.Sections, "and") + "."
		}
		return APIError{StatusCode: http.StatusForbidden, Type: ErrorTypeInvalidRequest, Message: message, Param: "policy"}
	}
	message := err.Error()
	if errors.Is(err, policy.ErrInvalidConfig) {
		message = "The request policy is invalid: " + message + "."
	}
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: message, Param: "policy"}
}

func compileRequestPolicy(rawData map[string]json.RawMessage, input RequestInput) (*policy.Request, error) {
	raw, present := rawData["policy"]
	if !present {
		return nil, nil
	}
	delete(rawData, "policy")
	// A selected credential can supply the explicit permission. Candidate checks
	// therefore use the complete saved policy once that credential is known.
	if input.CredentialPolicy == nil && (input.Policy == nil || input.Policy.RequestPermission == 0) {
		return nil, requestPolicyError(policy.ErrRequestPolicyDenied)
	}
	compile := input.CompileRequestPolicy
	if compile == nil {
		compile = func(raw []byte) (*policy.Request, error) { return policy.CompileRequest(raw, "", nil) }
	}
	request, err := compile(raw)
	return request, requestPolicyError(err)
}

// planInputRoutes decodes the body once and plans its routes.
func planInputRoutes(input RequestInput, route Route) (*requestPlan, error) {
	rawData := input.Fields
	if rawData == nil {
		var err error
		rawData, err = DecodeRequestBody(input.Body, nil)
		if err != nil {
			return nil, err
		}
	}
	if !input.messages {
		unknown, err := checkRequestFields(rawData, route)
		if err != nil {
			return nil, err
		}
		if refused := input.goWithout(unknown); refused != "" {
			return nil, unknownParameter(refused)
		}
	}
	return planRoutes(input, route, rawData)
}

// planRoutes runs the routing steps that every interface and a simulation share, from the
// request policy to catalog selection and the pair plan.
func planRoutes(input RequestInput, route Route, rawData map[string]json.RawMessage) (plan *requestPlan, err error) {
	var taken settingItems
	defer func() { err = taken.clientError(err, rawData) }()
	own := sentFields(rawData, ownFields)
	delete(rawData, "encryption_keys")
	requestPolicy, err := compileRequestPolicy(rawData, input)
	if err != nil {
		return nil, err
	}
	// Tools declared in input items are tools before the defaults that only a request without
	// tools may drop, such as tool_choice none.
	var updateItems []configurationUpdate
	if route == RouteResponses {
		if updateItems, taken, err = takeSettingItems(rawData); err != nil {
			return nil, err
		}
		taken.messages, _ = input.messagesContext[messagesPlacesKey{}].(map[string]string)
	}
	dropNoOpCompatibilityFields(rawData, route)
	if err := dropClientMetadata(rawData); err != nil {
		return nil, err
	}
	if input.responseHealing, err = takeRequestPlugins(rawData); err != nil {
		return nil, err
	}
	if err := foldReasoningNames(rawData, route); err != nil {
		return nil, err
	}
	if err := inputfiles.FoldVideos(rawData, route == RouteResponses); err != nil {
		return nil, partRefusal(err)
	}
	if route == RouteChat {
		if err := foldStopSequences(rawData); err != nil {
			return nil, err
		}
		if _, err := normalizeChatStopString(rawData); err != nil {
			return nil, err
		}
		if err := joinStreamedReasoningDetails(rawData); err != nil {
			return nil, err
		}
		if err := validateChatRawAliases(rawData); err != nil {
			return nil, err
		}
	}
	updates, err := applyConfigurationUpdates(rawData, updateItems)
	if err != nil {
		return nil, err
	}
	base, err := requestRoutingFields(rawData)
	if err != nil {
		return nil, err
	}
	if _, supplied := rawData["model"]; supplied && strings.TrimSpace(base.Model) == "" {
		return nil, ErrModelUnavailable
	}
	providerPreference, err := requestProviderPreference(rawData)
	if err != nil {
		return nil, err
	}
	if tiers := servingTiers(base.variant.tier); len(tiers) > 1 {
		providerPreference.Tier = tiers[0]
	}
	// A bridged deployment serves a request only when the other interface carries it whole.
	bridgeGap := sync.OnceValue(func() string { return rawConversionGap(rawData, route) })
	attachments := sync.OnceValue(func() []Attachment { return requestAttachments(rawData, route) })
	var throughResponses func(deployment string, chat, responses compiledRoute) bool
	if route == RouteChat {
		throughResponses = input.state.chatThroughResponses(rawData, input.now, attachments, bridgeGap)
	}
	// A Messages request routes to the deployments whose routes list its own interface.
	selectionRoute := route
	if input.messages {
		selectionRoute = RouteMessages
	}
	requested, err := input.state.parseModelSelection(base.Model)
	if err != nil {
		return nil, err
	}
	query := routingQuery{
		now: input.now, state: input.state, route: selectionRoute, selection: requested, variant: base.variant, throughResponses: throughResponses,
		credentials: input.AvailableCredentials, policy: input.Policy, versions: input.PolicyVersions, budget: input.policyBudget, trace: input.trace,
	}
	selections, err := query.selections()
	if err != nil {
		return nil, err
	}
	if len(selections) == 0 {
		// The variant, a credential, the interface or the key's allowed nodes left no deployment. Try
		// the model's other variants to find which field to name, then name the policies whose lists
		// removed the deployments, or the interfaces that would serve.
		err := base.variant.unavailable(tierField(selectionRoute), query.tiers)
		routedOut := query.routedOut()
		switch {
		case !errors.Is(err, ErrModelUnavailable):
			return nil, refusalBy(err, together(routedOut))
		case len(routedOut) > 0:
			return nil, routingRefusal(routedOut)
		}
		return nil, query.interfaceRefusal()
	}
	selections, err = filterProviderSelections(input.state, selections, providerPreference, input.trace)
	if err != nil {
		return nil, err
	}
	// A hosted tool that only some providers run decides before the provider state that it reads,
	// such as file search's vector stores, so that a refusal names the tool.
	tools := readRequestTools(route, rawData)
	if tools.facts.longName() {
		return nil, APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest,
			Message: "A tool or MCP server name is longer than " + strconv.Itoa(MaxRequestNameBytes) + " bytes"}
	}
	tools.hosted.mcpToolListing = tools.hosted.mcpToolListing || slices.Contains(input.AnthropicBeta, ClaudeMCPToolListingVersion)
	selections, withoutTools, err := filterHostedTools(selections, tools.hosted, input.trace)
	if err != nil {
		return nil, err
	}
	providerState := readProviderState(route, rawData)
	selections, withoutState, err := filterProviderState(selections, providerState, route)
	input.trace.ruleOut(withoutState)
	if err != nil {
		return nil, err
	}
	params, err := readRequestParams(rawData, route, input, own, updates)
	if err != nil {
		return nil, err
	}
	selections, ruledOut, err := filterRequestParameters(selections, rawData, route, input.messages, bridgeGap, params)
	input.trace.ruleOut(ruledOut)
	if err != nil {
		return nil, err
	}
	selections, withoutUpdates, err := updates.filter(selections, rawData, providerState)
	input.trace.ruleOut(withoutUpdates)
	if err != nil {
		return nil, err
	}
	changes, _ := input.messagesContext[toolChangesKey{}].(toolChanges)
	selections, withoutChanges, err := changes.filter(selections)
	input.trace.ruleOut(withoutChanges)
	if err != nil {
		return nil, err
	}
	var ciphertexts []accountCiphertext
	if route == RouteResponses {
		ciphertexts = boundCiphertexts(rawData["input"])
	}
	variants := &requestVariants{
		base: RequestPolicy{Config: input.Policy, Versions: input.PolicyVersions, RedactionPolicy: input.RedactionPolicy, LoadRedactionPolicy: input.LoadRedactionPolicy},
		load: input.CredentialPolicy, requestPolicy: requestPolicy, names: input.state.policyNames(), fields: rawData, route: route, selections: selections, reserveBody: input.ReserveBody, inputBytes: input.bodyBytes, clock: input.clock,
		pause: input.Pause, readPDF: input.ReadPDF, pdfTime: inputfiles.PDFTime,
		attachments: attachments(), tools: tools.hosted, facts: tools.facts, providerState: providerState, settingItems: taken, ciphertexts: ciphertexts, updates: updates, params: params,
		ruledOut: slices.Concat(withoutTools, withoutState, ruledOut, withoutUpdates, withoutChanges), routedOut: query.routedOut, tier: base.variant.tier,
	}
	return planRequest(input, route, requested.Terms(), providerPreference, variants)
}

func resolveChatRequests(input RequestInput, route Route) (*ResolvedRequest, error) {
	plan, err := planInputRoutes(input, route)
	if err != nil {
		return nil, err
	}
	variants := plan.variants
	plan.resolve = func(selection routingSelection, candidatePolicy RequestPolicy) (*ResolvedRequest, error) {
		variant, err := variants.bodyFor(selection, candidatePolicy)
		if err != nil {
			return nil, err
		}
		candidateRaw := copyRawRequestData(variant.fields)
		request := *variant.chat
		request.Reasoning = withoutChatReasoningMode(request.Reasoning)
		requestType := schemas.ChatCompletionRequest
		if request.IsStreamingRequested() {
			requestType = schemas.ChatCompletionStreamRequest
		}
		resolution, err := resolveOpenAIRequest(
			candidateRaw,
			route,
			requestType,
			&request.Model,
			&request.ChatParameters.ServiceTier,
			func() { applyChatAliases(&request) },
			func() *int { return request.ChatParameters.MaxCompletionTokens },
			&request,
			selection,
			variant.estimate,
		)
		if err == nil && request.ChatParameters.Reasoning != nil {
			err = normalizeChatReasoning(
				request.ChatParameters.Reasoning,
				resolution.Deployment,
				resolution.outputTokenLimit,
			)
		}
		if err != nil {
			return nil, err
		}
		resolution.chat = &request
		resolution.tools = variants.tools
		resolution.clientCalls = slices.ContainsFunc(request.Messages, func(message openaiprovider.OpenAIMessage) bool {
			return message.OpenAIChatAssistantMessage != nil && len(message.ToolCalls) > 0
		})
		resolution.providerState = variants.providerState.at(resolution.Provider, resolution.Deployment, resolution.Route)
		resolution.requestedTier = variants.tier
		resolution.retainVariant(variant, candidatePolicy.Config, plan.input)
		return resolution, nil
	}
	return plan.take(nil, AccountFailure)
}

// foldStopSequences reads Claude's name for stop sequences as stop, which every deployment takes
// on Chat Completions, so a client of either API writes them the way it knows.
func foldStopSequences(rawData map[string]json.RawMessage) error {
	sequences, ok := rawData["stop_sequences"]
	if !ok {
		return nil
	}
	if stop := rawData["stop"]; len(stop) != 0 && !rawJSONNull(stop) {
		return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "stop conflicts with stop_sequences"}
	}
	delete(rawData, "stop_sequences")
	rawData["stop"] = sequences
	return nil
}

func normalizeChatStopString(rawData map[string]json.RawMessage) (bool, error) {
	rawStop, ok := rawData["stop"]
	if !ok || len(rawStop) == 0 || string(rawStop) == "null" {
		return false, nil
	}
	var stop string
	if err := sonic.Unmarshal(rawStop, &stop); err != nil {
		var stops []string
		if err := sonic.Unmarshal(rawStop, &stops); err != nil {
			return false, APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "stop must be a string or array of strings"}
		}
		return false, nil
	}
	encoded, err := sonic.Marshal([]string{stop})
	if err != nil {
		return false, ErrInvalidJSON
	}
	rawData["stop"] = encoded
	return true, nil
}

func resolveResponsesRequests(input RequestInput, route Route) (*ResolvedRequest, error) {
	plan, err := planInputRoutes(input, route)
	if err != nil {
		return nil, err
	}
	variants := plan.variants
	plan.resolve = func(selection routingSelection, candidatePolicy RequestPolicy) (*ResolvedRequest, error) {
		variant, err := variants.bodyFor(selection, candidatePolicy)
		if err != nil {
			return nil, err
		}
		candidateRaw := copyRawRequestData(variant.fields)
		request := *variant.responses
		if request.Reasoning != nil {
			reasoning := *request.Reasoning
			request.Reasoning = &reasoning
		}
		requestType := schemas.ResponsesRequest
		if request.IsStreamingRequested() {
			requestType = schemas.ResponsesStreamRequest
		}
		resolution, err := resolveOpenAIRequest(
			candidateRaw,
			route,
			requestType,
			&request.Model,
			&request.ResponsesParameters.ServiceTier,
			func() { applyResponsesAliases(candidateRaw, &request) },
			func() *int { return request.ResponsesParameters.MaxOutputTokens },
			&request,
			selection,
			variant.estimate,
		)
		// A bridged request takes Chat Completions' reasoning controls, which Translate applies
		// once the request's checks have passed.
		if err == nil && !resolution.Bridged() {
			if input.messages {
				err = resolution.carryMessageEfforts(&request)
			}
			if err == nil {
				err = normalizeResponsesReasoning(request.ResponsesParameters.Reasoning, input.messages, resolution.Deployment, resolution.outputTokenLimit)
			}
		}
		if err == nil && variants.updates != nil {
			err = variants.updates.place(resolution, &request, variant.stay)
		}
		if err != nil {
			return nil, err
		}
		request.ResponsesParameters.Reasoning = deploymentReasoning(request.ResponsesParameters.Reasoning, resolution.Deployment)
		request.ResponsesParameters.Include = resolution.includeEncryptedReasoning(request.ResponsesParameters.Include)
		resolution.responses, resolution.settingItems = &request, variants.settingItems
		resolution.keepClaudeToolVersions()
		resolution.nameAdvisor()
		resolution.tools = variants.tools
		resolution.clientCalls = slices.ContainsFunc(request.Input.OpenAIResponsesRequestInputArray, func(item schemas.ResponsesMessage) bool {
			return item.Type != nil && (*item.Type == schemas.ResponsesMessageTypeFunctionCall || *item.Type == schemas.ResponsesMessageTypeCustomToolCall)
		})
		resolution.providerState = variants.providerState.at(resolution.Provider, resolution.Deployment, resolution.Route)
		if container := resolution.providerState.claude.id; container != "" {
			resolution.SetExtraParam("container", container)
		}
		resolution.requestedTier = variants.tier
		resolution.retainVariant(variant, candidatePolicy.Config, plan.input)
		return resolution, nil
	}
	return plan.take(nil, AccountFailure)
}

// piiRedactionError answers a request whose text a redaction refused or could not read. refusers are
// those of its policies.
func piiRedactionError(err error, refusers refusers) error {
	if refused := (*redaction.RefusedError)(nil); errors.As(err, &refused) {
		refusal := APIError{Code: "redaction_refused", StatusCode: 400, Type: "invalid_request_error", Message: "Policy refuses input text that matches " + refused.Placeholder(),
			RefusedBy: refusers.first(refused.Settings...)}
		if refused.Field != "" {
			refusal.Param, refusal.Message = refused.Field, "Policy refuses a value of "+refused.Field+" that matches "+refused.Placeholder()
		}
		return refusal
	}
	for limit, message := range map[error]string{
		redaction.ErrWorkLimit:    "The redaction patterns and terms of its policies need too much work for this request. Narrow them, or send less text.",
		redaction.ErrNestingLimit: "The request's JSON is nested too deeply to redact.",
	} {
		if errors.Is(err, limit) {
			return APIError{StatusCode: http.StatusRequestEntityTooLarge, Type: ErrorTypeInvalidRequest, Message: message}
		}
	}
	return err
}

// ruledOut is a deployment that the request's own content rules out, with the error that says
// why. When the credentials reach only such deployments, that error is the request's, since
// the request needs changing rather than the credentials.
type ruledOut struct {
	selection routingSelection
	err       error
}

// Apply catalog-known parameter constraints before credential checks, redaction,
// typed message decoding or tokenization.
func filterRequestParameters(selections []routingSelection, raw map[string]json.RawMessage, route Route, messages bool, bridgeGap func() string, params *requestParams) ([]routingSelection, []ruledOut, error) {
	// logit_bias decides which tokens the reply holds, so only a deployment that applies it serves
	// the request. Others refuse it or answer without it.
	_, biased := raw["logit_bias"]
	// Core leaves an access program out for every provider but OpenAI, and no reply would say so.
	program := route == RouteResponses && selectsAccessProgram(raw["access_programs"])
	// A deployment that ran a prewarm without the field would bill for a reply that nobody asked for.
	prewarm := route == RouteResponses && prewarms(raw["prompt_cache_options"])
	// A Messages request holds nothing of OpenAI's.
	onlyOpenAI := sync.OnceValue(func() string {
		if messages || route != RouteResponses {
			return ""
		}
		return onlyOnOpenAIResponses(raw)
	})
	kept := selections[:0]
	var removed []ruledOut
	for _, selection := range selections {
		outputLimit, err := effectiveOutputTokenLimit(params.outputLimit, selection.deployment.MaxOutputTokens)
		if err == nil && params.reasoning != nil {
			_, err = params.reasoning(*selection.deployment, outputLimit)
		}
		if err == nil && biased && !selection.deployment.Sampling.LogitBias {
			err = selection.deployment.NoPlace("logit_bias")
		}
		openAIResponses := selection.deployment.speaksOpenAIResponses(selection.provider, route)
		if err == nil && program && !(openAIResponses && selection.provider == schemas.OpenAI) {
			err = selection.deployment.NoPlace("access_programs")
		}
		if err == nil && prewarm && !(openAIResponses && selection.deployment.Capabilities.ExplicitPromptCaching) {
			err = selection.deployment.NoPlace("prompt_cache_options.prewarm")
		}
		if err == nil && !openAIResponses && onlyOpenAI() != "" {
			err = selection.deployment.NoPlace(onlyOpenAI())
		}
		if err != nil {
			removed = append(removed, ruledOut{selection, err})
			continue
		}
		kept = append(kept, selection)
	}
	if len(kept) == 0 {
		return nil, removed, removed[0].err
	}
	// Small numeric/reasoning controls can remove every candidate without
	// traversing messages or schemas for broad feature selectors.
	selections = kept
	required, err := requestCapabilities(raw, route, sharedRequestCapabilities(selections))
	if err != nil {
		return nil, nil, err
	}
	// Every provider takes tool_choice none, so the request reaches a deployment whose model can break it when no
	// candidate's model keeps to it.
	required.ToolChoiceNone = required.ToolChoiceNone && slices.ContainsFunc(selections, func(selection routingSelection) bool {
		return selection.deployment.Capabilities.ToolChoiceNone
	})
	// What the interface of a deployment has no place for comes last, because every other refusal says what
	// the client can do instead.
	geminiGap := sync.OnceValues(func() (string, error) { return rawChatCompletionsGap(raw, true) })
	missingPlace := func(selection routingSelection) error {
		if !selection.deployment.bridges(route) {
			return nil
		}
		gap := bridgeGap()
		if gap != "" && route == RouteResponses && selection.deployment.runsGemini() {
			var err error
			if gap, err = geminiGap(); err != nil {
				return err
			}
		}
		if gap == "" {
			return nil
		}
		return selection.deployment.NoPlace(gap)
	}
	kept = selections[:0]
	limited := len(removed)
	for _, selection := range selections {
		err := capabilityRefusal(raw, messages, required, *selection.deployment)
		if err == nil {
			err = missingPlace(selection)
		}
		if err != nil {
			removed = append(removed, ruledOut{selection, err})
			continue
		}
		kept = append(kept, selection)
	}
	if len(kept) == 0 {
		return nil, removed, removed[limited].err
	}
	return kept, removed, nil
}

func resolveOpenAIRequest(
	rawData map[string]json.RawMessage,
	route Route,
	requestType schemas.RequestType,
	modelField *string,
	serviceTier **schemas.BifrostServiceTier,
	applyRequestAliases func(),
	requestedOutputLimit func() *int,
	extraParams requestWithSettableExtraParams,
	selection routingSelection,
	estimateTokens func(Deployment) (int, error),
) (*ResolvedRequest, error) {
	provider := selection.provider
	deployment := *selection.deployment
	if deployment.snapshot == nil {
		return nil, ErrRouteUnavailable
	}
	if node, ok := deployment.snapshot.graph.Routes[deployment.RouteID]; !ok || !routeServes(node, route) {
		return nil, ErrRouteUnavailable
	}
	*modelField = deployment.Upstream.Model
	*serviceTier = upstreamServiceTier(provider, deployment)
	if applyRequestAliases != nil {
		applyRequestAliases()
	}
	outputTokenLimit, err := effectiveOutputTokenLimit(requestedOutputLimit(), deployment.MaxOutputTokens)
	if err != nil {
		return nil, err
	}

	filtered, err := filterRequestExtraParams(rawData, provider, route)
	if err != nil {
		return nil, err
	}
	if extraParams != nil {
		extraParams.SetExtraParams(filtered)
	}
	pricing := requestPricingContextForRaw(route, rawData)
	inputTokenEstimate, err := estimateTokens(deployment)
	if err != nil {
		return nil, err
	}
	resolved := resolvedRequest(route, requestType, provider, *modelField, deployment, filtered, outputTokenLimit, inputTokenEstimate, pricing)
	resolved.CredentialIndex = selection.credential
	resolved.inputTokenEstimate = &inputTokenEstimate
	return resolved, nil
}

func requestProviderPreference(rawData map[string]json.RawMessage) (RoutingPreference, error) {
	raw, ok := rawData["provider"]
	if !ok {
		return RoutingPreference{}, nil
	}
	var provider string
	if err := sonic.Unmarshal(raw, &provider); err == nil {
		provider = strings.TrimSpace(provider)
		if provider == "" {
			return RoutingPreference{}, errProviderPreferenceShape
		}
		return RoutingPreference{Only: []string{provider}}, nil
	}
	var object map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &object); err != nil || object == nil {
		return RoutingPreference{}, errProviderPreferenceShape
	}
	for key := range object {
		switch key {
		case "only", "order":
		default:
			return RoutingPreference{}, errProviderPreferenceShape
		}
	}
	only, err := providerStringList(object["only"])
	if err != nil {
		return RoutingPreference{}, err
	}
	order, err := providerStringList(object["order"])
	if err != nil {
		return RoutingPreference{}, err
	}
	if len(only) == 0 && len(order) == 0 {
		return RoutingPreference{}, errProviderPreferenceShape
	}
	return RoutingPreference{Only: only, Order: order}, nil
}

func providerStringList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var values []string
	if err := sonic.Unmarshal(raw, &values); err != nil || len(values) == 0 || len(values) > maxProviderRoutingItems {
		return nil, errProviderPreferenceShape
	}
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized == "" || len(normalized) > maxProviderNameBytes {
			return nil, errProviderPreferenceShape
		}
		key := strings.ToLower(normalized)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, normalized)
	}
	return out, nil
}

var errProviderPreferenceShape = APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "provider must be a non-empty string or an object with provider only/order lists"}

func resolvedRequest(
	route Route,
	requestType schemas.RequestType,
	provider schemas.ModelProvider,
	model string,
	deployment Deployment,
	extraParams map[string]any,
	outputTokenLimit int,
	inputTokenLimit int,
	pricing requestPricingContext,
) *ResolvedRequest {
	return &ResolvedRequest{
		Route:            route,
		RequestType:      requestType,
		Provider:         provider,
		Model:            model,
		Deployment:       deployment,
		inputTokenLimit:  inputTokenLimit,
		outputTokenLimit: outputTokenLimit,
		pricing:          pricing,
	}
}

type routingFields struct {
	Model   string
	variant variant
}

// requestRoutingFields parses the fields that select deployments.
func requestRoutingFields(raw map[string]json.RawMessage) (routingFields, error) {
	var fields routingFields
	if value, ok := raw["model"]; ok {
		if err := json.Unmarshal(value, &fields.Model); err != nil {
			return fields, invalidField("model")
		}
	}
	if value, ok := raw["service_tier"]; ok {
		var serviceTier *schemas.BifrostServiceTier
		if err := json.Unmarshal(value, &serviceTier); err != nil {
			return fields, invalidField("service_tier")
		}
		tier, err := requestedTier(serviceTier)
		if err != nil {
			return fields, err
		}
		fields.variant.tier = tier
	}
	reasoning, _ := rawObjectValue(raw["reasoning"])
	var err error
	fields.variant.mode, err = requestedMode(reasoning["mode"])
	return fields, err
}

func rawStringValue(raw json.RawMessage) string {
	value, _ := rawjson.String(raw)
	return value
}

func requestPricingContextForRaw(route Route, rawData map[string]json.RawMessage) requestPricingContext {
	pricing := requestPricingContext{Route: route, RawBody: rawData}
	if rawOptions, ok := rawData["web_search_options"]; ok {
		pricing.HasWebSearchOptions = true
		var options map[string]json.RawMessage
		if err := sonic.Unmarshal(rawOptions, &options); err == nil {
			pricing.SearchContextSize = rawjson.NormalizedStringField(options, "search_context_size")
		}
	}
	if tools := rawData["tools"]; len(tools) > 0 && !rawJSONNull(tools) {
		pricing.RawTools, pricing.ToolsParseFailed = splitTools(tools)
	}
	if route == RouteResponses {
		pricing.LoadedTools = ResponsesLoadedTools(rawData["input"])
	}
	pricing.listToolTypes()
	return pricing
}

// splitTools splits a tools field into its tools, which borrow it, and reports whether it failed.
func splitTools(raw json.RawMessage) ([]map[string]json.RawMessage, bool) {
	entries, err := rawjson.Array(raw)
	if err != nil {
		return nil, true
	}
	tools := make([]map[string]json.RawMessage, len(entries))
	for i, entry := range entries {
		if rawJSONNull(entry) {
			continue
		}
		if tools[i], err = rawjson.Object(entry); err != nil {
			return nil, true
		}
	}
	return tools, false
}

// listToolTypes names the types of the tools that the model may call.
func (c *requestPricingContext) listToolTypes() {
	c.ToolTypes = nil
	if c.Route != RouteResponses {
		for _, tool := range c.RawTools {
			if kind := rawjson.NormalizedStringField(tool, "type"); kind != "" {
				c.ToolTypes = append(c.ToolTypes, kind)
			}
		}
		return
	}
	// The model calls a namespace's tools, not the namespace.
	for _, entry := range ResponsesToolList(slices.Concat(c.RawTools, c.LoadedTools)) {
		if kind := CanonicalResponsesToolType(rawStringValue(entry.Tool["type"])); kind != "" {
			c.ToolTypes = append(c.ToolTypes, string(kind))
		}
	}
}

// effectiveOutputTokenLimit is the most that one deployment writes for the request: the client's
// limit, or the deployment's maximum when the client set none or set more.
func effectiveOutputTokenLimit(requested *int, max int) (int, error) {
	if max <= 0 {
		return 0, ErrCatalogUnavailable
	}
	if requested == nil {
		return max, nil
	}
	return min(*requested, max), nil
}

// readOutputLimit reads the output limit that the client set in field, its own name for the
// limit. Routing has dropped a null limit as unset.
func readOutputLimit(raw json.RawMessage, field string) (int, error) {
	limit, ok := rawInteger(raw)
	switch beyond := rawIntegerBeyondRange(raw); {
	case !ok && beyond > 0:
		return 0, outputLimitError(field, "must be at most "+strconv.Itoa(math.MaxInt))
	case !ok && beyond == 0:
		return 0, APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Message: field + " must be an integer", Param: field}
	case limit < 0 || beyond < 0:
		return 0, outputLimitError(field, "cannot be negative")
	}
	return limit, nil
}

// outputLimitName is the client's name for the output limit field of its request: a Messages
// request names max_tokens what its Responses form names max_output_tokens.
func outputLimitName(field string, messages bool) string {
	if messages && field == "max_output_tokens" {
		return "max_tokens"
	}
	return field
}

// outputLimitError refuses the output limit that field names.
func outputLimitError(field, message string) APIError {
	return APIError{StatusCode: http.StatusBadRequest, Code: "parameter_limit_exceeded", Type: ErrorTypeInvalidRequest, Message: field + " " + message, Param: field}
}

func routeForInput(input RequestInput) (Route, bool, bool) {
	normalizedPath := strings.TrimSpace(input.Path)
	normalizedMethod := strings.ToUpper(strings.TrimSpace(input.Method))
	route, ok := routeByPath[normalizedPath]
	if !ok {
		return "", false, false
	}
	spec, ok := specForRoute(route)
	if !ok {
		return "", false, false
	}
	return route, true, strings.ToUpper(spec.Method) == normalizedMethod
}

func filterRequestExtraParams(rawData map[string]json.RawMessage, provider schemas.ModelProvider, route Route) (map[string]any, error) {
	typedFields := typedOpenAIRequestFields(provider, route)
	if len(typedFields) == 0 {
		return nil, ErrCatalogUnavailable
	}
	// Typed request decoding ignores unknown OpenAI-compatible extension fields.
	// Keep that compatibility at the public boundary, but forward only the small
	// provider-specific allowlist below. A client extension must never become an
	// upstream parameter merely because Bifrost learns it later.
	extraParams := extractExtraParams(rawData, typedFields)
	return FilterExtraParams(provider, route, extraParams), nil
}

// dropClientMetadata accepts what Codex sends about itself on Responses
// requests: client_metadata, a string map that it sends on every request, and
// request_country, the two-letter country that a trusted host chose, or null
// when that host does not know it. OpenAI's API reference lists neither. They
// change no output, price or data handling, and the gateway cannot trust a
// country that a client states, so neither reaches a provider.
func dropClientMetadata(rawData map[string]json.RawMessage) error {
	if raw, ok := rawData["client_metadata"]; ok {
		delete(rawData, "client_metadata")
		var metadata map[string]*string
		if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &metadata) != nil {
			return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Message: "client_metadata must be an object of strings", Param: "client_metadata"}
		}
	}
	if raw, ok := rawData["request_country"]; ok {
		delete(rawData, "request_country")
		var country *string
		if json.Unmarshal(raw, &country) != nil || country != nil && !twoLetterCode(*country) {
			return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Message: "request_country must be two letters or null", Param: "request_country"}
		}
	}
	return nil
}

// responseHealingPlugin is the one plugin that a request can turn on. The gateway repairs the
// JSON text of a whole reply for it, as OpenRouter does for the same request field.
const responseHealingPlugin = "response-healing"

// takeRequestPlugins reads the request's plugins, a list of {id, enabled} objects as OpenRouter
// defines it, and reports whether it turns on response healing. The field is the gateway's own
// and never reaches a provider. Another plugin gets 400, because OpenRouter's other plugins change
// what the model reads or which model answers, and a client that asks for one must not get a
// reply made without it.
func takeRequestPlugins(rawData map[string]json.RawMessage) (bool, error) {
	raw, ok := rawData["plugins"]
	if !ok {
		return false, nil
	}
	delete(rawData, "plugins")
	var plugins []*struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"enabled"`
	}
	if json.Unmarshal(raw, &plugins) != nil || slices.Contains(plugins, nil) {
		return false, invalidInputItem("plugins", "plugins must be an array of {id, enabled} objects")
	}
	healing := false
	for index, plugin := range plugins {
		path := "plugins[" + strconv.Itoa(index) + "].id"
		switch {
		case plugin.ID != responseHealingPlugin:
			return false, invalidInputItem(path, path+" must be "+responseHealingPlugin+", the one plugin that requests can turn on")
		case index > 0:
			return false, invalidInputItem(path, path+" repeats a plugin")
		}
		healing = plugin.Enabled == nil || *plugin.Enabled
	}
	return healing, nil
}

func twoLetterCode(value string) bool {
	return len(value) == 2 && strings.IndexFunc(value, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') }) < 0
}

// dropNoOpCompatibilityFields accepts common SDK defaults without letting
// those fields select provider storage, routing, or non-text output. JSON null
// is omission for every optional top-level request field, and an empty
// end-user ID names no user. Explicit defaults go too, because some providers
// reject them, such as parallel_tool_calls: true, which only allows parallel
// calls and which Codex sends for every model. So do tool controls without
// tools: OpenAI rejects tool_choice and parallel_tool_calls there, and agent
// frameworks send them anyway.
// Required fields remain so the normal request validator can report them
// accurately. Meaningful unsupported values remain and are rejected by route
// policy.
func dropNoOpCompatibilityFields(rawData map[string]json.RawMessage, route Route) {
	for name, raw := range rawData {
		if name != "model" && name != "messages" && name != "input" && rawJSONNull(raw) {
			delete(rawData, name)
		}
	}
	dropRawFieldIf(rawData, "user", rawJSONNullOrEmptyString)
	dropRawFieldIf(rawData, "safety_identifier", rawJSONNullOrEmptyString)
	dropRawFieldIf(rawData, "tools", rawJSONNullOrEmptyArray)
	dropRawFieldIf(rawData, "parallel_tool_calls", rawJSONTrue)
	if _, ok := rawData["tools"]; !ok {
		// The input can bring tools that the request does not declare, which none keeps the model from calling.
		loaded := len(ResponsesLoadedTools(rawData["input"])) > 0
		dropRawFieldIf(rawData, "tool_choice", func(raw json.RawMessage) bool {
			choice := rawStringValue(raw)
			return choice == "auto" || choice == "none" && !loaded
		})
		if !loaded {
			dropRawFieldIf(rawData, "parallel_tool_calls", rawJSONFalse)
		}
	}
	// Every stream is padded whatever a client asks for: by the gateway on its way to the client, and
	// by OpenAI on its way to the gateway, as long as no request turns that off.
	if options := struct {
		IncludeObfuscation *bool `json:"include_obfuscation"`
	}{}; json.Unmarshal(rawData["stream_options"], &options) == nil && options.IncludeObfuscation != nil {
		dropRawMember(rawData, "stream_options", "include_obfuscation")
	}

	switch route {
	case RouteChat:
		dropRawFieldIf(rawData, "response_format", rawJSONTextFormat)
		// false asks for no log probabilities, which every deployment returns without it.
		dropRawFieldIf(rawData, "logprobs", rawJSONFalse)
	case RouteResponses:
		dropRawFieldIf(rawData, "previous_response_id", rawJSONNullOrEmptyString)
		dropRawFieldIf(rawData, "conversation", rawJSONNullOrEmptyString)
		dropRawFieldIf(rawData, "text", func(raw json.RawMessage) bool {
			var text map[string]json.RawMessage
			return json.Unmarshal(raw, &text) == nil && len(text) == 1 && rawJSONTextFormat(text["format"])
		})
		dropRawFieldIf(rawData, "truncation", func(raw json.RawMessage) bool {
			return rawStringValue(raw) == "disabled"
		})
		// A provider without the field refuses prewarm by name, also its default (capture
		// azure/prompt-cache-prewarm).
		if options, _ := rawObjectValue(rawData["prompt_cache_options"]); rawJSONFalse(options["prewarm"]) {
			dropRawMember(rawData, "prompt_cache_options", "prewarm")
		}
		dropCodeImageOutputs(rawData)
		keepImageCallIDs(rawData)
	}
}

// dropCodeImageOutputs removes the images that the input's code interpreter calls send back, which
// OpenAI ignores: a call reads the same input tokens with and without them (capture
// openai/container-replay). Each is a data URL that input checks and the hold would read as text.
// A call left with no outputs sends null, as a reply without include does.
func dropCodeImageOutputs(rawData map[string]json.RawMessage) {
	editInputItems(rawData, "code_interpreter_call", func(item map[string]json.RawMessage) bool {
		outputs, _ := rawjson.Array(item["outputs"])
		kept := make([]json.RawMessage, 0, len(outputs))
		for _, rawOutput := range outputs {
			if output, _ := rawObjectValue(rawOutput); rawStringValue(output["type"]) != "image" {
				kept = append(kept, rawOutput)
			}
		}
		if len(kept) == len(outputs) {
			return false
		}
		item["outputs"] = json.RawMessage("null")
		if len(kept) > 0 {
			encoded, err := sonic.Marshal(kept)
			if err != nil {
				return false
			}
			item["outputs"] = encoded
		}
		return true
	})
}

// keepImageCallIDs reduces each image generation call of the input to its type and ID. OpenAI reads
// a call sent back by its ID from the stored reply, whatever else the item holds: it read as many
// input tokens from an item with another image as from the ID alone (capture
// openai/image-generation-replay). The image is base64 that input checks and the hold would read as
// text. A call without an ID keeps only its type, which the request's checks refuse.
func keepImageCallIDs(rawData map[string]json.RawMessage) {
	editInputItems(rawData, "image_generation_call", func(item map[string]json.RawMessage) bool {
		changed := false
		for key := range item {
			if key != "type" && key != "id" {
				delete(item, key)
				changed = true
			}
		}
		return changed
	})
}

// editInputItems applies edit to each input item of a type, and encodes the input again when an
// edit changed an item.
func editInputItems(rawData map[string]json.RawMessage, itemType string, edit func(item map[string]json.RawMessage) bool) {
	input := rawData["input"]
	if !bytes.Contains(input, []byte(itemType)) {
		return
	}
	items, err := rawjson.Array(input)
	if err != nil {
		return
	}
	changed := false
	for index, rawItem := range items {
		item, err := rawjson.Object(rawItem)
		if err != nil || rawStringValue(item["type"]) != itemType || !edit(item) {
			continue
		}
		encoded, err := sonic.Marshal(item)
		if err != nil {
			return
		}
		items[index], changed = encoded, true
	}
	if !changed {
		return
	}
	if encoded, err := sonic.Marshal(items); err == nil {
		rawData["input"] = encoded
	}
}

func dropRawFieldIf(rawData map[string]json.RawMessage, name string, noOp func(json.RawMessage) bool) {
	if raw, ok := rawData[name]; ok && noOp(raw) {
		delete(rawData, name)
	}
}

func rawJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func rawJSONFalse(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("false"))
}

func rawJSONTrue(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("true"))
}

// rawJSONTextFormat reports a plain-text output format, every provider's
// default.
func rawJSONTextFormat(raw json.RawMessage) bool {
	var format map[string]json.RawMessage
	return json.Unmarshal(raw, &format) == nil && len(format) == 1 && rawStringValue(format["type"]) == "text"
}

func rawJSONNullOrEmptyArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]"))
}

func rawJSONNullOrEmptyString(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`))
}

func extractExtraParams(rawData map[string]json.RawMessage, knownFields map[string]bool) map[string]any {
	extraParams := make(map[string]any)
	for key, value := range rawData {
		if knownFields[key] {
			continue
		}
		// The context of a review is Claude Code's own, which Anthropic gets as it was written.
		if key == "safeguards" {
			extraParams[key] = value
			continue
		}
		var decoded any
		if err := sonic.Unmarshal(value, &decoded); err != nil {
			continue
		}
		extraParams[key] = decoded
	}
	return extraParams
}

func typedOpenAIRequestFields(provider schemas.ModelProvider, route Route) map[string]bool {
	fields := KnownFields(route)
	if allowedClientExtraParams(provider, route)["repetition_penalty"] {
		fields = maps.Clone(fields)
		delete(fields, "repetition_penalty")
	}
	if route != RouteResponses {
		return fields
	}
	fields = maps.Clone(fields)
	delete(fields, "cache_control")
	delete(fields, "context_management")
	delete(fields, "reasoning.effort")
	delete(fields, "task_budget")
	return fields
}

func copyStringAnyMap(values map[string]any) map[string]any {
	out := make(map[string]any, len(values))
	maps.Copy(out, values)
	return out
}

// ReasoningEffort returns the admitted canonical reasoning effort.
func (r *ResolvedRequest) ReasoningEffort() (string, bool) {
	if r == nil || r.chat == nil || r.chat.ChatParameters.Reasoning == nil ||
		r.chat.ChatParameters.Reasoning.Effort == nil {
		return "", false
	}
	return *r.chat.ChatParameters.Reasoning.Effort, true
}

// ReasoningEnabled returns an admitted binary reasoning control.
func (r *ResolvedRequest) ReasoningEnabled() (bool, bool) {
	if r == nil || r.chat == nil || r.chat.ChatParameters.Reasoning == nil ||
		r.chat.ChatParameters.Reasoning.Enabled == nil {
		return false, false
	}
	return *r.chat.ChatParameters.Reasoning.Enabled, true
}

// ReasoningOff reports whether the request turns reasoning off, with the effort none or enabled
// false.
func (r *ResolvedRequest) ReasoningOff() bool {
	effort, _ := r.ReasoningEffort()
	enabled, set := r.ReasoningEnabled()
	return effort == "none" || set && !enabled
}

// MayReason reports whether the request can spend output on reasoning: its deployment reasons,
// and the request leaves reasoning on or the deployment cannot turn it off.
func (r *ResolvedRequest) MayReason() bool {
	if r == nil || !r.Deployment.ReasoningSupported {
		return false
	}
	return r.Deployment.Reasoning == "required" || !r.ReasoningOff()
}

// SendReasoningSwitchAsEffort sends a binary reasoning control as an effort, for a wire format that
// carries reasoning only as an effort (Deployment.switchEffort).
func (r *ResolvedRequest) SendReasoningSwitchAsEffort() {
	if enabled, ok := r.ReasoningEnabled(); ok {
		reasoning := r.chat.ChatParameters.Reasoning
		reasoning.Effort, reasoning.Enabled = r.Deployment.switchEffort(enabled), nil
	}
}

// SendReasoningOffAsSwitch turns reasoning off with the switch instead of the effort none, for a provider that
// serves open models through their own chat templates, because some of them refuse that effort (captures
// google-cloud/chat-completions-reasoning and chutes/tee-reasoning-controls). An effort turns reasoning on by
// itself, unless besideEffort says that some models of the provider reason only with the switch on (capture
// chutes/reasoning-switch).
func (r *ResolvedRequest) SendReasoningOffAsSwitch(besideEffort bool) {
	_, levels := r.ReasoningEffort()
	switch {
	case r.ReasoningOff():
		reasoning := r.chat.ChatParameters.Reasoning
		reasoning.Effort, reasoning.Enabled = nil, new(false)
	case levels && besideEffort:
		r.chat.ChatParameters.Reasoning.Enabled = new(true)
	}
}

func applyChatAliases(request *openaiprovider.OpenAIChatRequest) {
	if request.ChatParameters.MaxCompletionTokens != nil {
		return
	}
	if request.MaxTokens != nil {
		request.ChatParameters.MaxCompletionTokens = request.MaxTokens
		return
	}
	if request.ExtraParams == nil {
		return
	}
	maxTokensVal, exists := request.ExtraParams["max_tokens"]
	if !exists {
		return
	}
	switch value := maxTokensVal.(type) {
	case float64:
		maxTokens := int(value)
		request.ChatParameters.MaxCompletionTokens = &maxTokens
		delete(request.ExtraParams, "max_tokens")
		request.ChatParameters.ExtraParams = request.ExtraParams
	case int:
		request.ChatParameters.MaxCompletionTokens = &value
		delete(request.ExtraParams, "max_tokens")
		request.ChatParameters.ExtraParams = request.ExtraParams
	}
}

func applyResponsesAliases(rawData map[string]json.RawMessage, request *openaiprovider.OpenAIResponsesRequest) {
	if request == nil {
		return
	}
	rawEffort, ok := rawData["reasoning.effort"]
	if !ok {
		return
	}
	if request.ResponsesParameters.Reasoning != nil && request.ResponsesParameters.Reasoning.Effort != nil {
		return
	}
	var effort string
	if err := sonic.Unmarshal(rawEffort, &effort); err != nil {
		return
	}
	if request.ResponsesParameters.Reasoning == nil {
		request.ResponsesParameters.Reasoning = &schemas.ResponsesParametersReasoning{}
	}
	request.ResponsesParameters.Reasoning.Effort = &effort
}

func validateChatTokenAliases(rawData map[string]json.RawMessage) error {
	maxTokensRaw, hasMaxTokens := rawData["max_tokens"]
	maxCompletionTokensRaw, hasMaxCompletionTokens := rawData["max_completion_tokens"]
	if !hasMaxTokens || !hasMaxCompletionTokens {
		return nil
	}
	maxTokens, ok := rawInteger(maxTokensRaw)
	if !ok {
		return nil
	}
	maxCompletionTokens, ok := rawInteger(maxCompletionTokensRaw)
	if !ok {
		return nil
	}
	if maxTokens == maxCompletionTokens {
		return nil
	}
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "max_tokens conflicts with max_completion_tokens"}
}

func validateChatRawAliases(rawData map[string]json.RawMessage) error {
	if err := validateChatTokenAliases(rawData); err != nil {
		return err
	}
	reasoningRaw, hasReasoning := rawData["reasoning"]
	if !hasReasoning {
		return nil
	}
	var reasoning map[string]json.RawMessage
	if err := sonic.Unmarshal(reasoningRaw, &reasoning); err != nil {
		return nil
	}
	for _, item := range []struct {
		alias string
		field string
	}{
		{"reasoning_effort", "effort"},
		{"reasoning_max_tokens", "max_tokens"},
		{"reasoning_display", "display"},
	} {
		if _, ok := rawData[item.alias]; !ok {
			continue
		}
		if _, ok := reasoning[item.field]; ok {
			return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: item.alias + " conflicts with reasoning." + item.field}
		}
	}
	return nil
}

func rawInteger(raw json.RawMessage) (int, bool) {
	var value int
	if err := sonic.Unmarshal(raw, &value); err != nil {
		return 0, false
	}
	return value, true
}

// rawIntegerBeyondRange gives the sign of raw when it is a JSON integer that an int cannot hold:
// 1 above math.MaxInt, -1 below math.MinInt, and 0 for every other value.
func rawIntegerBeyondRange(raw json.RawMessage) int {
	text := string(bytes.TrimSpace(raw))
	if strings.Trim(strings.TrimPrefix(text, "-"), "0123456789") != "" {
		return 0
	}
	if _, err := strconv.Atoi(text); !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	if strings.HasPrefix(text, "-") {
		return -1
	}
	return 1
}
