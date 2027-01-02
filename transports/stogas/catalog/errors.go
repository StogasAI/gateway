package catalog

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

const (
	ErrorTypeInvalidRequest = "invalid_request_error"
	ErrorTypeInternal       = "internal_error"
	// maxRoutingItems is the most entries of a request's list of models or of providers.
	maxRoutingItems      = 32
	maxProviderNameBytes = 64
)

var (
	ErrCatalogUnavailable = APIError{Code: "catalog_unavailable", StatusCode: http.StatusInternalServerError, Type: ErrorTypeInternal, Message: "The model catalog is unavailable. Try again later."}
	ErrInvalidJSON        = APIError{Code: "invalid_json", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "The request body is not valid JSON."}
	// The ambiguity errors fill in the tied IDs.
	ErrModelAmbiguous        = APIError{Code: "model_ambiguous", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "The request matches several models: %s. Name one, or set routing.sort in a policy to choose between them."}
	ErrDeploymentAmbiguous   = APIError{Code: "deployment_ambiguous", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "The request matches several deployments: %s. Set routing.sort in a policy to choose between them, such as [{\"by\": \"random()\"}]."}
	ErrByokTargetUnavailable = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "None of this API key's provider credentials can serve this model. Check their Regions, hostings, model access and Azure deployments."}
	// ErrByokModelAccess is the refusal when nothing but the model access left out every credential.
	ErrByokModelAccess = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This API key's provider credentials do not have access to this model. If the provider account can call it, add it to a credential's model access."}
	// ErrByokAccountOption fills in the provider's names of the options.
	ErrByokAccountOption        = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This model needs a provider account with %s. If the account has it, turn it on in the credential's account options."}
	ErrModelUnavailable         = APIError{Code: "model_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "No deployment is available for this request. Check the model, provider credentials and routing policies."}
	ErrScheduleDenied           = APIError{Code: "schedule_denied", StatusCode: http.StatusForbidden, Type: "permission_denied", Message: "Requests are not allowed at this time."}
	ErrRouteUnavailable         = APIError{Code: "route_not_found", StatusCode: http.StatusNotFound, Type: ErrorTypeInvalidRequest, Message: "This endpoint does not exist."}
	ErrUnsupportedRequest       = APIError{Code: "unsupported_request", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This deployment does not support this request."}
	ErrParameterTooLarge        = APIError{Code: "parameter_limit_exceeded", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "A parameter is above the model's limit."}
	ErrProviderSelection        = APIError{Code: "provider_not_allowed", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "The requested provider does not offer this model. Choose another provider."}
	ErrServiceTierUnavailable   = APIError{Code: "service_tier_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This API key can use the model only with %s %s."}
	ErrReasoningModeUnavailable = APIError{Code: "reasoning_mode_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This API key can use the model only with reasoning.mode %s."}
	// ErrUnsupportedParameter names the parameters (parametersRefusal).
	ErrUnsupportedParameter = APIError{Code: "unsupported_parameter", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest}
	ErrUnsupportedTool      = APIError{Code: "unsupported_tool", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This tool is not supported."}
)

// A model field that names nothing to call gets OpenAI's status and code for an unknown model, which
// its SDKs raise as a NotFoundError and other gateways answer too. ErrModelUnavailable is for a model
// that exists and that the request's policies or credentials do not reach.

// modelNotFound says so of a name.
func modelNotFound(message string) APIError {
	return APIError{StatusCode: http.StatusNotFound, Code: "model_not_found", Type: ErrorTypeInvalidRequest, Param: "model", Message: message}
}

// modelRetired is the error for a request whose model field names what has retired: a model, a
// deployment, or the group, route, provider or author of deployments that have all retired.
func modelRetired(date string) APIError {
	retired := modelNotFound("The requested model was retired on " + date + ". Choose another model.")
	retired.Code = "model_retired"
	return retired
}

// modelUnsupported is the error for a request whose model field names only what the catalog lists
// but Stogas does not serve, or nobody offers. No deployment can serve it, as for an ID that the
// catalog does not list.
func modelUnsupported() APIError {
	return modelNotFound("The requested model is not available. Choose another model.")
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

func (e APIError) Error() string {
	return e.Message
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

// refusalBy gives a refusal the policy that decided it.
func refusalBy(err error, by billing.RefusedBy) error {
	public := PublicError(err)
	public.RefusedBy = by
	if _, plain := err.(APIError); plain {
		return public
	}
	return errors.Join(public, err)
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
			message = "The policies of this API key do not allow a request policy to set " + policy.Enumerated(denied.Sections, "and") + "."
		}
		return APIError{StatusCode: http.StatusForbidden, Type: ErrorTypeInvalidRequest, Message: message, Param: "policy"}
	}
	if issue, ok := errors.AsType[*setting.Issue](setting.Within("policy", err)); ok {
		return FieldError(issue)
	}
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: err.Error(), Param: "policy"}
}

// FieldError answers a request whose field holds a mistake of a policy's writer. It names the field as every error does,
// with the entries of lists in brackets, as in policy.routing.nodes.allow[0].
func FieldError(issue *setting.Issue) APIError {
	field := ""
	for name := range strings.SplitSeq(issue.Path, ".") {
		switch _, err := strconv.Atoi(name); {
		case err == nil:
			field += "[" + name + "]"
		case field == "":
			field = name
		default:
			field += "." + name
		}
	}
	message := "Invalid " + issue.Place("'"+field+"'") + ": " + issue.Message
	if !strings.HasSuffix(message, "?") {
		message += "."
	}
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: message, Param: field}
}

// piiRedactionError answers a request whose text a redaction refused or could not read. refusers are
// those of its policies.
func piiRedactionError(err error, refusers refusers) error {
	if refused := (*redaction.RefusedError)(nil); errors.As(err, &refused) {
		refusal := APIError{Code: "redaction_blocked", StatusCode: 400, Type: "invalid_request_error", Message: "A policy blocked this request because its input matches " + refused.Placeholder() + ".",
			RefusedBy: refusers.first(refused.Settings...)}
		if refused.Field != "" {
			refusal.Param, refusal.Message = refused.Field, "A policy blocked this request because '"+refused.Field+"' matches "+refused.Placeholder()+"."
		}
		return refusal
	}
	for limit, message := range map[error]string{
		redaction.ErrWorkLimit:    "This request has too much text for the redaction patterns of its policies. Simplify the patterns, or send less text.",
		redaction.ErrNestingLimit: "The JSON of this request is nested too deeply to redact.",
	} {
		if errors.Is(err, limit) {
			return APIError{StatusCode: http.StatusRequestEntityTooLarge, Type: ErrorTypeInvalidRequest, Message: message}
		}
	}
	return err
}
