package catalog

import (
	"errors"
	"fmt"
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
	ErrCatalogUnavailable = APIError{Code: "catalog_unavailable", StatusCode: http.StatusInternalServerError, Type: ErrorTypeInternal, Message: "Catalog unavailable"}
	ErrInvalidJSON        = APIError{Code: "invalid_json", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Invalid JSON body"}
	// The ambiguity errors fill in the tied IDs.
	ErrModelAmbiguous        = APIError{Code: "model_ambiguous", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Models %s tie in the routing order. Name one model, or add a routing.sort criterion that orders them."}
	ErrDeploymentAmbiguous   = APIError{Code: "deployment_ambiguous", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Deployments %s tie in the routing order. Add a routing.sort criterion that orders them, such as {\"by\": \"random()\"}."}
	ErrByokTargetUnavailable = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "No assigned BYOK credential provides a deployment of this model. Check each credential's Regions, hostings, model access and Azure deployments."}
	// ErrByokModelAccess is the refusal when nothing but the model access left out every credential.
	ErrByokModelAccess = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "The model access of this key's BYOK credentials leaves this model out. Add the model there if the provider account can call it."}
	// ErrByokAccountOption fills in the provider's names of the options.
	ErrByokAccountOption        = APIError{Code: "byok_target_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "This model needs a BYOK credential whose provider account holds %s. Turn the option on in the credential's account options."}
	ErrModelUnavailable         = APIError{Code: "model_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "No deployment is available for this request. Check the model, provider credentials and routing policies."}
	ErrScheduleDenied           = APIError{Code: "schedule_denied", StatusCode: http.StatusForbidden, Type: "permission_denied", Message: "Request is not allowed at this time"}
	ErrRouteUnavailable         = APIError{Code: "route_not_found", StatusCode: http.StatusNotFound, Type: ErrorTypeInvalidRequest, Message: "Route not found"}
	ErrUnsupportedMethod        = APIError{Code: "method_not_allowed", StatusCode: http.StatusMethodNotAllowed, Type: ErrorTypeInvalidRequest, Message: "Method is not supported for this route"}
	ErrUnsupportedRequest       = APIError{Code: "unsupported_request", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Unsupported request type"}
	ErrParameterTooLarge        = APIError{Code: "parameter_limit_exceeded", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Parameter exceeds catalog limit"}
	ErrProviderSelection        = APIError{Code: "provider_not_allowed", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Model is not available for the requested provider"}
	ErrServiceTierUnavailable   = APIError{Code: "service_tier_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Your key can use the model only at %s %s."}
	ErrReasoningModeUnavailable = APIError{Code: "reasoning_mode_unavailable", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Your key can use the model only with reasoning.mode %s."}
	// ErrUnsupportedParameter names the parameters (parametersRefusal).
	ErrUnsupportedParameter = APIError{Code: "unsupported_parameter", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest}
	ErrUnsupportedTool      = APIError{Code: "unsupported_tool", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "Tool is not supported"}
)

// modelRetired is the error for a request whose model field names what has retired: a model, a
// deployment, or the group, route, provider or author of deployments that have all retired.
func modelRetired(date string) APIError {
	return APIError{Code: "model_retired", StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: "model", Message: "The requested model retired on " + date + ". Choose another model."}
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
			message = "The policies of this API key do not let a request policy set " + policy.Enumerated(denied.Sections, "and") + "."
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
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: fmt.Sprintf("Invalid '%s': %s.", field, issue.Message), Param: field}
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
