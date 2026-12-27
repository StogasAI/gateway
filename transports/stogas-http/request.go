package stogashttp

import (
	"errors"
	"mime"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"net/http"
)

type apiCredential struct {
	EncryptionKeys customerkey.Keys
	Claims         *billing.APIKeyClaims
	Token          *billing.TokenCredential
	// Check is the grant that a credential check carries instead of an API key.
	Check *billing.ByokCheckGrant
	// Stored is the grant with which Control uses a stored credential.
	Stored *billing.StoredByokGrant
	// PolicyCheck is the grant that a policy check may carry instead of an API key.
	PolicyCheck *billing.PolicyCheckGrant
	Raw         string
}

// authentication names how the request proved that it may use its key, and the issuer of its
// workload identity when it used one.
func (c apiCredential) authentication() (method, issuer string) {
	if c.Token == nil {
		return policy.AuthenticationSecret, ""
	}
	return c.Token.Authentication(), c.Token.WorkloadIssuer
}

// shareOwner names whom the request's work and memory count for: its organization, or the bearer
// of its token until the database names the organization. Control's own checks count for nobody.
func (c apiCredential) shareOwner() string {
	switch {
	case c.Claims != nil:
		return c.Claims.OrganizationID
	case c.Token != nil && c.Token.Claims != nil:
		return c.Token.Claims.OrganizationID
	case c.Token != nil:
		return c.Token.Bearer()
	case c.Check != nil:
		return c.Check.OrganizationID
	case c.PolicyCheck != nil:
		return c.PolicyCheck.OrganizationID
	}
	return ""
}

var (
	errMalformedAPIKeyHeader   = errors.New("malformed API key header")
	errConflictingAPIKeyHeader = errors.New("conflicting API key headers")
)

// authorizationToken reads "Bearer <key>", or a bare key as the other key
// headers carry it. Any other scheme is malformed.
func authorizationToken(raw string) (string, bool) {
	parts := strings.Fields(raw)
	switch {
	case len(parts) == 2 && strings.EqualFold(parts[0], "Bearer"):
		return parts[1], validCredentialValue(parts[1])
	case len(parts) == 1 && !strings.EqualFold(parts[0], "Bearer"):
		return parts[0], validCredentialValue(parts[0])
	}
	return "", false
}

func apiKeyToken(ctx *requestContext, route catalog.Route) (string, error) {
	var (
		token            string
		malformed        bool
		headerValueCount int
	)
	for _, header := range catalog.AuthHeaderNames(route) {
		for _, raw := range ctx.request.Header.Values(header) {
			headerValueCount++
			var (
				next string
				ok   bool
			)
			if strings.EqualFold(header, "Authorization") {
				next, ok = authorizationToken(raw)
			} else {
				next = strings.TrimSpace(string(raw))
				ok = validCredentialValue(next)
			}
			if !ok {
				malformed = true
				continue
			}
			if token == "" {
				token = next
				continue
			}
			if next != token {
				return "", errConflictingAPIKeyHeader
			}
		}
	}
	if malformed {
		if headerValueCount > 1 {
			return "", errConflictingAPIKeyHeader
		}
		return "", errMalformedAPIKeyHeader
	}
	return token, nil
}

func validCredentialValue(value string) bool {
	if len(value) == 0 || len(value) > billing.MaxCredentialLength {
		return false
	}
	for index := range len(value) {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

func (s *Server) requireAPIKey(ctx *requestContext) (apiCredential, bool) {
	route, ok := catalog.RouteForPath(ctx.request.URL.Path)
	if ctx.request.URL.Path == policyValidationPath || ctx.request.URL.Path == policySimulationPath || ctx.request.URL.Path == keyOptionsPath ||
		ctx.request.URL.Path == byokCheckPath || isStoredByokPath(ctx.request.URL.Path) {
		route, ok = catalog.RouteChat, true
	}
	if !ok {
		s.writeError(ctx, http.StatusNotFound, map[string]any{
			"error": map[string]any{"message": "Not found", "type": "invalid_request_error"},
		})
		return apiCredential{}, false
	}
	token, err := apiKeyToken(ctx, route)
	if errors.Is(err, errConflictingAPIKeyHeader) {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"message": "Conflicting API key headers", "type": "invalid_request_error"},
		})
		return apiCredential{}, false
	}
	if err != nil {
		s.writeError(ctx, http.StatusUnauthorized, map[string]any{
			"error": map[string]any{"message": "Invalid API key header", "type": "authentication_error"},
		})
		return apiCredential{}, false
	}
	if token == "" {
		s.writeError(ctx, http.StatusUnauthorized, map[string]any{
			"error": map[string]any{"message": "Missing API key", "type": "authentication_error"},
		})
		return apiCredential{}, false
	}

	if s.runtime == nil {
		return apiCredential{Raw: token}, true
	}
	// A credential check takes only its grant, and only a credential check takes one.
	if ctx.request.URL.Path == byokCheckPath {
		grant, err := s.runtime.ParseByokCheckGrant(token, s.unpaidTurn(ctx))
		if err != nil {
			s.writeLocalError(ctx, billingFailure{err})
			return apiCredential{}, false
		}
		clearInferenceCredentials(ctx)
		return apiCredential{Check: grant}, true
	}
	// Only Control uses a stored credential, with a grant for the one use.
	if isStoredByokPath(ctx.request.URL.Path) {
		grant, err := s.runtime.ParseStoredByokGrant(token, s.unpaidTurn(ctx))
		if err != nil {
			s.writeLocalError(ctx, billingFailure{err})
			return apiCredential{}, false
		}
		clearInferenceCredentials(ctx)
		return apiCredential{Stored: grant}, true
	}
	// A member may check policy text with a grant instead of an API key, such as a plugin's
	// settings before they encrypt them. No other request takes one.
	if ctx.request.URL.Path == policyValidationPath && billing.IsPolicyCheckGrant(token) {
		grant, err := s.runtime.ParsePolicyCheckGrant(token, s.unpaidTurn(ctx))
		if err != nil {
			s.writeLocalError(ctx, billingFailure{err})
			return apiCredential{}, false
		}
		clearInferenceCredentials(ctx)
		return apiCredential{PolicyCheck: grant}, true
	}
	// A workload's token and a dashboard session's replace an API key wherever one goes.
	if billing.IsTokenCredential(token) {
		credential, credentialErr := s.runtime.ParseTokenCredential(token, s.unpaidTurn(ctx))
		if credential != nil {
			ctx.tokenCredential = credential
		}
		if credential != nil && credential.Claims != nil {
			ctx.claims = credential.Claims
		}
		if credentialErr != nil {
			s.writeLocalError(ctx, billingFailure{credentialErr})
			return apiCredential{}, false
		}
		clearInferenceCredentials(ctx)
		return apiCredential{Token: credential}, true
	}
	claims, err := s.runtime.ParseAPIKey(token)
	if claims != nil {
		ctx.claims = claims
	}
	if err != nil {
		s.writeBillingError(ctx, err)
		return apiCredential{}, false
	}
	return apiCredential{Raw: token, Claims: claims}, true
}

// unpaidTurn lets work that a request causes before anyone has paid for it wait for its client's turn.
func (s *Server) unpaidTurn(ctx *requestContext) billing.Turn {
	return func(do func()) error {
		conn := ingressConn(ctx.request.Context())
		if conn == nil {
			do()
			return nil
		}
		client := conn.Client()
		if ctx.encrypted != nil && ctx.encrypted.Payer != "" {
			client = ingress.Payer(ctx.encrypted.Payer)
		}
		err := s.turns.Run(ctx.request.Context(), client, ingress.Token, do)
		if errors.Is(err, ingress.ErrBusy) {
			return billing.ErrGatewayUnavailable
		}
		return err
	}
}

func (s *Server) requireInferenceEnvelope(ctx *requestContext) (apiCredential, bool) {
	credential, ok := s.requireInferenceHeaders(ctx)
	if !ok {
		return apiCredential{}, false
	}
	if len(ctx.body) == 0 {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"message": "Request body is required", "type": "invalid_request_error"},
		})
		return apiCredential{}, false
	}
	return credential, true
}

func (s *Server) requireInferenceHeaders(ctx *requestContext) (apiCredential, bool) {
	if ctx.credential != nil {
		return *ctx.credential, true
	}
	credential, ok := s.requireAPIKey(ctx)
	if !ok {
		return apiCredential{}, false
	}
	contentTypes := ctx.request.Header.Values("Content-Type")
	if len(contentTypes) != 1 || !isJSONContentType(contentTypes[0]) {
		s.writeError(ctx, http.StatusUnsupportedMediaType, map[string]any{
			"error": map[string]any{"message": "Content-Type must be application/json", "type": "invalid_request_error"},
		})
		return apiCredential{}, false
	}
	if !validContentEncodingHeaders(ctx.request.Header.Values("Content-Encoding")) {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"message": "Content-Encoding is invalid or ambiguous", "type": "invalid_request_error"},
		})
		return apiCredential{}, false
	}
	if unsupported := unsupportedInferenceHeader(ctx); unsupported != "" {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"message": "Unsupported request header: " + unsupported, "type": "invalid_request_error"},
		})
		return apiCredential{}, false
	}
	if !validateAcceptHeaders(ctx.request.Header.Values("Accept")) {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{
			"error": map[string]any{"message": "Accept must include application/json or text/event-stream", "type": "invalid_request_error"},
		})
		return apiCredential{}, false
	}
	ctx.credential = &credential
	return credential, true
}

func isJSONContentType(raw string) bool {
	return isContentType(raw, "application/json")
}

func isContentType(raw string, expected string) bool {
	mediaType, parameters, err := mime.ParseMediaType(string(raw))
	if err != nil || !strings.EqualFold(mediaType, expected) {
		return false
	}
	for name, value := range parameters {
		if !strings.EqualFold(name, "charset") || !strings.EqualFold(value, "utf-8") {
			return false
		}
	}
	return true
}

// unsupportedInferenceHeader names the first refused header in byte order, so
// the same request always gets the same error.
func unsupportedInferenceHeader(ctx *requestContext) string {
	unsupported := ""
	messages := isMessagesRequest(ctx.request)
	for key := range ctx.request.Header {
		normalized := strings.ToLower(strings.TrimSpace(string(key)))
		if normalized == "" || !internalOrProviderControlHeader(normalized) || messages && normalized == "anthropic-beta" {
			continue
		}
		if unsupported == "" || normalized < unsupported {
			unsupported = normalized
		}
	}
	return unsupported
}

// internalOrProviderControlHeader reports headers that ask for behavior the
// gateway cannot give. Other headers are ignored, as RFC 9110 section 5.1
// asks, and none reach a provider. x-bf- and x-stogas- look like gateway
// controls. anthropic-beta turns on Claude features, which the gateway enables
// from body fields instead, so ignoring it would silently leave them off. The
// Messages route reads each of its values (catalog.MessagesBetas).
func internalOrProviderControlHeader(name string) bool {
	return strings.HasPrefix(name, "x-bf-") || strings.HasPrefix(name, "x-stogas-") || name == "anthropic-beta"
}

// validateAcceptHeaders reports whether the client accepts what the gateway
// sends: JSON, or an event stream when the body asks to stream. HTTP lets a
// server send any listed type, and clients such as axios list text/plain
// beside JSON by default, so other listed types do not fail the request.
func validateAcceptHeaders(values []string) bool {
	listed := false
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			mediaType, _, _ := strings.Cut(item, ";")
			switch strings.ToLower(strings.TrimSpace(mediaType)) {
			case "":
			case "application/json", "text/event-stream", "application/*", "text/*", "*/*":
				return true
			default:
				listed = true
			}
		}
	}
	return !listed
}

func validContentEncodingHeaders(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(string(values[0]))) {
	case "gzip", "deflate", "br", "zstd":
		return true
	default:
		return false
	}
}

func clearInferenceCredentials(ctx *requestContext) {
	for _, route := range []catalog.Route{catalog.RouteChat, catalog.RouteResponses, catalog.RouteMessages} {
		for _, header := range catalog.AuthHeaderNames(route) {
			ctx.request.Header.Del(header)
		}
	}
}
