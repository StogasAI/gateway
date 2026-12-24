package stogashttp

import (
	"cmp"
	"encoding/json"
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	stogasbilling "github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// failureResponse is what the state's client gets for a failure of its request: the provider's, or
// the gateway's own.
//
// It passes on the wait that a rate limited or overloaded provider asks for, which SDKs keep instead
// of their short backoff. The wait is spread as spreadRetryAfter spreads ours, because one provider
// account refuses many callers together. A zero wait sends no header, because openai-node and the AI
// SDK retry at once on Retry-After: 0, while without it they wait their randomized backoff. A wait
// over a minute tells them not to retry, as the gateway's own refusals do (billingErrorResponse).
func failureResponse(state *stogas.State, failure *schemas.BifrostError) errorResponse {
	failure = withoutToolCredentials(state, failure)
	answer, param := failureAnswer(failure, providerMessageUseFor(state, failure), usesMessages(state))
	response := answerResponse(answer)
	detail := response.payload["error"].(map[string]any)
	if param != "" {
		detail["param"] = param
	}
	if provider := callProvider(state); provider != "" && namesProvider(answer, failure) {
		detail["provider"] = provider
	}
	if wait := failureWait(answer.Status, failure); wait > 0 {
		response.retryAfter, response.final = spreadRetryAfter(wait), wait > time.Minute
	}
	return response
}

func answerResponse(answer outcome.Answer) errorResponse {
	return errorResponse{status: answer.Status, payload: map[string]any{"error": map[string]any{
		"message": answer.Message, "type": answer.Type, "code": answer.Code, "param": nil,
	}}}
}

// failureAnswer is what a client gets for a failure, with the parameter that a refusal of the request
// names. use says how much of the provider's message the client may read, and messages that it called
// the Messages interface.
//
// A refusal of the request keeps the provider's status, names and words, which say what to change.
// A provider account that fails the request answers 424, which no client retries by itself. The
// words of a failed provider never pass, because they can name its internals, such as a stack trace.
func failureAnswer(failure *schemas.BifrostError, use providerMessageUse, messages bool) (outcome.Answer, string) {
	if own := outcome.Raised(failure); own != nil {
		return own.Answer, ""
	}
	ended := outcome.Of(failure)
	answer := ended.Answer()
	if failure == nil || failure.IsBifrostError {
		return answer, ""
	}
	status := answer.Status
	if failure.StatusCode != nil {
		status = *failure.StatusCode
	}
	switch ended {
	case outcome.InvalidRequest, outcome.ContextLengthExceeded, outcome.RequestTooLarge, outcome.InvalidImage, outcome.ContentFilter:
		return refusalAnswer(answer, ended, status, failure.Error, use, messages)
	case outcome.ModelUnavailable:
		if status == http.StatusNotFound {
			return refusalAnswer(answer, ended, status, failure.Error, use, messages)
		}
		// A provider that does not serve the account's region refuses the account.
		return accountAnswer(outcome.PermissionError.Answer(), failure.Error.Message, use), ""
	case outcome.AuthenticationError, outcome.PermissionError, outcome.OverBudget, outcome.RateLimited:
		return accountAnswer(answer, failure.Error.Message, use), ""
	case outcome.ProviderUnavailable, outcome.ProviderOverloaded, outcome.ProviderError:
		if status >= http.StatusInternalServerError {
			answer.Status = status
		}
		if status == 529 {
			answer.Type = "overloaded_error"
		}
		answer.Message = cmp.Or(unfinishedReplies[outcome.Code(failure)], answer.Message)
	}
	return answer, ""
}

// unfinishedReplies say how a reply ended that Gemini could not finish, by Google's names in core's form. A
// client can change the tools or the conversation that lead to most of them.
var unfinishedReplies = map[string]string{
	"malformed_function_call":   "The model wrote a function call that the provider could not read.",
	"malformed_response":        "The model wrote a reply that the provider could not read.",
	"unexpected_tool_call":      "The model called a tool that the request does not offer.",
	"too_many_tool_calls":       "The model called too many tools in a row.",
	"missing_thought_signature": "The provider misses a thought signature in the conversation.",
}

// refusalAnswer is the answer to a request that the provider refused, in the provider's own terms as
// far as the client may read them.
func refusalAnswer(answer outcome.Answer, ended outcome.Outcome, status int, stated *schemas.ErrorField, use providerMessageUse, messages bool) (outcome.Answer, string) {
	switch status {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
		// They would tell the client that the gateway refused its API key.
	default:
		if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
			answer.Status = status
		}
	}
	var kind, code string
	if stated.Type != nil {
		kind = *stated.Type
	}
	if stated.Code != nil {
		code = *stated.Code
	}
	switch {
	case kind == "invalid_request_error", kind == "not_found_error", kind == "request_too_large":
		answer.Type = kind
	case answer.Status == http.StatusNotFound:
		answer.Type = "not_found_error"
	case answer.Status == http.StatusRequestEntityTooLarge:
		answer.Type = "request_too_large"
	default:
		answer.Type = "invalid_request_error"
	}
	// Agents such as Codex compact their history on context_length_exceeded and go on, so this
	// refusal has the code from every provider.
	if ended != outcome.ContextLengthExceeded {
		answer.Code = cmp.Or(code, answer.Code)
	}
	switch message := strings.TrimSpace(stated.Message); {
	case !messages && strings.Contains(message, claudeHistoryRefusal):
		answer.Message = reasoningHistoryRefused
	case use == passProviderMessage:
		answer.Message = cmp.Or(boundedProviderMessage(message), answer.Message)
	case use == filterProviderMessage && safeProviderClientMessage(message):
		answer.Message = message
	}
	param, _ := stated.Param.(string)
	if !safeParameter(param) {
		param = ""
	}
	return answer, param
}

// accountAnswer adds the provider's words about the account that it refused, when the account is the
// customer's own.
func accountAnswer(answer outcome.Answer, message string, use providerMessageUse) outcome.Answer {
	if use == passProviderMessage {
		if message = boundedProviderMessage(strings.TrimSpace(message)); message != "" {
			answer.Message = strings.TrimSuffix(answer.Message, ".") + ": " + message
		}
	}
	return answer
}

// Claude refuses reasoning history whose system prompt, tools or earlier messages changed after
// Claude produced it (https://platform.claude.com/docs/en/build-with-claude/preserved-thinking/prefix-checks).
// Its 400 names a position in its own message list and a setting that Chat Completions and
// Responses do not have, so their client reads what it can do instead. A Messages client gets
// Claude's words, on which Claude Code drops its earlier thinking and sends the request again.
const (
	claudeHistoryRefusal    = "bound to a different conversation"
	reasoningHistoryRefused = "Claude refused the reasoning in this conversation's history, because the system prompt, the tools or an earlier message changed after Claude produced it. " +
		"Send each assistant message back unchanged, or send the request again without its reasoning."
)

// namesProvider reports an error that a provider call caused: the provider's own, or a failure of
// the call that an upstream_ code names. A client then tells a provider's failure from the
// gateway's own, as OpenRouter's provider metadata does. The gateway's own failures, such as a
// timeout policy or a price that it cannot calculate, name none.
func namesProvider(answer outcome.Answer, failure *schemas.BifrostError) bool {
	return strings.HasPrefix(answer.Code, "upstream_") || failure != nil && !failure.IsBifrostError
}

// callProvider is the catalog provider of the state's bound pair, or empty
// without one.
func callProvider(state *stogas.State) string {
	if state == nil || state.Resolution == nil {
		return ""
	}
	return string(state.Resolution.Provider)
}

// unsentResponse answers a request whose provider call failed before the
// provider received the request, which therefore cannot run twice. A call that
// the request does not log as an attempt has no number.
func unsentResponse(call int, deployment, provider string) errorResponse {
	subject := "The call to deployment " + deployment
	if call > 0 {
		subject = "Provider attempt " + strconv.Itoa(call) + " (deployment " + deployment + ")"
	}
	return callResponse(outcome.Answer{Status: http.StatusServiceUnavailable, Type: "upstream_error", Code: "upstream_unreachable",
		Message: subject + " failed before the provider received the request, so you can safely send it again."}, provider)
}

// outcomeUnknownResponse answers a request whose provider call failed after the
// gateway sent the request, without showing whether the provider ran it. It
// tells clients not to retry by themselves, since a second run can bill twice.
func outcomeUnknownResponse(failure *schemas.BifrostError, call int, deployment, provider string) errorResponse {
	answer, failed := outcome.ConnectionError.Answer(), "failed"
	if outcome.Of(failure) == outcome.Timeout {
		answer, failed = outcome.Timeout.Answer(), "timed out"
	} else if !failure.IsBifrostError && failure.StatusCode != nil {
		failed = "failed with HTTP " + strconv.Itoa(*failure.StatusCode)
	}
	answer.Code = "upstream_outcome_unknown"
	answer.Message = "Provider attempt " + strconv.Itoa(call) + " (deployment " + deployment + ") " + failed +
		" after the gateway sent the request, so the provider may have run it. Send the request again only if a second run is acceptable."
	response := callResponse(answer, provider)
	response.final = true
	return response
}

func callResponse(answer outcome.Answer, provider string) errorResponse {
	response := answerResponse(answer)
	response.payload["error"].(map[string]any)["provider"] = provider
	return response
}

// failureWait is the provider's wait that a response with status passes on, or 0.
func failureWait(status int, failure *schemas.BifrostError) time.Duration {
	switch status {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable, 529:
		return time.Duration(failure.ExtraFields.RetryAfter) * time.Millisecond
	}
	return 0
}

// spreadRetryAfter turns a refusal's wait into Retry-After: whole seconds
// rounded up, so a client never retries early, at least one, plus a second for
// a random half of the waits under a minute. SDKs retry exactly when
// Retry-After says, so the requests of a burst that a limit refused together
// would otherwise come back together and find it nearly empty again. Exact
// waits in retry-after-ms would bring them back together sooner.
func spreadRetryAfter(wait time.Duration) string {
	seconds := max(1, int64(math.Ceil(wait.Seconds())))
	if seconds < 60 {
		seconds += rand.Int64N(2)
	}
	return strconv.FormatInt(seconds, 10)
}

// failurePayload is the error of failureResponse in the shape of the client's interface.
func failurePayload(state *stogas.State, failure *schemas.BifrostError) any {
	response := failureResponse(state, failure)
	return clientErrorPayload(state, response.status, response.payload)
}

// usesCustomerCredential reports whether the request's bound pair calls the
// provider with the customer's own credential.
func usesCustomerCredential(state *stogas.State) bool {
	if state == nil || state.Authorization == nil {
		return false
	}
	byok := state.Authorization.UpstreamByok
	return byok != "" && byok != stogasbilling.ManagedUpstreamByok
}

// providerMessageUse says how much of a provider's message a client may read.
type providerMessageUse int

const (
	// filterProviderMessage passes a short message that names nothing internal.
	filterProviderMessage providerMessageUse = iota
	// passProviderMessage passes the provider's own words about a call with the
	// customer's credential.
	passProviderMessage
	// withholdProviderMessage passes nothing, because the message repeats the
	// credential.
	withholdProviderMessage
)

// providerMessageUseFor decides what the client reads of a failed call's
// message. A call with the customer's own provider credential fails with the
// provider's words about that account, which are theirs to read, as
// OpenRouter, LiteLLM and Portkey pass them on. A message that repeats the
// credential itself never passes: the holder of an API key must not learn the
// provider credential behind it.
func providerMessageUseFor(state *stogas.State, failure *schemas.BifrostError) providerMessageUse {
	switch {
	case state == nil || state.Authorization == nil || failure == nil || failure.IsBifrostError:
		return filterProviderMessage
	case messageNamesCredential(failure.Error.Message, state.Authorization.UpstreamByokSecret):
		return withholdProviderMessage
	case usesCustomerCredential(state):
		return passProviderMessage
	}
	return filterProviderMessage
}

// withoutToolCredentials returns the failure with each credential of a tool,
// such as a remote MCP server's token or a container's domain secret, replaced
// in its message. The client sent those values, so the message keeps the
// provider's words, but an export of the failure must hold none of them, as it
// holds none from the request.
func withoutToolCredentials(state *stogas.State, failure *schemas.BifrostError) *schemas.BifrostError {
	if state == nil || state.Resolution == nil || failure == nil || failure.IsBifrostError {
		return failure
	}
	const minimum = 8
	message := failure.Error.Message
	for _, secret := range stogas.ToolSecrets(state.Resolution.RawTools()) {
		if len(secret) >= minimum {
			message = strings.ReplaceAll(message, secret, "[omitted]")
		}
	}
	if message == failure.Error.Message {
		return failure
	}
	masked, field := *failure, *failure.Error
	field.Message = message
	masked.Error = &field
	return &masked
}

// messageNamesCredential reports whether message repeats the credential: the
// whole secret, or a secret field of a JSON credential, such as client_secret
// or private_key. Its identifiers, such as a tenant or client ID, are not
// secret, and provider errors name them.
func messageNamesCredential(message string, secret string) bool {
	const minimum = 8
	if message == "" || len(secret) < minimum {
		return false
	}
	if strings.Contains(message, secret) {
		return true
	}
	var fields map[string]any
	if json.Unmarshal([]byte(secret), &fields) != nil {
		return false
	}
	for name, value := range fields {
		text, ok := value.(string)
		name = strings.ToLower(name)
		secretField := strings.Contains(name, "secret") || strings.Contains(name, "token") || strings.HasSuffix(name, "key")
		if ok && secretField && len(text) >= minimum && strings.Contains(message, text) {
			return true
		}
	}
	return false
}

func messageLooksSensitive(message string) bool {
	text := strings.ToLower(message)
	for _, needle := range []string{
		"api key",
		"authorization",
		"bearer ",
		"database",
		"postgres",
		"bifrost",
		"panic",
		"stack",
		"internal",
		"secret",
	} {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

// maxProviderMessageBytes bounds a provider's message in a client error. OpenAI
// and Anthropic messages stay well under it; a longer one, such as a schema
// that Vertex echoes, is cut instead of withheld.
const maxProviderMessageBytes = 2048

// boundedProviderMessage is a provider's message as a client reads it: valid
// text, cut at maxProviderMessageBytes, or empty when it is not text.
func boundedProviderMessage(message string) string {
	if !utf8.ValidString(message) || strings.ContainsRune(message, '\x00') {
		return ""
	}
	if len(message) <= maxProviderMessageBytes {
		return message
	}
	cut := maxProviderMessageBytes
	for cut > 0 && !utf8.RuneStart(message[cut]) {
		cut--
	}
	return message[:cut] + "…"
}

func safeProviderClientMessage(message string) bool {
	return message != "" && len(message) <= 1024 && utf8.ValidString(message) &&
		!strings.ContainsRune(message, '\x00') && !messageLooksSensitive(message)
}

// safeParameter reports a parameter that is a path of names and positions, such as
// messages[0].content, rather than text that a provider wrote around the request's values.
func safeParameter(param string) bool {
	if param == "" || len(param) > 256 {
		return false
	}
	for index := range len(param) {
		switch character := param[index]; {
		case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z', character >= '0' && character <= '9',
			character == '_', character == '-', character == '.', character == '[', character == ']':
		default:
			return false
		}
	}
	return true
}
