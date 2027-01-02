package outcome

import (
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func providerError(status int, code, kind, message string) *schemas.BifrostError {
	failure := &schemas.BifrostError{Error: &schemas.ErrorField{Message: message, Code: named(code), Type: named(kind)}}
	if status != 0 {
		failure.StatusCode = &status
	}
	return failure
}

func TestOf(t *testing.T) {
	const invalid = "invalid_request_error"
	for name, test := range map[string]struct {
		status              int
		code, kind, message string
		want                Outcome
	}{
		"401":                   {401, "", "", "", AuthenticationError},
		"402":                   {402, "", "", "", QuotaExceeded},
		"403":                   {403, "", "", "", PermissionError},
		"404":                   {404, "", "", "", ModelUnavailable},
		"408":                   {408, "", "", "", Timeout},
		"409":                   {409, "", "", "", InvalidRequest},
		"410":                   {410, "", "", "The model associated with the deployment is deprecated and no longer available.", ModelRetired},
		"413":                   {413, "", "", "", RequestTooLarge},
		"418":                   {418, "future_code", "future_type", "", InvalidRequest},
		"422":                   {422, "", "", "", InvalidRequest},
		"429":                   {429, "", "", "", RateLimited},
		"499":                   {499, "", "CANCELLED", "", ProviderError},
		"500":                   {500, "", "", "", ProviderError},
		"502":                   {502, "", "", "", ProviderError},
		"503":                   {503, "", "", "", ProviderUnavailable},
		"504":                   {504, "", "", "", Timeout},
		"529":                   {529, "", "", "", ProviderOverloaded},
		"no status and no name": {0, "", "", "quota exhausted", ProviderError},

		// A name says more than its status.
		"OpenAI's empty account":             {429, "insufficient_quota", "insufficient_quota", "", QuotaExceeded},
		"OpenAI's spend limit of a key":      {429, "api_key_spend_limit_exceeded", "insufficient_quota", "", QuotaExceeded},
		"OpenAI's sudden growth":             {503, "slow_down", "service_unavailable_error", "", RateLimited},
		"OpenAI's Flex tier without room":    {429, "flex_unavailable", "rate_limit_error", "", ProviderOverloaded},
		"OpenAI's restricted key":            {401, "missing_scope", invalid, "", PermissionError},
		"OpenAI's unknown model":             {404, "model_not_found", invalid, "", ModelUnavailable},
		"OpenAI's model of other projects":   {403, "model_not_found", invalid, "", PermissionError},
		"OpenAI's region":                    {403, "unsupported_country_region_territory", "request_forbidden", "", ModelUnavailable},
		"OpenAI's image":                     {400, "failed_to_download_image", invalid, "", InvalidImage},
		"Anthropic's spend cap":              {429, "enforced_spend_limit_reached", "rate_limit_error", "", QuotaExceeded},
		"Anthropic's overload":               {529, "", "overloaded_error", "", ProviderOverloaded},
		"Azure's filter":                     {400, "content_filter", "", "", ContentFilter},
		"Azure's identity without a role":    {401, "PermissionDenied", "", "", PermissionError},
		"Azure's retiring model":             {400, "ServiceModelDeprecating", "", "", ModelRetired},
		"Google's allowlist":                 {400, "", "FAILED_PRECONDITION", "", PermissionError},
		"Google's quota":                     {429, "", "RESOURCE_EXHAUSTED", "", RateLimited},
		"Google's leaked key":                {403, "", "PERMISSION_DENIED", "Your API key was reported as leaked. Please use another API key.", PermissionError},
		"Grok's spelling":                    {403, "permission-denied", "", "", PermissionError},
		"AWS's deleted access key":           {403, "", "UnrecognizedClientException", "", AuthenticationError},
		"AWS's quota":                        {400, "", "ServiceQuotaExceededException", "", RateLimited},
		"AWS's model that is not ready":      {429, "", "ModelNotReadyException", "", ProviderUnavailable},
		"Alibaba's filter behind Chutes":     {400, "data_inspection_failed", "", "", ContentFilter},
		"a stream's rate limit":              {0, "", "rate_limit_error", "", RateLimited},
		"a stream's refusal":                 {0, "", invalid, "", InvalidRequest},
		"a stream's own fault":               {0, "server_error", "", "", ProviderError},
		"a refusal's name under a 404":       {404, "", invalid, "", ModelUnavailable},
		"a refusal's name under a 500":       {500, "", invalid, "", ProviderError},
		"a provider's own fault under a 503": {503, "server_error", "server_error", "", ProviderUnavailable},
		// Only a status that asks for payment says more than the name.
		"Google's account without credits": {402, "", "RESOURCE_EXHAUSTED", "", QuotaExceeded},

		// Failures that only their message tells apart.
		"Anthropic's spend limit":                 {400, "", invalid, "You have reached your specified workspace API usage limits. You will regain access on 2026-12-01 at 00:00 UTC.", QuotaExceeded},
		"Anthropic's credit":                      {400, "", invalid, "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.", QuotaExceeded},
		"Anthropic's workspace geography":         {400, "", invalid, "inference_geo 'global' is not allowed for this workspace. Allowed values: ['us']", PermissionError},
		"a wrong geography":                       {400, "", invalid, "inference_geo: Input should be 'global' or 'us'", InvalidRequest},
		"Google's monthly cap of a project":       {429, "", "RESOURCE_EXHAUSTED", "Your project has exceeded its monthly spending cap. Please go to AI Studio at https://ai.studio/spend to manage your project spend cap.", QuotaExceeded},
		"Google's monthly cap of an account":      {429, "", "RESOURCE_EXHAUSTED", "Your billing account has exceeded its monthly spending cap.", QuotaExceeded},
		"Google's file of another project":        {403, "", "PERMISSION_DENIED", "You do not have permission to access the File abc-123 or it may not exist.", InvalidRequest},
		"AWS's blocked account":                   {400, "validation_error", invalid, "Error 002: Access to Bedrock models is not allowed for this account", PermissionError},
		"OpenAI's restricted key without a code":  {401, "", invalid, "You have insufficient permissions for this operation. Missing scopes: api.responses.write.", PermissionError},
		"OpenAI's unverified organization":        {400, "", invalid, "Your organization must be verified to generate reasoning summaries. Please go to: https://platform.openai.com/settings/organization/general and click on Verify Organization.", PermissionError},
		"OpenAI's service tier of other projects": {400, "", invalid, "Invalid `service_tier` argument: 'priority' is not allowed for this project.", PermissionError},
		"Claude's window":                         {400, "", invalid, "prompt is too long: 215000 tokens > 200000 maximum", ContextLengthExceeded},
		"Bedrock's window":                        {400, "", "ValidationException", "Input is too long for requested model.", ContextLengthExceeded},
		"Bedrock's window for OpenAI's models":    {400, "validation_error", invalid, "prompt tokens (1055489) exceed model maximum (1050000) for openai.gpt-5.6-luna", ContextLengthExceeded},
		"Gemini's window":                         {400, "", "INVALID_ARGUMENT", "The input token count (1048999) exceeds the maximum number of tokens allowed (1048576).", ContextLengthExceeded},
		"Gemini's window without the count":       {400, "", "INVALID_ARGUMENT", "The input token count exceeds the maximum number of tokens allowed 1048576.", ContextLengthExceeded},
		"Grok's window":                           {400, "invalid-argument", "", "This model's maximum prompt length is 131072 but the request contains 140000 tokens.", ContextLengthExceeded},
		"Mistral's window":                        {400, "", "invalid_request_message_order", "Prompt contains 140000 tokens and 0 draft tokens, too large for model with 131072 maximum context length", ContextLengthExceeded},
		"vLLM's window":                           {400, "", "BadRequestError", "This model's maximum context length is 32768 tokens. However, you requested 40000 tokens.", ContextLengthExceeded},
		"SGLang's window":                         {400, "", "", "The input (40000 tokens) is longer than the model's context length (32768 tokens).", ContextLengthExceeded},
		"Alibaba's window behind Chutes":          {400, "invalid_parameter_error", invalid, "Range of input length should be [1, 129024]", ContextLengthExceeded},
		"Claude's output filter":                  {400, "", invalid, "Output blocked by content filtering policy", ContentFilter},
		"OpenAI's flagged prompt":                 {400, "invalid_prompt", invalid, "Invalid prompt: your prompt was flagged as potentially violating our usage policy. Please try again with a different prompt.", ContentFilter},
		"OpenAI's limited content":                {400, "invalid_prompt", invalid, "Invalid prompt: we've limited access to this content for safety reasons.", ContentFilter},
		"OpenAI's repetitive prompt":              {400, "invalid_prompt", invalid, "Sorry! We've encountered an issue with repetitive patterns in your prompt.", InvalidRequest},
		"OpenAI's missing container":              {404, "", invalid, "Container with id 'cntr_0' not found.", InvalidRequest},
		"Anthropic's missing file":                {404, "", "not_found_error", "File `file_0` not found.", InvalidRequest},
		"Anthropic's missing model":               {404, "", "not_found_error", "model: claude-haiku-0", ModelUnavailable},
		"Google's page that it cannot fetch":      {400, "", "FAILED_PRECONDITION", "Cannot fetch content from the provided URL. The website is unavailable or did not respond.", InvalidRequest},
		"Azure's full region":                     {429, "429", "", "The system is currently experiencing high demand and cannot process your request. Your request exceeds the maximum usage size allowed during peak load.", ProviderOverloaded},
		"Chutes' full infrastructure":             {429, "", "", "Infrastructure is at maximum capacity, try again later", ProviderOverloaded},
		"Alibaba's slow grammar":                  {400, "invalid_parameter_error", invalid, "An error occurred in model serving, error message is: [grammar validation or compilation failed: sandbox grammar compile timed out]", ProviderUnavailable},
		"Alibaba's refused grammar":               {400, "invalid_parameter_error", invalid, "An error occurred in model serving, error message is: [grammar validation or compilation failed: unsupported keyword]", InvalidRequest},

		// The same words further on can be a client's.
		"a quoted spend limit":  {400, "", invalid, "max_tokens: you have reached your API usage limits is not a valid value", InvalidRequest},
		"a quoted window":       {400, "", invalid, "max_tokens: prompt is too long: is not a valid value", InvalidRequest},
		"a quoted filter":       {400, "", invalid, "system: Output blocked by content filtering policy is not a valid value", InvalidRequest},
		"a quoted server error": {400, "", invalid, "tools: an error occurred in model serving: timed out is not a valid value", InvalidRequest},
		"a parameter's name":    {400, "", invalid, "timeout parameter is not supported", InvalidRequest},
	} {
		if got := Of(providerError(test.status, test.code, test.kind, test.message)); got != test.want {
			t.Errorf("%s: got %s, want %s", name, got, test.want)
		}
	}
	missing := providerError(http.StatusNotFound, "", invalid, "Item with id 'fs_0' not found.")
	missing.Error.Param = "input"
	if got := Of(missing); got != InvalidRequest {
		t.Errorf("a 404 for a part of the request reads as %s", got)
	}
	missing.Error.Param = "model"
	if got := Of(missing); got != ModelUnavailable {
		t.Errorf("a 404 for the model reads as %s", got)
	}
}

func TestOfReadsTheGatewaysOwnFailures(t *testing.T) {
	if got := Of(nil); got != Success {
		t.Errorf("no failure reads as %s", got)
	}
	for outcome := range answers {
		if got := Of(Raise(New(outcome))); got != outcome {
			t.Errorf("%s reads as %s", outcome, got)
		}
	}
	if got := Of(&schemas.BifrostError{IsBifrostError: true, Error: &schemas.ErrorField{Code: named("rate_limit_error")}}); got != Unknown {
		t.Errorf("a failure of core that nothing read reads as %s", got)
	}
	if got := Of(&schemas.BifrostError{}); got != ProviderError {
		t.Errorf("a failure without an error reads as %s", got)
	}
}

// TestEveryFailureHasAnAnswer keeps the promise that every error has a code that a program can
// compare, a type, a sentence for a person and an error's status.
func TestEveryFailureHasAnAnswer(t *testing.T) {
	for _, outcome := range []Outcome{
		InvalidRequest, ContextLengthExceeded, RequestTooLarge, InvalidImage, ContentFilter, AuthenticationError, PermissionError,
		QuotaExceeded, RateLimited, ModelUnavailable, ModelRetired, ProviderUnavailable, ProviderOverloaded, ProviderError, Timeout,
		ConnectionError, InvalidResponse, Cancelled, Unknown,
	} {
		answer := outcome.Answer()
		if answer.Status < 400 || answer.Status > 599 || !identifiers.MatchString(answer.Code) || !identifiers.MatchString(answer.Type) ||
			!strings.HasSuffix(answer.Message, ".") {
			t.Errorf("%s answers with %+v", outcome, answer)
		}
		// A provider that refuses its account must not look like the gateway refusing its client.
		if outcome.Account() && (answer.Status == 401 || answer.Status == 402 || answer.Status == 403) {
			t.Errorf("%s answers with %d", outcome, answer.Status)
		}
	}
	if len(answers) != 19 {
		t.Errorf("%d answers", len(answers))
	}
}

func TestCodeIsTheProvidersName(t *testing.T) {
	for name, test := range map[string]struct {
		failure *schemas.BifrostError
		want    string
	}{
		"no failure":                {nil, ""},
		"no error":                  {&schemas.BifrostError{}, ""},
		"a code before its type":    {providerError(400, "invalid_prompt", "invalid_request_error", ""), "invalid_prompt"},
		"a type without a code":     {providerError(529, "", "overloaded_error", ""), "overloaded_error"},
		"no name":                   {providerError(500, "", "", "boom"), ""},
		"the gateway's own failure": {Raise(ErrInvalidAnswer), ""},
	} {
		if got := Code(test.failure); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// TestMayHaveRun decides whether a second call could run and bill the request twice.
func TestMayHaveRun(t *testing.T) {
	for name, test := range map[string]struct {
		failure *schemas.BifrostError
		want    bool
	}{
		"a refusal":                       {providerError(400, "", "", ""), false},
		"a rate limit":                    {providerError(429, "", "", ""), false},
		"an overload before the answer":   {providerError(529, "", "", ""), true},
		"a server error":                  {providerError(500, "", "", ""), true},
		"an unavailable server":           {providerError(503, "", "", ""), true},
		"a provider's timeout":            {providerError(504, "", "", ""), true},
		"a provider's 408":                {providerError(408, "", "", ""), true},
		"a refusal in a stream":           {providerError(0, "", "invalid_request_error", ""), false},
		"a server error in a stream":      {providerError(0, "server_error", "", ""), true},
		"an overload in a stream":         {providerError(0, "server_overloaded", "", ""), true},
		"a lost connection":               {Raise(New(ConnectionError)), true},
		"a timeout":                       {Raise(New(Timeout)), true},
		"an unreadable answer":            {Raise(ErrInvalidAnswer), true},
		"the gateway's own fault":         {Raise(New(Unknown)), true},
		"no instance to send the call to": {Raise(New(ProviderUnavailable)), false},
		"a credential without a token":    {Raise(New(AuthenticationError)), false},
		"a client that left":              {Raise(New(Cancelled)), false},
	} {
		if got := MayHaveRun(test.failure); got != test.want {
			t.Errorf("%s: %t, want %t", name, got, test.want)
		}
	}
}
