package outcome

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"
)

// refusal is an error that a provider answered with, as testdata/provider recorded it.
type refusal struct {
	status int
	body   json.RawMessage
}

// recordedRefusals reads every recorded error, by its capture and the name of its exchange. Google
// Cloud's open models send some of theirs with a 200.
func recordedRefusals(t *testing.T) map[string]refusal {
	t.Helper()
	files, err := filepath.Glob("../testdata/provider/*/*.json")
	if err != nil {
		t.Fatal(err)
	}
	refusals := map[string]refusal{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var capture struct {
			Exchanges []struct {
				Name     string
				Response struct {
					Status int
					Body   json.RawMessage
				}
			}
		}
		if err := json.Unmarshal(data, &capture); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, exchange := range capture.Exchanges {
			response := exchange.Response
			if response.Status >= 400 || strings.Contains(string(response.Body), `"object": "error"`) {
				name := filepath.Base(filepath.Dir(file)) + "/" + strings.TrimSuffix(filepath.Base(file), ".json") + ": " + exchange.Name
				refusals[name] = refusal{response.Status, response.Body}
			}
		}
	}
	if len(refusals) < 500 {
		t.Fatalf("read %d recorded refusals", len(refusals))
	}
	return refusals
}

// providerFailure is a failure as core returns it, with the raw body that it kept.
func providerFailure(body any) *schemas.BifrostError {
	status := http.StatusBadGateway // Core stamps failures of a stream with statuses of its own.
	return &schemas.BifrostError{
		StatusCode: &status, Type: new("outer"), Error: &schemas.ErrorField{Message: "core's own words"},
		ExtraFields: schemas.BifrostErrorExtraFields{RawRequest: json.RawMessage(`{}`), RawResponse: body},
	}
}

type reading struct {
	outcome                    Outcome
	status                     int
	message, code, kind, param string
}

func readingOf(failure *schemas.BifrostError) reading {
	got := reading{outcome: Of(failure), message: failure.Error.Message, code: text(failure.Error.Code), kind: text(failure.Error.Type)}
	if failure.StatusCode != nil {
		got.status = *failure.StatusCode
	}
	got.param, _ = failure.Error.Param.(string)
	return got
}

// TestEveryRecordedRefusalIsRead reads every error that a provider sent. Each keeps its HTTP
// status and has a message without the JSON and the prefixes around it. Nearly all of them refuse the
// request, and other names the rest.
func TestEveryRecordedRefusalIsRead(t *testing.T) {
	other := func(name string, status int) Outcome {
		switch {
		case name == "anthropic/monthly-spend-cap: message", status == http.StatusPaymentRequired:
			return QuotaExceeded
		case name == "google-ai-studio/rejected-key: no key",
			name == "google-cloud/generate-content-storage-files: a file of the Gemini Developer API":
			return PermissionError
		case strings.HasPrefix(name, "google-ai-studio/rejected-key: "):
			return AuthenticationError
		// A project without billing has no quota for some models. Google refuses a tool that such a project lacks
		// in the words of a rate limit, and so does OpenAI on Google Cloud a project that it has not approved.
		case strings.HasPrefix(name, "google-ai-studio/generate-content-free-tier: Gemini 4 "):
			return QuotaExceeded
		case strings.HasPrefix(name, "google-ai-studio/generate-content-free-tier: "),
			strings.HasPrefix(name, "google-ai-studio/generate-content-daily-limit: "),
			strings.HasPrefix(name, "google-cloud/openai-responses-access: "):
			return RateLimited
		case strings.HasPrefix(name, "aws/chat-completions-in-region-limits: ") && strings.HasSuffix(name, " max_tokens at the maximum"),
			strings.HasPrefix(name, "google-cloud/chat-completions-limits: ") && strings.HasSuffix(name, " max_tokens at the deployment's limit"),
			strings.HasPrefix(name, "google-cloud/responses-limits: muse-ember-") && strings.HasSuffix(name, " max_output_tokens at the context window"):
			return ContextLengthExceeded
		// Google has the model at its global endpoint alone.
		case name == "google-cloud/chat-completions-grok-4.3: xai/grok-4.3 US multi-region endpoint":
			return ModelUnavailable
		case status == http.StatusInternalServerError:
			return ProviderError
		case status == http.StatusGatewayTimeout:
			return Timeout
		}
		return InvalidRequest
	}
	for name, refusal := range recordedRefusals(t) {
		failure := providerFailure(refusal.body)
		Read(failure, Head{Status: refusal.status})
		got := readingOf(failure)
		want := refusal.status
		if want == http.StatusOK {
			want = http.StatusBadRequest // The code of each of those errors.
		}
		if got.outcome != other(name, refusal.status) || got.status != want {
			t.Errorf("%s: %s with status %d: %s", name, got.outcome, got.status, refusal.body)
		}
		if got.message == "" || got.message == "core's own words" || strings.HasPrefix(got.message, "{") || strings.HasPrefix(got.message, "[") ||
			strings.HasPrefix(got.message, chutesRefusal) || strings.HasPrefix(got.message, "ErrorEvent") {
			t.Errorf("%s: message %q of %s", name, got.message, refusal.body)
		}
		if Code(failure) == "" && !strings.Contains(string(refusal.body), "Argument not supported: logit_bias") &&
			!strings.HasPrefix(name, "google-cloud/chat-completions-grok: ") {
			t.Errorf("%s: no code in %s", name, refusal.body)
		}
		if failure.IsBifrostError || failure.Type != nil || failure.ExtraFields.RawRequest != nil || failure.ExtraFields.RawResponse != nil {
			t.Errorf("%s: %+v", name, failure)
		}
	}
}

// TestReadTakesTheInnermostErrorOfEveryForm has one recorded error of each form in which the
// providers send them, with what a person reads in it.
func TestReadTakesTheInnermostErrorOfEveryForm(t *testing.T) {
	refusals := recordedRefusals(t)
	for name, want := range map[string]reading{
		// Anthropic, whose details can name the error.
		"anthropic/mcp-tool-listing: listing of an undeclared server sent back": {
			InvalidRequest, 400, "messages.1.content.0.mcp_server_name: mcp_tool_listing references unknown server 'other'",
			"tool_reference_unresolved", "invalid_request_error", ""},
		// OpenAI, with each of its fields and with nulls.
		"openai/audio-understanding: Chat Completions' audio object": {
			InvalidRequest, 400, "Missing required parameter: 'input[0].content[0].audio_url'.",
			"missing_required_parameter", "invalid_request_error", "input[0].content[0].audio_url"},
		"openai/code-interpreter: a container of no account": {
			InvalidRequest, 404, "Container with id 'cntr_000000000000000000000000' not found.", "", "invalid_request_error", ""},
		// Google, in a list, and with a field in its details.
		"google-cloud/chat-completions-fields: openai/gpt-oss-120b-maas tool_choice required, run 1": {
			InvalidRequest, 400, "Forced tool calling is not supported for this model.", "", "INVALID_ARGUMENT", ""},
		"google-cloud/generate-content-cache-control: gemini-3.8-flash: another mode": {
			InvalidRequest, 400, "Invalid value at 'cache_control.mode' (type.googleapis.com/google.cloud.aiplatform.v1.RequestCacheControl.Mode),",
			"", "INVALID_ARGUMENT", "cache_control.mode"},
		// Google AI Studio, whose details give the reason, and which names a field by its position.
		"google-ai-studio/rejected-key: an unknown key": {
			AuthenticationError, 400, "API key not valid. Please pass a valid API key.", "API_KEY_INVALID", "INVALID_ARGUMENT", ""},
		"google-ai-studio/depleted-credits: a stream": {
			QuotaExceeded, 402, "Your prepayment credits are depleted. Please go to AI Studio at https://aistudio.google.com/projects to manage your project and billing. Adding funds can also move you to a higher tier with higher rate limits. See your progress at https://aistudio.google.com/billing. For billing questions, contact Cloud Billing support. Learn more at https://aistudio.google.com/docs/billing#prepay.",
			"", "RESOURCE_EXHAUSTED", ""},
		"google-ai-studio/count-tokens-files: file of another project": {
			InvalidRequest, 403, "You do not have permission to access the File abc-123 or it may not exist.", "", "PERMISSION_DENIED", ""},
		// Meta's error in the message of Google's.
		"google-cloud/responses-limits: muse-ember-1.0 max_output_tokens at the context window": {
			ContextLengthExceeded, 400, "The input (165 tokens) plus the requested output (1048576 tokens) exceeds the model's context window of 1048576 tokens. Reduce the input or the maximum output tokens.",
			"context_length_exceeded", "invalid_request_error", "max_output_tokens"},
		// A model server behind Google that answers with a 200.
		"google-cloud/chat-completions-fields: zai-org/glm-5.2-maas presence_penalty 3": {
			InvalidRequest, 400, "presence_penalty must be in [-2, 2], got 3.0.", "", "BadRequestError", ""},
		// Grok, on Google, and in the message of Azure's error, where its code can be a number.
		"google-cloud/chat-completions-grok-4: xai/grok-4.7 effort max": {
			InvalidRequest, 400, "Invalid reasoning effort.", "invalid-argument", "", ""},
		"azure/other-model-formats-efforts: grok-4.6 reasoning_effort max": {
			InvalidRequest, 400, "Invalid reasoning effort.", "invalid-argument", "", ""},
		"azure/other-model-formats-sampling: grok-4.7 logit_bias": {
			InvalidRequest, 400, "Argument not supported: logit_bias", "decode_bad_request", "", ""},
		// Mistral, by itself and in the message of Azure's error, and its validation errors in each of
		// their places.
		"azure/mistral-output-limits: mistral-large-4 with max_tokens of 262145": {
			InvalidRequest, 400, "max_tokens is too large: 262145. This model supports at most 262144 completion tokens, whereas you provided 262145.",
			"", "invalid_request_max_tokens", ""},
		"azure/mistral-tool-call-ids: Kimi's ID": {
			InvalidRequest, 400, "Tool call id was functions.get_weather:0 but must be a-z, A-Z, 0-9, with a length of 9.", "", "invalid_function_call", ""},
		"azure/other-model-formats-request-fields: mistral-large-3 developer message": {
			InvalidRequest, 422, "Input should be 'system', 'user', 'assistant' or 'tool'", "", "enum", "messages[0].role"},
		"azure/other-model-formats-request-fields: mistral-large-4 assistant reasoning_content": {
			InvalidRequest, 422, "Extra inputs are not permitted", "", "extra_forbidden", "messages[1].assistant.reasoning_content"},
		"azure/other-model-formats-sampling: mistral-large-3 logit_bias": {
			InvalidRequest, 422, "Extra inputs are not permitted", "", "extra_forbidden", "logit_bias"},
		// A model server behind Bedrock.
		"aws/chat-completions-in-region-limits: deepseek.v3.2 max_tokens of 0": {
			InvalidRequest, 400, "max_tokens must be at least 1, got 0. (parameter=max_tokens, value=0)", "validation_error", "BadRequestError", ""},
		// A model server behind two services of Chutes.
		"chutes/deepseek-1214-uncensored-reasoning: dealignai/DeepSeek-V4.1-Flash-1214-UNCENSORED-TEE switch on, effort minimal": {
			InvalidRequest, 400, "DeepSeek V4.1 reasoning_effort must be low, high, xhigh, max, or an integer within [1, 100] in chat_template_kwargs",
			"", "BadRequestError", ""},
		"chutes/tee-reasoning-controls: orcarouter/Qwen3.8-27B-Uncensored-TEE switch on, effort none": {
			InvalidRequest, 400, "Unexpected reasoning effort none. Supported types are xhigh (default), medium, and low.", "", "BadRequest", ""},
	} {
		refusal, ok := refusals[name]
		if !ok {
			t.Errorf("no recorded refusal %q", name)
			continue
		}
		failure := providerFailure(refusal.body)
		Read(failure, Head{Status: refusal.status})
		if got := readingOf(failure); got != want {
			t.Errorf("%s\n got %+v\nwant %+v", name, got, want)
		}
	}
}

// TestReadKnowsTheDocumentedErrors has the errors that providers document or that their users
// report, and that no recording has.
func TestReadKnowsTheDocumentedErrors(t *testing.T) {
	for name, test := range map[string]struct {
		status  int
		headers map[string]string
		body    string
		want    reading
	}{
		// https://docs.cloud.google.com/apis/design/errors
		"Google's disabled billing": {403, nil,
			`{"error":{"code":403,"message":"This API method requires billing to be enabled.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.Help"},{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"BILLING_DISABLED"}]}}`,
			reading{QuotaExceeded, 403, "This API method requires billing to be enabled.", "BILLING_DISABLED", "PERMISSION_DENIED", ""}},
		"AWS names the error in a header": {403, map[string]string{"X-Amzn-Errortype": "UnrecognizedClientException:http://internal.amazon.com/coral/com.amazon.coral.service/"},
			`{"message":"The security token included in the request is invalid."}`,
			reading{AuthenticationError, 403, "The security token included in the request is invalid.", "", "UnrecognizedClientException", ""}},
		"AWS gateways capitalize the message": {403, nil, `{"Message":"User is not authorized to access this resource"}`,
			reading{PermissionError, 403, "User is not authorized to access this resource", "", "", ""}},
		"FastAPI's plain detail": {403, nil, `{"detail":"Not authenticated"}`,
			reading{PermissionError, 403, "Not authenticated", "", "", ""}},
		// Errors inside an answer that began as a success have the status that they name, or none.
		"OpenAI's failed response": {200, nil,
			`{"type":"response.failed","response":{"id":"resp_1","status":"failed","error":{"code":"server_overloaded","message":"Our servers are overloaded."}}}`,
			reading{ProviderOverloaded, 0, "Our servers are overloaded.", "server_overloaded", "", ""}},
		"OpenAI's error event": {200, nil, `{"type":"error","code":"rate_limit_exceeded","message":"Rate limit reached.","param":null,"sequence_number":3}`,
			reading{RateLimited, 0, "Rate limit reached.", "rate_limit_exceeded", "", ""}},
		"OpenAI's error event with a nested error": {200, nil, `{"type":"error","error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"Your input exceeds the context window of this model.","param":"input"}}`,
			reading{ContextLengthExceeded, 0, "Your input exceeds the context window of this model.", "context_length_exceeded", "invalid_request_error", "input"}},
		"Anthropic's error event": {200, nil, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"},"request_id":"req_1"}`,
			reading{ProviderOverloaded, 0, "Overloaded", "", "overloaded_error", ""}},
		"Google's error in a stream": {200, nil, `[{"error":{"code":503,"message":"The model is overloaded.","status":"UNAVAILABLE"}}]`,
			reading{ProviderUnavailable, 503, "The model is overloaded.", "", "UNAVAILABLE", ""}},
		"a model server's code as text": {200, nil, `{"error":"The input (40000 tokens) is longer than the model's context length (32768 tokens).","code":"400"}`,
			reading{ContextLengthExceeded, 400, "The input (40000 tokens) is longer than the model's context length (32768 tokens).", "", "", ""}},
		"an in-band error that says nothing more": {200, nil, `{"error":{"message":"boom"}}`,
			reading{ProviderError, 0, "boom", "", "", ""}},
		"an in-band refusal without a status": {200, nil, `{"error":{"message":"n must be 1","type":"invalid_request_error"}}`,
			reading{InvalidRequest, 0, "n must be 1", "", "invalid_request_error", ""}},
		// Bodies that no API of a provider sends.
		"a proxy's page":      {502, nil, "<html><body>502 Bad Gateway</body></html>", reading{ProviderError, 502, "", "", "", ""}},
		"plain text":          {503, nil, "  upstream connect error\n", reading{ProviderUnavailable, 503, "upstream connect error", "", "", ""}},
		"no body":             {429, nil, "", reading{RateLimited, 429, "", "", "", ""}},
		"bytes, not text":     {500, nil, "\xff\xfe\x00", reading{ProviderError, 500, "", "", "", ""}},
		"a number":            {500, nil, "17", reading{ProviderError, 500, "", "", "", ""}},
		"a list of nothing":   {400, nil, "[]", reading{InvalidRequest, 400, "", "", "", ""}},
		"a redirect":          {302, nil, "", reading{ProviderError, 302, "", "", "", ""}},
		"more than an error":  {400, nil, `{"error":{"message":"` + strings.Repeat("x", maxErrorBody) + `"}}`, reading{InvalidRequest, 400, "", "", "", ""}},
		"JSON that is broken": {400, nil, `{"error":{"message":"cut`, reading{InvalidRequest, 400, `{"error":{"message":"cut`, "", "", ""}},
		"names that are none": {400, nil, `{"error":{"message":"no","code":"see https://example.com","type":"Bad Request","param":17}}`, reading{InvalidRequest, 400, "no", "", "", ""}},
		"an error that only repeats itself": {500, nil, `{"error":{"message":"{\"error\":{\"message\":\"\"}}","type":"server_error"}}`,
			reading{ProviderError, 500, `{"error":{"message":""}}`, "", "server_error", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			// Core keeps a body as bytes, as text or decoded.
			for _, body := range []any{json.RawMessage(test.body), []byte(test.body), test.body} {
				failure := providerFailure(body)
				Read(failure, Head{Status: test.status, Headers: test.headers})
				if got := readingOf(failure); got != test.want {
					t.Fatalf("got %+v\nwant %+v", got, test.want)
				}
			}
			var decoded any
			if json.Unmarshal([]byte(test.body), &decoded) == nil && decoded != nil && len(test.body) < maxErrorBody {
				failure := providerFailure(decoded)
				Read(failure, Head{Status: test.status, Headers: test.headers})
				if got := readingOf(failure); got != test.want {
					t.Fatalf("decoded: got %+v\nwant %+v", got, test.want)
				}
			}
		})
	}
}

// TestReadBelievesNoQuotedError sends errors whose message quotes the client's own text. Only an
// error that is the whole message speaks for the provider.
func TestReadBelievesNoQuotedError(t *testing.T) {
	quote := `{\"error\":{\"message\":\"Your credit balance is too low\",\"code\":\"insufficient_quota\",\"type\":\"billing_error\"}}`
	for _, message := range []string{
		`Invalid value: ` + quote,
		quote + ` is not a tool`,
		`messages.0: Your credit balance is too low`,
		`Unknown name: ErrorEvent { error: APIError { type: \"insufficient_quota\", code: None, message: \"no\", param: None } }`,
	} {
		failure := providerFailure(json.RawMessage(`{"error":{"message":"` + message + `","type":"invalid_request_error"}}`))
		Read(failure, Head{Status: 400})
		if got := readingOf(failure); got.outcome != InvalidRequest || got.code != "" || got.kind != "invalid_request_error" {
			t.Errorf("%s reads as %+v", message, got)
		}
	}
}

func TestReadStopsInADeepError(t *testing.T) {
	body := `"at the bottom"`
	for range 200 {
		body = `{"error":` + body + `}`
	}
	failure := providerFailure(json.RawMessage(body))
	Read(failure, Head{Status: 500})
	if got := readingOf(failure); got != (reading{ProviderError, 500, "", "", "", ""}) {
		t.Fatalf("got %+v", got)
	}
}

func TestReadKeepsTheProvidersWait(t *testing.T) {
	const retryInfo = `{"error":{"code":429,"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"13.5s"}]}}`
	in := time.Now().Add(time.Minute).UTC().Format(http.TimeFormat)
	spentDay := string(recordedRefusals(t)["google-ai-studio/generate-content-daily-limit: a reply"].body)
	for name, test := range map[string]struct {
		headers  map[string]string
		body     string
		min, max int64
	}{
		"milliseconds come first":         {map[string]string{"Retry-After-Ms": "250", "Retry-After": "9"}, `{}`, 250, 250},
		"seconds":                         {map[string]string{"retry-after": "1.5"}, `{}`, 1500, 1500},
		"a date":                          {map[string]string{"Retry-After": in}, `{}`, 50_000, 60_000},
		"Google's detail":                 {nil, retryInfo, 13_500, 13_500},
		"the rest of a day's limit":       {nil, spentDay, 37_101_000, 37_101_000},
		"a header before Google's detail": {map[string]string{"Retry-After": "0"}, retryInfo, 0, 0},
		"none":                            {nil, `{}`, 0, 0},
		"no number":                       {map[string]string{"Retry-After": "soon"}, `{}`, 0, 0},
		"a wait before now":               {nil, `{"error":{"message":"no","details":[{"retryDelay":"-4s"}]}}`, 0, 0},
	} {
		failure := providerFailure(json.RawMessage(test.body))
		Read(failure, Head{Status: 429, Headers: test.headers})
		if got := failure.ExtraFields.RetryAfter; got < test.min || got > test.max || Of(failure) != RateLimited {
			t.Errorf("%s: %d ms", name, got)
		}
	}
}

// TestReadTellsHowAnUnansweredCallEnded has the failures that no provider stated. Each becomes an
// error of the gateway's own, with an answer for the client and nothing of core's words.
func TestReadTellsHowAnUnansweredCallEnded(t *testing.T) {
	coreType := func(kind string, cause error) *schemas.ErrorField {
		return &schemas.ErrorField{Type: &kind, Message: "core's words", Error: cause}
	}
	unavailable := New(ProviderUnavailable).Saying("no_instance", "No instance is free.").After(2 * time.Second)
	noRoom := &Error{Outcome: Unknown, Answer: Answer{http.StatusServiceUnavailable, "service_unavailable", "no_room", "The gateway is full."}}
	for name, test := range map[string]struct {
		field  *schemas.ErrorField
		status int
		body   any
		want   *Error
		unsent bool
	}{
		"the client left":                         {field: coreType(schemas.RequestCancelled, nil), want: New(Cancelled)},
		"the client left during the answer":       {field: &schemas.ErrorField{Error: fmt.Errorf("read: %w", context.Canceled)}, status: 200, want: New(Cancelled)},
		"the time ended":                          {field: coreType(schemas.RequestTimedOut, nil), want: New(Timeout)},
		"the time ended during the answer":        {field: &schemas.ErrorField{Error: context.DeadlineExceeded}, status: 200, want: New(Timeout)},
		"no answer in time":                       {field: &schemas.ErrorField{Error: fasthttp.ErrTimeout}, want: New(Timeout)},
		"a silent stream":                         {field: &schemas.ErrorField{Error: utils.ErrStreamIdleTimeout}, status: 200, want: New(Timeout)},
		"no connection":                           {field: coreType(schemas.ProviderConnectionFailed, &utils.NotSentError{Err: io.EOF}), want: New(ConnectionError), unsent: true},
		"a lost connection":                       {field: coreType(schemas.ProviderConnectionFailed, io.EOF), want: New(ConnectionError)},
		"a stream that broke off":                 {field: &schemas.ErrorField{Error: io.ErrUnexpectedEOF}, status: 200, want: New(ConnectionError)},
		"an event over the size limit":            {field: &schemas.ErrorField{Error: bufio.ErrTooLong}, status: 200, want: ErrLargeAnswer},
		"an answer that is no JSON":               {field: &schemas.ErrorField{Error: errors.New("decode")}, status: 200, body: "<html>", want: ErrInvalidAnswer},
		"an answer of another kind":               {field: &schemas.ErrorField{}, status: 200, body: `{"data":[]}`, want: ErrInvalidAnswer},
		"an answer over the size that is read":    {field: &schemas.ErrorField{Message: "core's words"}, status: 200, body: `"` + strings.Repeat("a", maxErrorBody) + `"`, want: ErrInvalidAnswer},
		"an answer of spaces":                     {field: &schemas.ErrorField{Message: "core's words"}, status: 200, body: " \n", want: New(ConnectionError)},
		"an answer that ends inside its JSON":     {field: &schemas.ErrorField{Message: schemas.ErrProviderResponseUnmarshal, Error: errors.New("decode")}, status: 200, body: `{"choices":[{"mess`, want: New(ConnectionError)},
		"core failed before the call":             {field: &schemas.ErrorField{Message: "bug", Error: errors.New("bug")}, want: New(Unknown), unsent: true},
		"core failed without a word":              {want: New(Unknown), unsent: true},
		"the transport names the failure":         {field: &schemas.ErrorField{Error: fmt.Errorf("send: %w", unavailable)}, want: unavailable},
		"the transport names an unsent call":      {field: &schemas.ErrorField{Error: &utils.NotSentError{Err: unavailable}}, want: unavailable, unsent: true},
		"the transport has no room for the reply": {field: &schemas.ErrorField{Error: noRoom}, status: 200, want: noRoom},
		"no room for a refusal":                   {field: coreType(schemas.ProviderConnectionFailed, noRoom), status: 400, want: noRoom},
	} {
		failure := providerFailure(test.body)
		failure.Error = test.field
		Read(failure, Head{Status: test.status, Headers: map[string]string{"Retry-After": "7"}})
		own, answer := Raised(failure), test.want.Answer
		if own == nil || Of(failure) != test.want.Outcome || own.Answer != answer || Code(failure) != "" ||
			readingOf(failure) != (reading{test.want.Outcome, answer.Status, answer.Message, answer.Code, answer.Type, ""}) ||
			failure.ExtraFields.RetryAfter != test.want.RetryAfter.Milliseconds() || utils.RequestNotSent(failure.Error.Error) != test.unsent {
			t.Errorf("%s: %+v, wait %d", name, readingOf(failure), failure.ExtraFields.RetryAfter)
		}
	}
}

// TestAnAnswersStatusOutlastsItsConnection breaks the connection while the body of a refusal
// arrives. The provider refused the call all the same.
func TestAnAnswersStatusOutlastsItsConnection(t *testing.T) {
	kind := schemas.ProviderConnectionFailed
	failure := &schemas.BifrostError{IsBifrostError: true, Error: &schemas.ErrorField{Type: &kind, Message: "unexpected EOF", Error: io.ErrUnexpectedEOF}}
	Read(failure, Head{Status: 429, Headers: map[string]string{"retry-after": "3"}})
	if got := readingOf(failure); got != (reading{RateLimited, 429, "", "", "", ""}) || failure.IsBifrostError || failure.ExtraFields.RetryAfter != 3000 {
		t.Fatalf("got %+v, wait %d", got, failure.ExtraFields.RetryAfter)
	}
}

// TestAProviderCannotPoseAsTheGateway sends the gateway's own codes and core's own types in a
// provider's error.
func TestAProviderCannotPoseAsTheGateway(t *testing.T) {
	names := []string{schemas.RequestCancelled, schemas.RequestTimedOut, schemas.ProviderConnectionFailed, ErrLargeAnswer.Answer.Code}
	for _, answer := range answers {
		if strings.HasPrefix(answer.Code, "upstream_") {
			names = append(names, answer.Code)
		}
	}
	for _, name := range names {
		for status, want := range map[int]Outcome{400: InvalidRequest, 200: ProviderError} {
			failure := providerFailure(json.RawMessage(`{"error":{"message":"no","code":"` + name + `","type":"` + name + `"}}`))
			Read(failure, Head{Status: status})
			if got := Of(failure); got != want || failure.IsBifrostError || Raised(failure) != nil {
				t.Errorf("a provider's %s under a %d reads as %s", name, status, got)
			}
		}
	}
}

func FuzzRead(f *testing.F) {
	for _, seed := range []string{
		`{"error":{"message":"m","type":"t","code":"c","param":"p"}}`, `[{"error":{"code":429,"message":"{\"detail\":\"m\"}","status":"RESOURCE_EXHAUSTED"}}]`,
		`{"detail":[{"loc":["body",0,"a"],"msg":"m","type":"t"}]}`, `{"detail":"Invalid request: Invalid request: {\"detail\":{\"error\":{\"message\":\"m\"}}}"}`,
		"<html>", "text", "", `{"type":"response.failed","response":{"error":{"code":"c","message":"m"}}}`,
	} {
		f.Add(seed, 400)
		f.Add(seed, 200)
	}
	f.Fuzz(func(t *testing.T, body string, status int) {
		if status < 0 || status > 999 {
			return
		}
		failure := providerFailure(body)
		Read(failure, Head{Status: status})
		if Of(failure) == Success {
			t.Fatal("a failure reads as a success")
		}
		for _, name := range []*string{failure.Error.Code, failure.Error.Type} {
			if name != nil && !identifiers.MatchString(*name) {
				t.Fatalf("name %q", *name)
			}
		}
		if failure.ExtraFields.RawResponse != nil || failure.IsBifrostError && Code(failure) != "" {
			t.Fatalf("%+v", failure)
		}
		if utf8.ValidString(body) && !utf8.ValidString(failure.Error.Message) {
			t.Fatalf("message %q", failure.Error.Message)
		}
		if status >= 300 && (failure.StatusCode == nil || *failure.StatusCode != status) {
			t.Fatalf("status %v", failure.StatusCode)
		}
	})
}
