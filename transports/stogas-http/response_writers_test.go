package stogashttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

type retryableBillingTestError struct{ delay time.Duration }

func (e retryableBillingTestError) Error() string             { return billing.ErrRateLimit.Error() }
func (e retryableBillingTestError) Unwrap() error             { return billing.ErrRateLimit }
func (e retryableBillingTestError) RetryAfter() time.Duration { return e.delay }

func TestBillingRefusalsTellClientsWhenToRetry(t *testing.T) {
	for _, tc := range []struct {
		name, retry string
		err         error
		want        []string
	}{
		{"hold-back", "", retryableBillingTestError{25 * time.Millisecond}, []string{"1", "2"}},
		{"one second", "", retryableBillingTestError{time.Second}, []string{"1", "2"}},
		{"just over a second", "", retryableBillingTestError{time.Second + time.Nanosecond}, []string{"2", "3"}},
		{"under a minute", "", retryableBillingTestError{59 * time.Second}, []string{"59", "60"}},
		{"a minute", "", retryableBillingTestError{59*time.Second + time.Millisecond}, []string{"60"}},
		{"over a minute", "false", retryableBillingTestError{90 * time.Second}, []string{"90"}},
		{"no wait", "false", billing.ErrRateLimit, []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			// Each wait of a spread is missed by all 64 draws with chance 2⁻⁶⁴.
			for range 64 {
				ctx := newTestRequest(t)
				s := &Server{}
				s.writeBillingError(ctx, fmt.Errorf("internal detail: %w", tc.err))
				header := ctx.writer.Header()
				if testResponse(ctx).Code != 429 || header.Get("X-Should-Retry") != tc.retry {
					t.Fatalf("response = %d %s, X-Should-Retry = %q", testResponse(ctx).Code, testResponse(ctx).Body.Bytes(), header.Get("X-Should-Retry"))
				}
				seen[header.Get("Retry-After")] = true
				var body struct {
					Error struct{ Code, Type, Message string }
				}
				if err := json.Unmarshal(testResponse(ctx).Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body.Error.Code != "rate_limit_exceeded" || body.Error.Type != "rate_limit_error" || body.Error.Message != billing.ErrRateLimit.Message {
					t.Fatalf("wrong public error: %s", testResponse(ctx).Body.Bytes())
				}
			}
			want := map[string]bool{}
			for _, value := range tc.want {
				want[value] = true
			}
			if !maps.Equal(seen, want) {
				t.Fatalf("Retry-After values = %v, want %v", seen, tc.want)
			}
		})
	}
}

func TestWriteProviderErrorTellsClientsWhenToRetry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		headers   map[string]string
		err       *schemas.BifrostError
		want      []string
		wantRetry string
	}{
		{"rate limit", map[string]string{"Retry-After": "7"}, testBifrostError(http.StatusTooManyRequests, "slow down", "rate_limit_error", ""), []string{"7", "8"}, ""},
		{"milliseconds", map[string]string{"retry-after-ms": "250", "Retry-After": "9"}, testBifrostError(http.StatusTooManyRequests, "slow down", "rate_limit_error", ""), []string{"1", "2"}, ""},
		{"overloaded for over a minute", map[string]string{"Retry-After": "90"}, testBifrostError(529, "overloaded", "overloaded_error", ""), []string{"90"}, "false"},
		{"no wait", map[string]string{"Retry-After": "0"}, testBifrostError(http.StatusServiceUnavailable, "unavailable", "", ""), []string{""}, ""},
		{"overload until a past date", map[string]string{"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, testBifrostError(529, "overloaded", "overloaded_error", ""), []string{""}, ""},
		{"invalid delay", map[string]string{"Retry-After": "soon"}, testBifrostError(http.StatusServiceUnavailable, "unavailable", "", ""), []string{""}, ""},
		{"request error", map[string]string{"Retry-After": "7"}, testBifrostError(http.StatusBadRequest, "bad request", "invalid_request_error", ""), []string{""}, ""},
		{"rejected credential", map[string]string{"Retry-After": "7"}, testBifrostError(http.StatusUnauthorized, "bad key", "authentication_error", ""), []string{""}, "false"},
		{"exhausted quota", map[string]string{"Retry-After": "7"}, testBifrostError(http.StatusTooManyRequests, "quota", "", "insufficient_quota"), []string{""}, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			for range 64 {
				ctx := newTestRequest(t)
				bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				bifrostCtx.SetValue(schemas.BifrostContextKeyProviderResponseHeaders, tc.headers)
				(&Server{}).writeProviderError(ctx, nil, bifrostCtx, tc.err)
				header := ctx.writer.Header()
				if header.Get("X-Should-Retry") != tc.wantRetry {
					t.Fatalf("X-Should-Retry = %q", header.Get("X-Should-Retry"))
				}
				seen[header.Get("Retry-After")] = true
			}
			want := map[string]bool{}
			for _, value := range tc.want {
				want[value] = true
			}
			if !maps.Equal(seen, want) {
				t.Fatalf("Retry-After values = %v, want %v", seen, tc.want)
			}
		})
	}
}

func TestPublicBifrostErrorNamesAProviderRetirementAsTheCatalogDoes(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  *schemas.BifrostError
	}{
		{"Groq under 400", testBifrostError(http.StatusBadRequest, "The model `mixtral-8x7b-32768` has been decommissioned and is no longer supported.", "invalid_request_error", "model_decommissioned")},
		{"Azure under 410", testBifrostError(http.StatusGone, "The model associated with the deployment is deprecated and no longer available.", "", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, payload := publicBifrostError(tc.err)
			errorObject := publicErrorObject(t, payload)
			if status != http.StatusBadRequest || errorObject["code"] != "model_retired" || errorObject["type"] != "invalid_request_error" ||
				errorObject["message"] != "The provider retired the requested model. Choose another model." {
				t.Fatalf("status = %d, error = %#v", status, errorObject)
			}
		})
	}
}

func TestPublicBifrostErrorKeepsProviderLimitAndPolicyDetails(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      *schemas.BifrostError
		wantCode any
	}{
		// Claude names no code, so the error gets OpenAI's for the condition, on which agents compact.
		{"prompt too long", testBifrostError(http.StatusBadRequest, "prompt is too long: 215000 tokens > 200000 maximum", "invalid_request_error", ""), "context_length_exceeded"},
		{"OpenAI cyber policy on 403", testBifrostError(http.StatusForbidden, "Request blocked by cyber policy.", "", "cyber_policy"), "cyber_policy"},
		{"OpenAI cyber policy inside a stream", testBifrostError(0, "Request blocked by cyber policy.", "", "cyber_policy"), "cyber_policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, payload := publicBifrostError(tc.err)
			errorObject := publicErrorObject(t, payload)
			if status != http.StatusBadRequest || errorObject["code"] != tc.wantCode || errorObject["message"] != tc.err.Error.Message {
				t.Fatalf("status = %d, error = %#v", status, errorObject)
			}
		})
	}
}

// The gateway leaves the length of a tool's or an output schema's name to the provider, so a client
// must read the limit in the provider's refusal, with a managed credential too (capture
// openai/tool-name-length).
func TestClientReadsTheProvidersNameLimit(t *testing.T) {
	data, err := os.ReadFile("../stogas/testdata/provider/openai/tool-name-length.json")
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Exchanges []struct {
			Name     string `json:"name"`
			Response struct {
				Status int `json:"status"`
				Body   struct {
					Error struct {
						Message string `json:"message"`
					} `json:"error"`
				} `json:"body"`
			} `json:"response"`
		} `json:"exchanges"`
	}
	if err := json.Unmarshal(data, &capture); err != nil {
		t.Fatal(err)
	}
	refusals := 0
	for _, exchange := range capture.Exchanges {
		if exchange.Response.Status != http.StatusBadRequest {
			continue
		}
		refusals++
		said := exchange.Response.Body.Error.Message
		status, payload := publicBifrostError(testBifrostError(http.StatusBadRequest, said, "invalid_request_error", ""))
		if message := publicErrorObject(t, payload)["message"]; status != http.StatusBadRequest || said == "" || message != said {
			t.Errorf("%s: the client gets %d %q, the provider said %q", exchange.Name, status, message, said)
		}
	}
	if refusals == 0 {
		t.Fatal("the capture holds no refusal")
	}
}

// Claude's refusal of changed reasoning history names its own message positions and a setting
// that neither API has, so the client reads what it can do, with either kind of credential.
func TestPublicProviderErrorSaysHowToRecoverRefusedReasoningHistory(t *testing.T) {
	refusal := testBifrostError(http.StatusBadRequest, "messages.5.content.0: Invalid `signature` in `thinking` block. The block is bound to a different conversation. "+
		"Remove the block, or set `thinking.block_binding.prefix_mismatch_behavior` to \"drop_block\". That setting requires the `thinking-binding-controls-2026-08-01` value in the `anthropic-beta` header.",
		"invalid_request_error", "")
	for _, use := range []providerMessageUse{filterProviderMessage, passProviderMessage, withholdProviderMessage} {
		status, payload := publicProviderError(refusal, use, false)
		if errorObject := publicErrorObject(t, payload); status != http.StatusBadRequest || errorObject["type"] != "invalid_request_error" || errorObject["message"] != reasoningHistoryRefused {
			t.Fatalf("use %d: status = %d, error = %#v", use, status, errorObject)
		}
	}
	// A Messages client gets Claude's own words, on which Claude Code drops its earlier thinking and
	// sends the request again.
	for _, use := range []providerMessageUse{filterProviderMessage, passProviderMessage} {
		if _, payload := publicProviderError(refusal, use, true); publicErrorObject(t, payload)["message"] != refusal.Error.Message {
			t.Fatalf("use %d: error = %#v", use, payload)
		}
	}
	// A signature that Claude cannot read is another failure and keeps Anthropic's words.
	tampered := testBifrostError(http.StatusBadRequest, "messages.1.content.0: Invalid `signature` in `thinking` block.", "invalid_request_error", "")
	if _, payload := publicBifrostError(tampered); publicErrorObject(t, payload)["message"] != tampered.Error.Message {
		t.Fatalf("error = %#v", payload)
	}
}

// A provider's words about the customer's own account are the customer's to
// read, so a call with their credential carries them where a managed account's
// refusal names nothing.
func TestProviderErrorCarriesProviderWordsForACustomerCredential(t *testing.T) {
	const keyMessage = "Incorrect API key provided: sk-proj-****abcd. You can find your API key at https://platform.openai.com/account/api-keys."
	long := strings.Repeat("é", maxProviderMessageBytes)
	gatewayMade := testBifrostError(http.StatusBadRequest, "failed to marshal the internal request", "invalid_request_error", "")
	gatewayMade.IsBifrostError = true
	for _, tc := range []struct {
		name        string
		err         *schemas.BifrostError
		customer    bool
		wantStatus  int
		wantCode    any
		wantMessage string
	}{
		{"customer credential refused", testBifrostError(http.StatusUnauthorized, keyMessage, "invalid_request_error", "invalid_api_key"), true,
			http.StatusFailedDependency, "upstream_authentication_failed", "The configured provider credential was rejected: " + keyMessage},
		{"managed credential refused", testBifrostError(http.StatusUnauthorized, keyMessage, "invalid_request_error", "invalid_api_key"), false,
			http.StatusFailedDependency, "upstream_authentication_failed", "The configured provider credential was rejected"},
		{"customer rate limit", testBifrostError(http.StatusTooManyRequests, "Rate limit reached for gpt-5 in organization org-1 on tokens per min (TPM): Limit 30000.", "", ""), true,
			http.StatusTooManyRequests, "upstream_rate_limit_error", "The upstream provider rate limit was exceeded: Rate limit reached for gpt-5 in organization org-1 on tokens per min (TPM): Limit 30000."},
		{"customer message with a withheld word", testBifrostError(http.StatusBadRequest, "The stack of tool definitions is invalid.", "invalid_request_error", ""), true,
			http.StatusBadRequest, nil, "The stack of tool definitions is invalid."},
		{"managed message with a withheld word", testBifrostError(http.StatusBadRequest, "The stack of tool definitions is invalid.", "invalid_request_error", ""), false,
			http.StatusBadRequest, nil, "Invalid request"},
		{"customer message over the bound", testBifrostError(http.StatusBadRequest, long, "invalid_request_error", ""), true,
			http.StatusBadRequest, nil, strings.Repeat("é", maxProviderMessageBytes/2) + "…"},
		{"gateway's own failure", gatewayMade, true,
			http.StatusBadRequest, nil, "Invalid request"},
		// No holder of an API key learns the provider credential behind it.
		{"customer refusal that repeats the credential", testBifrostError(http.StatusUnauthorized, "Invalid API key: "+testProviderSecret, "", "invalid_api_key"), true,
			http.StatusFailedDependency, "upstream_authentication_failed", "The configured provider credential was rejected"},
		{"customer message that repeats the credential", testBifrostError(http.StatusBadRequest, "Unknown header value "+testProviderSecret, "invalid_request_error", ""), true,
			http.StatusBadRequest, nil, "Invalid request"},
		{"managed message that repeats the credential", testBifrostError(http.StatusBadRequest, "Unknown header value "+testProviderSecret, "invalid_request_error", ""), false,
			http.StatusBadRequest, nil, "Invalid request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			byok := billing.ManagedUpstreamByok
			if tc.customer {
				byok = "byok_1"
			}
			state := &stogas.State{Authorization: &billing.Authorization{UpstreamByok: byok, UpstreamByokSecret: testProviderSecret}}
			status, payload := publicProviderError(tc.err, providerMessageUseFor(state, tc.err), false)
			errorObject := publicErrorObject(t, payload)
			if status != tc.wantStatus || errorObject["code"] != tc.wantCode || errorObject["message"] != tc.wantMessage {
				t.Fatalf("status = %d, error = %#v", status, errorObject)
			}
		})
	}
}

const testProviderSecret = "sk-test-0123456789abcdef"

// An error that a provider's call caused names the provider, and one that the gateway made
// itself names none, so a client tells an upstream failure from the gateway's own.
func TestProviderErrorsNameTheProvider(t *testing.T) {
	gatewayMade := func(err *schemas.BifrostError) *schemas.BifrostError {
		err.IsBifrostError = true
		return err
	}
	for _, tc := range []struct {
		name         string
		err          *schemas.BifrostError
		customer     bool
		wantStatus   int
		wantType     string
		wantCode     any
		wantMessage  string
		wantProvider bool
	}{
		{"provider refusal", testBifrostError(http.StatusBadRequest, "Unsupported value: 'temperature'.", "invalid_request_error", "unsupported_value"), false,
			http.StatusBadRequest, "invalid_request_error", "unsupported_value", "Unsupported value: 'temperature'.", true},
		{"provider credential refusal", testBifrostError(http.StatusUnauthorized, "bad key", "authentication_error", ""), false,
			http.StatusFailedDependency, "upstream_error", "upstream_authentication_failed", "The configured provider credential was rejected", true},
		{"core's own validation", gatewayMade(testBifrostError(http.StatusBadRequest, "messages.0.content is required", "invalid_request_error", "")), false,
			http.StatusBadRequest, "invalid_request_error", nil, "messages.0.content is required", false},
		{"timeout policy", requestTimeoutError(), false,
			http.StatusGatewayTimeout, schemas.RequestTimedOut, "request_timeout", "The response timed out. Generation may continue and be billed.", false},
		{"invalid provider reply", stogas.UpstreamProtocolError(stogas.ErrProviderExecutionMismatch), false,
			http.StatusBadGateway, "upstream_error", "upstream_execution_invalid", "The provider reported that it ran the request differently from its deployment.", true},
		// A provider cannot word the gateway's own codes.
		{"provider that sends a gateway code", testBifrostError(http.StatusBadGateway, "internal host 10.0.0.7 failed", "", "upstream_response_invalid"), false,
			http.StatusBadGateway, "upstream_error", "upstream_response_invalid", "The provider's response broke the format of its API.", true},
		{"managed server error", testBifrostError(http.StatusInternalServerError, "stack trace at internal host", "api_error", ""), false,
			http.StatusInternalServerError, "upstream_error", nil, "Upstream provider error", true},
		// A server error can name the provider's internals, whoever's credential the call used.
		{"customer server error", testBifrostError(http.StatusInternalServerError, "stack trace at internal host", "api_error", ""), true,
			http.StatusInternalServerError, "upstream_error", nil, "Upstream provider error", true},
		{"server failure that Chutes sends as a refusal", testBifrostError(http.StatusBadRequest,
			"An error occurred in model serving, error message is: [grammar validation or compilation failed: sandbox grammar compile timed out]", "invalid_request_error", "invalid_parameter_error"), false,
			http.StatusServiceUnavailable, "upstream_error", "upstream_capacity_unavailable", "Provider temporarily unavailable.", true},
		{"Claude's output filter", testBifrostError(http.StatusBadRequest, "Output blocked by content filtering policy", "invalid_request_error", ""), false,
			http.StatusBadRequest, "invalid_request_error", "content_filter", "Output blocked by content filtering policy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			byok := billing.ManagedUpstreamByok
			if tc.customer {
				byok = "byok_1"
			}
			state := &stogas.State{Pair: stogas.Pair{
				Resolution:    &catalog.ResolvedRequest{Provider: "anthropic"},
				Authorization: &billing.Authorization{UpstreamByok: byok, UpstreamByokSecret: testProviderSecret},
			}}
			response := providerErrorResponse(state, tc.err, schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
			errorObject := publicErrorObject(t, response.payload)
			provider, named := errorObject["provider"]
			if response.status != tc.wantStatus || errorObject["type"] != tc.wantType || errorObject["code"] != tc.wantCode ||
				errorObject["message"] != tc.wantMessage || named != tc.wantProvider || named && provider != "anthropic" {
				t.Fatalf("status = %d, error = %#v", response.status, errorObject)
			}
		})
	}
}

// A call that the provider may have run says whose call it was and the status that the provider
// answered with. Core gives a lost connection a status of its own, which the message leaves out.
func TestOutcomeUnknownNamesTheProviderFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    *schemas.BifrostError
		failed string
	}{
		{"overloaded", testBifrostError(529, "Overloaded", "overloaded_error", ""), "failed with HTTP 529"},
		{"lost connection", testBifrostError(http.StatusBadGateway, "connection reset by peer", schemas.ProviderConnectionFailed, ""), "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := outcomeUnknownResponse(tc.err, 2, "anthropic-claude", "anthropic")
			errorObject := publicErrorObject(t, response.payload)
			want := "Provider attempt 2 (deployment anthropic-claude) " + tc.failed + " after the gateway sent the request, " +
				"so the provider may have run it. Send the request again only if a second run is acceptable."
			if response.status != http.StatusBadGateway || !response.final || errorObject["code"] != "upstream_outcome_unknown" ||
				errorObject["type"] != "upstream_error" || errorObject["provider"] != "anthropic" || errorObject["message"] != want {
				t.Fatalf("status = %d, error = %#v", response.status, errorObject)
			}
		})
	}
}

// A provider's error that repeats a remote MCP server's token, header value or the part of its
// URL beside the origin keeps the provider's words without the value, so no export of the
// failure holds one.
func TestProviderErrorOmitsMCPCredentials(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: "/v1/responses", Body: []byte(
		`{"model":"provider:openai gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"wiki",` +
			`"server_url":"https://user:url-password@mcp.example.com/s/path-secret/mcp?api_key=query-secret",` +
			`"authorization":"token-secret","headers":{"X-Api-Key":"header-secret"}}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := &stogas.State{Resolution: resolution, Authorization: &billing.Authorization{UpstreamByok: "byok_1", UpstreamByokSecret: testProviderSecret}}
	for message, want := range map[string]string{
		"Error retrieving tool list from MCP server: 'wiki'. Http status code: 424": "Error retrieving tool list from MCP server: 'wiki'. Http status code: 424",
		"The server at mcp.example.com refused the token token-secret":              "The server at mcp.example.com refused the token [omitted]",
		"The server refused the header value header-secret":                         "The server refused the header value [omitted]",
		"GET /s/path-secret/mcp?api_key=query-secret returned 404":                  "GET [omitted]?[omitted] returned 404",
		"The server refused user:url-password":                                      "The server refused [omitted]",
	} {
		payload := bifrostErrorPayload(state, testBifrostError(http.StatusBadRequest, message, "invalid_request_error", ""))
		if got := publicErrorObject(t, payload)["message"]; got != want {
			t.Fatalf("message %q became %q, want %q", message, got, want)
		}
	}
}

// A JSON credential's secret fields never pass, while a provider's error may name its
// identifiers, as Entra ID names the tenant and the application.
func TestMessageNamesCredential(t *testing.T) {
	const azure = `{"tenant_id":"3f2504e0-4f89-11d3-9a0c-0305e82c3301","client_id":"9b2e1a56-0d8c-4f0b-8a53-6d1f0c2f7e11","client_secret":"Xy8~Q.secretValue0123"}`
	for _, tc := range []struct {
		name, message, secret string
		want                  bool
	}{
		{"whole key", "Invalid API key: " + testProviderSecret, testProviderSecret, true},
		{"masked key", "Incorrect API key provided: sk-test-****cdef.", testProviderSecret, false},
		{"secret field", "Invalid client secret Xy8~Q.secretValue0123 provided", azure, true},
		{"identifier field", "Application 9b2e1a56-0d8c-4f0b-8a53-6d1f0c2f7e11 was not found in tenant 3f2504e0-4f89-11d3-9a0c-0305e82c3301", azure, false},
		{"no credential", "Invalid request", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := messageNamesCredential(tc.message, tc.secret); got != tc.want {
				t.Fatalf("messageNamesCredential = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestUsesCustomerCredential(t *testing.T) {
	for byok, want := range map[string]bool{"": false, billing.ManagedUpstreamByok: false, "byok_1": true} {
		state := &stogas.State{Authorization: &billing.Authorization{UpstreamByok: byok}}
		if got := usesCustomerCredential(state); got != want {
			t.Fatalf("usesCustomerCredential(%q) = %t, want %t", byok, got, want)
		}
	}
	if usesCustomerCredential(nil) || usesCustomerCredential(&stogas.State{}) {
		t.Fatal("a request without a bound pair uses no customer credential")
	}
}

// A pair that the plan refused can carry its credential's wait, which its
// answer passes on as the gateway's own refusals do.
func TestCatalogRefusalPassesOnItsWait(t *testing.T) {
	refusal := func(wait time.Duration) error {
		public := stogas.PublicBillingErrorFor(billing.ErrRateLimit)
		apiErr := catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message}
		if wait == 0 {
			return errors.Join(billing.ErrRateLimit, apiErr)
		}
		return errors.Join(waitRefusal{billing.ErrRateLimit, wait}, apiErr)
	}
	for _, tc := range []struct {
		name       string
		err        error
		retryAfter []string
		final      bool
	}{
		{"a short wait", refusal(5 * time.Second), []string{"5", "6"}, false},
		{"a wait over a minute", refusal(2 * time.Minute), []string{"120"}, true},
		{"no wait", refusal(0), []string{""}, true},
		{"not a refusal", catalog.ErrModelUnavailable, []string{""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := catalogErrorResponse(tc.err)
			if !slices.Contains(tc.retryAfter, response.retryAfter) || response.final != tc.final {
				t.Fatalf("Retry-After %q, final %v", response.retryAfter, response.final)
			}
		})
	}
}
