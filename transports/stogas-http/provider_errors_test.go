package stogashttp

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
)

const testProviderSecret = "sk-test-0123456789abcdef"

// providerAnswered is the failure of a call that a provider answered with body, as the gateway reads
// it.
func providerAnswered(status int, headers map[string]string, body string) *schemas.BifrostError {
	failure := &schemas.BifrostError{ExtraFields: schemas.BifrostErrorExtraFields{RawResponse: json.RawMessage(body)}}
	outcome.Read(failure, outcome.Head{Status: status, Headers: headers})
	return failure
}

// unfinished is core's failure for a reply that Gemini could not finish, with words that no client gets.
func unfinished(reason gemini.FinishReason) *schemas.BifrostError {
	reply := gemini.GenerateContentResponse{Candidates: []*gemini.Candidate{{FinishReason: reason, FinishMessage: "Malformed function call: look("}}}
	return reply.MalformedOutputError()
}

// failedState is a request whose pair calls Anthropic with the customer's own credential, or with
// one that Stogas manages.
func failedState(customer bool) *stogas.State {
	byok := billing.ManagedUpstreamByok
	if customer {
		byok = "byok_1"
	}
	return &stogas.State{Pair: stogas.Pair{
		Resolution:    &catalog.ResolvedRequest{Provider: "anthropic"},
		Authorization: &billing.Authorization{UpstreamByok: byok, UpstreamByokSecret: testProviderSecret},
	}}
}

// TestWhatAClientGetsForAFailure has each kind of failure as the provider or the gateway states it,
// and the whole error that the client gets. A refusal of the request keeps the provider's status,
// names and words. A provider account that fails it is a 424, and its words go only to the customer
// whose account it is. A failed provider keeps its status and none of its words.
func TestWhatAClientGetsForAFailure(t *testing.T) {
	type answer = map[string]any
	const (
		keyRefused = `{"error":{"message":"Incorrect API key provided: sk-proj-****abcd.","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}`
		stackTrace = `{"error":{"message":"stack trace at internal host 10.0.0.7","type":"api_error"}}`
		toolStack  = `{"error":{"message":"The stack of tool definitions is invalid.","type":"invalid_request_error"}}`
	)
	long := strings.Repeat("é", maxProviderMessageBytes)
	for _, test := range []struct {
		name     string
		failure  *schemas.BifrostError
		customer bool
		status   int
		want     answer
	}{
		// The provider refused the request.
		{"a value that the model does not take",
			providerAnswered(400, nil, `{"error":{"message":"Unsupported value: 'temperature'.","type":"invalid_request_error","param":"temperature","code":"unsupported_value"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "unsupported_value", "message": "Unsupported value: 'temperature'.", "param": "temperature"}},
		{"a validation error of a model server",
			providerAnswered(422, nil, `{"detail":[{"type":"string_type","loc":["body","messages",0,"content"],"msg":"Input should be a valid string"}]}`), false,
			422, answer{"type": "invalid_request_error", "code": "invalid_request", "message": "Input should be a valid string", "param": "messages[0].content"}},
		{"an earlier response that OpenAI did not store",
			providerAnswered(404, nil, `{"error":{"message":"Item with id 'rs_1' not found.","type":"invalid_request_error","param":"input","code":null}}`), false,
			404, answer{"type": "invalid_request_error", "code": "invalid_request", "message": "Item with id 'rs_1' not found.", "param": "input"}},
		{"a refusal without a name",
			providerAnswered(418, nil, `{"message":"No tea."}`), false,
			418, answer{"type": "invalid_request_error", "code": "invalid_request", "message": "No tea."}},
		// Claude names no code. Agents compact their history on OpenAI's.
		{"a prompt over Claude's context window",
			providerAnswered(400, nil, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 215000 tokens > 200000 maximum"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "context_length_exceeded", "message": "prompt is too long: 215000 tokens > 200000 maximum"}},
		{"a prompt over OpenAI's context window, refused under a 401",
			providerAnswered(401, nil, `{"error":{"message":"This model's maximum context length is 128000 tokens.","code":"context_length_exceeded"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "context_length_exceeded", "message": "This model's maximum context length is 128000 tokens."}},
		{"a request that is too large",
			providerAnswered(413, nil, `{"type":"error","error":{"type":"request_too_large","message":"Request exceeds the maximum size"}}`), false,
			413, answer{"type": "request_too_large", "code": "request_too_large", "message": "Request exceeds the maximum size"}},
		{"an image that cannot be read",
			providerAnswered(402, nil, `{"error":{"message":"The image is broken.","code":"invalid_image"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "invalid_image", "message": "The image is broken."}},
		{"a safety refusal under a 403",
			providerAnswered(403, nil, `{"error":{"message":"Request blocked by cyber policy.","code":"cyber_policy"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "cyber_policy", "message": "Request blocked by cyber policy."}},
		{"a safety refusal inside a stream",
			providerAnswered(200, nil, `{"type":"error","error":{"message":"Request blocked by cyber policy.","code":"cyber_policy"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "cyber_policy", "message": "Request blocked by cyber policy."}},
		{"Claude's output filter",
			providerAnswered(400, nil, `{"type":"error","error":{"type":"invalid_request_error","message":"Output blocked by content filtering policy"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "content_filter", "message": "Output blocked by content filtering policy"}},
		{"words that can name internals", providerAnswered(400, nil, toolStack), false,
			400, answer{"type": "invalid_request_error", "code": "invalid_request", "message": "The provider refused the request as invalid."}},
		{"the same words about the customer's own account", providerAnswered(400, nil, toolStack), true,
			400, answer{"type": "invalid_request_error", "code": "invalid_request", "message": "The stack of tool definitions is invalid."}},
		{"words over the bound", providerAnswered(400, nil, `{"error":{"message":"`+long+`"}}`), true,
			400, answer{"type": "invalid_request_error", "code": "invalid_request", "message": strings.Repeat("é", maxProviderMessageBytes/2) + "…"}},
		{"names that are no names",
			providerAnswered(400, nil, `{"error":{"message":"`+long+`","type":"invalid request error","param":"the value \"x\"","code":"invalid code with spaces"}}`), false,
			400, answer{"type": "invalid_request_error", "code": "invalid_request", "message": "The provider refused the request as invalid."}},
		{"a model that the provider does not serve",
			providerAnswered(404, nil, `{"error":{"message":"The model gpt-9 does not exist.","type":"invalid_request_error","param":null,"code":"model_not_found"}}`), false,
			404, answer{"type": "invalid_request_error", "code": "model_not_found", "message": "The model gpt-9 does not exist."}},
		{"a model that the provider retired",
			providerAnswered(410, nil, `{"error":{"message":"The model associated with the deployment is deprecated and no longer available."}}`), false,
			400, answer{"type": "invalid_request_error", "code": "model_retired", "message": "The provider retired the requested model. Choose another model."}},

		// The provider refused the account.
		{"a rejected credential", providerAnswered(401, nil, keyRefused), false,
			424, answer{"type": "upstream_error", "code": "upstream_authentication_failed", "message": "The provider rejected the credential."}},
		{"the customer's rejected credential", providerAnswered(401, nil, keyRefused), true,
			424, answer{"type": "upstream_error", "code": "upstream_authentication_failed", "message": "The provider rejected the credential: Incorrect API key provided: sk-proj-****abcd."}},
		// No holder of an API key learns the provider credential behind it.
		{"a refusal that repeats the credential",
			providerAnswered(401, nil, `{"error":{"message":"Invalid API key: `+testProviderSecret+`","code":"invalid_api_key"}}`), true,
			424, answer{"type": "upstream_error", "code": "upstream_authentication_failed", "message": "The provider rejected the credential."}},
		{"a request that repeats the credential",
			providerAnswered(400, nil, `{"error":{"message":"Unknown header value `+testProviderSecret+`"}}`), true,
			400, answer{"type": "invalid_request_error", "code": "invalid_request", "message": "The provider refused the request as invalid."}},
		{"no access", providerAnswered(403, nil, `{"error":{"message":"organization policy disabled provider access","code":"permission_denied"}}`), false,
			424, answer{"type": "upstream_error", "code": "upstream_access_denied", "message": "The provider does not let this credential use the model."}},
		{"no service in the account's region",
			providerAnswered(403, nil, `{"error":{"message":"Country, region, or territory not supported","code":"unsupported_country_region_territory"}}`), false,
			424, answer{"type": "upstream_error", "code": "upstream_access_denied", "message": "The provider does not let this credential use the model."}},
		{"no quota under a rate limit's status",
			providerAnswered(429, nil, `{"error":{"message":"You exceeded your current quota.","type":"insufficient_quota","code":"insufficient_quota"}}`), true,
			424, answer{"type": "upstream_error", "code": "upstream_quota_exceeded", "message": "The provider account has no quota left: You exceeded your current quota."}},
		{"a rate limit", providerAnswered(429, nil, `{"error":{"message":"Rate limit reached for gpt-5 in organization org-1."}}`), true,
			429, answer{"type": "rate_limit_error", "code": "upstream_rate_limit_error", "message": "The provider's rate limit is reached: Rate limit reached for gpt-5 in organization org-1."}},

		// The provider failed, or the way to it.
		{"a server error", providerAnswered(500, nil, stackTrace), false,
			500, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The provider failed to process the request."}},
		{"a server error with the customer's credential", providerAnswered(500, nil, stackTrace), true,
			500, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The provider failed to process the request."}},
		{"a web page of a proxy", providerAnswered(502, nil, "<html>Bad gateway</html>"), true,
			502, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The provider failed to process the request."}},
		{"a call that Gemini could not write", unfinished("MALFORMED_FUNCTION_CALL"), true,
			502, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The model wrote a function call that the provider could not read."}},
		{"a reply that Gemini could not write", unfinished("MALFORMED_RESPONSE"), false,
			502, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The model wrote a reply that the provider could not read."}},
		{"a call without tools", unfinished("UNEXPECTED_TOOL_CALL"), false,
			502, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The model called a tool that the request does not offer."}},
		{"calls without an end", unfinished("TOO_MANY_TOOL_CALLS"), false,
			502, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The model called too many tools in a row."}},
		{"a missing signature", unfinished("MISSING_THOUGHT_SIGNATURE"), false,
			502, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The provider misses a thought signature in the conversation."}},
		{"no capacity", providerAnswered(503, nil, `{"error":{"code":503,"message":"The model is overloaded.","status":"UNAVAILABLE"}}`), false,
			503, answer{"type": "upstream_error", "code": "upstream_capacity_unavailable", "message": "The provider is temporarily unavailable."}},
		{"an overload", providerAnswered(529, nil, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`), false,
			529, answer{"type": "overloaded_error", "code": "upstream_capacity_unavailable", "message": "The provider is overloaded."}},
		{"an overload inside a stream", providerAnswered(200, nil, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`), false,
			503, answer{"type": "upstream_error", "code": "upstream_capacity_unavailable", "message": "The provider is overloaded."}},
		{"the provider's own timeout", providerAnswered(504, nil, `{"error":{"message":"upstream timed out"}}`), false,
			504, answer{"type": "request_timed_out", "code": "upstream_timeout", "message": "The provider took too long to answer."}},
		{"a server failure that Chutes sends as a refusal",
			providerAnswered(400, nil, `{"error":{"message":"An error occurred in model serving, error message is: [grammar validation or compilation failed: sandbox grammar compile timed out]","type":"invalid_request_error","code":"invalid_parameter_error"}}`), false,
			503, answer{"type": "upstream_error", "code": "upstream_capacity_unavailable", "message": "The provider is temporarily unavailable."}},
		// A provider cannot pose as the gateway.
		{"one of the gateway's own codes",
			providerAnswered(502, nil, `{"error":{"message":"internal host 10.0.0.7 failed","code":"upstream_response_invalid"}}`), false,
			502, answer{"type": "upstream_error", "code": "upstream_server_error", "message": "The provider failed to process the request."}},
		{"a lost connection", outcome.Raise(outcome.New(outcome.ConnectionError)), false,
			502, answer{"type": "upstream_error", "code": "upstream_connection_lost", "message": "The connection to the provider was lost."}},
		{"a reply that ran differently", stogas.UpstreamProtocolError(stogas.ErrProviderExecutionMismatch), false,
			502, answer{"type": "upstream_error", "code": "upstream_execution_invalid", "message": "The provider reported that it ran the request differently from its deployment."}},

		// The gateway ended the request, so the error names no provider.
		{"the request's time limit", requestTimeoutError(), false,
			504, answer{"type": "request_timed_out", "code": "request_timeout", "message": "The response timed out. Generation may continue and be billed.", "provider": nil}},
		{"a policy's output idle limit", outcome.Raise(stogas.ErrOutputTimeout), false,
			504, answer{"type": "request_timed_out", "code": "output_timeout", "message": "The provider sent no output within the output idle limit.", "provider": nil}},
		{"no room for the reply", outcome.Raise(providerio.ErrCapacity), false,
			503, answer{"type": "service_unavailable", "code": "gateway_capacity_exceeded", "message": "Gateway capacity is temporarily exhausted. Retry the request later.", "provider": nil}},
		{"a client that left", outcome.Raise(outcome.New(outcome.Cancelled)), false,
			499, answer{"type": "request_cancelled", "code": "request_cancelled", "message": "The request was cancelled.", "provider": nil}},
		{"a failure of the gateway's own", responseEncodingFailure(), false,
			500, answer{"type": "internal_error", "code": "response_encoding_failed", "message": "We could not complete the response. Retry the request later.", "provider": nil}},
		{"a failure that core did not name", &schemas.BifrostError{IsBifrostError: true, Error: &schemas.ErrorField{Message: "panic: database DSN leaked"}}, false,
			500, answer{"type": "internal_error", "code": "internal_error", "message": "We could not complete the response. Retry the request later.", "provider": nil}},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := maps.Clone(test.want)
			if _, param := want["param"]; !param {
				want["param"] = nil
			}
			if _, provider := want["provider"]; provider {
				delete(want, "provider")
			} else {
				want["provider"] = "anthropic"
			}
			response := failureResponse(failedState(test.customer), test.failure)
			if got := response.payload["error"].(map[string]any); response.status != test.status || !maps.Equal(got, want) {
				t.Fatalf("the client got %d %#v, want %d %#v", response.status, got, test.status, want)
			}
		})
	}
}

// A client reads the length that a provider allows in the name of a tool or an output schema in the
// provider's refusal, because the gateway leaves it to the provider (capture openai/tool-name-length).
func TestClientReadsTheProvidersNameLimit(t *testing.T) {
	data, err := os.ReadFile("../stogas/testdata/provider/openai/tool-name-length.json")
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
		t.Fatal(err)
	}
	refusals := 0
	for _, exchange := range capture.Exchanges {
		if exchange.Response.Status != http.StatusBadRequest {
			continue
		}
		refusals++
		var said struct{ Error struct{ Message string } }
		if err := json.Unmarshal(exchange.Response.Body, &said); err != nil || said.Error.Message == "" {
			t.Fatalf("%s: %s", exchange.Name, exchange.Response.Body)
		}
		response := failureResponse(failedState(false), providerAnswered(exchange.Response.Status, nil, string(exchange.Response.Body)))
		if message := response.payload["error"].(map[string]any)["message"]; response.status != http.StatusBadRequest || message != said.Error.Message {
			t.Errorf("%s: the client gets %d %q, the provider said %q", exchange.Name, response.status, message, said.Error.Message)
		}
	}
	if refusals == 0 {
		t.Fatal("the capture holds no refusal")
	}
}

// Claude's refusal of changed reasoning history names its own message positions and a setting
// that neither API has, so the client reads what it can do, with either kind of credential.
func TestAClientReadsHowToRecoverRefusedReasoningHistory(t *testing.T) {
	refusal := testBifrostError(http.StatusBadRequest, "messages.5.content.0: Invalid `signature` in `thinking` block. The block is bound to a different conversation. "+
		"Remove the block, or set `thinking.block_binding.prefix_mismatch_behavior` to \"drop_block\". That setting requires the `thinking-binding-controls-2026-08-01` value in the `anthropic-beta` header.",
		"invalid_request_error", "")
	for _, use := range []providerMessageUse{filterProviderMessage, passProviderMessage, withholdProviderMessage} {
		if answer, _ := failureAnswer(refusal, use, false); answer.Status != http.StatusBadRequest || answer.Type != "invalid_request_error" || answer.Message != reasoningHistoryRefused {
			t.Fatalf("use %d: %+v", use, answer)
		}
	}
	// A Messages client gets Claude's own words, on which Claude Code drops its earlier thinking and
	// sends the request again.
	for _, use := range []providerMessageUse{filterProviderMessage, passProviderMessage} {
		if answer, _ := failureAnswer(refusal, use, true); answer.Message != refusal.Error.Message {
			t.Fatalf("use %d: %+v", use, answer)
		}
	}
	// A signature that Claude cannot read is another failure and keeps Anthropic's words.
	tampered := testBifrostError(http.StatusBadRequest, "messages.1.content.0: Invalid `signature` in `thinking` block.", "invalid_request_error", "")
	if answer, _ := failureAnswer(tampered, filterProviderMessage, false); answer.Message != tampered.Error.Message {
		t.Fatalf("%+v", answer)
	}
}

// The wait that a provider asks for reaches the client only where a retry can pass, spread over the
// clients that the provider refused together.
func TestProviderFailuresTellClientsWhenToRetry(t *testing.T) {
	const (
		rateLimited = `{"error":{"message":"slow down","type":"rate_limit_error"}}`
		overloaded  = `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`
	)
	for _, tc := range []struct {
		name      string
		status    int
		headers   map[string]string
		body      string
		want      []string
		wantRetry string
	}{
		{"rate limit", 429, map[string]string{"Retry-After": "7"}, rateLimited, []string{"7", "8"}, ""},
		{"milliseconds", 429, map[string]string{"retry-after-ms": "250", "Retry-After": "9"}, rateLimited, []string{"1", "2"}, ""},
		{"Google's delay in the body", 429, nil,
			`{"error":{"code":429,"message":"Resource exhausted.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"12s"}]}}`, []string{"12", "13"}, ""},
		{"overloaded for over a minute", 529, map[string]string{"Retry-After": "90"}, overloaded, []string{"90"}, "false"},
		{"no wait", 503, map[string]string{"Retry-After": "0"}, `{}`, []string{""}, ""},
		{"overload until a past date", 529, map[string]string{"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, overloaded, []string{""}, ""},
		{"invalid delay", 503, map[string]string{"Retry-After": "soon"}, `{}`, []string{""}, ""},
		{"request error", 400, map[string]string{"Retry-After": "7"}, `{}`, []string{""}, ""},
		{"rejected credential", 401, map[string]string{"Retry-After": "7"}, `{}`, []string{""}, "false"},
		{"exhausted quota", 429, map[string]string{"Retry-After": "7"}, `{"error":{"message":"quota","code":"insufficient_quota"}}`, []string{""}, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen, want := map[string]bool{}, map[string]bool{}
			for _, value := range tc.want {
				want[value] = true
			}
			// Each wait of a spread is missed by all 64 draws with chance 2⁻⁶⁴.
			for range 64 {
				ctx := newTestRequest(t)
				(&Server{}).writeFailure(ctx, nil, providerAnswered(tc.status, tc.headers, tc.body))
				header := ctx.writer.Header()
				if header.Get("X-Should-Retry") != tc.wantRetry {
					t.Fatalf("X-Should-Retry = %q", header.Get("X-Should-Retry"))
				}
				seen[header.Get("Retry-After")] = true
			}
			if !maps.Equal(seen, want) {
				t.Fatalf("Retry-After values = %v, want %v", seen, tc.want)
			}
		})
	}
}

// A call that the provider may have run says whose call it was, and the status when the provider
// answered with one. No client may repeat it by itself.
func TestOutcomeUnknownNamesTheProviderFailure(t *testing.T) {
	for _, tc := range []struct {
		name         string
		err          *schemas.BifrostError
		status       int
		kind, failed string
	}{
		{"overloaded", providerAnswered(529, nil, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`), 502, "upstream_error", "failed with HTTP 529"},
		{"lost connection", outcome.Raise(outcome.New(outcome.ConnectionError)), 502, "upstream_error", "failed"},
		{"timeout", outcome.Raise(outcome.New(outcome.Timeout)), 504, "request_timed_out", "timed out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := outcomeUnknownResponse(tc.err, 2, "anthropic-claude", "anthropic")
			errorObject := publicErrorObject(t, response.payload)
			want := "Provider attempt 2 (deployment anthropic-claude) " + tc.failed + " after the gateway sent the request, " +
				"so the provider may have run it. Send the request again only if a second run is acceptable."
			if response.status != tc.status || !response.final || errorObject["code"] != "upstream_outcome_unknown" ||
				errorObject["type"] != tc.kind || errorObject["provider"] != "anthropic" || errorObject["message"] != want {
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
	state := failedState(true)
	state.Resolution = resolution
	for message, want := range map[string]string{
		"Error retrieving tool list from MCP server: 'wiki'. Http status code: 424": "Error retrieving tool list from MCP server: 'wiki'. Http status code: 424",
		"The server at mcp.example.com refused the token token-secret":              "The server at mcp.example.com refused the token [omitted]",
		"The server refused the header value header-secret":                         "The server refused the header value [omitted]",
		"GET /s/path-secret/mcp?api_key=query-secret returned 404":                  "GET [omitted]?[omitted] returned 404",
		"The server refused user:url-password":                                      "The server refused [omitted]",
	} {
		payload := failurePayload(state, testBifrostError(http.StatusBadRequest, message, "invalid_request_error", ""))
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
