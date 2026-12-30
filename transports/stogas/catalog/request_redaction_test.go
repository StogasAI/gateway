package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

// A request of two million tokens, about 8 MB, passes with as many values as a list of personal data
// holds. It stops, before any provider call, with an error that says what to change.
func TestRedactionLimitsRejectBothRequestSurfaces(t *testing.T) {
	loadTestCatalog(t)
	const size = 8 << 20
	const tooMuchWork = "The redaction patterns and terms of its policies need too much work for this request. Narrow them, or send less text."
	no := false
	for _, test := range []struct {
		name, text, want string
		options          redaction.Options
		items            uint32
	}{
		{name: "a list of phone numbers", text: strings.Repeat("+14155552671\n", size/13), items: size / 13,
			options: redaction.Options{Patterns: []redaction.Pattern{redaction.PatternPhoneNumber}}},
		{name: "a term of one character in prose", text: strings.Repeat("the sea ", size/8), items: size / 8,
			options: redaction.Options{Literals: []redaction.Literal{{Text: "t", WholeWord: &no}}}},
		{name: "a pattern that reads the rest of the text for each match", text: strings.Repeat("a", 32768),
			options: redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: `a.*z|a`}}}, want: tooMuchWork},
	} {
		redactionPolicy, err := redaction.CompilePolicy(test.options)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
			raw := map[string]any{"model": "provider:openai gpt-5.5"}
			if path == "/v1/responses" {
				raw["input"] = test.text
			} else {
				raw["messages"] = []map[string]string{{"role": "user", "content": test.text}}
			}
			body, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			resolution, err := ResolveRequest(RequestInput{Method: "POST", Path: path, Body: body, RedactionPolicy: redactionPolicy})
			if test.want == "" {
				if err != nil || resolution.StructuredPIIRedactionSummary().ItemsRedacted != test.items {
					t.Errorf("%s, %s: %v", path, test.name, err)
				}
				continue
			}
			var refusal APIError
			if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusRequestEntityTooLarge || refusal.Message != test.want || resolution != nil {
				t.Errorf("%s, %s: %v", path, test.name, err)
			}
		}
	}
}

func TestRoutingRejectionsPrecedeRedactionWorkForBothSurfaces(t *testing.T) {
	loadTestCatalog(t)
	redactionPolicy, err := redaction.CompilePolicy(redaction.Options{
		CustomPatterns: []redaction.CustomPattern{{Expression: "a.*z|a"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	denied := policyConfig(1)
	denied.Routing.Nodes = allowDeployments()
	filtered := policyConfig(1)
	filtered.Routing.Query = mustRouting(t, `provider.id == 'not-a-provider'`, nil)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		outputField := "max_completion_tokens"
		if path == "/v1/responses" {
			outputField = "max_output_tokens"
		}
		for _, test := range []struct {
			name, model string
			extra       map[string]any
			config      *policy.Config
			want        APIError
		}{
			{name: "unknown model", model: "not-a-model", want: ErrModelUnavailable},
			{name: "unknown provider", model: "provider:openai gpt-5.5", extra: map[string]any{"provider": "not-a-provider"}, want: APIError{StatusCode: 400, Code: "invalid_request"}},
			{name: "unsupported tier", model: "provider:openai gpt-5.5", extra: map[string]any{"service_tier": "not-a-tier"}, want: APIError{StatusCode: 400, Code: "invalid_request"}},
			{name: "scope exclusion", model: "provider:openai gpt-5.5", config: denied, want: ErrModelUnavailable},
			{name: "query exclusion", model: "provider:openai gpt-5.5", config: filtered, want: ErrModelUnavailable},
			{name: "invalid output type", model: "provider:openai gpt-5.5", extra: map[string]any{outputField: "100"}, want: APIError{StatusCode: 400, Code: "invalid_request"}},
			{name: "negative output", model: "provider:openai gpt-5.5", extra: map[string]any{outputField: -1}, want: APIError{StatusCode: 400, Code: "parameter_limit_exceeded"}},
			{name: "valid route still redacts", model: "provider:openai gpt-5.5", want: APIError{StatusCode: 413}},
		} {
			t.Run(path+"/"+test.name, func(t *testing.T) {
				raw := map[string]any{"model": test.model}
				// The pattern reads the rest of the text for each match.
				text := strings.Repeat("a", 32_768)
				if path == "/v1/responses" {
					raw["input"] = text
				} else {
					raw["messages"] = []map[string]string{{"role": "user", "content": text}}
				}
				maps.Copy(raw, test.extra)
				body, err := json.Marshal(raw)
				if err != nil {
					t.Fatal(err)
				}
				_, err = ResolveRequest(RequestInput{Method: "POST", Path: path, Body: body, Policy: test.config, RedactionPolicy: redactionPolicy})
				var apiErr APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != test.want.StatusCode || apiErr.Code != test.want.Code {
					t.Fatalf("got %v, want status=%d code=%s", err, test.want.StatusCode, test.want.Code)
				}
			})
		}
	}
}

func TestColdRedactionBuildFollowsCheapChecksAndFailsClosed(t *testing.T) {
	loadTestCatalog(t)
	compilers := map[string]func() (*redaction.Policy, error){
		"fails":           func() (*redaction.Policy, error) { return nil, errors.New("cold compiler unavailable") },
		"returns nothing": func() (*redaction.Policy, error) { return nil, nil },
	}
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		for _, test := range []struct{ model, compiler string }{
			{"not-a-model", "fails"}, {"deployment:openai-gpt-5.6-sol", "fails"}, {"deployment:openai-gpt-5.6-sol", "returns nothing"},
		} {
			model, called := test.model, 0
			body := []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"hello"}]}`)
			if path == "/v1/responses" {
				body = []byte(`{"model":"` + model + `","input":"hello"}`)
			}
			_, err := ResolveRequest(RequestInput{Method: "POST", Path: path, Body: body, Policy: policyConfig(2), LoadRedactionPolicy: func() (*redaction.Policy, error) {
				called++
				return compilers[test.compiler]()
			}})
			if model == "not-a-model" {
				if called != 0 || PublicError(err).Code != ErrModelUnavailable.Code {
					t.Fatalf("compiled denied route: %d %v", called, err)
				}
			} else if called != 1 || PublicError(err).StatusCode != 500 {
				t.Fatalf("a compiler that %s must not dispatch or use default redaction: %d %v", test.compiler, called, err)
			}
		}
	}
}

func TestOmittedRedactionPreservesTextThroughProviderConversion(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		t.Run(path, func(t *testing.T) {
			body := map[string]any{"model": "provider:openai gpt-5.5"}
			const input = "Contact alice@corp.io at 212-555-1234"
			if path == "/v1/responses" {
				body["input"] = input
			} else {
				body["messages"] = []map[string]string{{"role": "user", "content": input}}
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			resolution, err := ResolveRequest(RequestInput{Method: "POST", Path: path, Body: raw})
			if err != nil {
				t.Fatal(err)
			}
			if resolution.StructuredPIIRedactionSummary() != nil {
				t.Fatal("omitted redaction emitted metrics")
			}
			request, err := resolution.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
			if err != nil {
				t.Fatal(err)
			}
			provider, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(provider, []byte(input)) {
				t.Fatalf("provider input was changed: %s", provider)
			}
		})
	}
}

func TestResolveRequestRedactsBeforeTokenHoldAndProviderConversion(t *testing.T) {
	loadTestCatalog(t)
	// The deployment serves a request with tools through Responses, unless the route keeps Chat
	// Completions.
	for model, bridged := range map[string]bool{"provider:openai gpt-5.5": true, "route:openai-chat-completions gpt-5.5": false} {
		resolution, err := ResolveRequest(RequestInput{
			RedactionPolicy: testEmailRedactionPolicy(t),
			Method:          "POST",
			Path:            "/v1/chat/completions",
			Body: []byte(`{
				"model":"` + model + `",
				"messages":[{"role":"user","content":"Contact alice@corp.io"}],
				"tools":[{"type":"function","function":{"name":"lookup","description":"Owner tools@corp.io","parameters":{"type":"object"}}}]
			}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if resolution.Bridged() != bridged {
			t.Fatalf("%s: bridged = %t, want %t", model, resolution.Bridged(), bridged)
		}
		if summary := resolution.StructuredPIIRedactionSummary(); summary.ItemsRedacted != 2 {
			t.Fatalf("%s: redaction summary = %#v, want 2 items", model, summary)
		}

		rawBody, err := sonic.Marshal(resolution.RawBody())
		if err != nil {
			t.Fatal(err)
		}
		assertRedactedProviderData(t, rawBody)
		expectedHold := inputTokenHoldEstimate(
			t,
			resolution.RawBody(),
			resolution.Route,
			resolution.Deployment.MaxInputTokens,
		)
		if resolution.InputTokenLimit() != expectedHold {
			t.Fatalf("%s: input hold = %d, want redacted hold %d", model, resolution.InputTokenLimit(), expectedHold)
		}

		if err := resolution.Translate(); err != nil {
			t.Fatal(err)
		}
		request, err := resolution.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
		if err != nil {
			t.Fatal(err)
		}
		providerRequest, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		assertRedactedProviderData(t, providerRequest)
	}
}

func TestResolveResponsesPreservesEncryptedReasoning(t *testing.T) {
	loadTestCatalog(t)
	resolution, err := ResolveRequest(RequestInput{
		RedactionPolicy: testEmailRedactionPolicy(t),
		Method:          "POST",
		Path:            "/v1/responses",
		Body: []byte(`{
			"model":"provider:openai gpt-5.5",
			"input":[
				{"type":"message","role":"user","content":[{"type":"input_text","text":"Contact outside@corp.io"}]},
				{"type":"reasoning","summary":[{"type":"summary_text","text":"Keep signed@corp.io"}],"encrypted_content":"ciphertext"}
			]
		}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if estimate, known := resolution.EstimatedInputTokens(); !known || estimate != resolution.InputTokenLimit() || estimate >= resolution.Deployment.ContextWindowTokens/2 {
		t.Fatal("opaque reasoning did not use the shared bounded input estimate")
	}
	if summary := resolution.StructuredPIIRedactionSummary(); summary.ItemsRedacted != 1 {
		t.Fatalf("redaction summary = %#v, want 1 item", summary)
	}
	input := resolution.RawBody()["input"]
	if !bytes.Contains(input, []byte("<EMAIL_ADDRESS>")) || !bytes.Contains(input, []byte("signed@corp.io")) {
		t.Fatalf("encrypted reasoning was changed or ordinary input was not redacted: %s", input)
	}
}

func TestResolveChatPreservesSignedReasoning(t *testing.T) {
	loadTestCatalog(t)
	resolution, err := ResolveRequest(RequestInput{
		RedactionPolicy: testEmailRedactionPolicy(t),
		Method:          "POST",
		Path:            "/v1/chat/completions",
		Body: []byte(`{
			"model":"deployment:anthropic-claude-sonnet-4-6",
			"messages":[
				{"role":"user","content":"Question"},
				{"role":"assistant","content":"Answer","reasoning":"Keep signed@corp.io","reasoning_details":[{"index":0,"type":"reasoning.text","text":"Keep signed@corp.io","signature":"opaque-signature"}]},
				{"role":"user","content":"Contact outside@corp.io"}
			]
		}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary := resolution.StructuredPIIRedactionSummary(); summary.ItemsRedacted != 1 {
		t.Fatalf("redaction summary = %#v, want 1 item", summary)
	}
	messages := resolution.RawBody()["messages"]
	if !bytes.Contains(messages, []byte("<EMAIL_ADDRESS>")) || bytes.Count(messages, []byte("signed@corp.io")) != 2 {
		t.Fatalf("signed reasoning was changed or ordinary input was not redacted: %s", messages)
	}

	request, err := resolution.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
	if err != nil {
		t.Fatal(err)
	}
	providerRequest, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(providerRequest, []byte("outside@corp.io")) || !bytes.Contains(providerRequest, []byte("signed@corp.io")) {
		t.Fatalf("signed reasoning or redacted input changed during provider conversion: %s", providerRequest)
	}
}

func TestResolveChatRedactsStopSequencesInRawRequest(t *testing.T) {
	loadTestCatalog(t)
	resolution, err := ResolveRequest(RequestInput{
		RedactionPolicy: testEmailRedactionPolicy(t),
		Method:          "POST",
		Path:            "/v1/chat/completions",
		Body: []byte(`{
			"model":"deployment:anthropic-claude-sonnet-4-6",
			"messages":[{"role":"user","content":"Continue"}],
			"stop_sequences":["alice@corp.io"]
		}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolution.StructuredPIIRedactionSummary().ItemsRedacted != 1 ||
		bytes.Contains(resolution.RawBody()["stop"], []byte("alice@corp.io")) ||
		!bytes.Contains(resolution.RawBody()["stop"], []byte("<EMAIL_ADDRESS>")) {
		t.Fatalf("stop sequences were not redacted: summary=%#v value=%s", resolution.StructuredPIIRedactionSummary(), resolution.RawBody()["stop"])
	}
}

func assertRedactedProviderData(t *testing.T, data []byte) {
	t.Helper()
	if bytes.Contains(data, []byte("alice@corp.io")) || bytes.Contains(data, []byte("tools@corp.io")) {
		t.Fatalf("raw PII reached provider data: %s", data)
	}
	if bytes.Count(data, []byte("EMAIL_ADDRESS")) < 2 {
		t.Fatalf("typed placeholders missing from provider data: %s", data)
	}
}

func testEmailRedactionPolicy(t *testing.T) *redaction.Policy {
	t.Helper()
	policy, err := redaction.CompilePolicy(redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}
