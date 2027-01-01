package catalog

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
			resolution, err := ResolveRequest(RequestInput{Path: path, Body: body, RedactionPolicy: redactionPolicy})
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
				_, err = ResolveRequest(RequestInput{Path: path, Body: body, Policy: test.config, RedactionPolicy: redactionPolicy})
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
			_, err := ResolveRequest(RequestInput{Path: path, Body: body, Policy: policyConfig(2), LoadRedactionPolicy: func() (*redaction.Policy, error) {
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
			resolution, err := ResolveRequest(RequestInput{Path: path, Body: raw})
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

// Where a redaction lets exports keep what it replaces, an export holds the request that the provider would get without
// the redaction: with the client's texts, identifiers and labels, the text of its files and the instructions of the
// policy, and without the parameters that the deployment does not take. The provider gets the placeholders as ever.
func TestAnExportKeepsTheRequestThatARedactionChanges(t *testing.T) {
	loadTestCatalog(t)
	file := base64.StdEncoding.EncodeToString([]byte("The owner is ana@corp.io."))
	const instructions = `"instructions":{"text":"Write to legal@corp.io first."},`
	for name, test := range map[string]struct{ path, body string }{
		"Chat Completions": {"/v1/chat/completions", `{"model":"deployment:openai-gpt-5.6-sol","user":"ana@corp.io","safety_identifier":"u-1","labels":{"owner":"ana@corp.io","team":"search"},
			"stop":["ana@corp.io"],"messages":[{"role":"system","content":"You help li@corp.io."},{"role":"user","name":"ana@corp.io","content":"I am ana@corp.io."}],
			"tools":[{"type":"function","function":{"name":"lookup","description":"Asks tools@corp.io","parameters":{"type":"object"}}}]}`},
		"Claude Code's system prompt": {"/v1/chat/completions", `{"model":"deployment:anthropic-claude-haiku-5-5","messages":[
			{"role":"system","content":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1;"},{"type":"text","text":"You help li@corp.io."}]},{"role":"user","content":"I am ana@corp.io."}]}`},
		"no system prompt": {"/v1/chat/completions", `{"model":"deployment:anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"I am ana@corp.io."}]}`},
		"Responses": {"/v1/responses", `{"model":"deployment:openai-gpt-5.6-sol","prompt_cache_key":"ana@corp.io","instructions":"You help li@corp.io.","input":"I am ana@corp.io.",
			"text":{"verbosity":"low","format":{"type":"json_schema","name":"n","schema":{"type":"object","description":"for ana@corp.io"}}}}`},
		"a parameter that the deployment does not take": {"/v1/responses", `{"model":"deployment:anthropic-claude-haiku-5-5","input":"I am ana@corp.io.",
			"text":{"verbosity":"low","format":{"type":"json_schema","name":"n","schema":{"type":"object","description":"for ana@corp.io"}}}}`},
		"a file": {"/v1/responses", `{"model":"deployment:openai-gpt-5.6-sol","input":[{"role":"user","content":[
			{"type":"input_file","filename":"owner.txt","file_data":"data:text/plain;base64,` + file + `"},{"type":"input_text","text":"Who is it?"}]}]}`},
		"Messages": {"/v1/messages", `{"model":"deployment:anthropic-claude-haiku-5-5","max_tokens":100,"system":"You help li@corp.io.","metadata":{"user_id":"ana@corp.io"},
			"messages":[{"role":"user","content":"I am ana@corp.io."}]}`},
		"nothing to replace": {"/v1/chat/completions", `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`},
	} {
		for _, own := range []string{"", instructions} {
			t.Run(fmt.Sprintf("%s, instructions %t", name, own != ""), func(t *testing.T) {
				// beside is the memory that the last request reserved beside its body.
				var beside int
				resolve := func(redaction string) *ResolvedRequest {
					t.Helper()
					resolution, err := ResolveRequest(RequestInput{
						Path: test.path, Body: []byte(test.body), ReserveBody: func(_, more int) error { beside = more; return nil },
						Policy: composedPolicy(t, `{`+own+redaction+`"textExtraction":{"text":"always"}}`),
					})
					if err != nil {
						t.Fatal(err)
					}
					resolution.KeepCarriedPreferences()
					return resolution
				}
				encoded := func(fields map[string]json.RawMessage) string {
					t.Helper()
					raw, err := json.Marshal(fields)
					if err != nil {
						t.Fatal(err)
					}
					return string(raw)
				}
				plain := resolve("")
				for _, action := range []string{"replace", "restore"} {
					hidden := resolve(`"redaction":{"presets":["email_address"],"action":"` + action + `"},`)
					kept := resolve(`"redaction":{"presets":["email_address"],"action":"` + action + `","exports":"keep"},`)
					if got, want := encoded(kept.RawBody()), encoded(hidden.RawBody()); got != want || strings.Contains(strings.ReplaceAll(got, "legal@corp.io", ""), "@corp.io") {
						t.Errorf("%s: the provider gets %s, want %s", action, got, want)
					}
					if got, want := encoded(hidden.ExportBody()), encoded(hidden.RawBody()); got != want || hidden.ExportValues() != nil || hidden.RedactionKept {
						t.Errorf("%s: an export that hides what the provider did not get holds %s, want %s", action, got, want)
					}
					if got, want := encoded(kept.ExportBody()), encoded(plain.RawBody()); got != want {
						t.Errorf("%s: the export keeps %s\nwant %s", action, got, want)
					}
					if needed := len(encoded(kept.unredacted)); beside < needed && kept.unredacted != nil {
						t.Errorf("%s: %d bytes are reserved for the %d that an export keeps", action, beside, needed)
					}
					changed := encoded(kept.RawBody()) != encoded(plain.RawBody())
					if kept.RedactionKept != changed || (kept.ExportValues() != nil) != (changed && action == "restore") {
						t.Errorf("%s: kept %t with the values %v, want %t", action, kept.RedactionKept, kept.ExportValues(), changed)
					}
					// The input goes once the provider's body is final, and with it what the export kept.
					if kept.ReleaseInput(); kept.unredacted != nil || kept.ExportValues() != nil {
						t.Errorf("%s: the released request still holds %v", action, kept.unredacted)
					}
				}
			})
		}
	}
}

func TestResolveRequestRedactsBeforeTokenHoldAndProviderConversion(t *testing.T) {
	loadTestCatalog(t)
	// The deployment serves a request with tools through Responses, unless the route keeps Chat
	// Completions.
	for model, bridged := range map[string]bool{"provider:openai gpt-5.5": true, "route:openai-chat-completions gpt-5.5": false} {
		resolution, err := ResolveRequest(RequestInput{
			RedactionPolicy: testEmailRedactionPolicy(t),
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
		if resolution.EstimatedInputTokens() != expectedHold {
			t.Fatalf("%s: input hold = %d, want redacted hold %d", model, resolution.EstimatedInputTokens(), expectedHold)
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
	if estimate := resolution.EstimatedInputTokens(); estimate == 0 || estimate >= resolution.Deployment.ContextWindowTokens/2 {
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
