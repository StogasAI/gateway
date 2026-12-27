package stogas

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestPreparedProviderRequestPreservesDecodedPrompt(t *testing.T) {
	for index, encoded := range []string{
		`"  \u0061\u00e9\ud83d\ude42\n<>&\\\/\"  "`,
		`"e\u0301\u2028\u2029\t\r\n"`,
		`" \u3000\u2000x` + strings.Repeat(" ", 1<<20) + `"`,
	} {
		var want string
		if err := json.Unmarshal([]byte(encoded), &want); err != nil {
			t.Fatal(err)
		}
		for _, route := range []string{"chat/completions", "responses"} {
			t.Run(fmt.Sprintf("%s/%d", route, index), func(t *testing.T) {
				input, outputField, limitField := `"input":`+encoded, "input", "max_output_tokens"
				if route == "chat/completions" {
					input, outputField = `"messages":[{"role":"user","content":`+encoded+`}]`, "messages"
					limitField = "max_completion_tokens"
				}
				resolved, err := catalog.ResolveRequest(catalog.RequestInput{
					Method: "POST", Path: "/v1/" + route,
					Body: []byte(fmt.Sprintf(`{"model":"provider:openai gpt-5.5",%q:16,%s}`, limitField, input)),
				})
				if err != nil {
					t.Fatal(err)
				}
				state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
				if err := ValidateRequest(state); err != nil {
					t.Fatal(err)
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
				request, err := resolved.ToBifrost(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatal(err)
				}
				body := preparedProviderBody(t, ctx)
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(body, &fields); err != nil {
					t.Fatal(err)
				}
				var conversation []struct{ Content json.RawMessage }
				if err := json.Unmarshal(fields[outputField], &conversation); err != nil || len(conversation) != 1 {
					t.Fatalf("unexpected prepared conversation: %v", err)
				}
				content := conversation[0].Content
				var got string
				if err := json.Unmarshal(content, &got); err != nil {
					var blocks []struct{ Text string }
					if err := json.Unmarshal(content, &blocks); err != nil || len(blocks) != 1 {
						t.Fatalf("unexpected prepared content: %v", err)
					}
					got = blocks[0].Text
				}
				if got != want || resolved.StructuredPIIRedactionSummary() != nil {
					t.Fatalf("prompt changed: got %q, want %q", got, want)
				}
			})
		}
	}
}

func TestPreparedAnthropicThinkingDisplayPreservesCallerChoice(t *testing.T) {
	for _, route := range []string{"chat/completions", "responses"} {
		for _, display := range []string{"", "omitted", "summarized", "updates"} {
			t.Run(route+"/"+display, func(t *testing.T) {
				fields := `"messages":[{"role":"user","content":"hello"}],"reasoning_effort":"high"`
				if route == "responses" {
					fields = `"input":"hello","reasoning":{"effort":"high"}`
					if display != "" {
						summary := map[string]string{"omitted": "none", "summarized": "auto", "updates": "updates"}[display]
						fields = fmt.Sprintf(`"input":"hello","reasoning":{"effort":"high","summary":%q}`, summary)
					}
				} else if display != "" {
					fields += fmt.Sprintf(`,"reasoning_display":%q`, display)
				}
				// Progress updates need a model that writes them.
				model := "anthropic-claude-opus-4-7"
				if display == "updates" {
					model = "anthropic-claude-fable-5-1"
				}
				resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + route,
					Body: []byte(`{"model":"deployment:` + model + `",` + fields + `}`)})
				if err != nil {
					t.Fatal(err)
				}
				state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
				if err := ValidateRequest(state); err != nil {
					t.Fatal(err)
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
				request, err := resolved.ToBifrost(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatal(err)
				}
				body := preparedProviderBody(t, ctx)
				var wire struct{ Thinking map[string]any }
				if err := json.Unmarshal(body, &wire); err != nil {
					t.Fatal(err)
				}
				// Without a display, a Chat client gets the thinking summarized, and a Responses
				// client gets none, as OpenAI's own API answers a request without a summary.
				want := display
				if want == "" {
					want = map[string]string{"chat/completions": "summarized", "responses": "omitted"}[route]
				}
				if wire.Thinking["type"] != "adaptive" || wire.Thinking["display"] != want {
					t.Fatalf("thinking = %v, want display %s: %s", wire.Thinking, want, body)
				}
			})
		}
	}
}

// Claude Haiku 4.5 takes a thinking budget but no effort levels, so an effort reaches Anthropic as
// its share of the output token limit, and the request log shows the budget that was sent.
func TestPreparedBudgetOnlyReasoningSendsTheEffortAsAThinkingBudget(t *testing.T) {
	const chat = `"messages":[{"role":"user","content":"hello"}],`
	for _, test := range []struct {
		route, fields string
		thinking      string
		budget        int
		maxTokens     int
	}{
		{"chat/completions", chat + `"reasoning_effort":"high"`, "enabled", 51404, 64000},
		{"chat/completions", chat + `"reasoning":{"enabled":true}`, "enabled", 27788, 64000},
		{"chat/completions", chat + `"max_completion_tokens":4096,"reasoning":{"effort":"high"}`, "enabled", 3481, 4096},
		{"chat/completions", chat + `"reasoning":{"effort":"none"}`, "disabled", 0, 64000},
		{"chat/completions", chat + `"reasoning":{"enabled":false}`, "disabled", 0, 64000},
		{"responses", `"input":"hello","reasoning":{"effort":"low"}`, "enabled", 10470, 64000},
		{"responses", `"input":"hello","max_output_tokens":2048,"reasoning":{"effort":"max"}`, "enabled", 2047, 2048},
		{"responses", `"input":"hello","reasoning":{"effort":"none"}`, "disabled", 0, 64000},
	} {
		t.Run(test.route+"/"+test.fields, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + test.route,
				Body: []byte(`{"model":"deployment:anthropic-claude-haiku-4-5",` + test.fields + `}`)})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			body := preparedProviderBody(t, ctx)
			var wire struct {
				MaxTokens int `json:"max_tokens"`
				Thinking  struct {
					Type         string `json:"type"`
					BudgetTokens int    `json:"budget_tokens"`
				} `json:"thinking"`
			}
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			if wire.Thinking.Type != test.thinking || wire.Thinking.BudgetTokens != test.budget || wire.MaxTokens != test.maxTokens {
				t.Fatalf("Anthropic received %s", body)
			}
			logged := state.RequestSettings.ReasoningMaxTokens
			if test.budget > 0 && (logged == nil || *logged != test.budget) || test.budget == 0 && logged != nil {
				t.Fatalf("the request log shows a reasoning budget of %v, want %d", logged, test.budget)
			}
		})
	}
}

func TestPrepareProviderRequestSendsEndUserIDsOnlyToCustomerAccountsAndAppliesStorePolicy(t *testing.T) {
	_, customer := customerOpenAICredential(t)
	managed, err := (&billing.Service{}).PrepareCredential(&billing.KeyConfigSnapshot{
		Claims:         &billing.APIKeyClaims{OrganizationID: "org-test"},
		PolicySnapshot: billing.PolicySnapshot{Config: &policy.Config{}},
		Credentials:    map[string][]billing.CredentialSelection{"chutes": {{Mode: "managed"}}},
	}, "chutes", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	type endUserIDs struct{ user, safetyIdentifier, metadataUserID string }
	text := "hello"
	metadata := map[string]any{"private": "value"}
	// Preparation reads only whether the pair's credential is the customer's
	// own, so one credential of each kind serves every provider here.
	for _, tc := range []struct {
		name, model, format string
		provider            schemas.ModelProvider
		customer            bool
		user, safety        string
		want                endUserIDs
		openAIWire          bool
		// Store reaches only the Responses API, which stores responses by default.
		responsesStore bool
		anthropicLimit bool
	}{
		{name: "openai managed", provider: schemas.OpenAI, model: "gpt-5.6-terra", user: "caller-user", safety: "caller-safety", openAIWire: true},
		{name: "openai customer", provider: schemas.OpenAI, model: "gpt-5.6-terra", customer: true, user: "caller-user", safety: "caller-safety", want: endUserIDs{user: "caller-user", safetyIdentifier: "caller-safety"}, openAIWire: true},
		{name: "azure gpt customer", provider: schemas.Azure, model: "gpt-5.6-terra", format: "OpenAI", customer: true, user: "caller-user", safety: "caller-safety", want: endUserIDs{user: "caller-user", safetyIdentifier: "caller-safety"}, openAIWire: true},
		{name: "azure mistral customer", provider: schemas.Azure, model: "mistral-large-3", format: "Mistral AI", customer: true, user: "caller-user", safety: "caller-safety", responsesStore: true},
		{name: "anthropic managed", provider: schemas.Anthropic, model: "claude-sonnet-4-6", user: "caller-user", safety: "caller-safety", anthropicLimit: true},
		{name: "anthropic customer", provider: schemas.Anthropic, model: "claude-sonnet-4-6", customer: true, user: "caller-user", safety: "caller-safety", want: endUserIDs{metadataUserID: "caller-safety"}, anthropicLimit: true},
		{name: "anthropic customer user only", provider: schemas.Anthropic, model: "claude-sonnet-4-6", customer: true, user: "caller-user", want: endUserIDs{metadataUserID: "caller-user"}, anthropicLimit: true},
		{name: "azure claude customer", provider: schemas.Azure, model: "claude-sonnet-4-6", format: "Anthropic", customer: true, user: "caller-user", safety: "caller-safety", want: endUserIDs{metadataUserID: "caller-safety"}, anthropicLimit: true},
		{name: "chutes managed", provider: catalog.ProviderChutes, model: "deepseek-ai/DeepSeek-V3.2", user: "caller-user", safety: "caller-safety"},
		{name: "chutes customer", provider: catalog.ProviderChutes, model: "deepseek-ai/DeepSeek-V3.2", customer: true, user: "caller-user", safety: "caller-safety"},
	} {
		for _, requestType := range []schemas.RequestType{schemas.ChatCompletionRequest, schemas.ResponsesRequest} {
			if tc.provider == catalog.ProviderChutes && requestType == schemas.ResponsesRequest {
				continue
			}
			t.Run(tc.name+" "+string(requestType), func(t *testing.T) {
				var user, safety *string
				if tc.user != "" {
					user = &tc.user
				}
				if tc.safety != "" {
					safety = &tc.safety
				}
				request := &schemas.BifrostRequest{RequestType: requestType}
				if requestType == schemas.ChatCompletionRequest {
					request.ChatRequest = &schemas.BifrostChatRequest{
						Provider: tc.provider,
						Model:    tc.model,
						Input:    []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: &text}}},
						Params:   &schemas.ChatParameters{Metadata: &metadata, SafetyIdentifier: safety, Store: schemas.Ptr(true), User: user},
					}
				} else {
					role := schemas.ResponsesInputMessageRoleUser
					request.ResponsesRequest = &schemas.BifrostResponsesRequest{
						Provider: tc.provider,
						Model:    tc.model,
						Input:    []schemas.ResponsesMessage{{Role: &role, Content: &schemas.ResponsesMessageContent{ContentStr: &text}}},
						Params:   &schemas.ResponsesParameters{Metadata: &metadata, SafetyIdentifier: safety, Store: schemas.Ptr(true), User: user},
					}
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, requestType)
				state := providerRequestTestState(tc.provider, tc.model, requestType, 128000)
				state.Resolution.Deployment.ModelID = tc.model
				state.Resolution.Deployment.Upstream.ModelFormat = tc.format
				state.PreparedCredential = managed
				if tc.customer {
					state.PreparedCredential = customer
				}

				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatalf("PrepareProviderRequest returned error: %v", err)
				}
				body := preparedProviderBody(t, ctx)
				var limit *int
				if request.ChatRequest != nil {
					limit = request.ChatRequest.Params.MaxCompletionTokens
				} else {
					limit = request.ResponsesRequest.Params.MaxOutputTokens
				}
				// Only Anthropic's interface requires an output limit, so only it gets the deployment's.
				if tc.anthropicLimit != (limit != nil) || limit != nil && *limit != 128000 {
					sent := "no output limit"
					if limit != nil {
						sent = fmt.Sprint("an output limit of ", *limit)
					}
					t.Fatalf("sent %s, want the deployment's 128000 only on Anthropic's interface", sent)
				}
				var wire struct {
					User             string            `json:"user"`
					SafetyIdentifier string            `json:"safety_identifier"`
					Metadata         map[string]string `json:"metadata"`
					Store            *bool             `json:"store"`
				}
				if err := json.Unmarshal(body, &wire); err != nil {
					t.Fatalf("decode prepared body: %v", err)
				}
				if got := (endUserIDs{wire.User, wire.SafetyIdentifier, wire.Metadata["user_id"]}); got != tc.want {
					t.Fatalf("end-user IDs = %+v, want %+v: %s", got, tc.want, body)
				}
				if _, private := wire.Metadata["private"]; private {
					t.Fatalf("client metadata reached the provider: %s", body)
				}
				wantStore := tc.openAIWire || tc.responsesStore && requestType == schemas.ResponsesRequest
				if wantStore != (wire.Store != nil) || wire.Store != nil && *wire.Store {
					t.Fatalf("store = %#v, want false only on OpenAI wire: %s", wire.Store, body)
				}
			})
		}
	}
}

// TestGoogleCloudLabelsReachOnlyACustomersGeminiAndClaude sends a request's labels where Google
// takes them for the customer's own account: Gemini's body and the X-Vertex-AI-Labels header of
// Claude on Agent Platform. Google refuses labels for its other models, and a managed credential
// never sends them. The client's end user is no label there, because Google's bills would show it.
func TestGoogleCloudLabelsReachOnlyACustomersGeminiAndClaude(t *testing.T) {
	catalogtest.UseFallback(t)
	_, customer := customerOpenAICredential(t)
	managed, err := (&billing.Service{}).PrepareCredential(&billing.KeyConfigSnapshot{
		Claims:         &billing.APIKeyClaims{OrganizationID: "org-test"},
		PolicySnapshot: billing.PolicySnapshot{Config: &policy.Config{}},
		Credentials:    map[string][]billing.CredentialSelection{"chutes": {{Mode: "managed"}}},
	}, "chutes", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	const labels = `{"team":"research","cost-center":"cc-1234"}`
	header := base64.StdEncoding.EncodeToString([]byte(`{"cost-center":"cc-1234","team":"research"}`))
	for _, tc := range []struct {
		deployment   string
		body, header bool
	}{
		{deployment: "google-cloud-gemini-3.8-flash", body: true},
		{deployment: "google-cloud-claude-fable-5-1", header: true},
		{deployment: "google-cloud-claude-fable-5-1-anthropic-hosted"},
		{deployment: "google-cloud-muse-spark-1.3"},
		{deployment: "google-cloud-gpt-6.2-sol"},
		{deployment: "aws-claude-fable-5-1"},
	} {
		for path, input := range map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],`,
			"/v1/responses":        `"input":"hi",`,
		} {
			for _, own := range []bool{true, false} {
				name := fmt.Sprintf("%s %s customer=%v", path, tc.deployment, own)
				resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path,
					Body: []byte(`{` + input + `"user":"user-1","labels":{"team":"research","cost-center":"cc-1234","gone":null},"model":"deployment:` + tc.deployment + `"}`)})
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				state := testPair(resolution)
				state.PreparedCredential = managed
				if own {
					state.PreparedCredential = customer
				}
				if err := ValidateRequest(state); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				// A bridged request calls its provider with Chat Completions.
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
				request, err := state.Resolution.ToBifrost(ctx)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				wire := preparedProviderBody(t, ctx)
				sent := providerutils.GetJSONField(wire, "labels")
				if want := own && tc.body; sent.Exists() != want || want && !sameJSON(t, []byte(sent.Raw), []byte(labels)) {
					t.Errorf("%s: body labels %s, want them %v: %s", name, sent.Raw, want, wire)
				}
				headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
				if got, want := headers[googleCloudLabelsHeader], own && tc.header; (len(got) > 0) != want || want && got[0] != header {
					t.Errorf("%s: %s %v, want it %v", name, googleCloudLabelsHeader, got, want)
				}
			}
		}
	}
	for body, refusal := range map[string]string{
		`"labels":["team"],`:    "labels must be an object",
		`"labels":{"team":1},`:  "labels values must be strings",
		`"labels":{"team":{}},`: "labels values must be strings",
	} {
		if _, err := resolveGoogleState(t, "/v1/chat/completions", `{"model":"deployment:google-cloud-gemini-3.8-flash","messages":[{"role":"user","content":"hi"}],`+body+`"max_completion_tokens":16}`); err == nil || !strings.Contains(err.Error(), refusal) {
			t.Errorf("%s: %v, want %q", body, err, refusal)
		}
	}
}

// Azure checks Chat Completions requests to its other model formats against each model's own
// fields, and Mistral refuses max_completion_tokens and developer messages there.
func TestCustomerRequestBodyEndUserIDsReachOpenAI(t *testing.T) {
	_, customer := customerOpenAICredential(t)
	// OpenAI accepted 4,096 characters in both fields on Oct 17, 2026.
	long := strings.Repeat("a", 4096)
	for _, tc := range []struct{ name, route, fields, user, safety string }{
		{"chat", "chat/completions", `"messages":[{"role":"user","content":"hi"}],"user":"user-1","safety_identifier":"hash-1"`, "user-1", "hash-1"},
		{"responses", "responses", `"input":"hi","user":"user-1","safety_identifier":"hash-1"`, "user-1", "hash-1"},
		{"empty values name no user", "chat/completions", `"messages":[{"role":"user","content":"hi"}],"user":"","safety_identifier":null`, "", ""},
		{"long chat values", "chat/completions", `"messages":[{"role":"user","content":"hi"}],"user":"` + long + `","safety_identifier":"` + long + `"`, long, long},
		{"long responses values", "responses", `"input":"hi","user":"` + long + `","safety_identifier":"` + long + `"`, long, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + tc.route, Body: []byte(`{"model":"provider:openai gpt-5.5",` + tc.fields + `}`)})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			state.PreparedCredential = customer
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			body := preparedProviderBody(t, ctx)
			var wire map[string]any
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			for field, want := range map[string]string{"user": tc.user, "safety_identifier": tc.safety} {
				if got, present := wire[field]; want == "" && present || want != "" && got != want {
					t.Fatalf("%s = %#v, want %q: %s", field, got, want, body)
				}
			}
		})
	}
	for _, fields := range []string{`"user":123`, `"safety_identifier":{"id":"user-1"}`} {
		if _, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],` + fields + `}`)}); err == nil {
			t.Fatalf("%s was accepted", fields)
		}
	}
}

// A record keeps the settings and the names of the tools that a request offered, never its prompt,
// instructions, schemas, stop sequences, metadata, user or cache key.
func TestPrepareProviderRequestRecordsSettingsWithoutContent(t *testing.T) {
	for _, tc := range []struct {
		name, route, body, want string
	}{
		{
			name:  "chat to Anthropic records the required output limit",
			route: "chat/completions",
			body: `{"model":"deployment:anthropic-claude-opus-4-7","messages":[{"role":"user","content":"secret prompt"}],
				"reasoning_effort":"high","task_budget":{"type":"tokens","total":20000},"stop":["secret-stop"],
				"tools":[{"type":"function","function":{"name":"lookup","description":"secret description","parameters":{"type":"object","properties":{"secret":{"type":"string"}}}}}],
				"tool_choice":"auto","metadata":{"secret":"value"},"user":"secret-user"}`,
			want: `{"max_output_tokens":%d,"reasoning_effort":"high","task_budget_tokens":20000,"tool_choice":"auto",
				"tools":[{"type":"function","name":"lookup"}]}`,
		},
		{
			name:  "responses to OpenAI keeps only the format and tool choice types",
			route: "responses",
			body: `{"model":"provider:openai gpt-5.5","input":"secret prompt","instructions":"secret instructions","max_output_tokens":64,
				"reasoning":{"effort":"low","summary":"auto"},"include":["reasoning.encrypted_content"],"truncation":"auto",
				"text":{"verbosity":"low","format":{"type":"json_schema","name":"secret_schema","strict":true,
					"schema":{"type":"object","properties":{"secret":{"type":"string"}},"required":["secret"],"additionalProperties":false}}},
				"tools":[{"type":"function","name":"lookup","description":"secret description","parameters":{"type":"object"}}],
				"tool_choice":{"type":"function","name":"lookup"},"parallel_tool_calls":false,
				"prompt_cache_key":"secret-cache-key","metadata":{"secret":"value"}}`,
			want: `{"max_output_tokens":64,"reasoning_effort":"low","reasoning_summary":"auto","verbosity":"low",
				"response_format":"json_schema","include":["reasoning.encrypted_content"],"tool_choice":"function",
				"parallel_tool_calls":false,"truncation":"auto","tools":[{"type":"function","name":"lookup"}]}`,
		},
		{
			name:  "responses records the hosted tools that the request can use",
			route: "responses",
			body: `{"model":"provider:openai gpt-5.5","input":"secret prompt","max_output_tokens":64,
				"tools":[{"type":"web_search"},{"type":"mcp","server_label":"docs","server_url":"https://mcp.example.com/secret-path"}],
				"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}}`,
			want: `{"max_output_tokens":64,"include":["reasoning.encrypted_content"],"tool_choice":"allowed_tools","hosted_tools":["web_search","mcp"],
				"tools":[{"type":"web_search"},{"type":"mcp","name":"docs"}]}`,
		},
		{
			name:  "responses to Anthropic reads extra parameters",
			route: "responses",
			body: `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"secret prompt","max_output_tokens":256,"top_k":5,
				"task_budget":{"type":"tokens","total":30000}}`,
			want: `{"max_output_tokens":256,"task_budget_tokens":30000,"top_k":5}`,
		},
		{
			name:  "a setting that the deployment goes without is not recorded",
			route: "responses",
			body: `{"model":"deployment:anthropic-claude-opus-4-7","input":"secret prompt","max_output_tokens":256,"temperature":0.2,"top_k":5,
				"frequency_penalty":0.5,"truncation":"auto","text":{"verbosity":"low"}}`,
			want: `{"max_output_tokens":256}`,
		},
		{
			name:  "chat to Chutes reads the fields the gateway sends to Chutes",
			route: "chat/completions",
			body: `{"model":"provider:chutes qwen3.6-27b","messages":[{"role":"user","content":"secret prompt"}],"max_tokens":64,
				"reasoning":{"enabled":false},"temperature":0.2,"frequency_penalty":0.5,"repetition_penalty":1.1,"seed":7}`,
			want: `{"max_output_tokens":64,"reasoning_enabled":false,"temperature":0.2,"frequency_penalty":0.5,"repetition_penalty":1.1,"seed":7}`,
		},
		{
			name:  "chat to Chutes leaves out integers that would round in the log",
			route: "chat/completions",
			body: `{"model":"provider:chutes qwen3.6-27b","messages":[{"role":"user","content":"secret prompt"}],"max_tokens":64,
				"seed":9007199254740993,"top_k":-9007199254740992,"temperature":0.2}`,
			want: `{"max_output_tokens":64,"temperature":0.2}`,
		},
		{
			name:  "responses to OpenAI leaves out long text",
			route: "responses",
			body: `{"model":"provider:openai gpt-5.5","input":"secret prompt","max_output_tokens":64,
				"reasoning":{"effort":"low","summary":"` + strings.Repeat("x", 65) + `"}}`,
			want: `{"max_output_tokens":64,"reasoning_effort":"low","include":["reasoning.encrypted_content"]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + tc.route, Body: []byte(tc.body)})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(state.RequestSettings)
			if err != nil {
				t.Fatal(err)
			}
			var got, want map[string]any
			if err := json.Unmarshal(encoded, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(strings.Replace(tc.want, "%d", fmt.Sprint(resolvedOutputLimit(resolved)), 1)), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("request settings = %s, want %s", encoded, tc.want)
			}
		})
	}
}

func TestPreparedProviderBodySurvivesCredentialInstallationAndDispatchBuilder(t *testing.T) {
	text := "hello"
	request := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-5.6-terra",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &text},
			}},
		},
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
	state := providerRequestTestState(schemas.OpenAI, request.ChatRequest.Model, request.RequestType, 128000)
	state.Authorization = &billing.Authorization{
		UpstreamByok:       "0198f4cc-6c25-7000-8000-000000000001",
		UpstreamByokSecret: "sk-upstream-secret",
	}

	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	prepared := append([]byte(nil), preparedProviderBody(t, ctx)...)
	if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); err != nil {
		t.Fatalf("ApplyUpstreamCredentials returned error: %v", err)
	}
	dispatched, bifrostErr := prepareChatProviderBody(ctx, state.Resolution, request.ChatRequest, false)
	if bifrostErr != nil {
		t.Fatalf("dispatch builder returned error: %v", bifrostErr)
	}
	if !bytes.Equal(dispatched, prepared) {
		t.Fatalf("provider body changed after authorization: got %q want %q", dispatched, prepared)
	}
}

// Core holds an output limit of its own for each Claude model that it knows, 64,000 tokens for this
// one, and must not lower the request's limit to it: the catalog alone says what a deployment takes.
func TestPrepareProviderRequestKeepsTheCatalogsAnthropicLimit(t *testing.T) {
	const model = "claude-haiku-4-5"
	text := "hello"
	request := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.Anthropic,
			Model:    model,
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &text},
			}},
			Params: &schemas.ChatParameters{},
		},
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
	state := providerRequestTestState(schemas.Anthropic, model, request.RequestType, 123456)

	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	if request.ChatRequest.Params.MaxCompletionTokens == nil || *request.ChatRequest.Params.MaxCompletionTokens != 123456 {
		t.Fatalf("typed max_completion_tokens = %#v, want pinned limit 123456", request.ChatRequest.Params.MaxCompletionTokens)
	}
	var payload map[string]any
	if err := json.Unmarshal(preparedProviderBody(t, ctx), &payload); err != nil {
		t.Fatalf("decode prepared body: %v", err)
	}
	if payload["max_tokens"] != float64(123456) {
		t.Fatalf("max_tokens = %#v, want 123456", payload["max_tokens"])
	}
}

func TestPrepareProviderRequestUsesNativeAnthropicBodiesForAzureClaude(t *testing.T) {
	text := "hello"
	for _, requestType := range []schemas.RequestType{schemas.ChatCompletionRequest, schemas.ResponsesRequest} {
		t.Run(string(requestType), func(t *testing.T) {
			request := &schemas.BifrostRequest{RequestType: requestType}
			if requestType == schemas.ChatCompletionRequest {
				request.ChatRequest = &schemas.BifrostChatRequest{
					Provider: schemas.Azure,
					Model:    "claude-sonnet-4-6",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: &text},
					}},
					Params: &schemas.ChatParameters{Store: schemas.Ptr(true)},
				}
			} else {
				role := schemas.ResponsesInputMessageRoleUser
				request.ResponsesRequest = &schemas.BifrostResponsesRequest{
					Provider: schemas.Azure,
					Model:    "claude-sonnet-4-6",
					Input: []schemas.ResponsesMessage{{
						Role:    &role,
						Content: &schemas.ResponsesMessageContent{ContentStr: &text},
					}},
					Params: &schemas.ResponsesParameters{Store: schemas.Ptr(true)},
				}
			}

			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, requestType)
			state := providerRequestTestState(schemas.Azure, "claude-sonnet-4-6", requestType, 128000)
			state.Resolution.Deployment.ModelID = "claude-sonnet-4-6"

			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			var body []byte
			if request.ChatRequest != nil {
				if request.ChatRequest.Params.Store != nil || request.ChatRequest.Params.MaxCompletionTokens == nil || *request.ChatRequest.Params.MaxCompletionTokens != 128000 {
					t.Fatalf("unexpected sanitized Azure Claude chat params: %#v", request.ChatRequest.Params)
				}
				body = preparedProviderBody(t, ctx)
			} else {
				if request.ResponsesRequest.Params.Store != nil || request.ResponsesRequest.Params.MaxOutputTokens == nil || *request.ResponsesRequest.Params.MaxOutputTokens != 128000 {
					t.Fatalf("unexpected sanitized Azure Claude Responses params: %#v", request.ResponsesRequest.Params)
				}
				body = preparedProviderBody(t, ctx)
			}
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode prepared Azure Claude body: %v", err)
			}
			if payload["model"] != "claude-sonnet-4-6" || payload["max_tokens"] != float64(128000) {
				t.Fatalf("Azure Claude did not use the native Messages body: %s", body)
			}
			for _, invalid := range []string{"max_completion_tokens", "max_output_tokens", "store"} {
				if _, exists := payload[invalid]; exists {
					t.Fatalf("Azure Claude body retained OpenAI field %s: %s", invalid, body)
				}
			}
		})
	}
}

// The customer names the Azure deployment, so the wire model need not mention Claude.
func TestPrepareProviderRequestSendsBasicWebToolsToAzureHostedClaude(t *testing.T) {
	const deploymentName = "opus-prod"
	text := "hello"
	role := schemas.ResponsesInputMessageRoleUser
	request := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.Azure,
			Model:    deploymentName,
			Input: []schemas.ResponsesMessage{{
				Role:    &role,
				Content: &schemas.ResponsesMessageContent{ContentStr: &text},
			}},
			Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{
				{Type: schemas.ResponsesToolTypeWebSearch, ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{}},
				{Type: schemas.ResponsesToolTypeWebFetch, ResponsesToolWebFetch: &schemas.ResponsesToolWebFetch{}},
			}},
		},
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
	state := providerRequestTestState(schemas.Azure, deploymentName, request.RequestType, 128000)
	state.Resolution.Deployment.ModelID, state.Resolution.Deployment.Upstream.ModelFormat = "claude-opus-5", "Anthropic"
	state.Resolution.Deployment.Hosting = "microsoft"

	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	if !schemas.IsAnthropicModelFamily(ctx, deploymentName) {
		t.Fatal("core does not send the Anthropic wire format to the Claude deployment")
	}
	var payload struct {
		Model string `json:"model"`
		Tools []struct {
			Type string `json:"type"`
		} `json:"tools"`
	}
	body := preparedProviderBody(t, ctx)
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode prepared Azure Claude body: %v", err)
	}
	if payload.Model != deploymentName || len(payload.Tools) != 2 || payload.Tools[0].Type != "web_search_20250305" || payload.Tools[1].Type != "web_fetch_20250910" {
		t.Fatalf("Azure hosted Claude did not receive the basic web tools: %s", body)
	}
}

func TestPrepareProviderRequestSendsBasicAnthropicWebToolVersions(t *testing.T) {
	text := "hello"
	role := schemas.ResponsesInputMessageRoleUser
	for _, provider := range []schemas.ModelProvider{schemas.Anthropic, schemas.Azure} {
		for _, model := range []string{"claude-sonnet-4-6", "claude-opus-5"} {
			t.Run(string(provider)+"/"+model, func(t *testing.T) {
				request := &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: provider,
						Model:    model,
						Input: []schemas.ResponsesMessage{{
							Role:    &role,
							Content: &schemas.ResponsesMessageContent{ContentStr: &text},
						}},
						Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{
							{Type: schemas.ResponsesToolTypeWebSearch, ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{}},
							{Type: schemas.ResponsesToolTypeWebFetch, ResponsesToolWebFetch: &schemas.ResponsesToolWebFetch{}},
						}},
					},
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
				state := providerRequestTestState(provider, model, request.RequestType, 32000)
				state.Resolution.Deployment.ModelID = model

				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatalf("PrepareProviderRequest returned error: %v", err)
				}
				var payload struct {
					Tools []struct {
						Type string `json:"type"`
					} `json:"tools"`
				}
				body := preparedProviderBody(t, ctx)
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatalf("decode prepared body: %v", err)
				}
				types := make([]string, 0, len(payload.Tools))
				for _, tool := range payload.Tools {
					types = append(types, tool.Type)
				}
				if strings.Join(types, ",") != "web_search_20250305,web_fetch_20250910" {
					t.Fatalf("tool types = %v, want the basic web tool versions: %s", types, body)
				}
			})
		}
	}
}

// OpenAI enforces blocked_domains, alone or beside allowed_domains, so the
// provider must receive both lists as the client sent them, and the choice to
// search only cached pages.
func TestPrepareProviderRequestSendsOpenAIWebSearchDomainFilters(t *testing.T) {
	for _, item := range []struct{ filters, cached string }{
		{filters: `{"blocked_domains":["example.com"]}`},
		{filters: `{"allowed_domains":["wikipedia.org","britannica.com"],"blocked_domains":["en.wikipedia.org"]}`},
		{filters: `{"allowed_domains":["wikipedia.org"]}`, cached: `false`},
		{filters: `{"blocked_domains":["example.com"]}`, cached: `true`},
	} {
		filters := item.filters
		tool := `{"type":"web_search","filters":` + filters
		if item.cached != "" {
			tool += `,"external_web_access":` + item.cached
		}
		t.Run(tool, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/responses",
				Body: []byte(`{"model":"provider:openai gpt-5.5","input":"hi","max_output_tokens":16,"tools":[` + tool + `}]}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			var payload struct {
				Tools []struct {
					Filters           json.RawMessage `json:"filters"`
					ExternalWebAccess json.RawMessage `json:"external_web_access"`
				} `json:"tools"`
			}
			body := preparedProviderBody(t, ctx)
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode prepared body: %v", err)
			}
			if len(payload.Tools) != 1 || string(payload.Tools[0].Filters) != filters ||
				string(payload.Tools[0].ExternalWebAccess) != item.cached {
				t.Fatalf("prepared body lost the tool settings %s: %s", tool, body)
			}
		})
	}
}

// OpenAI's and Azure's Responses APIs take tool search (captures openai/tool-search and
// azure/tool-search), so a request with one keeps the provider that it ranks first of the two, and
// skips every other provider's candidates.
func TestToolSearchKeepsOpenAIAndAzure(t *testing.T) {
	for _, test := range []struct {
		name, model, order string
		want               schemas.ModelProvider
	}{
		{"OpenAI first", "gpt-5.6-sol", `["openai","azure"]`, schemas.OpenAI},
		{"an Azure deployment", "deployment:azure-gpt-5.6-sol", `["azure"]`, schemas.Azure},
	} {
		for kind, body := range map[string]string{
			"the tool":      `"input":"hi","tools":[{"type":"tool_search"}]`,
			"earlier items": `"input":[{"role":"user","content":"hi"},{"type":"tool_search_call","execution":"server","arguments":{"paths":["crm"]}}]`,
		} {
			t.Run(test.name+"/"+kind, func(t *testing.T) {
				resolved, err := catalog.ResolveRequest(catalog.RequestInput{
					Method: "POST", Path: "/v1/responses",
					Body: []byte(`{"model":"` + test.model + `",` + body + `,"provider":{"order":` + test.order + `}}`),
				})
				if err != nil {
					t.Fatal(err)
				}
				if resolved.Provider != test.want {
					t.Fatalf("the request went to %s", resolved.Provider)
				}
				state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
				if err := ValidateRequest(state); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	// A model that only another provider serves takes no tool search.
	_, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST", Path: "/v1/responses",
		Body: []byte(`{"model":"gpt-5.6-sol","input":"hi","tools":[{"type":"tool_search"}],"provider":{"only":["aws"]}}`),
	})
	if err == nil {
		t.Fatal("a provider without tool search took the request")
	}
}

// A model that OpenAI and Azure both serve reaches OpenAI when the request declares a tool that
// only OpenAI's own API takes, whichever provider the request ranks first.
func TestOpenAIOnlyToolsSkipOtherProviders(t *testing.T) {
	for name, tool := range map[string]string{
		"apply_patch":   `{"type":"apply_patch"}`,
		"computer":      `{"type":"computer"}`,
		"a local shell": `{"type":"shell","environment":{"type":"local"}}`,
		// Azure takes tool search, and none of the tools that only OpenAI takes beside it.
		"tool_search beside apply_patch": `{"type":"tool_search"},{"type":"apply_patch"}`,
	} {
		t.Run(name, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/responses",
				Body: []byte(`{"model":"gpt-5.6-sol","input":"hi","tools":[` + tool + `],"provider":{"order":["azure","openai"]}}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			if resolved.Provider != schemas.OpenAI {
				t.Fatalf("the request went to %s", resolved.Provider)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
		})
	}
	// A conversation sends the earlier calls of such a tool back without the tool.
	for name, input := range map[string]string{
		"apply_patch_call": `{"type":"apply_patch_call","call_id":"call_1","status":"completed","operation":{"type":"delete_file","path":"a.txt"}},{"type":"apply_patch_call_output","call_id":"call_1","status":"completed"}`,
		"shell_call":       `{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"]}},{"type":"shell_call_output","call_id":"call_1","output":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/responses",
				Body: []byte(`{"model":"gpt-5.6-sol","input":[{"role":"user","content":"hi"},` + input + `],"provider":{"order":["azure","openai"]}}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			if resolved.Provider != schemas.OpenAI {
				t.Fatalf("the request went to %s", resolved.Provider)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
		})
	}
	// A function tool leaves the provider that the request ranks first, whose deployments tie.
	_, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST", Path: "/v1/responses",
		Body: []byte(`{"model":"gpt-5.6-sol","input":"hi","tools":[{"type":"function","name":"look","parameters":{"type":"object"}}],"provider":{"order":["azure","openai"]}}`),
	})
	if err == nil || !strings.Contains(err.Error(), "Deployments azure-gpt-5.6-sol,") {
		t.Fatalf("a function tool did not stay with Azure: %v", err)
	}
}

func TestOpenAIAccessProgramsReachOnlyOpenAI(t *testing.T) {
	for _, item := range []struct {
		name, model, programs, extra, want, err string
	}{
		{name: "OpenAI selection", model: "provider:openai gpt-5.5", programs: `{"cyber":"daybreak_red"}`, want: `{"cyber":"daybreak_red"}`},
		// Routing passes over the provider that the request ranks first, which cannot serve it.
		{name: "selection skips Azure for OpenAI", model: "gpt-5.6-sol", programs: `{"cyber":"standard"}`, extra: `,"provider":{"order":["azure","openai"]}`, want: `{"cyber":"standard"}`},
		{name: "OpenAI standard", model: "provider:openai gpt-5.5", programs: `{"cyber":"standard"}`, want: `{"cyber":"standard"}`},
		{name: "OpenAI empty selection", model: "provider:openai gpt-5.5", programs: `{}`, want: `{}`},
		{name: "OpenAI null program", model: "provider:openai gpt-5.5", programs: `{"cyber":null}`, want: `{"cyber":null}`},
		{name: "Claude without a selection", model: "deployment:anthropic-claude-opus-4-8", programs: `{}`},
		{name: "Claude refuses a selection", model: "deployment:anthropic-claude-opus-4-8", programs: `{"cyber":"standard"}`, err: "access_programs is supported only on OpenAI deployments"},
		{name: "Azure OpenAI refuses a selection", model: "deployment:azure-gpt-5.6-sol", programs: `{"cyber":"standard"}`, err: "access_programs is supported only on OpenAI deployments"},
		{name: "unknown program", model: "provider:openai gpt-5.5", programs: `{"cyber":"daybreak_green"}`, want: `{"cyber":"daybreak_green"}`},
		{name: "unknown member", model: "provider:openai gpt-5.5", programs: `{"bio":"standard"}`, err: "Unknown parameter: 'access_programs.bio'."},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/responses",
				Body: []byte(`{"model":"` + item.model + `","input":"hi","max_output_tokens":16,"access_programs":` + item.programs + item.extra + `}`),
			})
			var state *State
			if err == nil {
				state = NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
				err = ValidateRequest(state)
			}
			if item.err != "" {
				if err == nil || err.Error() != item.err || catalog.PublicError(err).StatusCode != 400 {
					t.Fatalf("expected %q, got %v", item.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if item.want != "{}" && item.want != "" && resolved.Provider != schemas.OpenAI {
				t.Fatalf("a selected program went to %s", resolved.Provider)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			var payload map[string]json.RawMessage
			body := preparedProviderBody(t, ctx)
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode prepared body: %v", err)
			}
			if got := string(payload["access_programs"]); got != item.want {
				t.Fatalf("access_programs = %q, want %q: %s", got, item.want, body)
			}
			// The record names the program that went upstream, and nothing when none did.
			var sent struct{ Cyber string }
			if item.want != "" {
				_ = json.Unmarshal([]byte(item.want), &sent)
			}
			if got := state.RequestSettings.CyberAccessProgram; got != sent.Cyber {
				t.Fatalf("logged cyber access program = %q, want %q", got, sent.Cyber)
			}
		})
	}
}

// OpenAI makes a Responses function tool strict when the client leaves `strict`
// out and the schema allows it; false and null keep it non-strict.
func TestResponsesFunctionToolsKeepTheClientsStrict(t *testing.T) {
	const parameters = `{"type":"object","properties":{"q":{"type":"string"}},"required":["q"],"additionalProperties":false}`
	for _, model := range []string{"provider:openai gpt-5.5", "deployment:azure-gpt-5.6-sol"} {
		t.Run(model, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: "/v1/responses",
				Body: []byte(`{"model":"` + model + `","input":"hi","max_output_tokens":16,"tools":[` +
					`{"type":"function","name":"left_out","parameters":` + parameters + `},` +
					`{"type":"function","name":"null","parameters":` + parameters + `,"strict":null},` +
					`{"type":"function","name":"off","parameters":` + parameters + `,"strict":false},` +
					`{"type":"function","name":"on","parameters":` + parameters + `,"strict":true}]}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			body := preparedProviderBody(t, ctx)
			var payload struct {
				Tools []map[string]json.RawMessage `json:"tools"`
			}
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode prepared body: %v", err)
			}
			want := map[string]string{"left_out": "", "null": "false", "off": "false", "on": "true"}
			if len(payload.Tools) != len(want) {
				t.Fatalf("tools = %d, want %d: %s", len(payload.Tools), len(want), body)
			}
			for _, tool := range payload.Tools {
				var name string
				if err := json.Unmarshal(tool["name"], &name); err != nil {
					t.Fatal(err)
				}
				if got := string(tool["strict"]); got != want[name] {
					t.Fatalf("%s strict = %q, want %q: %s", name, got, want[name], body)
				}
			}
		})
	}
}

// Codex sends client_metadata on every Responses request. It is accepted and
// never sent to a provider.
func TestClientMetadataNeverReachesProvider(t *testing.T) {
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST", Path: "/v1/responses",
		Body: []byte(`{"model":"provider:openai gpt-5.5","input":"hi","max_output_tokens":16,"client_metadata":{"x-codex-installation-id":"must-not-leave","traceparent":null}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := resolved.RawBody()["client_metadata"]; ok {
		t.Fatal("client_metadata stayed in the request body")
	}
	state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
	request, err := resolved.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	if body := preparedProviderBody(t, ctx); strings.Contains(string(body), "must-not-leave") || strings.Contains(string(body), "client_metadata") {
		t.Fatalf("client metadata reached the provider: %s", body)
	}
}

func TestPrepareProviderRequestRejectsIdentityMismatchWithoutArmingDispatch(t *testing.T) {
	text := "hello"
	request := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-5-nano",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &text},
			}},
		},
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
	providerutils.SetPreparedRequestBody(ctx, []byte("stale"))
	state := providerRequestTestState(schemas.Azure, "gpt-5-nano", request.RequestType, 128000)

	if err := PrepareProviderRequest(ctx, state, request); err == nil {
		t.Fatal("provider mismatch was accepted")
	}
	if _, armed := providerutils.PreparedRequestBody(ctx); armed {
		t.Fatal("failed preparation armed provider dispatch")
	}
	if len(request.ChatRequest.RawRequestBody) != 0 {
		t.Fatal("failed preparation retained a provider body")
	}
}

func TestPrepareProviderRequestRequiresTrustedRequestType(t *testing.T) {
	text := "hello"
	request := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-5.6-terra",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &text},
			}},
		},
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	state := providerRequestTestState(schemas.OpenAI, request.ChatRequest.Model, request.RequestType, 128000)

	if err := PrepareProviderRequest(ctx, state, request); err == nil {
		t.Fatal("missing trusted request type was accepted")
	}
	if _, armed := providerutils.PreparedRequestBody(ctx); armed {
		t.Fatal("failed preparation armed provider dispatch")
	}
}

func preparedProviderBody(t *testing.T, ctx *schemas.BifrostContext) []byte {
	t.Helper()
	body, ok := providerutils.PreparedRequestBody(ctx)
	if !ok {
		t.Fatal("the request has no prepared body")
	}
	return body
}

func providerRequestTestState(provider schemas.ModelProvider, model string, requestType schemas.RequestType, maxOutputTokens int) *State {
	deployment := catalog.Deployment{MaxOutputTokens: maxOutputTokens}
	if provider == schemas.Azure {
		deployment.Upstream.ModelFormat = "OpenAI"
		if schemas.IsAnthropicModel(model) {
			deployment.Upstream.ModelFormat = "Anthropic"
		}
	}
	return &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Provider:    provider,
				Model:       model,
				RequestType: requestType,
				Deployment:  deployment,
			},
		},
	}
}

// OpenAI's interface takes namespaces, so they reach it whole, apart from the namespace functions,
// whose tools reach it as top-level tools. Anthropic's has none, so the tools of a namespace get
// flat names, which a call in the input takes too, and the request carries the map back to the
// namespace and name, from which core names the reply's calls.
func TestNamespaceToolsReachEachInterface(t *testing.T) {
	const parameters = `{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`
	body := `"input":[` +
		`{"type":"function_call","call_id":"call_1","namespace":"crm","name":"find","arguments":"{\"id\":\"a0\"}"},` +
		`{"type":"function_call_output","call_id":"call_1","output":"none"},{"role":"user","content":"Find a1."}],` +
		`"max_output_tokens":64,"tools":[` +
		`{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"exec","parameters":` + parameters + `}]},` +
		`{"type":"namespace","name":"crm","description":"CRM tools.","tools":[{"type":"function","name":"find","description":"Find a customer.","parameters":` + parameters + `}]}]}`
	prepare := func(t *testing.T, model string) (*schemas.BifrostResponsesRequest, []byte) {
		t.Helper()
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"` + model + `",` + body)})
		if err != nil {
			t.Fatal(err)
		}
		state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
		if err := ValidateRequest(state); err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
		request, err := resolved.ToBifrost(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := PrepareProviderRequest(ctx, state, request); err != nil {
			t.Fatal(err)
		}
		return request.ResponsesRequest, preparedProviderBody(t, ctx)
	}
	for _, model := range []string{"provider:openai gpt-5.5", "deployment:azure-gpt-5.6-sol"} {
		t.Run(model, func(t *testing.T) {
			request, wire := prepare(t, model)
			tools := providerutils.GetJSONField(wire, "tools").Array()
			if len(tools) != 2 || len(request.NamespaceToolAliases) != 0 {
				t.Fatalf("tools %s, aliases %v", wire, request.NamespaceToolAliases)
			}
			exec, crm := tools[0], tools[1]
			// The client left strict out of both tools, so OpenAI decides it.
			if exec.Get("type").String() != "function" || exec.Get("name").String() != "exec" || exec.Get("strict").Exists() ||
				crm.Get("type").String() != "namespace" || crm.Get("name").String() != "crm" || crm.Get("description").String() != "CRM tools." ||
				crm.Get("tools.0.name").String() != "find" || crm.Get("tools.0.strict").Exists() {
				t.Fatalf("tools = %s", wire)
			}
			call := providerutils.GetJSONField(wire, "input.0")
			if call.Get("namespace").String() != "crm" || call.Get("name").String() != "find" {
				t.Fatalf("input call = %s", call.Raw)
			}
		})
	}
	t.Run("anthropic", func(t *testing.T) {
		request, wire := prepare(t, "deployment:anthropic-claude-sonnet-4-6")
		tools := providerutils.GetJSONField(wire, "tools").Array()
		if len(tools) != 2 || tools[0].Get("name").String() != "exec" || tools[1].Get("name").String() != "crm__find" ||
			tools[1].Get("description").String() != "CRM tools.\n\nFind a customer." {
			t.Fatalf("tools = %s", wire)
		}
		if use := providerutils.GetJSONField(wire, "messages.0.content.0"); use.Get("type").String() != "tool_use" || use.Get("name").String() != "crm__find" {
			t.Fatalf("input call = %s", use.Raw)
		}
		want := schemas.NamespaceToolAlias{Namespace: "crm", Name: "find"}
		if request.NamespaceToolAliases["crm__find"] != want || request.NamespaceToolAliases["find"] != want {
			t.Fatalf("aliases = %v", request.NamespaceToolAliases)
		}
	})
}

// A Responses request that its provider takes on Chat Completions records the hosted tools that it
// lets the model call, as every other request does.
func TestBridgedRequestRecordsHostedTools(t *testing.T) {
	catalogtest.UseFallback(t)
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses",
		Body: []byte(`{"model":"deployment:google-cloud-gemini-3.1-flash-lite","input":"secret prompt","tools":[{"type":"web_search"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.WireRequestType())
	request, err := resolved.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if request.ChatRequest == nil {
		t.Fatal("the request did not reach Gemini on Chat Completions")
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	if got := state.RequestSettings.HostedTools; !slices.Equal(got, []string{"web_search"}) {
		t.Fatalf("hosted tools = %v", got)
	}
}

// Each request records the tools that it offered, once each in its order: functions of a namespace
// under their own names and the namespace's, as their calls name them even where a provider takes
// them flattened, so a function of a namespace stays apart from a top-level one of the same name,
// an MCP server under its label, and Claude's own tools under their dated types.
func TestRequestRecordsOfferedTools(t *testing.T) {
	catalogtest.UseFallback(t)
	const allowedTools = `{"type":"function","name":"lookup","parameters":{"type":"object"}},{"type":"function","name":"save","parameters":{"type":"object"}}],` +
		`"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"save"}]}`
	for _, tc := range []struct {
		name, path, body string
		want             []billing.Tool
	}{
		{"chat", "/v1/chat/completions",
			`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}],"tools":[` +
				`{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}},{"type":"function","function":{"name":"save"}}]}`,
			[]billing.Tool{{Type: "function", Name: "lookup"}, {Type: "function", Name: "save"}}},
		{"responses on OpenAI", "/v1/responses",
			`{"model":"deployment:openai-gpt-5.6-sol","input":"hi","tools":[` + codexFunctionTools + `,{"type":"web_search"},` +
				`{"type":"mcp","server_label":"calendar","connector_id":"connector_googlecalendar","authorization":"oauth","require_approval":"never"}]}`,
			[]billing.Tool{
				{Type: "function", Name: "exec_command"}, {Type: "function", Name: "search", Namespace: "mcp__docs"}, {Type: "web_search"},
				{Type: "mcp", Name: "calendar"},
			}},
		{"responses on Claude", "/v1/responses",
			`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[` + codexFunctionTools + `,` + anthropicBashTool +
				`,{"type":"namespace","name":"mcp__wiki","tools":[{"type":"function","name":"search","parameters":{"type":"object"}}]}]}`,
			[]billing.Tool{
				{Type: "function", Name: "exec_command"}, {Type: "function", Name: "search", Namespace: "mcp__docs"},
				{Type: "bash_20250124", Name: "bash"}, {Type: "function", Name: "search", Namespace: "mcp__wiki"},
			}},
		{"responses with a custom tool", "/v1/responses",
			`{"model":"deployment:openai-gpt-5.6-sol","input":"hi","tools":[{"type":"custom","name":"apply"},{"type":"apply_patch"}]}`,
			[]billing.Tool{{Type: "custom", Name: "apply"}, {Type: "apply_patch"}}},
		// A model that knows no list of allowed tools gets only the tools that the list names. The record keeps
		// what the request declared.
		{"allowed tools on OpenAI", "/v1/responses",
			`{"model":"deployment:openai-gpt-5.6-sol","input":"hi","tools":[` + allowedTools + `}`,
			[]billing.Tool{{Type: "function", Name: "lookup"}, {Type: "function", Name: "save"}}},
		{"allowed tools on Claude", "/v1/responses",
			`{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[` + allowedTools + `}`,
			[]billing.Tool{{Type: "function", Name: "lookup"}, {Type: "function", Name: "save"}}},
		{"messages", "/v1/messages",
			`{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"tools":[` +
				`{"name":"lookup","input_schema":{"type":"object"}},` + anthropicEditorTool + `]}`,
			[]billing.Tool{{Type: "function", Name: "lookup"}, {Type: "text_editor_20250728", Name: "str_replace_based_edit_tool"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := preparedForRecord(t, tc.path, tc.body)
			if got := state.RequestSettings.Tools; !slices.Equal(got, tc.want) || state.RequestSettings.ToolCount != nil {
				t.Fatalf("tools = %v, count = %v", got, state.RequestSettings.ToolCount)
			}
		})
	}
	t.Run("more than the record names", func(t *testing.T) {
		tools := make([]string, billing.MaxLoggedTools+2)
		for index := range tools {
			tools[index] = fmt.Sprintf(`{"type":"function","name":"tool_%d","parameters":{"type":"object"}}`, index)
		}
		state := preparedForRecord(t, "/v1/responses", `{"model":"deployment:openai-gpt-5.6-sol","input":"hi","tools":[`+strings.Join(tools, ",")+`]}`)
		got := state.RequestSettings.Tools
		if len(got) != billing.MaxLoggedTools || got[0].Name != "tool_0" || got[len(got)-1].Name != fmt.Sprintf("tool_%d", billing.MaxLoggedTools-1) ||
			state.RequestSettings.ToolCount == nil || *state.RequestSettings.ToolCount != billing.MaxLoggedTools+2 {
			t.Fatalf("kept %d tools, count = %v", len(got), state.RequestSettings.ToolCount)
		}
	})
}

// preparedForRecord prepares a request for its provider as a gateway does before it calls one.
func preparedForRecord(t *testing.T, path, body string) *State {
	t.Helper()
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
	if err := ValidateRequest(state); err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.WireRequestType())
	request, err := resolved.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	return state
}

// Anthropic's web search takes a region in its user location, which a Responses request and a
// Messages request both carry to Claude.
func TestClaudeWebSearchCarriesTheRegion(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{"responses", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","tools":[{"type":"web_search_20250305","name":"web_search",
			"user_location":{"type":"approximate","city":"San Francisco","region":"California","country":"US","timezone":"America/Los_Angeles"}}]}`},
		{"messages", `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search_20250305","name":"web_search",
			"user_location":{"type":"approximate","city":"San Francisco","region":"California","country":"US","timezone":"America/Los_Angeles"}}]}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + tc.path, Body: []byte(tc.body)})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.WireRequestType())
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Tools []struct {
					UserLocation map[string]string `json:"user_location"`
				} `json:"tools"`
			}
			body := preparedProviderBody(t, ctx)
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			if len(wire.Tools) != 1 || wire.Tools[0].UserLocation["region"] != "California" || wire.Tools[0].UserLocation["city"] != "San Francisco" {
				t.Fatalf("tools on the wire: %s", body)
			}
		})
	}
}

// TestEachAttemptGetsWhatItsModelWouldGetAlone sends requests from every kind of deployment on to every other,
// which gets the body that it gets as the first. Azure's attempts are prepared twice where the hold of the
// credential chooses another target (BindHeldAccount), and get the same body again.
func TestEachAttemptGetsWhatItsModelWouldGetAlone(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		functions = `{"type":"function","function":{"name":"get_weather"}},{"type":"function","function":{"name":"list"}},` +
			`{"type":"function","function":{"name":"look","parameters":{"properties":{"city":{"type":"string"},"pair":{"items":[{"type":"string"}]}},"required":["city","day"]}}}`
		png   = `data:image/png;base64,iVBORw0KGgo=`
		file  = `"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjQK"`
		cache = `"cache_control":{"type":"ephemeral"}`
	)
	everyKind := []string{
		"google-cloud-gemini-3.8-flash", "anthropic-claude-haiku-5-5", "google-cloud-muse-ember-1.1", "openai-gpt-5.6-luna",
		"google-ai-studio-gemini-3.8-flash", "google-cloud-grok-4.7", "azure-gpt-5.6-sol", "google-cloud-gpt-oss-120b",
		"azure-mistral-large-4-v1", "google-cloud-deepseek-v4.1-flash-1017", "azure-kimi-k3.1-pro", "azure-claude-haiku-5-5-v2",
	}
	readsFiles := []string{
		"google-cloud-gemini-3.8-flash", "anthropic-claude-haiku-5-5", "openai-gpt-5.6-luna", "google-ai-studio-gemini-3.8-flash",
		"azure-gpt-5.6-sol", "azure-claude-haiku-5-5-v2",
	}
	for _, test := range []struct {
		name, path, body string
		deployments      []string
	}{
		{"a tool loop on Chat Completions", "/v1/chat/completions", `{"messages":[{"role":"developer","content":"Be brief."},` +
			`{"role":"user","content":[{"type":"text","text":"hi"},{"type":"text","text":""}]},` +
			`{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"id\":12345678901234567890}"}},` +
			`{"id":"call_2","type":"function","function":{"name":"look","arguments":"{"}}]},` +
			`{"role":"tool","tool_call_id":"call_1","content":[{"type":"text","text":"{\"z\":1,"},{"type":"text","text":"\"a\":2}"}]},` +
			`{"role":"tool","tool_call_id":"call_2","content":""},{"role":"assistant","content":""},{"role":"user","content":"And now?"}],"tools":[` + functions + `],` +
			`"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{"name":"look"}},{"type":"function","function":{"name":"get_weather"}}]}},` +
			`"max_completion_tokens":2000}`, everyKind},
		{"a tool loop on Responses", "/v1/responses", `{"instructions":"Be brief.","input":[{"role":"developer","content":"Be kind."},` +
			`{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_text","text":""}]},` +
			`{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"weather","queries":["weather"]}},` +
			`{"type":"code_interpreter_call","id":"ci_1","status":"completed","code":"print(1)","container_id":"","outputs":[{"type":"logs","logs":"1\n"}]},` +
			`{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"id\":12345678901234567890}"},{"type":"function_call","call_id":"call_2","name":"look","arguments":"{"},` +
			`{"type":"function_call_output","call_id":"call_2","output":""},` +
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"{\"z\":1,"},{"type":"input_text","text":"\"a\":2}"}]},` +
			`{"type":"function_call_output","name":"check_inbox","output":"nobody asked"},{"role":"assistant","content":""},{"role":"user","content":"And now?"}],` +
			`"tools":[{"type":"function","name":"get_weather"},{"type":"function","name":"look","parameters":{"properties":{"city":{"type":"string"},"pair":{"items":[{"type":"string"}]}},"required":["city","day"]}},` +
			`{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"save"}]},{"type":"namespace","name":"files","description":"Files","tools":[{"type":"function","name":"look"}]}],` +
			`"max_output_tokens":2000}`, everyKind},
		{"attachments on Chat Completions", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"text","text":"Compare them."},{"type":"image_url","image_url":{"url":"` + png + `","detail":"high"},` + cache + `},{"type":"file","file":{` + file + `},` + cache + `}]},` +
			`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"list","arguments":"{}"}}]},` +
			`{"role":"tool","tool_call_id":"call_1","content":[{"type":"text","text":"Here."},{"type":"image_url","image_url":{"url":"` + png + `"}},{"type":"file","file":{` + file + `}}]}],` +
			`"tools":[` + functions + `],"max_completion_tokens":2000}`, readsFiles},
		{"attachments on Responses", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"Compare them."},{"type":"input_image","image_url":"` + png + `","detail":"high",` + cache + `},{"type":"input_file",` + file + `,"detail":"high",` + cache + `}]},` +
			`{"type":"function_call","call_id":"call_1","name":"list","arguments":"{}"},` +
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"Here."},{"type":"input_image","image_url":"` + png + `"},{"type":"input_file",` + file + `,"detail":"low"}]}],` +
			`"tools":[{"type":"function","name":"list"}],"max_output_tokens":2000}`, readsFiles},
	} {
		// sent is what each deployment gets when the request goes to them in this order.
		sent := func(order ...string) []string {
			t.Helper()
			bodies, reached, entries := []string{}, []string{}, make([]string, len(order))
			for index, id := range order {
				entries[index] = "deployment:" + id
			}
			list := encodeJSON(t, entries)
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST", Path: test.path, Body: []byte(test.body),
				AvailableCredentials: map[string][]int{"openai": {0}, "azure": {0}, "anthropic": {0}, "google-cloud": {0}, "google-ai-studio": {0}},
				Policy:               organizationPolicy(t, `{"routing":{"fallbacks":2,"deployments":{"allow":`+list+`},"sort":[{"order":`+list+`}]}}`),
			})
			if err != nil {
				t.Fatalf("%s to %s: %v", test.name, order, err)
			}
			for ; resolution != nil; resolution, _ = resolution.NextPair(nil, catalog.DeploymentFailure) {
				_, ctx, state := attemptBody(t, resolution)
				body := string(preparedProviderBody(t, ctx))
				if resolution.Provider == schemas.Azure {
					request, err := resolution.ToBifrost(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if err := PrepareProviderRequest(ctx, state, request); err != nil {
						t.Fatal(err)
					}
					if again := string(preparedProviderBody(t, ctx)); again != body {
						t.Errorf("%s: %s first gets\n%s\nand then\n%s", test.name, resolution.Deployment.ID, body, again)
					}
				}
				bodies, reached = append(bodies, body), append(reached, resolution.Deployment.ID)
			}
			if !slices.Equal(reached, order) {
				t.Fatalf("%s went to %v, want %v", test.name, reached, order)
			}
			return bodies
		}
		alone := map[string]string{}
		for _, id := range test.deployments {
			alone[id] = sent(id)[0]
		}
		for index, first := range test.deployments {
			for later := range slices.Chunk(slices.Concat(test.deployments[index+1:], test.deployments[:index]), 2) {
				order := append([]string{first}, later...)
				for place, body := range sent(order...) {
					if id := order[place]; body != alone[id] {
						t.Errorf("%s: after %v %s gets\n%s\nand alone\n%s", test.name, order[:place], id, body, alone[id])
					}
				}
			}
		}
	}
}
