package stogas

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

// The fields that identify a user or label a request reach a customer's own provider account as its
// policies leave them, on every interface and in the field that each provider has for them. The
// request record and the reply keep the client's metadata.
func TestRedactedIdentifiersReachProviders(t *testing.T) {
	catalogtest.UseFallback(t)
	_, customer := customerOpenAICredential(t)
	policy := func(action redaction.Action) *redaction.Policy {
		compiled, err := redaction.CompilePolicy(redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}, Action: action})
		if err != nil {
			t.Fatal(err)
		}
		return compiled
	}
	const organization = "org-test"
	pseudonym := func(value string) string { return redaction.Pseudonym(value, organization) }
	ana, cache := pseudonym("ana@contoso.com"), pseudonym("chat of li@contoso.com")
	const identifiers = `"user":"ana@contoso.com","safety_identifier":"user-17","prompt_cache_key":"chat of li@contoso.com","metadata":{"owner":"ana@contoso.com","team":"search"}`
	resolve := func(path, model, fields string, action redaction.Action) (*State, *schemas.BifrostContext, map[string]any, error) {
		body := `{"model":"` + model + `",` + map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],`,
			"/v1/responses":        `"input":"hi",`,
			"/v1/messages":         `"max_tokens":16,"messages":[{"role":"user","content":"hi"}],`,
		}[path] + fields + `}`
		input := catalog.RequestInput{Method: "POST", Path: path, Body: []byte(body), RedactionPolicy: policy(action), OrganizationID: organization}
		resolution, err := catalog.ResolveRequest(input)
		if err != nil {
			return nil, nil, nil, err
		}
		state := testPair(resolution)
		state.PreparedCredential = customer
		if err := state.Adapter.ValidateRequest(state); err != nil {
			t.Fatal(err)
		}
		if err := state.Adapter.SanitizeRequest(state); err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
		// The gateway prepares a body again once the hold has chosen the provider's account.
		var wire map[string]any
		for range 2 {
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			var sent []byte
			if request.ChatRequest != nil {
				sent = preparedProviderBody(t, ctx, request.ChatRequest)
			} else {
				sent = preparedProviderBody(t, ctx, request.ResponsesRequest)
			}
			wire = nil
			if err := json.Unmarshal(sent, &wire); err != nil {
				t.Fatal(err)
			}
		}
		return state, ctx, wire, nil
	}
	for _, test := range []struct {
		name, model, fields string
		paths               []string
		want                map[string]any
		items               uint32
	}{
		{name: "openai", model: "provider:openai gpt-5.5", fields: identifiers, paths: []string{"/v1/chat/completions", "/v1/responses"},
			want: map[string]any{"user": ana, "safety_identifier": "user-17", "prompt_cache_key": cache}, items: 2},
		{name: "openai stores the reply", model: "provider:openai gpt-5.5", fields: identifiers + `,"store":true`, paths: []string{"/v1/chat/completions", "/v1/responses"},
			want: map[string]any{"user": ana, "safety_identifier": "user-17", "prompt_cache_key": cache, "metadata": map[string]any{"owner": ana, "team": "search"}}, items: 3},
		{name: "claude", model: "anthropic-claude-sonnet-5", fields: `"user":"ana@contoso.com"`, paths: []string{"/v1/chat/completions", "/v1/responses"},
			want: map[string]any{"metadata": map[string]any{"user_id": ana}}, items: 1},
		{name: "claude's own interface", model: "anthropic-claude-sonnet-5", fields: `"metadata":{"user_id":"ana@contoso.com"}`, paths: []string{"/v1/messages"},
			want: map[string]any{"metadata": map[string]any{"user_id": ana}}, items: 1},
		{name: "gemini", model: "google-cloud-gemini-3.8-flash", fields: `"user":"ana@contoso.com","labels":{"safety_identifier":"ana@contoso.com","team":"search"}`, paths: []string{"/v1/chat/completions", "/v1/responses"},
			want: map[string]any{"labels": map[string]any{"safety_identifier": ana, "team": "search"}}, items: 2},
	} {
		for _, path := range test.paths {
			name := test.name + " " + path
			for _, action := range []redaction.Action{redaction.ActionReplace, redaction.ActionRestore} {
				state, _, wire, err := resolve(path, test.model, test.fields, action)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				for _, field := range []string{"user", "safety_identifier", "prompt_cache_key", "metadata", "labels"} {
					if got, want := fmt.Sprint(wire[field]), fmt.Sprint(test.want[field]); got != want {
						t.Errorf("%s: the provider got %s %s, want %s", name, field, got, want)
					}
				}
				if sent := fmt.Sprint(wire); strings.Contains(sent, "@contoso.com") {
					t.Errorf("%s: an address reached the provider: %s", name, sent)
				}
				if metrics := state.PluginMetrics.Redaction; metrics == nil || metrics.ItemsRedacted != test.items {
					t.Errorf("%s: %+v, want %d items", name, metrics, test.items)
				}
				// The record labels the request with the client's metadata, and the reply repeats it.
				if strings.Contains(test.fields, `"owner"`) && !maps.Equal(state.Metadata, map[string]string{"owner": "ana@contoso.com", "team": "search"}) {
					t.Errorf("%s: the record has metadata %v", name, state.Metadata)
				}
				if path == "/v1/responses" && strings.Contains(test.fields, `"owner"`) {
					response := validUnaryResponsesProviderResponse("resp_1")
					if err := sanitizeProviderResponsesEcho(state, response); err != nil || response.Metadata == nil || (*response.Metadata)["owner"] != "ana@contoso.com" {
						t.Errorf("%s: the reply repeats metadata %v: %v", name, response.Metadata, err)
					}
				}
			}
			// A refusal names the field that the policy refuses, and only what the provider would get counts.
			_, _, _, err := resolve(path, test.model, test.fields, redaction.ActionRefuse)
			var refusal catalog.APIError
			if !errors.As(err, &refusal) || refusal.Code != "redaction_refused" || refusal.Param == "" || !strings.Contains(refusal.Message, "a value of "+refusal.Param+" that matches <EMAIL_ADDRESS>") {
				t.Errorf("%s: %v", name, err)
			}
			state, _, wire, err := resolve(path, test.model, test.fields, redaction.ActionRecord)
			if err != nil || state.PluginMetrics.Redaction.ItemsRecorded != test.items || state.PluginMetrics.Redaction.ItemsRedacted != 0 || !strings.Contains(fmt.Sprint(wire), "ana@contoso.com") {
				t.Errorf("%s: %+v, %v", name, state.PluginMetrics.Redaction, err)
			}
		}
	}
	// Claude on Google Cloud takes the labels in a header.
	_, ctx, _, err := resolve("/v1/chat/completions", "google-cloud-claude-fable-5-1", `"labels":{"owner":"ana@contoso.com"}`, redaction.ActionReplace)
	if err != nil {
		t.Fatal(err)
	}
	headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	if want := base64.StdEncoding.EncodeToString([]byte(`{"owner":"` + ana + `"}`)); len(headers[googleCloudLabelsHeader]) != 1 || headers[googleCloudLabelsHeader][0] != want {
		t.Errorf("labels header %v, want %s", headers[googleCloudLabelsHeader], want)
	}
	// A request that stores nothing sends no metadata, so its policy has nothing to refuse there.
	if _, _, wire, err := resolve("/v1/responses", "provider:openai gpt-5.5", `"metadata":{"owner":"ana@contoso.com"}`, redaction.ActionRefuse); err != nil || wire["metadata"] != nil {
		t.Errorf("metadata that stays here: %v, %v", wire["metadata"], err)
	}
}
