package catalog

import (
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestResolvedRequestKeepsPromptCaching(t *testing.T) {
	for _, test := range []struct {
		name, model, provider, policy, want string
	}{
		{"a deployment that caches only marked prompts", "anthropic-claude-opus-4-8", "anthropic", `{"plugins":{"promptCaching":"1h"}}`, "1h"},
		{"no setting", "anthropic-claude-opus-4-8", "anthropic", `{}`, ""},
		{"a deployment that caches on its own", "openai-gpt-5.6-sol", "openai", `{"plugins":{"promptCaching":"5m"}}`, ""},
		{"no setting where the deployment caches on its own", "openai-gpt-5.6-sol", "openai", `{}`, ""},
		// Off reaches the deployments that write on their own and take a request's word not to.
		{"off where nothing is written unmarked", "anthropic-claude-opus-4-8", "anthropic", `{"plugins":{"promptCaching":"off"}}`, ""},
		{"off where a request can turn writes off", "openai-gpt-5.6-sol", "openai", `{"plugins":{"promptCaching":"off"}}`, "off"},
		{"off for Gemini", "google-cloud-gemini-3.8-flash", "google-cloud", `{"plugins":{"promptCaching":"off"}}`, "off"},
		{"off where no request can turn writes off", "openai-gpt-5.5-2026-04-23", "openai", `{"plugins":{"promptCaching":"off"}}`, ""},
		{"off in place of a default", "openai-gpt-5.6-sol", "openai", `{"plugins":{"promptCaching":"off"},"rules":{"default_caching":{"mode":"default","plugins":{"promptCaching":"5m"}}}}`, "off"},
		{"off beside a required lifetime", "openai-gpt-5.6-luna", "openai", `{"plugins":{"promptCaching":"off"},"rules":{"long":{"plugins":{"promptCaching":"12h"}}}}`, "12h"},
		// 12 hours reach the longest lifetime that each deployment writes.
		{"12 hours where Claude's longest is an hour", "anthropic-claude-opus-4-8", "anthropic", `{"plugins":{"promptCaching":"12h"}}`, "1h"},
		{"12 hours where the deployment writes them", "openai-gpt-5.6-luna", "openai", `{"plugins":{"promptCaching":"12h"}}`, "12h"},
		{"an hour where the deployment writes 12", "openai-gpt-5.6-luna", "openai", `{"plugins":{"promptCaching":"1h"}}`, ""},
		{"12 hours where the deployment prices none", "openai-gpt-5.6-sol", "openai", `{"plugins":{"promptCaching":"12h"}}`, ""},
		// A rule decides for each candidate, so one provider's deployments can get their own setting.
		{"a rule for the provider", "anthropic-claude-fable-5-1", "anthropic", `{"rules":{"claude":{"when":"provider.id == 'anthropic'","plugins":{"promptCaching":"1h"}}}}`, "1h"},
		{"a rule for another provider", "aws-claude-fable-5-1", "aws", `{"rules":{"claude":{"when":"provider.id == 'anthropic'","plugins":{"promptCaching":"1h"}}}}`, ""},
		{"a rule beside a default", "anthropic-claude-fable-5-1", "anthropic", `{"rules":{"default_caching":{"mode":"default","plugins":{"promptCaching":"5m"}},"claude":{"when":"provider.id == 'anthropic'","plugins":{"promptCaching":"1h"}}}}`, "1h"},
		{"a default where the rule does not match", "aws-claude-fable-5-1", "aws", `{"rules":{"default_caching":{"mode":"default","plugins":{"promptCaching":"5m"}},"claude":{"when":"provider.id == 'anthropic'","plugins":{"promptCaching":"1h"}}}}`, "5m"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source, err := policy.CompileSource([]byte(test.policy))
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := ResolveRequest(RequestInput{
				AvailableCredentials: map[string][]int{test.provider: {0}},
				Body:                 []byte(`{"model":"` + test.model + `","input":"hello"}`),
				Method:               "POST",
				Path:                 "/v1/responses",
				Policy:               config,
			})
			if err != nil || resolved.Deployment.ID != test.model {
				t.Fatalf("resolved %#v, %v", resolved, err)
			}
			if got := resolved.PromptCaching(); got != test.want {
				t.Fatalf("prompt caching = %q, want %q", got, test.want)
			}
		})
	}
}
