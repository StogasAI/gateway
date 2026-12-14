package stogas

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

func TestRuntimeAccountProviderConfigs(t *testing.T) {
	account := newAccount(Config{
		ChutesAPIKey: "sk-chutes",
	}, nil)

	chutesConfig, err := account.GetConfigForProvider(catalog.ProviderChutes)
	if err != nil {
		t.Fatalf("GetConfigForProvider Chutes returned error: %v", err)
	}
	if chutesConfig == nil || chutesConfig.CustomProviderConfig == nil {
		t.Fatal("expected Chutes custom provider config")
	}
	custom := chutesConfig.CustomProviderConfig
	if custom.BaseProviderType != schemas.OpenAI || custom.AllowedRequests == nil ||
		!custom.AllowedRequests.ChatCompletion || !custom.AllowedRequests.ChatCompletionStream ||
		custom.AllowedRequests.Responses || custom.AllowedRequests.ResponsesStream {
		t.Fatalf("Chutes must expose only OpenAI-compatible Chat Completions, got %#v", custom)
	}
	if chutesConfig.NetworkConfig.BaseURL != defaultChutesBaseURL {
		t.Fatalf("Chutes base URL = %q, want %q", chutesConfig.NetworkConfig.BaseURL, defaultChutesBaseURL)
	}
	for _, provider := range []schemas.ModelProvider{schemas.OpenAI, schemas.Anthropic, schemas.Azure, catalog.ProviderChutes} {
		providerConfig, err := account.GetConfigForProvider(provider)
		if err != nil {
			t.Fatal(err)
		}
		if providerConfig == nil || providerConfig.NetworkConfig.MaxResponseBodySize != maxProviderResponseBodySize {
			t.Fatalf("%s provider response cap = %#v, want %d", provider, providerConfig, maxProviderResponseBodySize)
		}
		if providerConfig.NetworkConfig.MaxRetries != 0 {
			t.Fatalf("%s core retries are not logged attempts, got MaxRetries=%d", provider, providerConfig.NetworkConfig.MaxRetries)
		}
		if got, want := providerConfig.NetworkConfig.DefaultRequestTimeoutInSeconds, int(billing.GatewayRequestLifetime.Seconds()); got != want {
			t.Fatalf("%s provider request timeout = %d seconds, want %d", provider, got, want)
		}
	}

	for _, provider := range []schemas.ModelProvider{schemas.OpenAI, schemas.Anthropic, schemas.Azure} {
		keys, err := account.GetKeysForProvider(t.Context(), provider)
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 0 {
			t.Fatalf("%s must be BYOK-only, got managed keys %#v", provider, keys)
		}
	}
}

func TestConfidentialRuntimeUsesTheSupportedProviderTransportSecurity(t *testing.T) {
	account := newAccount(Config{
		ChutesAPIKey: "sk-chutes",
		Confidential: ConfidentialConfig{
			Enabled:     true,
			Environment: "staging",
		},
	}, nil)

	// Each core provider requires what the catalog states for its provider: a post-quantum hybrid
	// for the four whose endpoints all offer one, and a hybrid or P-384 for Azure and AWS.
	required := map[schemas.ModelProvider]bool{
		schemas.OpenAI: true, schemas.Anthropic: true, catalog.ProviderChutes: true,
		catalog.ProviderGoogleCloud:                    true,
		catalog.CoreProviderGoogleCloudGenerateContent: true,
		catalog.CoreProviderGoogleCloudChatCompletions: true,
		catalog.CoreProviderGoogleCloudMetaResponses:   true,
		catalog.CoreProviderGoogleCloudOpenAIResponses: true,
		schemas.Azure: false, catalog.ProviderAWS: false, catalog.CoreProviderAWSChatCompletions: false,
	}
	if len(required) != len(account.providerConfigs) {
		t.Fatalf("the test names %d of %d core providers", len(required), len(account.providerConfigs))
	}
	for provider, postQuantum := range required {
		network := account.providerConfigs[provider].NetworkConfig
		if network.RequirePostQuantumTLS != postQuantum || network.RequireTLS13 == postQuantum {
			t.Fatalf("%s requires post-quantum TLS %t and TLS 1.3 with P-384 %t, want %t and %t", provider, network.RequirePostQuantumTLS, network.RequireTLS13, postQuantum, !postQuantum)
		}
		if postQuantum != catalog.RequiresPostQuantumTLS(catalog.CatalogProvider(provider)) {
			t.Fatalf("%s differs from what the catalog states for its provider", provider)
		}
	}
	for _, provider := range []schemas.ModelProvider{schemas.OpenAI, schemas.Anthropic, schemas.Azure, catalog.ProviderChutes, catalog.ProviderAWS, catalog.ProviderGoogleCloud} {
		config, err := account.GetConfigForProvider(provider)
		if err != nil {
			t.Fatal(err)
		}
		if config == nil || config.NetworkConfig.MaxRetries != 0 || !config.NetworkConfig.SingleAttempt {
			t.Fatalf("%s: core must make exactly one call per attempt, got %#v", provider, config)
		}
	}
}
