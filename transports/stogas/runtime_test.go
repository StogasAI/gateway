package stogas

import (
	"slices"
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

// A gateway without the key of Stogas's own Chutes account configures no Chutes provider, and
// refuses a catalog that serves Chutes at startup and when Control approves one.
func TestGatewayWithoutAChutesKeyRunsNoChutesProvider(t *testing.T) {
	account := newAccount(Config{}, nil)
	providers, err := account.GetConfiguredProviders()
	if err != nil {
		t.Fatal(err)
	}
	config, err := account.GetConfigForProvider(catalog.ProviderChutes)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := account.GetKeysForProvider(t.Context(), catalog.ProviderChutes)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(providers, catalog.ProviderChutes) || config != nil || len(keys) != 0 || len(providers) != 10 {
		t.Fatalf("providers %v, Chutes configuration %v and %d keys", providers, config, len(keys))
	}
	if transport, err := newChutesE2EETransport(Config{}); err != nil || transport != nil {
		t.Fatalf("a Chutes transport %v was built without a key: %v", transport, err)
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

	// Every core provider sends its calls through the transport that takes each call's key
	// exchange from its route, Chutes for its standard route. None has a rule of its own.
	if len(account.providerConfigs) != 11 {
		t.Fatalf("%d core providers", len(account.providerConfigs))
	}
	for provider, config := range account.providerConfigs {
		transport := config.NetworkConfig.Transport
		if chutes, ok := transport.(*chutesTransport); ok && provider == catalog.ProviderChutes {
			transport = chutes.standard.(*keyExchangeTransport)
		}
		routed, ok := transport.(*keyExchangeTransport)
		if !ok || routed.clients.PostQuantum == routed.clients.HybridOrP384 || !config.NetworkConfig.RequirePostQuantumTLS {
			t.Fatalf("%s does not take the key exchange of each call's route", provider)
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
