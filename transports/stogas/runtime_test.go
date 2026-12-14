package stogas

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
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

	// Each core provider requires what the catalog states for its routes: a post-quantum hybrid
	// where every host offers one, which includes Claude Platform on AWS, and a hybrid or P-384
	// for Azure and Bedrock.
	required := map[schemas.ModelProvider]bool{
		schemas.OpenAI: true, schemas.Anthropic: true, catalog.ProviderChutes: true,
		catalog.ProviderGoogleCloud:                    true,
		catalog.CoreProviderGoogleCloudGenerateContent: true,
		catalog.CoreProviderGoogleCloudChatCompletions: true,
		catalog.CoreProviderGoogleCloudMetaResponses:   true,
		catalog.CoreProviderGoogleCloudOpenAIResponses: true,
		catalog.CoreProviderAWSClaudePlatform:          true,
		schemas.Azure:                                  false, catalog.ProviderAWS: false, catalog.CoreProviderAWSChatCompletions: false,
	}
	if len(required) != len(account.providerConfigs) {
		t.Fatalf("the test names %d of %d core providers", len(required), len(account.providerConfigs))
	}
	for provider, postQuantum := range required {
		network := account.providerConfigs[provider].NetworkConfig
		if network.RequirePostQuantumTLS != postQuantum || network.RequireTLS13 == postQuantum {
			t.Fatalf("%s requires post-quantum TLS %t and TLS 1.3 with P-384 %t, want %t and %t", provider, network.RequirePostQuantumTLS, network.RequireTLS13, postQuantum, !postQuantum)
		}
		// The loader holds each route's statement to this function, by the route's core provider.
		if postQuantum != catalog.RequiresPostQuantumTLS(provider) {
			t.Fatalf("%s differs from what the catalog states for its routes", provider)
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

// Claude Platform on AWS has a core provider of its own, for its key exchange. Each core provider
// that serves Claude on a cloud must still send Anthropic's Messages body to the request's own URL
// and read Anthropic's reply.
func TestEachCloudClaudeCoreProviderSendsMessagesToTheRequestsURL(t *testing.T) {
	for _, core := range []schemas.ModelProvider{catalog.ProviderAWS, catalog.CoreProviderAWSClaudePlatform, catalog.ProviderGoogleCloud} {
		t.Run(string(core), func(t *testing.T) {
			var path string
			var sent struct {
				MaxTokens int               `json:"max_tokens"`
				Messages  []json.RawMessage `json:"messages"`
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				path = request.URL.Path
				body, _ := io.ReadAll(request.Body)
				_ = json.Unmarshal(body, &sent)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-fable-5-1","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
			}))
			t.Cleanup(server.Close)
			client, err := bifrost.Init(t.Context(), schemas.BifrostConfig{
				Account:         newAccount(Config{ChutesAPIKey: "sk-chutes", AllowPrivateProviderNetwork: true}, nil),
				InitialPoolSize: 1,
				Logger:          bifrost.NewDefaultLogger(schemas.LogLevelError),
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Shutdown)
			ctx, cancel := schemas.NewBifrostContextWithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			ctx.SetValue(schemas.BifrostContextKeyURLPath, server.URL+"/v1/messages")
			ctx.SetValue(schemas.BifrostContextKeyDirectKey, schemas.Key{
				ID: "test", Name: "test", Models: schemas.WhiteList{"*"}, Weight: 1, Enabled: schemas.Ptr(true),
			})
			response, bifrostErr := client.ChatCompletionRequest(ctx, &schemas.BifrostChatRequest{
				Provider: core, Model: "claude-fable-5-1",
				Input:  []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("hi")}}},
				Params: &schemas.ChatParameters{MaxCompletionTokens: schemas.Ptr(16)},
			})
			if bifrostErr != nil {
				t.Fatalf("call: %v", bifrostErr.Error)
			}
			if path != "/v1/messages" || sent.MaxTokens != 16 || len(sent.Messages) != 1 {
				t.Fatalf("sent %+v to %q", sent, path)
			}
			if len(response.Choices) != 1 || response.Choices[0].Message.Content == nil ||
				response.Choices[0].Message.Content.ContentStr == nil || *response.Choices[0].Message.Content.ContentStr != "hello" {
				t.Fatalf("reply %+v", response.Choices)
			}
		})
	}
}
