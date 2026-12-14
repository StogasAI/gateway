package stogas

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/federation"
	"github.com/maximhq/bifrost/transports/stogas/googleauth"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

const (
	chutesProviderKeyID = "stogas-chutes"
)

type Runtime struct {
	client       *bifrost.Bifrost
	billing      *billing.Service
	chutesE2EE   *chutese2ee.Transport
	azureTokens  *azureauth.Cache
	awsRoles     *awsauth.Cache
	googleTokens *googleauth.Cache
	byokChecks   *byokChecker
	dueChecks    *dueChecks
	// stopChecks stops the checks that requests started and waits for them to end.
	stopChecks func()
	cancel     context.CancelFunc
}

// NewRuntime starts the providers and billing. nodeID names the boot that owns
// the holds this runtime creates, or is empty outside a confidential guest.
func NewRuntime(ctx context.Context, config Config, nodeID string) (*Runtime, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if err := validateProviderRuntimeSecretsReady(config); err != nil {
		return nil, err
	}

	byokChecks, err := newByokChecker(config)
	if err != nil {
		return nil, err
	}
	var issuer *federation.Issuer
	if config.FederationSigningKey != "" {
		if issuer, err = federation.NewIssuer(config.FederationSigningKey, federationOrigin(config)); err != nil {
			return nil, err
		}
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	chutesTransport, err := newChutesE2EETransport(config)
	if err != nil {
		cancel()
		return nil, err
	}
	billingService, err := billing.NewService(
		runtimeCtx,
		config.DatabaseURL,
		config.DatabaseSchema,
		config.APIKeyPepper,
		config.BYOKEncryptionSecret,
		config.InferenceTokenPublicKey,
		nodeID,
	)
	if err != nil {
		chutesTransport.Close()
		cancel()
		return nil, err
	}

	client, err := bifrost.Init(runtimeCtx, schemas.BifrostConfig{
		Account: newAccount(config, chutesTransport),
		// sync.Pool allocates on demand and Go may clear it during any GC.
		// Do not prewarm a speculative number of request objects.
		Logger: providerLibraryLogger{emit: writeOperationalLog},
		Tracer: newProviderAttemptTracer(schemas.DefaultTracer()),
	})
	if err != nil {
		billingService.Close()
		chutesTransport.Close()
		cancel()
		return nil, err
	}

	azureTokens := azureauth.New(runtimeCtx, issuer)
	googleTokens := googleauth.New(runtimeCtx, confidentialProduction(config), issuer)
	awsRoles := awsauth.New(runtimeCtx, issuer, confidentialProduction(config))
	byokChecks.google = googleTokens
	byokChecks.azure = azureTokens
	byokChecks.roles = awsRoles
	checksCtx, stopChecks := context.WithCancel(runtimeCtx)
	dueChecks := newDueChecks(checksCtx, billingService, byokChecks)
	return &Runtime{
		client:       client,
		billing:      billingService,
		chutesE2EE:   chutesTransport,
		azureTokens:  azureTokens,
		googleTokens: googleTokens,
		awsRoles:     awsRoles,
		byokChecks:   byokChecks,
		dueChecks:    dueChecks,
		stopChecks: func() {
			stopChecks()
			dueChecks.wait()
		},
		cancel: cancel,
	}, nil
}

func (r *Runtime) ApplyUpstreamCredentials(ctx *schemas.BifrostContext, state *State) error {
	if r == nil {
		return billing.ErrGatewayUnavailable
	}
	return applyUpstreamCredentials(ctx, state, r.azureTokens, cloudSignIns{google: r.googleTokens, roles: r.awsRoles}, r.dueChecks)
}

func (r *Runtime) AzureAuthDiagnostics() azureauth.Diagnostics {
	if r == nil {
		return azureauth.Diagnostics{}
	}
	return r.azureTokens.Diagnostics()
}

func (r *Runtime) GoogleAuthDiagnostics() googleauth.Diagnostics {
	if r == nil {
		return googleauth.Diagnostics{}
	}
	return r.googleTokens.Diagnostics()
}

func (r *Runtime) Client() *bifrost.Bifrost {
	if r == nil {
		return nil
	}
	return r.client
}

func (r *Runtime) ParseAPIKey(rawAPIKey string) (*billing.APIKeyClaims, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrInvalidAPIKey
	}
	return r.billing.ParseAPIKey(rawAPIKey)
}

func (r *Runtime) ParseTokenCredential(raw string) (*billing.TokenCredential, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrInvalidAPIKey
	}
	return r.billing.ParseTokenCredential(raw)
}

func (r *Runtime) ParseByokCheckGrant(raw string) (*billing.ByokCheckGrant, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrByokCheckGrant
	}
	return r.billing.ParseByokCheckGrant(raw)
}

func (r *Runtime) ParsePolicyCheckGrant(raw string) (*billing.PolicyCheckGrant, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrPolicyCheckGrant
	}
	return r.billing.ParsePolicyCheckGrant(raw)
}

func (r *Runtime) ParseExportTestGrant(raw string) (*billing.PolicyCheckGrant, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrPolicyCheckGrant
	}
	return r.billing.ParseExportTestGrant(raw)
}

func (r *Runtime) Billing() *billing.Service {
	if r == nil {
		return nil
	}
	return r.billing
}

func (r *Runtime) ChutesE2EEDiagnostics() chutese2ee.DiagnosticsSnapshot {
	if r == nil || r.chutesE2EE == nil {
		return chutese2ee.DiagnosticsSnapshot{}
	}
	return r.chutesE2EE.Diagnostics()
}

func (r *Runtime) BillingDiagnostics() billing.DiagnosticsSnapshot {
	if r == nil || r.billing == nil {
		return billing.DiagnosticsSnapshot{}
	}
	return r.billing.Diagnostics()
}

func (r *Runtime) Close() {
	if r == nil {
		return
	}
	// Checks record through billing, so they end first.
	if r.stopChecks != nil {
		r.stopChecks()
	}
	if r.client != nil {
		r.client.Shutdown()
	}
	if r.billing != nil {
		r.billing.Close()
	}
	if r.chutesE2EE != nil {
		r.chutesE2EE.Close()
	}
	if r.awsRoles != nil {
		r.awsRoles.Close()
	}
	if r.azureTokens != nil {
		r.azureTokens.Close()
	}
	if r.googleTokens != nil {
		r.googleTokens.Close()
	}
	if r.cancel != nil {
		r.cancel()
	}
}

type account struct {
	keys            map[schemas.ModelProvider]schemas.Key
	providerConfigs map[schemas.ModelProvider]schemas.ProviderConfig
}

// confidentialProduction reports whether the gateway runs in a confidential
// guest outside local development, where provider TLS must be post-quantum.
func confidentialProduction(config Config) bool {
	return config.Confidential.Enabled && config.Confidential.Environment != "local"
}

// cloudConfig serves AWS or Google Cloud through the core provider of the format that a
// deployment takes: Anthropic's for Claude, Gemini's generateContent for Gemini, and OpenAI's for
// the other models, which take Chat Completions, or Responses for Meta's. Each request names its
// own URL, so the base URL cannot resolve: a request without one never reaches Anthropic, OpenAI
// or Google with a cloud credential.
func cloudConfig(config Config, format schemas.ModelProvider) schemas.ProviderConfig {
	providerConfig := newProviderConfig("https://upstream-url-required.invalid", config.AllowPrivateProviderNetwork, false)
	allowed := &schemas.AllowedRequests{ChatCompletion: true, ChatCompletionStream: true}
	if format == schemas.Anthropic {
		allowed.Responses, allowed.ResponsesStream = true, true
	}
	providerConfig.CustomProviderConfig = &schemas.CustomProviderConfig{BaseProviderType: format, AllowedRequests: allowed}
	return providerConfig
}

func newAccount(config Config, chutesE2EE *chutese2ee.Transport) *account {
	// keyExchange sets what a confidential gateway outside local development requires of a core
	// provider's connections: a post-quantum hybrid for each one that
	// catalog.RequiresPostQuantumTLS names, and a hybrid or P-384 for the others.
	confidential := confidentialProduction(config)
	keyExchange := func(core schemas.ModelProvider, providerConfig schemas.ProviderConfig) schemas.ProviderConfig {
		postQuantum := catalog.RequiresPostQuantumTLS(core)
		providerConfig.NetworkConfig.RequirePostQuantumTLS = confidential && postQuantum
		providerConfig.NetworkConfig.RequireTLS13 = confidential && !postQuantum
		return providerConfig
	}
	direct := func(core schemas.ModelProvider, baseURL string) schemas.ProviderConfig {
		return keyExchange(core, newProviderConfig(baseURL, config.AllowPrivateProviderNetwork, false))
	}
	cloud := func(core, format schemas.ModelProvider) schemas.ProviderConfig {
		return keyExchange(core, cloudConfig(config, format))
	}
	openAIConfig := direct(schemas.OpenAI, config.OpenAIBaseURL)
	anthropicConfig := direct(schemas.Anthropic, config.AnthropicBaseURL)
	azureConfig := direct(schemas.Azure, "")
	chutesBaseURL := config.ChutesBaseURL
	if chutesBaseURL == "" {
		chutesBaseURL = defaultChutesBaseURL
	}
	chutesConfig := direct(catalog.ProviderChutes, chutesBaseURL)
	chutesConfig.CustomProviderConfig = &schemas.CustomProviderConfig{
		BaseProviderType: schemas.OpenAI,
		AllowedRequests: &schemas.AllowedRequests{
			ChatCompletion:       true,
			ChatCompletionStream: true,
		},
	}
	chutesConfig.NetworkConfig.Transport = &chutesTransport{
		encrypted: chutesE2EE,
		standard:  newChutesStandardClient(chutesConfig.NetworkConfig),
	}
	awsConfig := cloud(catalog.ProviderAWS, schemas.Anthropic)
	awsChatCompletionsConfig := cloud(catalog.CoreProviderAWSChatCompletions, schemas.OpenAI)
	// Claude Platform on AWS takes what Bedrock takes for Claude, over connections that require a
	// post-quantum hybrid.
	awsClaudePlatformConfig := cloud(catalog.CoreProviderAWSClaudePlatform, schemas.Anthropic)
	googleCloudConfig := cloud(catalog.ProviderGoogleCloud, schemas.Anthropic)
	googleCloudGenerateContentConfig := cloud(catalog.CoreProviderGoogleCloudGenerateContent, schemas.Gemini)
	googleCloudChatCompletionsConfig := cloud(catalog.CoreProviderGoogleCloudChatCompletions, schemas.OpenAI)
	// Agent Platform serves Meta's Muse models on Responses alone, through which the gateway also
	// serves Chat Completions.
	googleCloudMetaResponsesConfig := cloud(catalog.CoreProviderGoogleCloudMetaResponses, schemas.OpenAI)
	googleCloudMetaResponsesConfig.CustomProviderConfig.AllowedRequests = &schemas.AllowedRequests{Responses: true, ResponsesStream: true}
	// It serves OpenAI's GPT models on Responses alone too.
	googleCloudOpenAIResponsesConfig := cloud(catalog.CoreProviderGoogleCloudOpenAIResponses, schemas.OpenAI)
	googleCloudOpenAIResponsesConfig.CustomProviderConfig.AllowedRequests = &schemas.AllowedRequests{Responses: true, ResponsesStream: true}

	return &account{
		keys: map[schemas.ModelProvider]schemas.Key{
			catalog.ProviderChutes: {
				ID:      chutesProviderKeyID,
				Name:    chutesProviderKeyID,
				Value:   literalSecret(config.ChutesAPIKey),
				Models:  schemas.WhiteList{"*"},
				Weight:  1,
				Enabled: schemas.Ptr(true),
			},
		},
		providerConfigs: map[schemas.ModelProvider]schemas.ProviderConfig{
			schemas.OpenAI:                                 openAIConfig,
			schemas.Anthropic:                              anthropicConfig,
			schemas.Azure:                                  azureConfig,
			catalog.ProviderChutes:                         chutesConfig,
			catalog.ProviderAWS:                            awsConfig,
			catalog.CoreProviderAWSChatCompletions:         awsChatCompletionsConfig,
			catalog.CoreProviderAWSClaudePlatform:          awsClaudePlatformConfig,
			catalog.ProviderGoogleCloud:                    googleCloudConfig,
			catalog.CoreProviderGoogleCloudGenerateContent: googleCloudGenerateContentConfig,
			catalog.CoreProviderGoogleCloudChatCompletions: googleCloudChatCompletionsConfig,
			catalog.CoreProviderGoogleCloudMetaResponses:   googleCloudMetaResponsesConfig,
			catalog.CoreProviderGoogleCloudOpenAIResponses: googleCloudOpenAIResponsesConfig,
		},
	}
}

func newChutesE2EETransport(config Config) (*chutese2ee.Transport, error) {
	apiBaseURL, err := chutesE2EEAPIBaseURL(config.ChutesBaseURL)
	if err != nil {
		return nil, err
	}
	return chutese2ee.New(chutese2ee.Options{
		APIKey:                  config.ChutesAPIKey,
		APIBaseURL:              apiBaseURL,
		NVIDIAServiceKey:        config.NVIDIAAttestationServiceKey,
		RequireProductionOrigin: confidentialProduction(config),
		RequirePostQuantumTLS:   confidentialProduction(config) && catalog.RequiresPostQuantumTLS(catalog.ProviderChutes),
		RequestTimeout:          billing.GatewayRequestLifetime,
	})
}

// newChutesStandardClient sends Standard deployments to Chutes' OpenAI-compatible API, built as
// core builds the other provider clients, with the same dialing, TLS and response limits.
func newChutesStandardClient(network schemas.NetworkConfig) *fasthttp.Client {
	requestTimeout := time.Duration(network.DefaultRequestTimeoutInSeconds) * time.Second
	client := &fasthttp.Client{
		ReadTimeout:         requestTimeout,
		WriteTimeout:        requestTimeout,
		MaxResponseBodySize: network.MaxResponseBodySize,
		MaxConnsPerHost:     network.MaxConnsPerHost,
		MaxIdleConnDuration: time.Duration(network.KeepAliveTimeoutInSeconds) * time.Second,
		MaxConnWaitTimeout:  requestTimeout,
		MaxConnDuration:     time.Duration(schemas.DefaultMaxConnDurationInSeconds) * time.Second,
		ConnPoolStrategy:    fasthttp.FIFO,
	}
	client = utils.ConfigureDialer(client, network.AllowPrivateNetwork)
	client = utils.ConfigureTLS(client, network, providerLibraryLogger{emit: writeOperationalLog})
	// ConfigureDialer installs core's context transport, which providerio wraps with the
	// response limits, so providerio goes on last.
	client.Transport = providerio.NewTransport(maxProviderResponseBodySize, false)
	return client
}

func chutesE2EEAPIBaseURL(chutesBaseURL string) (string, error) {
	baseURL := strings.TrimSpace(chutesBaseURL)
	if baseURL == "" || strings.TrimRight(baseURL, "/") == defaultChutesBaseURL {
		return "https://api.chutes.ai", nil
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
		return "", fmt.Errorf("invalid CHUTES_BASE_URL")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

// ProviderWorkers is how many calls core runs at once for each provider. A
// unary call holds its worker until the provider answers and a stream until
// its response starts; further calls wait in core's queue. One worker per
// provider connection keeps them from waiting while connections are free.
// Core starts workers as calls arrive, so an idle provider holds none.
const ProviderWorkers = schemas.DefaultMaxConnsPerHost

func newProviderConfig(baseURL string, allowPrivateNetwork, requirePostQuantumTLS bool) schemas.ProviderConfig {
	config := schemas.ProviderConfig{
		ConcurrencyAndBufferSize: schemas.ConcurrencyAndBufferSize{
			Concurrency: ProviderWorkers,
			BufferSize:  schemas.DefaultBufferSize,
		},
		NetworkConfig: schemas.DefaultNetworkConfig,
	}
	config.NetworkConfig.DefaultRequestTimeoutInSeconds = int(billing.GatewayRequestLifetime.Seconds())
	// Core never retries, walks to another key or rewrites a refused body. The
	// gateway makes each retry and fallback itself, so every provider call is an
	// attempt in the request log and carries the body the gateway prepared.
	config.NetworkConfig.MaxRetries = 0
	config.NetworkConfig.SingleAttempt = true
	if baseURL != "" {
		config.NetworkConfig.BaseURL = baseURL
	}
	config.NetworkConfig.AllowPrivateNetwork = allowPrivateNetwork
	config.NetworkConfig.RequirePostQuantumTLS = requirePostQuantumTLS
	config.NetworkConfig.MaxResponseBodySize = maxProviderResponseBodySize
	config.NetworkConfig.Transport = providerio.NewTransport(maxProviderResponseBodySize, false)
	config.CheckAndSetDefaults()
	return config
}

func (a *account) GetConfiguredProviders() ([]schemas.ModelProvider, error) {
	return []schemas.ModelProvider{schemas.OpenAI, schemas.Anthropic, schemas.Azure, catalog.ProviderChutes, catalog.ProviderAWS, catalog.CoreProviderAWSChatCompletions, catalog.CoreProviderAWSClaudePlatform, catalog.ProviderGoogleCloud, catalog.CoreProviderGoogleCloudGenerateContent, catalog.CoreProviderGoogleCloudChatCompletions, catalog.CoreProviderGoogleCloudMetaResponses, catalog.CoreProviderGoogleCloudOpenAIResponses}, nil
}

func (a *account) GetKeysForProvider(ctx context.Context, providerKey schemas.ModelProvider) ([]schemas.Key, error) {
	key, ok := a.keys[providerKey]
	if !ok {
		return []schemas.Key{}, nil
	}
	return []schemas.Key{key}, nil
}

func (a *account) GetConfigForProvider(providerKey schemas.ModelProvider) (*schemas.ProviderConfig, error) {
	config, ok := a.providerConfigs[providerKey]
	if !ok {
		return nil, nil
	}
	return &config, nil
}
