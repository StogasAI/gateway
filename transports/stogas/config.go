package stogas

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	secretstore "github.com/maximhq/bifrost/transports/stogas/confidential/secrets"
)

const (
	defaultHost                 = "127.0.0.1"
	defaultPort                 = "5185"
	defaultPrivateReadinessPort = "5186"
	defaultMaxRequestBodyMiB    = 128
	maxRequestBodyMiB           = 128
	maxProviderResponseBodySize = 64 << 20
	defaultChutesBaseURL        = "https://llm.chutes.ai"
	defaultFleetAPIURLLocal     = "http://127.0.0.1:5184/api/fleet"
	defaultFleetAPIURLStaging   = "https://staging.stogas.ai/api/fleet"
	defaultFleetAPIURLProd      = "https://stogas.ai/api/fleet"

	confidentialEntropyTimeout = 10 * time.Second

	logStyleJSON   = "json"
	logStylePretty = "pretty"
)

var confidentialRuntimeSecretNames = []string{
	"API_KEY_PEPPER",
	"BYOK_ENCRYPTION_SECRET",
	"DATABASE_SCHEMA",
	"DATABASE_URL",
	"INFERENCE_TOKEN_PUBLIC_KEY",
}

type Config struct {
	AllowPrivateProviderNetwork bool
	APIKeyPepper                string
	BYOKEncryptionSecret        string
	Confidential                ConfidentialConfig
	DatabaseSchema              string
	DatabaseURL                 string
	DiagnosticsClientSPKISHA256 string
	DrainClientSPKISHA256       string
	// EvidenceOrigin serves a local gateway the files that a deployed gateway downloads from its
	// environment's evidence origins, such as the network lists.
	EvidenceOrigin string
	// FederationSigningKey signs the identity tokens of provider credentials that hold no secret.
	// A gateway without one answers such a credential as unavailable.
	FederationSigningKey    string
	Host                    string
	InferenceTokenPublicKey string
	LogLevel                slog.Level
	LogOutputStyle          string
	MaxRequestBodyMiB       int
	// NVIDIAAttestationServiceKey names this fleet to NVIDIA's attestation service, which may
	// throttle evidence sent without a key. A gateway without one sends evidence unnamed.
	NVIDIAAttestationServiceKey string
	OnionRelayAddress           netip.Addr
	AnthropicBaseURL            string
	// ChutesAPIKey is the key of Stogas's own Chutes account, which also fetches the evidence of
	// the instances that a customer's own key reaches. A gateway without one runs no Chutes
	// provider and refuses a catalog that serves Chutes.
	ChutesAPIKey          string
	ChutesBaseURL         string
	GoogleAIStudioBaseURL string
	OpenAIBaseURL         string
	Port                  string
	PrivateReadinessPort  string
}

type ConfidentialConfig struct {
	InstanceID         string
	AccessClientID     string
	AccessClientSecret string
	ControlURL         string
	ControlAllowHTTP   bool
	Enabled            bool
	EntropyTimeout     time.Duration
	Environment        string
}

func LoadFromEnv() (Config, error) {
	if strings.TrimSpace(os.Getenv("STOGAS_CONFIDENTIAL_ATTESTER_MODE")) != "" {
		return Config{}, fmt.Errorf("STOGAS_CONFIDENTIAL_ATTESTER_MODE is not supported; attester mode is derived from the gateway boot path")
	}
	if err := rejectUnsupportedConfidentialKnobs(); err != nil {
		return Config{}, err
	}
	if err := rejectUnsupportedConfidentialHostOverrides(); err != nil {
		return Config{}, err
	}

	config := Config{
		AllowPrivateProviderNetwork: os.Getenv("STOGAS_ALLOW_PRIVATE_PROVIDER_NETWORK") == "true",
		APIKeyPepper:                strings.TrimSpace(os.Getenv("API_KEY_PEPPER")),
		BYOKEncryptionSecret:        strings.TrimSpace(os.Getenv("BYOK_ENCRYPTION_SECRET")),
		Confidential:                loadConfidentialConfigFromEnv(),
		DatabaseSchema:              strings.TrimSpace(os.Getenv("DATABASE_SCHEMA")),
		DatabaseURL:                 strings.TrimSpace(os.Getenv("DATABASE_URL")),
		EvidenceOrigin:              strings.TrimSuffix(strings.TrimSpace(os.Getenv("STOGAS_EVIDENCE_ORIGIN")), "/"),
		FederationSigningKey:        strings.TrimSpace(os.Getenv("FEDERATION_SIGNING_KEY")),
		NVIDIAAttestationServiceKey: strings.TrimSpace(os.Getenv("NVIDIA_ATTESTATION_SERVICE_KEY")),
		Host:                        defaultHost,
		InferenceTokenPublicKey:     strings.TrimSpace(os.Getenv("INFERENCE_TOKEN_PUBLIC_KEY")),
		LogLevel:                    slog.LevelInfo,
		LogOutputStyle:              logStyleJSON,
		MaxRequestBodyMiB:           defaultMaxRequestBodyMiB,
		AnthropicBaseURL:            strings.TrimSpace(os.Getenv("ANTHROPIC_BASE_URL")),
		ChutesAPIKey:                strings.TrimSpace(os.Getenv("CHUTES_API_KEY")),
		ChutesBaseURL:               strings.TrimSpace(os.Getenv("CHUTES_BASE_URL")),
		GoogleAIStudioBaseURL:       strings.TrimSpace(os.Getenv("GOOGLE_AI_STUDIO_BASE_URL")),
		OpenAIBaseURL:               strings.TrimSpace(os.Getenv("OPENAI_BASE_URL")),
		Port:                        defaultPort,
		PrivateReadinessPort:        defaultPrivateReadinessPort,
	}

	if config.Confidential.ControlConfigured() {
		if err := config.Confidential.Validate(); err != nil {
			return Config{}, err
		}
	} else if err := config.Validate(); err != nil {
		return Config{}, err
	}

	return config, nil
}

func loadConfidentialConfigFromEnv() ConfidentialConfig {
	environment := loadRuntimeEnvironment()
	enabled := environment == "staging" || environment == "production"
	return ConfidentialConfig{
		InstanceID:         strings.TrimSpace(os.Getenv("STOGAS_INSTANCE_ID")),
		AccessClientID:     strings.TrimSpace(os.Getenv("STOGAS_CLOUDFLARE_ACCESS_CLIENT_ID")),
		AccessClientSecret: strings.TrimSpace(os.Getenv("STOGAS_CLOUDFLARE_ACCESS_CLIENT_SECRET")),
		ControlURL:         fleetAPIURLForEnvironment(environment, enabled),
		Enabled:            enabled, EntropyTimeout: confidentialEntropyTimeout, Environment: environment,
	}
}

func loadRuntimeEnvironment() string {
	value := strings.ToLower(strings.TrimSpace(os.Getenv("STOGAS_ENVIRONMENT")))
	if value == "" {
		value = strings.ToLower(strings.TrimSpace(os.Getenv("NODE_ENV")))
	}
	switch value {
	case "local", "testing", "test":
		return "local"
	case "staging":
		return "staging"
	case "production", "prod":
		return "production"
	default:
		return "local"
	}
}

func defaultFleetAPIURLForEnvironment(environment string) string {
	switch environment {
	case "staging":
		return defaultFleetAPIURLStaging
	case "production":
		return defaultFleetAPIURLProd
	default:
		return ""
	}
}

func fleetAPIURLForEnvironment(environment string, confidentialEnabled bool) string {
	if environment == "local" {
		if !confidentialEnabled {
			return ""
		}
		if override := strings.TrimSpace(os.Getenv("STOGAS_FLEET_API_URL")); override != "" {
			return override
		}
		return defaultFleetAPIURLLocal
	}
	return defaultFleetAPIURLForEnvironment(environment)
}

func rejectUnsupportedConfidentialHostOverrides() error {
	environment := loadRuntimeEnvironment()
	if strings.TrimSpace(os.Getenv("STOGAS_CONFIDENTIAL_CONTROL_URL")) != "" {
		return fmt.Errorf("STOGAS_CONFIDENTIAL_CONTROL_URL is not supported; fleet API URL is derived from STOGAS_ENVIRONMENT")
	}
	if environment != "staging" && environment != "production" {
		return nil
	}
	for _, name := range []string{"STOGAS_EVIDENCE_ORIGIN", "STOGAS_FLEET_API_URL"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return fmt.Errorf("%s is only supported for local testing", name)
		}
	}
	for _, name := range []string{
		"ANTHROPIC_API_KEY",
		"API_KEY_PEPPER",
		"BYOK_ENCRYPTION_SECRET",
		"CHUTES_API_KEY",
		"GEMINI_API_KEY",
		"INFERENCE_TOKEN_PUBLIC_KEY",
		"DATABASE_SCHEMA",
		"DATABASE_URL",
		"FEDERATION_SIGNING_KEY",
		"NVIDIA_ATTESTATION_SERVICE_KEY",
		"OPENAI_API_KEY",
	} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return fmt.Errorf("%s is not supported in staging/prod confidential guests; runtime secrets are released by Control after attestation", name)
		}
	}
	for _, name := range []string{
		"STOGAS_CONFIDENTIAL_ACTIVE_CERT_SHA256",
		"STOGAS_CONFIDENTIAL_ACCEPTED_CERT_SHA256",
		"STOGAS_CONFIDENTIAL_CERT_EXPIRES_AT",
		"STOGAS_CONFIDENTIAL_CONTROL_ALLOW_INSECURE_LOCAL",
		"STOGAS_CONFIDENTIAL_ENABLED",
		"STOGAS_CONFIDENTIAL_ENDPOINT_ADDRESS",
		"STOGAS_CONFIDENTIAL_ENDPOINT_PORT",
		"STOGAS_CONFIDENTIAL_REQUEST_SECRETS",
	} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return fmt.Errorf("%s is not supported in staging/prod confidential guests; only environment, instance ID and Cloudflare Access service credentials are accepted", name)
		}
	}
	return nil
}

func rejectUnsupportedConfidentialKnobs() error {
	for _, name := range []string{
		"STOGAS_CONFIDENTIAL_ENABLED",
		"STOGAS_CONFIDENTIAL_ACTIVE_CERT_SHA256",
		"STOGAS_CONFIDENTIAL_ACCEPTED_CERT_SHA256",
		"STOGAS_CONFIDENTIAL_CERT_EXPIRES_AT",
		"STOGAS_CONFIDENTIAL_CONTROL_ALLOW_INSECURE_LOCAL",
		"STOGAS_IGVM_MODE",
		"STOGAS_CONFIDENTIAL_ENTROPY_TIMEOUT_SECONDS",
		"STOGAS_CONFIDENTIAL_HEARTBEAT_SECONDS",
		"STOGAS_CONFIDENTIAL_ENDPOINT_ADDRESS",
		"STOGAS_CONFIDENTIAL_ENDPOINT_PORT",
		"STOGAS_CONFIDENTIAL_QUOTE_REFRESH_SECONDS",
		"STOGAS_CONFIDENTIAL_READINESS_SECONDS",
		"STOGAS_CONFIDENTIAL_RELEASE_ENCRYPTOR",
		"STOGAS_CONFIDENTIAL_REQUEST_SECRETS",
	} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return fmt.Errorf("%s is not supported; confidential timing, attestation, and release behavior are fixed by the IGVM and Control policy", name)
		}
	}
	return nil
}

func (c Config) Validate() error {
	if err := c.validateOperationalLogging(); err != nil {
		return err
	}
	if c.APIKeyPepper == "" {
		return fmt.Errorf("API_KEY_PEPPER is required")
	}
	if len(c.APIKeyPepper) < 32 {
		return fmt.Errorf("API_KEY_PEPPER must be at least 32 characters (got %d characters)", len(c.APIKeyPepper))
	}
	if len(c.BYOKEncryptionSecret) < 32 {
		return fmt.Errorf("BYOK_ENCRYPTION_SECRET must be at least 32 characters (got %d characters)", len(c.BYOKEncryptionSecret))
	}
	if c.InferenceTokenPublicKey == "" {
		return fmt.Errorf("INFERENCE_TOKEN_PUBLIC_KEY is required")
	}
	if c.DatabaseURL == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	if c.DatabaseSchema == "" {
		return fmt.Errorf("DATABASE_SCHEMA is required")
	}
	if err := billing.ValidateDatabaseSchema(c.DatabaseSchema); err != nil {
		return err
	}
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("host is required")
	}
	if strings.TrimSpace(c.Port) == "" {
		return fmt.Errorf("port is required")
	}
	if strings.TrimSpace(c.PrivateReadinessPort) == "" {
		return fmt.Errorf("private readiness port is required")
	}
	if c.MaxRequestBodyMiB <= 0 {
		return fmt.Errorf("max request body size must be positive")
	}
	if c.MaxRequestBodyMiB > maxRequestBodyMiB {
		return fmt.Errorf("max request body size cannot exceed %d MiB", maxRequestBodyMiB)
	}
	if err := c.Confidential.Validate(); err != nil {
		return err
	}
	return nil
}

func (c Config) validateOperationalLogging() error {
	if c.LogOutputStyle != logStyleJSON && c.LogOutputStyle != logStylePretty {
		return fmt.Errorf("unsupported log output style")
	}
	if !c.Confidential.Enabled || c.Confidential.Environment == "local" {
		return nil
	}
	if c.LogLevel < slog.LevelInfo {
		return fmt.Errorf("debug logging is not permitted in a non-local confidential runtime")
	}
	if c.LogOutputStyle != logStyleJSON {
		return fmt.Errorf("JSON logging is required in a non-local confidential runtime")
	}
	return nil
}

// Logger writes the gateway's own log lines to standard output at the configured level and style.
func (c Config) Logger() *slog.Logger {
	options := &slog.HandlerOptions{Level: c.LogLevel}
	if c.LogOutputStyle == logStylePretty {
		return slog.New(slog.NewTextHandler(os.Stdout, options))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, options))
}

type ConfidentialSecretLookup interface {
	Get(name string) (secretstore.Secret, bool)
}

func ApplyConfidentialRuntimeSecrets(config *Config, secrets ConfidentialSecretLookup) error {
	if config == nil || !config.Confidential.ControlConfigured() {
		return nil
	}
	if secrets == nil {
		return fmt.Errorf("confidential secret store is required")
	}
	if config.Confidential.Environment != "local" {
		secret, ok := secrets.Get("DIAGNOSTICS_CLIENT_SPKI_SHA256")
		if !ok || validateHashHex("DIAGNOSTICS_CLIENT_SPKI_SHA256", string(secret.Value)) != nil {
			return fmt.Errorf("confidential diagnostics client SPKI pin is required")
		}
		config.DiagnosticsClientSPKISHA256 = string(secret.Value)
		secret, ok = secrets.Get("DRAIN_CLIENT_SPKI_SHA256")
		if !ok || validateHashHex("DRAIN_CLIENT_SPKI_SHA256", string(secret.Value)) != nil || string(secret.Value) == config.DiagnosticsClientSPKISHA256 {
			return fmt.Errorf("a distinct confidential drain client SPKI pin is required")
		}
		config.DrainClientSPKISHA256 = string(secret.Value)
	}

	for _, name := range confidentialRuntimeSecretNames {
		secret, ok := secrets.Get(name)
		if !ok || len(secret.Value) == 0 {
			return fmt.Errorf("confidential secret %s is required", name)
		}
		if err := os.Setenv(name, string(secret.Value)); err != nil {
			return fmt.Errorf("failed to install confidential secret %s: %w", name, err)
		}
	}

	if secret, ok := secrets.Get("ONION_RELAY_ADDRESS"); ok {
		address, err := netip.ParseAddr(string(secret.Value))
		if err != nil || address.Zone() != "" {
			return fmt.Errorf("ONION_RELAY_ADDRESS must be one IP address")
		}
		config.OnionRelayAddress = address.Unmap()
	}
	if secret, ok := secrets.Get("FEDERATION_SIGNING_KEY"); ok {
		config.FederationSigningKey = strings.TrimSpace(string(secret.Value))
	}
	if secret, ok := secrets.Get("NVIDIA_ATTESTATION_SERVICE_KEY"); ok {
		config.NVIDIAAttestationServiceKey = strings.TrimSpace(string(secret.Value))
	}

	applyRuntimeSecretsFromEnv(config)
	if secret, ok := secrets.Get("CHUTES_API_KEY"); ok {
		config.ChutesAPIKey = strings.TrimSpace(string(secret.Value))
	}
	return validateProviderRuntimeSecretsReady(*config)
}

func validateProviderRuntimeSecretsReady(config Config) error {
	if len(strings.TrimSpace(config.BYOKEncryptionSecret)) < 32 {
		return fmt.Errorf("BYOK_ENCRYPTION_SECRET must be at least 32 characters before provider runtime starts")
	}
	return nil
}

// federationOrigin is the dashboard's origin in the gateway's environment, where Control serves
// each organization's issuer.
func federationOrigin(config Config) string {
	switch config.Confidential.Environment {
	case "production":
		return "https://app.stogas.ai"
	case "staging":
		return "https://app-staging.stogas.ai"
	}
	return "https://app.stogas.localhost"
}

func applyRuntimeSecretsFromEnv(config *Config) {
	config.APIKeyPepper = strings.TrimSpace(os.Getenv("API_KEY_PEPPER"))
	config.BYOKEncryptionSecret = strings.TrimSpace(os.Getenv("BYOK_ENCRYPTION_SECRET"))
	config.DatabaseSchema = strings.TrimSpace(os.Getenv("DATABASE_SCHEMA"))
	config.DatabaseURL = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	config.InferenceTokenPublicKey = strings.TrimSpace(os.Getenv("INFERENCE_TOKEN_PUBLIC_KEY"))
	config.ChutesAPIKey = strings.TrimSpace(os.Getenv("CHUTES_API_KEY"))
}

func (c ConfidentialConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.Environment != "staging" && c.Environment != "production" {
		return fmt.Errorf("confidential startup requires staging or production")
	}
	if c.ControlURL != defaultFleetAPIURLForEnvironment(c.Environment) || c.ControlAllowHTTP {
		return fmt.Errorf("confidential Control origin is fixed by environment")
	}
	if c.EntropyTimeout <= 0 {
		return fmt.Errorf("entropy startup timeout must be positive")
	}
	if strings.TrimSpace(c.AccessClientID) == "" {
		return fmt.Errorf("STOGAS_CLOUDFLARE_ACCESS_CLIENT_ID is required for confidential Control access")
	}
	if strings.TrimSpace(c.AccessClientSecret) == "" {
		return fmt.Errorf("STOGAS_CLOUDFLARE_ACCESS_CLIENT_SECRET is required for confidential Control access")
	}
	instance, err := uuid.Parse(c.InstanceID)
	if err != nil || instance.String() != c.InstanceID {
		return fmt.Errorf("STOGAS_INSTANCE_ID must be a canonical instance UUID")
	}
	return nil
}
func (c ConfidentialConfig) ControlConfigured() bool { return strings.TrimSpace(c.ControlURL) != "" }
func (c ConfidentialConfig) WithRuntimeDefaults() ConfidentialConfig {
	if c.EntropyTimeout == 0 {
		c.EntropyTimeout = confidentialEntropyTimeout
	}
	return c
}

func validateHashHex(name string, value string) error {
	if len(value) != 64 {
		return fmt.Errorf("%s must be 32-byte lowercase hex", name)
	}
	for _, ch := range value {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return fmt.Errorf("%s must be 32-byte lowercase hex", name)
		}
	}
	return nil
}
