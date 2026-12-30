package stogas

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/federation"
	"github.com/maximhq/bifrost/transports/stogas/googleauth"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
)

type Runtime struct {
	providers
	billing      *billing.Service
	chutesE2EE   *chutese2ee.Transport
	azureTokens  *azureauth.Cache
	awsRoles     *awsauth.Cache
	googleTokens *googleauth.Cache
	byokChecks   *byokChecker
	cancel       context.CancelFunc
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
	if chutesTransport == nil {
		if err := catalog.WithholdProviders(catalog.ProviderChutes); err != nil {
			cancel()
			return nil, fmt.Errorf("CHUTES_API_KEY is missing: %w", err)
		}
	}
	providers, err := newProviders(config, chutesTransport)
	if err != nil {
		chutesTransport.Close()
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

	azureTokens := azureauth.New(runtimeCtx, issuer)
	googleTokens := googleauth.New(runtimeCtx, confidentialProduction(config), issuer)
	awsRoles := awsauth.New(runtimeCtx, issuer, confidentialProduction(config))
	byokChecks.google = googleTokens
	byokChecks.azure = azureTokens
	byokChecks.roles = awsRoles
	return &Runtime{
		providers:    providers,
		billing:      billingService,
		chutesE2EE:   chutesTransport,
		azureTokens:  azureTokens,
		googleTokens: googleTokens,
		awsRoles:     awsRoles,
		byokChecks:   byokChecks,
		cancel:       cancel,
	}, nil
}

func (r *Runtime) ApplyUpstreamCredentials(ctx *schemas.BifrostContext, state *State) error {
	if r == nil {
		return billing.ErrGatewayUnavailable
	}
	return applyUpstreamCredentials(ctx, state, r.azureTokens, cloudSignIns{google: r.googleTokens, roles: r.awsRoles})
}

// AWSRoleCredentials signs an organization in to AWS as a role that trusts it,
// which an export destination can name as a provider credential does.
func (r *Runtime) AWSRoleCredentials(ctx context.Context, organizationID, region, roleARN string) (aws.Credentials, error) {
	if r == nil {
		return aws.Credentials{}, awsauth.ErrUnavailable
	}
	return r.awsRoles.Credentials(ctx, awsauth.Credential{OrganizationID: organizationID, Region: region, RoleARN: roleARN})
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

func (r *Runtime) ParseAPIKey(rawAPIKey string) (*billing.APIKeyClaims, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrInvalidAPIKey
	}
	return r.billing.ParseAPIKey(rawAPIKey)
}

func (r *Runtime) ParseTokenCredential(raw string, turn billing.Turn) (*billing.TokenCredential, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrInvalidAPIKey
	}
	return r.billing.ParseTokenCredential(raw, turn)
}

func (r *Runtime) ParseByokCheckGrant(raw string, turn billing.Turn) (*billing.ByokCheckGrant, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrByokCheckGrant
	}
	return r.billing.ParseByokCheckGrant(raw, turn)
}

func (r *Runtime) ParsePolicyCheckGrant(raw string, turn billing.Turn) (*billing.PolicyCheckGrant, error) {
	if r == nil || r.billing == nil {
		return nil, billing.ErrPolicyCheckGrant
	}
	return r.billing.ParsePolicyCheckGrant(raw, turn)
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

// confidentialProduction reports whether the gateway runs in a confidential
// guest outside local development, where a provider connection takes the key
// exchange that the catalog requires of the call's route.
func confidentialProduction(config Config) bool {
	return config.Confidential.Enabled && config.Confidential.Environment != "local"
}

// providerConnections says how the gateway connects to every provider.
func providerConnections(config Config) providerio.Connections {
	return providerio.Connections{Confidential: confidentialProduction(config), AllowPrivateNetwork: config.AllowPrivateProviderNetwork}
}

// newChutesE2EETransport builds the transport of Stogas's own Chutes account, or none for a
// gateway that holds no key of it.
func newChutesE2EETransport(config Config) (*chutese2ee.Transport, error) {
	if config.ChutesAPIKey == "" {
		return nil, nil
	}
	apiBaseURL, err := chutesE2EEAPIBaseURL(config.ChutesBaseURL)
	if err != nil {
		return nil, err
	}
	return chutese2ee.New(chutese2ee.Options{
		APIKey:                  config.ChutesAPIKey,
		APIBaseURL:              apiBaseURL,
		NVIDIAServiceKey:        config.NVIDIAAttestationServiceKey,
		RequireProductionOrigin: confidentialProduction(config),
		Connections:             providerConnections(config),
		RequestTimeout:          billing.GatewayRequestLifetime,
	})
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
