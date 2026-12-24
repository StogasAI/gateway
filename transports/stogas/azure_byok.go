package stogas

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const (
	azureByokSchema = "stogas.azure-byok.v1"
	// The scope of the token that an application's requests to a resource carry.
	azureDataScope = "https://ai.azure.com/.default"
)

var (
	azureProjectPathPattern = regexp.MustCompile(`^/api/projects/[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$`)
	azureUUIDPattern        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	// The names that Azure gives deployments, and that an Instant model and version form.
	azureDeploymentNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// azureByokCredential signs in to a resource: with the resource's API key, or as an
// application, with its client secret or, without one, with the organization's token, which a
// federated credential of the application trusts.
type azureByokCredential struct {
	APIKey       string `json:"apiKey"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Schema       string `json:"schema"`
	TenantID     string `json:"tenantId"`
}

// CredentialTarget reads each credential's cached public target metadata, without decrypting its
// secret or contacting the provider: whether its target serves a deployment and, for an Azure
// credential, the place where its resource keeps data at rest, the Azure geography that its owner
// states, which narrows the deployment's storage. The hold still checks the selected credential
// and chooses its live binding atomically, within that place (billingUpstreamTarget).
func CredentialTarget(snapshot *billing.KeyConfigSnapshot) func(schemas.ModelProvider, int, catalog.Deployment) (string, bool) {
	selections := snapshot.Credentials["azure"]
	lookups := make([]func(billing.UpstreamTarget) []*billing.AzureCredentialBinding, len(selections))
	for index, selection := range selections {
		if selection.Credential != nil {
			lookups[index] = selection.Credential.AzureBindingLookup()
		}
	}
	cloudTargets := make(map[schemas.ModelProvider][]*billing.CloudTarget, 2)
	for _, provider := range []schemas.ModelProvider{catalog.ProviderAWS, catalog.ProviderGoogleCloud} {
		for _, selection := range snapshot.Credentials[string(provider)] {
			var target *billing.CloudTarget
			if selection.Credential != nil {
				target = selection.Credential.Target
			}
			cloudTargets[provider] = append(cloudTargets[provider], target)
		}
	}
	return func(provider schemas.ModelProvider, index int, deployment catalog.Deployment) (string, bool) {
		if targets, cloud := cloudTargets[provider]; cloud || provider == catalog.ProviderAWS || provider == catalog.ProviderGoogleCloud {
			return "", index >= 0 && index < len(targets) && cloudTargetServes(provider, targets[index], deployment)
		}
		if provider != schemas.Azure {
			return "", true
		}
		if index < 0 || index >= len(lookups) || lookups[index] == nil {
			return "", false
		}
		for _, item := range lookups[index](credentialTarget(deployment)) {
			if binding := servingBinding(item.AzureBinding, deployment); validAzureBinding(binding, deployment) {
				return binding.StorageLocation, true
			}
		}
		return "", false
	}
}

// CredentialHolders lists the Azure credentials whose accounts hold a deployment. Any credential of
// another provider can serve one, as CredentialTarget decides.
func CredentialHolders(snapshot *billing.KeyConfigSnapshot) func(schemas.ModelProvider, catalog.Deployment) ([]billing.CredentialHolder, bool) {
	return func(provider schemas.ModelProvider, deployment catalog.Deployment) ([]billing.CredentialHolder, bool) {
		if provider != schemas.Azure {
			return nil, false
		}
		return snapshot.AzureHolders(credentialTarget(deployment), usableAzureBinding), true
	}
}

// CredentialAccountOptions gives the account options that each assigned credential holds for
// requests to a deployment: those that its owner declares, and for an Azure credential the options
// that the deployment requires. Azure lets an account create a deployment of a model that needs
// approval only once the account has that approval, so a deployment that answers shows that its
// account holds one of the options, and one that does not exist refuses the call. Azure does not
// say which option, so the credential counts all of them.
// Routing asks only about the deployments that the credential's targets name (CredentialTarget).
func CredentialAccountOptions(snapshot *billing.KeyConfigSnapshot) func(schemas.ModelProvider, int, catalog.Deployment) []string {
	return func(provider schemas.ModelProvider, index int, deployment catalog.Deployment) []string {
		held := snapshot.AccountOptions(string(provider), index)
		if provider != schemas.Azure || len(deployment.RequiredAccountOptions) == 0 || !snapshot.UsesBYOK(string(provider), index) {
			return held
		}
		held = slices.DeleteFunc(slices.Clone(held), func(id string) bool {
			return slices.Contains(deployment.RequiredAccountOptions, id)
		})
		return append(held, deployment.RequiredAccountOptions...)
	}
}

// credentialTarget names a catalog deployment by the fields that select an Azure credential's
// deployments for it.
func credentialTarget(deployment catalog.Deployment) billing.UpstreamTarget {
	upstream := deployment.Upstream
	return billing.UpstreamTarget{
		ModelFormat: upstream.ModelFormat, Model: upstream.Model, ModelVersion: upstream.ModelVersion,
		Hosting: deployment.Hosting, DeploymentType: upstream.DeploymentType,
	}
}

// CredentialAccount gives the tag of the provider account that a credential reaches for a deployment
// (billing.KeyConfigSnapshot.AccountTag), which binds what a pair returns encrypted and takes back. An
// Azure pair reaches the deployment that serves it in the cached credential, of which the database
// gives one, until its hold chooses the live one (BindHeldAccount).
func CredentialAccount(snapshot *billing.KeyConfigSnapshot) func(schemas.ModelProvider, int, catalog.Deployment) string {
	return func(provider schemas.ModelProvider, index int, deployment catalog.Deployment) string {
		tag, _ := credentialAccount(snapshot, provider, index, deployment)
		return tag
	}
}

func credentialAccount(snapshot *billing.KeyConfigSnapshot, provider schemas.ModelProvider, index int, deployment catalog.Deployment) (tag, azureDeployment string) {
	endpoint := ""
	if provider == schemas.Azure && snapshot.UsesBYOK(string(provider), index) {
		if credential := snapshot.Credentials[string(provider)][index].Credential; credential != nil {
			if bindings := credential.AzureBindingLookup()(credentialTarget(deployment)); len(bindings) > 0 {
				endpoint, azureDeployment = bindings[0].Endpoint, bindings[0].DeploymentName
			}
		}
	}
	return snapshot.AccountTag(string(provider), index, endpoint), azureDeployment
}

// BindAccount gives a pair the tag of its account (CredentialAccount), and an Azure pair the name of its
// deployment: the cache holds the one that serves the target, which the hold also takes unless it
// changed since, so the body names it before the hold. An invalid name fails there.
func BindAccount(snapshot *billing.KeyConfigSnapshot, resolution *catalog.ResolvedRequest) {
	tag, azureDeployment := credentialAccount(snapshot, resolution.Provider, resolution.CredentialIndex, resolution.Deployment)
	resolution.SetAccountTag(tag)
	if azureDeployment != "" {
		_ = resolution.SetWireModel(azureDeployment)
	}
}

// BindHeldAccount binds an Azure pair to the deployment that its hold chose and reports whether
// that changed the body. After the owner saves the credential's targets, the cache can name a
// model's previous deployment for up to the cache's lifetime.
func BindHeldAccount(snapshot *billing.KeyConfigSnapshot, state *State, wireModel string) bool {
	if state.Authorization == nil || state.Authorization.AzureBinding == nil {
		return false
	}
	resolution := state.Resolution
	rebound := resolution.RebindAccount(snapshot.AccountTag(string(resolution.Provider), resolution.CredentialIndex, state.Authorization.AzureBinding.Endpoint))
	return rebound || resolution.Model != wireModel
}

// ValidatePreparedCredential checks the selected secret before input work. An
// AWS or Google Cloud secret must serve its registered target and the deployment.
func ValidatePreparedCredential(credential *billing.PreparedCredential, provider schemas.ModelProvider, deployment catalog.Deployment) error {
	if credential == nil {
		return billing.ErrByok
	}
	switch provider {
	case schemas.Azure:
		if _, err := parseAzureByokCredential(credential.Secret); err != nil {
			return billing.ErrByok
		}
	case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		return validateCloudCredential(provider, credential.Secret, credential.Target(), deployment)
	}
	return nil
}

// newAzureAccount is the account that calls the deployment of a hold's binding, and names that
// deployment as the model of the request's body.
func newAzureAccount(authorization *billing.Authorization, resolution *catalog.ResolvedRequest, tokens azureTokenSource) (providerAccount, error) {
	if authorization == nil || resolution == nil || resolution.Provider != schemas.Azure || authorization.AzureBinding == nil {
		return providerAccount{}, billing.ErrByok
	}
	credential, err := parseAzureByokCredential(authorization.UpstreamByokSecret)
	if err != nil {
		return providerAccount{}, billing.ErrByok
	}
	binding := servingBinding(*authorization.AzureBinding, resolution.Deployment)
	if !validAzureBinding(binding, resolution.Deployment) || resolution.SetWireModel(binding.DeploymentName) != nil {
		return providerAccount{}, billing.ErrByok
	}
	// Core sends an API key in the header that the model's API reads.
	account := providerAccount{key: schemas.Key{
		Value:          literalSecret(credential.APIKey),
		AzureKeyConfig: &schemas.AzureKeyConfig{Endpoint: literalSecret(binding.Endpoint)},
	}}
	if credential.APIKey != "" {
		return account, nil
	}
	// Core's own sign-in keeps every application for the life of the process, so core never gets a
	// client secret.
	if tokens == nil {
		return providerAccount{}, billing.ErrGatewayUnavailable
	}
	application := azureauth.Credential{
		TenantID:       credential.TenantID,
		ClientID:       credential.ClientID,
		Secret:         credential.ClientSecret,
		Scope:          azureDataScope,
		OrganizationID: authorization.OrganizationID,
	}
	account.signIn = bearerSignIn(func(ctx context.Context) (string, error) { return tokens.Token(ctx, application) })
	return account, nil
}

func parseAzureByokCredential(raw string) (azureByokCredential, error) {
	credential := azureByokCredential{}
	if err := decodeStrictJSON(raw, &credential); err != nil {
		return azureByokCredential{}, err
	}
	credential.ClientID = strings.ToLower(strings.TrimSpace(credential.ClientID))
	credential.TenantID = strings.ToLower(strings.TrimSpace(credential.TenantID))
	valid := credential.Schema == azureByokSchema
	if credential.APIKey != "" {
		valid = valid && validUpstreamAPIKey(credential.APIKey) &&
			credential.ClientID == "" && credential.ClientSecret == "" && credential.TenantID == ""
	} else {
		valid = valid && azureUUIDPattern.MatchString(credential.ClientID) &&
			azureUUIDPattern.MatchString(credential.TenantID) &&
			(credential.ClientSecret == "" || validUpstreamAPIKey(credential.ClientSecret))
	}
	if !valid {
		return azureByokCredential{}, errors.New("invalid Azure BYOK")
	}
	return credential, nil
}

// servingBinding is a binding as it serves a deployment. The credential states only where its
// resource is, which says where Microsoft keeps content under terms that commit to a retention.
// The record's own storage place therefore stands in three cases: a no-storage guarantee, which makes the
// account's place inapplicable; terms that leave retention open, as a preview's, Flex's and
// Instant's do, since they commit to no place either; and a company that also receives the
// content, as Anthropic does for Claude, and keeps it under its own terms.
func servingBinding(binding billing.AzureBinding, deployment catalog.Deployment) billing.AzureBinding {
	handling := deployment.DataHandling
	if handling.StorageLocation == "none" || handling.RetentionDays == nil || len(handling.SharedWith) > 0 {
		binding.StorageLocation = handling.StorageLocation
	}
	return binding
}

func validAzureBinding(binding billing.AzureBinding, deployment catalog.Deployment) bool {
	upstream, dataHandling, places := deployment.Upstream, deployment.DataHandling, deployment.Locations
	return places.Valid(binding.ProcessingLocation, false) &&
		places.Valid(binding.StorageLocation, true) &&
		places.Within(binding.ProcessingLocation, dataHandling.ProcessingLocation) &&
		places.Within(binding.StorageLocation, dataHandling.StorageLocation) &&
		binding.DeploymentType == upstream.DeploymentType &&
		binding.Hosting == deployment.Hosting &&
		binding.ModelFormat == upstream.ModelFormat &&
		binding.ModelName == upstream.Model &&
		binding.ModelVersion == upstream.ModelVersion &&
		usableAzureBinding(binding)
}

// usableAzureBinding reports whether the gateway can call a target, whichever deployment it serves:
// its name and its endpoint have a form that Azure gives them.
func usableAzureBinding(binding billing.AzureBinding) bool {
	if !azureDeploymentNamePattern.MatchString(binding.DeploymentName) {
		return false
	}
	parsed, err := url.Parse(binding.Endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Port() != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if !trustedAzureInferenceHost(host) {
		return false
	}
	isProjectEndpoint := azureProjectPathPattern.MatchString(parsed.Path)
	if binding.DeploymentType == "instant" {
		return isProjectEndpoint && strings.HasSuffix(host, ".services.ai.azure.com")
	}
	return parsed.Path == "" || parsed.Path == "/"
}

func trustedAzureInferenceHost(host string) bool {
	for _, suffix := range []string{".openai.azure.com", ".services.ai.azure.com"} {
		if strings.HasSuffix(host, suffix) {
			name := strings.TrimSuffix(host, suffix)
			return name != "" && !strings.Contains(name, ".")
		}
	}
	return false
}

func validUpstreamAPIKey(value string) bool {
	if len(value) == 0 || len(value) > 4096 {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}
