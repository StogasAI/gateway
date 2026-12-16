package stogas

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const (
	azureByokSchema        = "stogas.azure-byok.v1"
	azureDeploymentNameMax = 256
	azureDataScope         = "https://ai.azure.com/.default"
)

var (
	azureProjectPathPattern = regexp.MustCompile(`^/api/projects/[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$`)
	azureUUIDPattern        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// azureByokCredential is the application that signs in to an account: with its
// client secret, or without one when the application holds a federated
// credential that trusts the organization's federation issuer.
type azureByokCredential struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Schema       string `json:"schema"`
	TenantID     string `json:"tenantId"`
}

// CredentialTarget reads each credential's cached public target metadata, without decrypting its
// secret or contacting the provider: whether its target serves a deployment and, for an Azure
// credential, the place where the resource of its deployment keeps data at rest, its Azure
// geography, which narrows the deployment's storage. The hold still checks the selected credential
// and chooses its live binding atomically, within that place (billingUpstreamTarget).
func CredentialTarget(snapshot *billing.KeyConfigSnapshot, now time.Time) func(schemas.ModelProvider, int, catalog.Deployment) (string, bool) {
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
			if azureRetired(item.ModelDeprecationAt, now) {
				continue
			}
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
// requests to a deployment: those that its owner declares or its provider reported, and for an
// Azure credential the options that the deployment requires. An Azure account creates each
// deployment itself, and Azure lets it create one of a model that needs approval only once the
// account has that approval, so a deployment in the account shows that it holds one of the
// options. Azure does not say which, so the credential counts all of them.
// Routing asks only about the deployments that the account holds (CredentialTarget).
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

// BindAccount gives a pair the tag of the provider account that its credential reaches
// (billing.KeyConfigSnapshot.AccountTag), which binds the encrypted reasoning that the pair returns
// and takes back. An Azure pair reaches the deployment that serves it in the cached credential, of
// which the database gives one, until its hold chooses the live one (BindHeldAccount).
func BindAccount(snapshot *billing.KeyConfigSnapshot, resolution *catalog.ResolvedRequest) {
	provider, index, endpoint := string(resolution.Provider), resolution.CredentialIndex, ""
	if provider == "azure" && snapshot.UsesBYOK(provider, index) {
		if credential := snapshot.Credentials[provider][index].Credential; credential != nil {
			// The cache holds the one deployment that serves the target, which the hold also takes
			// unless it changed since, so the body names it before the hold. An invalid name fails there.
			if bindings := credential.AzureBindingLookup()(credentialTarget(resolution.Deployment)); len(bindings) > 0 {
				endpoint = bindings[0].Endpoint
				_ = resolution.SetWireModel(bindings[0].DeploymentName)
			}
		}
	}
	resolution.SetAccountTag(snapshot.AccountTag(provider, index, endpoint))
}

// BindHeldAccount binds an Azure pair to the deployment that its hold chose and reports whether
// that changed the body. After a check finds another deployment serving, or the owner turns one
// off, the cache can name the previous one for up to the cache's lifetime; a deployment in another
// resource also leaves out the encrypted reasoning that the pair kept for the previous one.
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

// azureRetired says whether the model version that Azure retires on a date has retired at now:
// once that date has ended everywhere on Earth, at 12:00 UTC on the next day, as the catalog reads
// its own retirement dates. Azure names a date, which can begin or end in any time zone, and a
// deployment that Azure stops earlier answers with a retirement that moves the request on.
// PostgreSQL's azure_target_serves is the same rule.
func azureRetired(retiresAt *time.Time, now time.Time) bool {
	if retiresAt == nil {
		return false
	}
	day := retiresAt.UTC()
	return !now.Before(time.Date(day.Year(), day.Month(), day.Day(), 36, 0, 0, 0, time.UTC))
}

func azureDirectKey(authorization *billing.Authorization, resolution *catalog.ResolvedRequest) (schemas.Key, string, error) {
	if authorization == nil || resolution == nil || resolution.Provider != schemas.Azure || authorization.AzureBinding == nil {
		return schemas.Key{}, "", billing.ErrByok
	}
	credential, err := parseAzureByokCredential(authorization.UpstreamByokSecret)
	if err != nil {
		return schemas.Key{}, "", billing.ErrByok
	}
	binding := servingBinding(*authorization.AzureBinding, resolution.Deployment)
	if !validAzureBinding(binding, resolution.Deployment) {
		return schemas.Key{}, "", billing.ErrByok
	}
	return schemas.Key{
		ID:     authorization.UpstreamByok,
		Name:   authorization.UpstreamByok,
		Value:  literalSecret(""),
		Models: schemas.WhiteList{binding.DeploymentName},
		AzureKeyConfig: &schemas.AzureKeyConfig{
			ClientID:     schemas.Ptr(literalSecret(credential.ClientID)),
			ClientSecret: schemas.Ptr(literalSecret(credential.ClientSecret)),
			Endpoint:     literalSecret(binding.Endpoint),
			Scopes:       []string{binding.TokenScope},
			TenantID:     schemas.Ptr(literalSecret(credential.TenantID)),
		},
		Weight:  1,
		Enabled: schemas.Ptr(true),
	}, binding.DeploymentName, nil
}

func parseAzureByokCredential(raw string) (azureByokCredential, error) {
	credential := azureByokCredential{}
	if err := decodeStrictJSON(raw, &credential); err != nil {
		return azureByokCredential{}, err
	}
	credential.ClientID = strings.ToLower(strings.TrimSpace(credential.ClientID))
	credential.TenantID = strings.ToLower(strings.TrimSpace(credential.TenantID))
	if credential.Schema != azureByokSchema ||
		!azureUUIDPattern.MatchString(credential.ClientID) ||
		!azureUUIDPattern.MatchString(credential.TenantID) ||
		(credential.ClientSecret != "" && !validUpstreamAPIKey(credential.ClientSecret)) {
		return azureByokCredential{}, errors.New("invalid Azure BYOK")
	}
	return credential, nil
}

// servingBinding is a binding as it serves a deployment. ARM records only where the account is,
// which says where Microsoft keeps content under terms that commit to a retention. The record's
// own storage place therefore stands in three cases: a no-storage guarantee, which makes the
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
// its name, its scope and its endpoint have a form that Azure gives them.
func usableAzureBinding(binding billing.AzureBinding) bool {
	if binding.TokenScope != azureDataScope || !validAzureDeploymentName(binding.DeploymentName) {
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

func validAzureDeploymentName(value string) bool {
	if len(value) == 0 || len(value) > azureDeploymentNameMax {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] > 0x7e {
			return false
		}
	}
	return true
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
