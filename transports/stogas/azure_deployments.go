package stogas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// Azure lists a resource's deployments to the credential that calls them, so a stored credential
// reads its own list and no management credential is needed. A Foundry project's list names each
// deployment's model, version, publisher and SKU, and lists every deployment of the resource; the
// resource's older list names only the model, and is the one list that a resource without a
// project has. Live probes on December 17, 2026 found both lists open to an API key and to an
// application's token, on both of a resource's hosts, and no list of projects.
const (
	azureProjectDeploymentsAPIVersion = "v1"
	azureLegacyDeploymentsAPIVersion  = "2022-12-01"
	// The most targets that a credential states, which is more than Azure lets a resource deploy.
	azureListedDeploymentsLimit = 1000
	// A page of deployments takes a few hundred bytes each.
	azureDeploymentsPageLimit = 1 << 20
	azureDeploymentsPages     = 10

	azureAppRefused          = "Azure refused this application at the endpoint. Give it the Foundry User role on the resource, and allow access from all networks."
	azureDeploymentsUnlisted = "Azure did not list the deployments at this endpoint."
	azureDeploymentsCut      = "Azure listed more deployments than a credential holds, so the list shows the first 1,000."
)

// AzureListedDeployment is a deployment as Azure lists it. Version, Format and SKU are nil in the
// older list, which does not name them.
type AzureListedDeployment struct {
	Name    string  `json:"name"`
	Model   string  `json:"model"`
	Version *string `json:"version"`
	Format  *string `json:"format"`
	SKU     *string `json:"sku"`
}

// AzureDeploymentList is what Azure listed for a stored credential. Detailed says whether the list
// names versions, formats and SKUs. Message says why the list is empty or short, and is nil when
// Azure listed every deployment.
type AzureDeploymentList struct {
	Deployments []AzureListedDeployment `json:"deployments"`
	Detailed    bool                    `json:"detailed"`
	Message     *string                 `json:"message"`
}

// ListStoredAzureDeployments lists the deployments of the resource that Control's grant names, with
// the credential's own sign-in. It records nothing: the dashboard fills its form with the list, and
// the member saves the targets.
func (r *Runtime) ListStoredAzureDeployments(ctx context.Context, grant *billing.StoredByokGrant) (*AzureDeploymentList, error) {
	if r == nil || r.billing == nil || r.byokChecks == nil {
		return nil, billing.ErrGatewayUnavailable
	}
	return listStoredAzureDeployments(ctx, r.billing, r.byokChecks, grant)
}

type storedTargetStore interface {
	storedByokOpener
	StoredByokCheckTarget(context.Context, *billing.StoredByokGrant) (*billing.ByokCheckTarget, error)
}

func listStoredAzureDeployments(ctx context.Context, store storedTargetStore, checker *byokChecker, grant *billing.StoredByokGrant) (*AzureDeploymentList, error) {
	if grant == nil || grant.Scope != billing.StoredByokDeployments || grant.Provider != "azure" {
		return nil, billing.ErrStoredByokGrant
	}
	target, err := store.StoredByokCheckTarget(ctx, grant)
	if err != nil {
		return nil, err
	}
	if target.Provider != "azure" {
		return nil, billing.ErrStoredByokRequest
	}
	secret, err := store.OpenStoredByok(grant, target.EncryptedSecret)
	if err != nil {
		return nil, err
	}
	release, err := checker.slots.take(ctx, grant.OrganizationID)
	if err != nil {
		return nil, err
	}
	defer release()
	return checker.listAzureDeployments(ctx, grant.OrganizationID, secret, target.Target)
}

// listAzureDeployments reads the project's list when the credential names an Instant project, and
// the resource's older list otherwise. A refusal is a message with an empty list, as a check
// reports one; a credential that cannot serve its own endpoint is a failure of ours.
func (c *byokChecker) listAzureDeployments(ctx context.Context, organizationID, secret string, registered *billing.CloudTarget) (*AzureDeploymentList, error) {
	ctx, cancel := context.WithTimeout(ctx, byokCheckTimeout)
	defer cancel()
	credential, err := parseAzureByokCredential(secret)
	if err != nil {
		return deploymentsRefused(invalidStoredSecret("azure")), nil
	}
	if registered == nil || !usableAzureBinding(billing.AzureBinding{DeploymentName: "models", Endpoint: registered.Endpoint}) {
		return nil, billing.ErrStoredByokTarget
	}
	header, value := "api-key", credential.APIKey
	if credential.APIKey == "" {
		if c.azure == nil {
			return deploymentsRefused(byokUnavailable("azure")), nil
		}
		token, err := c.azure.SignIn(ctx, azureauth.Credential{
			TenantID: credential.TenantID, ClientID: credential.ClientID, Secret: credential.ClientSecret,
			Scope: azureDataScope, OrganizationID: organizationID,
		})
		switch {
		case err == nil:
			header, value = "Authorization", "Bearer "+token
		case errors.Is(err, azureauth.ErrCredential) && credential.ClientSecret == "":
			return deploymentsRefused(azureFederationRejected), nil
		case errors.Is(err, azureauth.ErrCredential):
			return deploymentsRefused(azureAppRejected), nil
		default:
			return deploymentsRefused(byokUnavailable("azure")), nil
		}
	}
	project := registered.InstantProject
	next := registered.Endpoint + "/openai/deployments?api-version=" + azureLegacyDeploymentsAPIVersion
	if project != "" {
		next = registered.Endpoint + "/api/projects/" + url.PathEscape(project) + "/deployments?api-version=" + azureProjectDeploymentsAPIVersion
	}
	list := &AzureDeploymentList{Deployments: []AzureListedDeployment{}, Detailed: project != ""}
	for page := 0; next != ""; page++ {
		if page == azureDeploymentsPages || len(list.Deployments) >= azureListedDeploymentsLimit {
			list.Deployments = list.Deployments[:min(len(list.Deployments), azureListedDeploymentsLimit)]
			list.Message = optionalMessage(azureDeploymentsCut)
			return list, nil
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return deploymentsRefused(byokUnavailable("azure")), nil
		}
		request.Header.Set(header, value)
		request.Header.Set("Accept", "application/json")
		var listed azureDeploymentsPage
		if refusal := c.readAzureDeployments(request, credential.APIKey != "", project, &listed); refusal != "" {
			if page > 0 {
				// The pages before stand; the member sees that the list is short.
				list.Message = optionalMessage(refusal)
				return list, nil
			}
			return deploymentsRefused(refusal), nil
		}
		list.Deployments = append(list.Deployments, listed.deployments(project != "")...)
		next = sameOrigin(registered.Endpoint, listed.NextLink)
	}
	if len(list.Deployments) > azureListedDeploymentsLimit {
		list.Deployments = list.Deployments[:azureListedDeploymentsLimit]
		list.Message = optionalMessage(azureDeploymentsCut)
	}
	return list, nil
}

func deploymentsRefused(message string) *AzureDeploymentList {
	return &AzureDeploymentList{Deployments: []AzureListedDeployment{}, Message: &message}
}

// readAzureDeployments reads one page into listed, or returns why Azure did not list it.
func (c *byokChecker) readAzureDeployments(request *http.Request, key bool, project string, listed *azureDeploymentsPage) string {
	response, err := c.hybridOrP384.Do(request)
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return azureEndpointAbsent
		}
		return byokUnavailable("azure")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, azureDeploymentsPageLimit+1))
	if err != nil {
		return byokUnavailable("azure")
	}
	switch status := response.StatusCode; {
	case status >= 200 && status < 300:
		if len(body) > azureDeploymentsPageLimit || json.Unmarshal(body, listed) != nil {
			return azureDeploymentsUnlisted
		}
		return ""
	case status == http.StatusUnauthorized && key:
		return azureKeyRejected
	case status == http.StatusForbidden && key:
		return azureKeyRefused
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return azureAppRefused
	case status == http.StatusNotFound && project != "":
		return fmt.Sprintf("Azure has no project named %s at this endpoint. Check the Instant project.", project)
	case status == http.StatusNotFound:
		return azureDeploymentsUnlisted
	default:
		return byokUnavailable("azure")
	}
}

// azureDeploymentsPage is a page of either list: a project's names its deployments in value, and the
// older list in data.
type azureDeploymentsPage struct {
	Value []struct {
		Name           string `json:"name"`
		ModelName      string `json:"modelName"`
		ModelVersion   string `json:"modelVersion"`
		ModelPublisher string `json:"modelPublisher"`
		SKU            struct {
			Name string `json:"name"`
		} `json:"sku"`
	} `json:"value"`
	Data []struct {
		ID    string `json:"id"`
		Model string `json:"model"`
	} `json:"data"`
	NextLink string `json:"nextLink"`
}

// deployments keeps each listed deployment whose names a target can hold, and drops the rest, such
// as an entry without a model.
func (p azureDeploymentsPage) deployments(detailed bool) []AzureListedDeployment {
	var listed []AzureListedDeployment
	if detailed {
		for _, entry := range p.Value {
			if !azureDeploymentName(entry.Name) || !azureListedText(entry.ModelName) {
				continue
			}
			listed = append(listed, AzureListedDeployment{
				Name: entry.Name, Model: entry.ModelName,
				Version: listedText(entry.ModelVersion), Format: listedText(entry.ModelPublisher), SKU: listedText(entry.SKU.Name),
			})
		}
		return listed
	}
	for _, entry := range p.Data {
		if azureDeploymentName(entry.ID) && azureListedText(entry.Model) {
			listed = append(listed, AzureListedDeployment{Name: entry.ID, Model: entry.Model})
		}
	}
	return listed
}

// azureDeploymentName is whether name fits a target's deployment name, as Control states it.
func azureDeploymentName(name string) bool {
	if name == "" || len(name) > 64 || !isASCIIAlphanumeric(rune(name[0])) {
		return false
	}
	for _, r := range name {
		if !isASCIIAlphanumeric(r) && r != '_' && r != '.' && r != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphanumeric(r rune) bool {
	return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// azureListedText is whether a model's name, version, publisher or SKU is short printable text.
func azureListedText(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

func listedText(value string) *string {
	if !azureListedText(value) {
		return nil
	}
	return &value
}

// sameOrigin is the next page's address when it stays at the endpoint, so the credential's sign-in
// goes nowhere else, and empty otherwise.
func sameOrigin(endpoint, next string) string {
	if next == "" {
		return ""
	}
	base, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	link, err := url.Parse(next)
	if err != nil || link.Scheme != base.Scheme || !strings.EqualFold(link.Host, base.Host) || link.User != nil {
		return ""
	}
	return link.String()
}
