package stogas

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/googleauth"
	"github.com/maximhq/bifrost/transports/stogas/keyexchange"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// Gateways check a credential when a person saves it or asks for a check, and record the result:
// a member has a customer-encrypted one checked, which only a gateway can open, and Control has a
// stored one checked. Requests never start a check, and nothing schedules one. A check makes the
// cheapest read that the provider answers for the credential. A 2xx answer accepts it, a 4xx
// answer other than 408, 409, 425 and 429 rejects it, and anything else leaves it unverified.
const (
	byokCheckTimeout = 8 * time.Second
	// The slots bound the checks in flight, which request admission does not count.
	byokCheckLimit         = 4
	byokCheckResponseLimit = 64 << 10
	stsRequestBody         = "Action=GetCallerIdentity&Version=2011-06-15"

	azureAppRejected = "Azure did not accept this tenant, client ID, and client secret"
	// An application without a client secret signs in with the organization's token.
	azureFederationRejected = "Azure did not accept this organization's token for this tenant and client ID. Add a federated credential with the issuer, subject and audience to the application."
	azureKeyRejected        = "Azure did not accept this API key at the endpoint. Check that the key and the endpoint belong to the same resource."
	azureKeyRefused         = "Azure refused this API key at the endpoint. Allow key authentication and access from all networks on the resource."
	azureEndpointAbsent     = "No Azure resource answers at this endpoint. Check the resource name."
	// Requests need no model list, so a resource without one keeps its credential.
	azureModelsUnlisted = "Azure listed no models at this endpoint, so the credential is unverified."
)

var byokProviderNames = map[string]string{
	"anthropic": "Anthropic", "aws": "AWS", "azure": "Azure", "chutes": "Chutes",
	"google-ai-studio": "Google AI Studio", "google-cloud": "Google Cloud", "openai": "OpenAI",
}

// ByokCheckResult is a recorded check. CheckError is nil when the provider accepted the
// credential, and otherwise the message that the dashboard shows for it.
type ByokCheckResult struct {
	CheckedAt  time.Time `json:"checkedAt"`
	CheckError *string   `json:"checkError"`
}

type googleSignIn interface {
	SignIn(context.Context, googleauth.Credential) error
}

type azureSignIn interface {
	SignIn(context.Context, azureauth.Credential) (string, error)
}

type awsRoleSignIn interface {
	SignIn(context.Context, awsauth.Credential) error
}

type byokChecker struct {
	openAIBaseURL         string
	anthropicBaseURL      string
	chutesAPIBaseURL      string
	googleAIStudioBaseURL string
	// client reaches OpenAI, Anthropic, Chutes and Google AI Studio, which take post-quantum key
	// exchange; hybridOrP384 reaches AWS and Azure, whose endpoints can offer no hybrid, as the
	// catalog's routes state for requests.
	client       *http.Client
	hybridOrP384 *http.Client
	google       googleSignIn
	azure        azureSignIn
	roles        awsRoleSignIn
	now          func() time.Time
	slots        *checkSlots
}

// newByokChecker reaches each provider as requests do. The runtime sets google and azure once
// their token caches start.
func newByokChecker(config Config) (*byokChecker, error) {
	chutesAPIBaseURL, err := chutesE2EEAPIBaseURL(config.ChutesBaseURL)
	if err != nil {
		return nil, err
	}
	production := confidentialProduction(config)
	modern := &tls.Config{MinVersion: tls.VersionTLS12}
	fallback := &tls.Config{MinVersion: tls.VersionTLS12}
	if production {
		modern = keyexchange.RequirePostQuantum(nil)
		fallback = keyexchange.RequireHybridOrP384(nil)
	}
	return &byokChecker{
		openAIBaseURL:         strings.TrimRight(cmp.Or(config.OpenAIBaseURL, "https://api.openai.com"), "/"),
		anthropicBaseURL:      strings.TrimRight(cmp.Or(config.AnthropicBaseURL, "https://api.anthropic.com"), "/"),
		chutesAPIBaseURL:      chutesAPIBaseURL,
		googleAIStudioBaseURL: googleAIStudioBaseURL(config),
		client:                byokCheckClient(modern),
		hybridOrP384:          byokCheckClient(fallback),
		now:                   time.Now,
		slots:                 newCheckSlots(byokCheckLimit),
	}, nil
}

// byokCheckClient never follows a redirect.
func byokCheckClient(config *tls.Config) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	transport.MaxIdleConnsPerHost = byokCheckLimit
	transport.IdleConnTimeout = 30 * time.Second
	return &http.Client{Transport: transport, Timeout: byokCheckTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// byokFailure is why a check did not accept a credential: the message that the dashboard shows,
// whether the provider or the secret itself refused the credential, which trying again does not
// change, rather than leaving it unverified, and whether the secret holds no credential of its
// provider at all. The zero value accepts the credential.
type byokFailure struct {
	message  string
	rejected bool
	invalid  bool
	// The secret cannot serve the target that the credential names.
	target bool
	// The provider accepted the credential, and the message names what still stops its requests.
	usable bool
}

func refusal(message string) byokFailure { return byokFailure{message: message, rejected: true} }

func unverified(message string) byokFailure { return byokFailure{message: message} }

func invalidSecret(provider string) byokFailure {
	return byokFailure{message: invalidByokSecret(provider), rejected: true, invalid: true}
}

// CheckByok checks the customer-encrypted credential that grant names with keys, and records the
// result for the dashboard.
func (r *Runtime) CheckByok(ctx context.Context, grant *billing.ByokCheckGrant, keys customerkey.Keys) (*ByokCheckResult, error) {
	if r == nil || r.billing == nil || r.byokChecks == nil {
		return nil, billing.ErrGatewayUnavailable
	}
	return checkByok(ctx, r.billing, r.byokChecks, grant, keys)
}

type byokCheckStore interface {
	ByokCheckTarget(context.Context, *billing.ByokCheckGrant) (*billing.ByokCheckTarget, error)
	RecordByokCheck(context.Context, *billing.ByokCheckTarget, string) (time.Time, error)
}

func checkByok(ctx context.Context, store byokCheckStore, checker *byokChecker, grant *billing.ByokCheckGrant, keys customerkey.Keys) (*ByokCheckResult, error) {
	target, err := store.ByokCheckTarget(ctx, grant)
	if err != nil {
		return nil, err
	}
	secret, err := target.Open(keys)
	if err != nil {
		return nil, err
	}
	failure, err := checker.run(ctx, grant.OrganizationID, target.Provider, secret, target.Target)
	if err != nil {
		return nil, err
	}
	checkedAt, err := store.RecordByokCheck(ctx, target, failure.message)
	if err != nil {
		return nil, err
	}
	return &ByokCheckResult{CheckedAt: checkedAt, CheckError: optionalMessage(failure.message)}, nil
}

// checkSlots bounds the checks that a gateway runs at once to byokCheckLimit and shares them between
// organizations, as a check can hold a slot for byokCheckTimeout:
//   - An organization that holds a slot never takes the last free one, which stays for an
//     organization that holds none. Alone, an organization runs all slots but one.
//   - A slot that frees goes to the waiting organization that holds the fewest, and among equals to
//     the check that has waited longest, so one organization's queued checks never hold back
//     another organization's.
type checkSlots struct {
	mu   sync.Mutex
	free int
	// The slots that each organization holds, and its waiting checks, oldest first.
	held    map[string]int
	waiting map[string][]*checkWaiter
	queued  uint64
}

type checkWaiter struct {
	ready chan struct{}
	order uint64
}

func newCheckSlots(limit int) *checkSlots {
	return &checkSlots{free: limit, held: map[string]int{}, waiting: map[string][]*checkWaiter{}}
}

// take waits for a slot for the organization and returns what frees it.
func (s *checkSlots) take(ctx context.Context, organizationID string) (func(), error) {
	release := func() {
		s.mu.Lock()
		s.release(organizationID)
		s.mu.Unlock()
	}
	s.mu.Lock()
	// A check that waits leaves the free slot as the one kept for organizations that hold none.
	if s.free > 1 || s.free == 1 && s.held[organizationID] == 0 {
		s.free--
		s.held[organizationID]++
		s.mu.Unlock()
		return release, nil
	}
	s.queued++
	waiter := &checkWaiter{ready: make(chan struct{}), order: s.queued}
	s.waiting[organizationID] = append(s.waiting[organizationID], waiter)
	s.mu.Unlock()
	select {
	case <-waiter.ready:
		return release, nil
	case <-ctx.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	queue := s.waiting[organizationID]
	if at := slices.Index(queue, waiter); at >= 0 {
		if queue = slices.Delete(queue, at, at+1); len(queue) == 0 {
			delete(s.waiting, organizationID)
		} else {
			s.waiting[organizationID] = queue
		}
	} else {
		// The slot came as the wait ended, so the next check takes it.
		s.release(organizationID)
	}
	return nil, ctx.Err()
}

// release frees one of the organization's slots and hands free slots to waiting checks. The caller
// holds s.mu.
func (s *checkSlots) release(organizationID string) {
	if s.held[organizationID]--; s.held[organizationID] == 0 {
		delete(s.held, organizationID)
	}
	s.free++
	for s.free > 0 {
		next, first := "", (*checkWaiter)(nil)
		for organization, queue := range s.waiting {
			if first == nil || s.held[organization] < s.held[next] ||
				s.held[organization] == s.held[next] && queue[0].order < first.order {
				next, first = organization, queue[0]
			}
		}
		if first == nil || s.free == 1 && s.held[next] > 0 {
			return
		}
		if queue := s.waiting[next][1:]; len(queue) == 0 {
			delete(s.waiting, next)
		} else {
			s.waiting[next] = queue
		}
		s.free--
		s.held[next]++
		close(first.ready)
	}
}

// run checks an organization's credential while it holds one of the checker's slots.
func (c *byokChecker) run(ctx context.Context, organizationID, provider, secret string, registered *billing.CloudTarget) (byokFailure, error) {
	release, err := c.slots.take(ctx, organizationID)
	if err != nil {
		return byokFailure{}, err
	}
	defer release()
	return c.check(ctx, organizationID, provider, secret, registered), nil
}

// check returns why the provider did not accept secret, the zero value when it did.
func (c *byokChecker) check(ctx context.Context, organizationID, provider, secret string, registered *billing.CloudTarget) byokFailure {
	ctx, cancel := context.WithTimeout(ctx, byokCheckTimeout)
	defer cancel()
	switch provider {
	case "openai", "anthropic", "chutes", "google-ai-studio":
		if !validUpstreamAPIKey(secret) {
			return invalidSecret(provider)
		}
		var request *http.Request
		var err error
		switch provider {
		case "openai":
			request, err = http.NewRequestWithContext(ctx, http.MethodGet, c.openAIBaseURL+"/v1/models", nil)
			if err == nil {
				request.Header.Set("Authorization", "Bearer "+secret)
			}
		case "anthropic":
			request, err = http.NewRequestWithContext(ctx, http.MethodGet, c.anthropicBaseURL+"/v1/models?limit=1", nil)
			if err == nil {
				request.Header.Set("anthropic-version", "2023-06-01")
				request.Header.Set("x-api-key", secret)
			}
		// Google refuses a key that it does not know with 400, or with 401 for one that is bound to a
		// service account (capture google-ai-studio/rejected-key), and lists the models to a project
		// whose prepayment credits are used up.
		case "google-ai-studio":
			request, err = http.NewRequestWithContext(ctx, http.MethodGet, c.googleAIStudioBaseURL+"/v1beta/models?pageSize=1", nil)
			if err == nil {
				request.Header.Set(googleClientHeader, googleClient())
				request.Header.Set("x-goog-api-key", secret)
			}
		default:
			request, err = http.NewRequestWithContext(ctx, http.MethodGet, c.chutesAPIBaseURL+"/users/me/quotas", nil)
			if err == nil {
				request.Header.Set("Authorization", "Bearer "+secret)
			}
		}
		if err != nil {
			return unverified(byokUnavailable(provider))
		}
		return c.read(provider, c.client, request)
	case "aws":
		return c.checkAWS(ctx, organizationID, secret, registered)
	case "google-cloud":
		return c.checkGoogle(ctx, organizationID, secret, registered)
	case "azure":
		return c.checkAzure(ctx, organizationID, secret, registered)
	}
	return unverified(byokUnavailable(provider))
}

// checkAzure tests the sign-in and that a resource answers at the credential's endpoint. An API key
// lists the resource's models, the one free call that tests a key. An application signs in to
// Entra anew, bypassing the token cache, so an application whose secret expired or was deleted
// fails now, and the check then asks the endpoint without the token. Azure refuses an identity for
// 30 minutes once it has refused it, and it refuses an identity in the first minutes after its
// role was assigned, so a check that sent the token when its owner had just given the role would
// lock the application out. A missing role or a closed network therefore shows on requests, in
// Azure's own words. The check reads nothing else of the account: which deployments the
// credential calls is what its owner states.
func (c *byokChecker) checkAzure(ctx context.Context, organizationID, secret string, registered *billing.CloudTarget) byokFailure {
	credential, err := parseAzureByokCredential(secret)
	if err != nil {
		return invalidSecret("azure")
	}
	if registered == nil || !usableAzureBinding(billing.AzureBinding{DeploymentName: "models", Endpoint: registered.Endpoint}) {
		return byokFailure{message: "The credential has no valid endpoint. Add it again.", rejected: true, target: true}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, registered.Endpoint+"/openai/v1/models", nil)
	if err != nil {
		return unverified(byokUnavailable("azure"))
	}
	if credential.APIKey != "" {
		request.Header.Set("api-key", credential.APIKey)
	} else {
		if c.azure == nil {
			return unverified(byokUnavailable("azure"))
		}
		_, err := c.azure.SignIn(ctx, azureauth.Credential{
			TenantID: credential.TenantID, ClientID: credential.ClientID, Secret: credential.ClientSecret,
			Scope: azureDataScope, OrganizationID: organizationID,
		})
		switch {
		case err == nil:
		case errors.Is(err, azureauth.ErrCredential) && credential.ClientSecret == "":
			return refusal(azureFederationRejected)
		case errors.Is(err, azureauth.ErrCredential):
			return refusal(azureAppRejected)
		default:
			return unverified(byokUnavailable("azure"))
		}
	}
	request.Header.Set("Accept", "application/json")
	response, err := c.hybridOrP384.Do(request)
	if err != nil {
		// Azure names each resource in DNS, so a name that does not resolve is no resource.
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return refusal(azureEndpointAbsent)
		}
		return unverified(byokUnavailable("azure"))
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, byokCheckResponseLimit))
	if credential.APIKey == "" {
		// The request carried no sign-in, so any answer shows only that the resource exists.
		return byokFailure{}
	}
	switch status := response.StatusCode; {
	case status >= 200 && status < 300:
		return byokFailure{}
	case status == http.StatusUnauthorized:
		return refusal(azureKeyRejected)
	case status == http.StatusForbidden:
		// Azure knows the key and refuses its request: the resource turned key authentication off,
		// or its network rules keep the gateway out. Requests would fail the same way.
		return refusal(azureKeyRefused)
	case status == http.StatusNotFound:
		return byokFailure{message: azureModelsUnlisted, usable: true}
	default:
		return unverified(byokUnavailable("azure"))
	}
}

// checkAWS asks AWS in the first of the credential's Regions, or without one in a Region that every
// account has.
func (c *byokChecker) checkAWS(ctx context.Context, organizationID, secret string, registered *billing.CloudTarget) byokFailure {
	credential, err := parseAWSByokCredential(secret)
	if err != nil {
		return invalidSecret("aws")
	}
	if failure := cloudTargetMismatch(catalog.ProviderAWS, secret, registered); failure.message != "" {
		return failure
	}
	region := awsDefaultRegion
	if len(registered.Regions) > 0 {
		region = registered.Regions[0]
	}
	failure := c.askAWS(ctx, organizationID, credential, region)
	if !failure.rejected || region == awsDefaultRegion {
		return failure
	}
	// In a Region that the account has not turned on, AWS answers as if it did not know the
	// credential. The Region that every account has shows which of the two to correct.
	switch elsewhere := c.askAWS(ctx, organizationID, credential, awsDefaultRegion); {
	case elsewhere == (byokFailure{}):
		return refusal(fmt.Sprintf(awsRegionRejected, awsDefaultRegion, region))
	case elsewhere.rejected:
		return elsewhere
	}
	return failure
}

// askAWS makes the cheapest request that each AWS credential can: a role is assumed anew with
// the organization's token; an access key asks STS who it is, which needs no permission; a Bedrock
// API key lists Anthropic models, and a Claude Platform on AWS API key lists its workspace's
// models, in the workspace's own Region.
func (c *byokChecker) askAWS(ctx context.Context, organizationID string, credential awsByokCredential, region string) byokFailure {
	var request *http.Request
	var err error
	switch {
	case credential.RoleARN != "":
		if c.roles == nil {
			return unverified(byokUnavailable("aws"))
		}
		err := c.roles.SignIn(ctx, awsauth.Credential{OrganizationID: organizationID, Region: region, RoleARN: credential.RoleARN})
		switch {
		case err == nil:
			return byokFailure{}
		case errors.Is(err, awsauth.ErrIssuer):
			return refusal(awsIssuerRejected)
		case errors.Is(err, awsauth.ErrRole):
			return refusal(awsRoleRejected)
		case errors.Is(err, awsauth.ErrCredential):
			return refusal(byokRejected("aws"))
		default:
			return unverified(byokUnavailable("aws"))
		}
	case credential.AccessKeyID != "":
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, "https://sts."+region+".amazonaws.com/", strings.NewReader(stsRequestBody))
		if err != nil {
			return unverified(byokUnavailable("aws"))
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		digest := sha256.Sum256([]byte(stsRequestBody))
		if err := v4.NewSigner().SignHTTP(ctx, aws.Credentials{AccessKeyID: credential.AccessKeyID, SecretAccessKey: credential.SecretAccessKey},
			request, hex.EncodeToString(digest[:]), "sts", region, c.now()); err != nil {
			return unverified(byokUnavailable("aws"))
		}
	case credential.WorkspaceID != "":
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://aws-external-anthropic."+credential.WorkspaceRegion+".api.aws/v1/models?limit=1", nil)
		if err != nil {
			return unverified(byokUnavailable("aws"))
		}
		request.Header.Set("Authorization", "Bearer "+credential.APIKey)
		request.Header.Set("anthropic-version", "2023-06-01")
		request.Header.Set("anthropic-workspace-id", credential.WorkspaceID)
	default:
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://bedrock."+region+".amazonaws.com/foundation-models?byProvider=Anthropic", nil)
		if err != nil {
			return unverified(byokUnavailable("aws"))
		}
		request.Header.Set("Authorization", "Bearer "+credential.APIKey)
	}
	return c.read("aws", c.hybridOrP384, request)
}

// checkGoogle signs in to Google anew, bypassing the token cache, so a key that Google disabled
// since its last token, or a pool that no longer trusts the organization, fails now.
func (c *byokChecker) checkGoogle(ctx context.Context, organizationID, secret string, registered *billing.CloudTarget) byokFailure {
	credential, err := parseGoogleCloudByokCredential(secret)
	if err != nil {
		return invalidSecret("google-cloud")
	}
	if failure := cloudTargetMismatch(catalog.ProviderGoogleCloud, secret, registered); failure.message != "" {
		return failure
	}
	if c.google == nil {
		return unverified(byokUnavailable("google-cloud"))
	}
	err = c.google.SignIn(ctx, credential.signIn(organizationID))
	switch {
	case err == nil:
		return byokFailure{}
	case errors.Is(err, googleauth.ErrProvider):
		return refusal(googleProviderRejected)
	case errors.Is(err, googleauth.ErrServiceAccount):
		return refusal(googleServiceAccountRejected)
	case errors.Is(err, googleauth.ErrCredential):
		return refusal(byokRejected("google-cloud"))
	default:
		return unverified(byokUnavailable("google-cloud"))
	}
}

// cloudTargetMismatch refuses a secret that does not serve what the target that the credential was
// added with states, which requests would refuse.
func cloudTargetMismatch(provider schemas.ModelProvider, secret string, registered *billing.CloudTarget) byokFailure {
	actual, err := cloudHostings(provider, secret)
	if err != nil {
		return invalidSecret(string(provider))
	}
	missing := func(hosting string) bool { return !slices.Contains(actual, hosting) }
	unknown := func(region string) bool { return !cloudRegion(provider, region) }
	if !registered.Fits(string(provider)) || slices.ContainsFunc(registered.Hosting, missing) || slices.ContainsFunc(registered.Regions, unknown) {
		return byokFailure{rejected: true, target: true,
			message: "The credential cannot serve the target it was added with. Add the target that stogas encrypt printed for it."}
	}
	return byokFailure{}
}

func (c *byokChecker) read(provider string, client *http.Client, request *http.Request) byokFailure {
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return unverified(byokUnavailable(provider))
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, byokCheckResponseLimit))
	switch status := response.StatusCode; {
	case status >= 200 && status < 300:
		return byokFailure{}
	// OpenAI answers a restricted key that may not list models with a 401 that names the missing
	// permission, which it tells only a key that it knows. Such a key serves the requests that its
	// permissions allow.
	case provider == "openai" && status == http.StatusUnauthorized && openAIMissingScope(body):
		return byokFailure{}
	case status >= 400 && status < 500 && status != 408 && status != 409 && status != 425 && status != 429:
		return refusal(byokRejected(provider))
	default:
		return unverified(byokUnavailable(provider))
	}
}

// openAIMissingScope reports whether OpenAI refused a call only because the key lacks a permission,
// read as the refusal of a request is.
func openAIMissingScope(body []byte) bool {
	var refusal struct {
		Error *schemas.ErrorField `json:"error"`
	}
	return json.Unmarshal(body, &refusal) == nil && refusal.Error != nil &&
		outcome.Of(&schemas.BifrostError{StatusCode: new(http.StatusUnauthorized), Error: refusal.Error}) == outcome.PermissionError
}

// byokCredentialName names what a provider's secret is: AWS, Azure and Google Cloud take a
// credential document rather than one API key.
func byokCredentialName(provider string) string {
	switch provider {
	case "aws", "azure", "google-cloud":
		return "credential"
	}
	return "API key"
}

// A credential without a secret needs a trust in the customer's cloud, which has several parts.
// Each message names the part that the cloud refused.
const (
	awsIssuerRejected            = "AWS could not verify this organization's token. Add the issuer URL to IAM as an identity provider with the audience sts.amazonaws.com."
	awsRoleRejected              = "AWS did not let this organization assume the role. Check the role ARN and the subject in the role's trust policy."
	awsRegionRejected            = "AWS accepts this credential in %s but not in %s. Turn on the Region in your AWS account, or list another Region first in the credential's account options."
	googleProviderRejected       = "Google Cloud did not accept this organization's token. Check the provider's path and its issuer URL."
	googleServiceAccountRejected = "Google Cloud did not let this organization act as the service account. Grant the subject roles/iam.workloadIdentityUser on it."
)

func byokRejected(provider string) string {
	return byokProviderNames[provider] + " did not accept this " + byokCredentialName(provider) + " or configuration"
}

func byokUnavailable(provider string) string {
	return "Could not verify the " + byokProviderNames[provider] + " " + byokCredentialName(provider) + ". Try again."
}

func invalidByokSecret(provider string) string {
	return "The decrypted secret is not a valid " + byokProviderNames[provider] + " " + byokCredentialName(provider) +
		". Encrypt it again with stogas encrypt --credential " + provider + "."
}

// invalidStoredSecret is invalidByokSecret for a stored credential, whose secret a member replaces
// in the dashboard rather than encrypts.
func invalidStoredSecret(provider string) string {
	return "The secret is not a valid " + byokProviderNames[provider] + " " + byokCredentialName(provider)
}
