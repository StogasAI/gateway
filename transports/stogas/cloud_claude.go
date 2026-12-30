package stogas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/accesstoken"
	"github.com/maximhq/bifrost/transports/stogas/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/awsname"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/googleauth"
	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// AWS and Google Cloud each serve Claude two ways. The cloud runs the model
// (Amazon Bedrock, Vertex AI), or Anthropic runs it behind the cloud's sign-in
// and billing (Claude Platform on AWS, Claude on Google Cloud managed by
// Anthropic). Every offering takes the Messages body. The deployment's hosting
// and the customer's credential choose the URL, the sign-in and the body shape;
// nothing in a credential can name a host.
const (
	awsByokSchema         = "stogas.aws-byok.v1"
	googleCloudByokSchema = "stogas.google-cloud-byok.v1"

	// The companies that run Claude on the two clouds, as the catalog names a deployment's hosting.
	hostingAnthropic = catalog.CompanyAnthropic
	hostingAmazon    = catalog.CompanyAmazon
	hostingGoogle    = catalog.CompanyGoogle

	// awsDefaultRegion is where a credential that names no Region calls a deployment that every
	// commercial Region can call. No account can turn it off.
	awsDefaultRegion = "us-east-1"
)

var (
	awsAccessKeyIDPattern     = regexp.MustCompile(`^AKIA[A-Z0-9]{16}$`)
	awsSecretKeyPattern       = regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)
	anthropicWorkspacePattern = regexp.MustCompile(`^wrkspc_[A-Za-z0-9]{1,64}$`)
	googleProjectPattern      = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	googleClientEmailPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,200}\.gserviceaccount\.com$`)
	googleKeyIDPattern        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// A workload identity pool provider by its resource path, which names the project by number.
	googleProviderPattern = regexp.MustCompile(`^projects/[0-9]{1,20}/locations/global/workloadIdentityPools/[a-z0-9-]{4,32}/providers/[a-z0-9-]{4,32}$`)
)

// vertexHost is Agent Platform's (Vertex AI's) endpoint for a location: the global endpoint, the us
// or eu multi-region, or a single region, which serves only some older Claude models.
func vertexHost(location string) (string, bool) {
	switch {
	case location == "global":
		return "aiplatform.googleapis.com", true
	case location == "us" || location == "eu":
		return "aiplatform." + location + ".rep.googleapis.com", true
	case catalog.GoogleRegion(location):
		return location + "-aiplatform.googleapis.com", true
	}
	return "", false
}

// awsByokCredential signs in with an IAM role that trusts the organization's
// federation issuer or with an IAM access key, which serve Bedrock and, with a
// workspace, Claude Platform on AWS; or with an API key, which serves Claude
// Platform on AWS when a workspace is given and Bedrock otherwise. AWS binds a
// workspace to one Region. A role holds no secret.
type awsByokCredential struct {
	Schema          string `json:"schema"`
	RoleARN         string `json:"roleArn"`
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
	APIKey          string `json:"apiKey"`
	WorkspaceID     string `json:"workspaceId"`
	WorkspaceRegion string `json:"workspaceRegion"`
}

// googleCloudByokCredential is a service-account key, or a workload identity
// pool provider that trusts the organization's federation issuer, with the
// service account to act as if the pool grants access through one. It serves
// Vertex AI and, with a workspace, Claude on Google Cloud managed by Anthropic.
type googleCloudByokCredential struct {
	Schema                   string `json:"schema"`
	ProjectID                string `json:"projectId"`
	ClientEmail              string `json:"clientEmail"`
	PrivateKeyID             string `json:"privateKeyId"`
	PrivateKey               string `json:"privateKey"`
	WorkloadIdentityProvider string `json:"workloadIdentityProvider"`
	ServiceAccountEmail      string `json:"serviceAccountEmail"`
	WorkspaceID              string `json:"workspaceId"`
}

// signIn is how the credential signs in to Google for one organization.
func (c googleCloudByokCredential) signIn(organizationID string) googleauth.Credential {
	if c.WorkloadIdentityProvider != "" {
		return googleauth.Credential{ClientEmail: c.ServiceAccountEmail, OrganizationID: organizationID, Provider: c.WorkloadIdentityProvider}
	}
	return googleauth.Credential{ClientEmail: c.ClientEmail, PrivateKeyID: c.PrivateKeyID, PrivateKey: c.PrivateKey}
}

func decodeStrictJSON(raw string, target any) error {
	decoder := json.NewDecoder(bytes.NewReader([]byte(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func parseAWSByokCredential(raw string) (awsByokCredential, error) {
	var credential awsByokCredential
	if err := decodeStrictJSON(raw, &credential); err != nil {
		return awsByokCredential{}, err
	}
	accessKey := credential.AccessKeyID != "" || credential.SecretAccessKey != ""
	workspace := credential.WorkspaceID != "" || credential.WorkspaceRegion != ""
	valid := credential.Schema == awsByokSchema &&
		(!workspace || anthropicWorkspacePattern.MatchString(credential.WorkspaceID) && awsname.Region(credential.WorkspaceRegion))
	switch {
	case credential.RoleARN != "":
		valid = valid && !accessKey && credential.APIKey == "" && awsname.Role(credential.RoleARN)
	case accessKey:
		valid = valid && credential.APIKey == "" &&
			awsAccessKeyIDPattern.MatchString(credential.AccessKeyID) && awsSecretKeyPattern.MatchString(credential.SecretAccessKey)
	default:
		// A short-term Bedrock API key expires within 12 hours, so it cannot be stored.
		valid = valid && validUpstreamAPIKey(credential.APIKey) && !strings.HasPrefix(credential.APIKey, "bedrock-api-key-")
	}
	if !valid {
		return awsByokCredential{}, errors.New("invalid AWS BYOK")
	}
	return credential, nil
}

func parseGoogleCloudByokCredential(raw string) (googleCloudByokCredential, error) {
	var credential googleCloudByokCredential
	if err := decodeStrictJSON(raw, &credential); err != nil {
		return googleCloudByokCredential{}, err
	}
	if credential.Schema != googleCloudByokSchema ||
		!googleProjectPattern.MatchString(credential.ProjectID) ||
		(credential.WorkspaceID != "" && !anthropicWorkspacePattern.MatchString(credential.WorkspaceID)) {
		return googleCloudByokCredential{}, errors.New("invalid Google Cloud BYOK")
	}
	if credential.WorkloadIdentityProvider != "" {
		if credential.ClientEmail != "" || credential.PrivateKeyID != "" || credential.PrivateKey != "" ||
			!googleProviderPattern.MatchString(credential.WorkloadIdentityProvider) ||
			(credential.ServiceAccountEmail != "" && !googleClientEmailPattern.MatchString(credential.ServiceAccountEmail)) {
			return googleCloudByokCredential{}, errors.New("invalid Google Cloud BYOK")
		}
		return credential, nil
	}
	if credential.ServiceAccountEmail != "" ||
		!googleClientEmailPattern.MatchString(credential.ClientEmail) ||
		!googleKeyIDPattern.MatchString(credential.PrivateKeyID) {
		return googleCloudByokCredential{}, errors.New("invalid Google Cloud BYOK")
	}
	if _, err := googleauth.ParsePrivateKey(credential.PrivateKey); err != nil {
		return googleCloudByokCredential{}, err
	}
	return credential, nil
}

// cloudHostings parses an AWS or Google Cloud secret and lists the companies
// that run what it can serve.
func cloudHostings(provider schemas.ModelProvider, secret string) ([]string, error) {
	switch provider {
	case catalog.ProviderAWS:
		credential, err := parseAWSByokCredential(secret)
		switch {
		case err != nil:
			return nil, err
		case credential.WorkspaceID == "":
			return []string{hostingAmazon}, nil
		case credential.APIKey != "":
			return []string{hostingAnthropic}, nil
		}
		return []string{hostingAmazon, hostingAnthropic}, nil
	case catalog.ProviderGoogleCloud:
		credential, err := parseGoogleCloudByokCredential(secret)
		switch {
		case err != nil:
			return nil, err
		case credential.WorkspaceID == "":
			return []string{hostingGoogle}, nil
		}
		return []string{hostingAnthropic, hostingGoogle}, nil
	}
	return nil, errors.New("not a cloud provider")
}

// cloudRegions lists the Regions that can call a deployment that a cloud runs itself, in the order
// to try them, or gives nil when every commercial Region of AWS can. Google Cloud answers at one
// location, a Region or a wider place, such as eu.
func cloudRegions(provider schemas.ModelProvider, deployment catalog.Deployment) []string {
	if provider == catalog.ProviderGoogleCloud {
		return []string{deployment.Upstream.InferenceGeo}
	}
	return deployment.Upstream.Regions
}

// cloudRegion reports whether a name has the form of a commercial Region of AWS or of a location of
// Google Cloud. A Region names a host, so no other value may reach one.
func cloudRegion(provider schemas.ModelProvider, name string) bool {
	if provider == catalog.ProviderGoogleCloud {
		_, ok := vertexHost(name)
		return ok
	}
	return awsname.Region(name)
}

// CloudRegions lists, in order, what a credential of AWS or Google Cloud can name as its Regions to
// change which of the deployments it reaches: every commercial Region of the catalog, because some
// Bedrock deployments take calls from all of them, or the locations where Google Cloud answers.
func CloudRegions(provider schemas.ModelProvider, target *billing.CloudTarget, deployments []catalog.CredentialDeployment) []string {
	regions := []string{}
	for _, deployment := range deployments {
		if target == nil || deployment.Hosting == hostingAnthropic || !slices.Contains(target.Hosting, deployment.Hosting) {
			continue
		}
		if provider == catalog.ProviderGoogleCloud {
			regions = append(regions, deployment.Upstream.InferenceGeo)
			continue
		}
		// Nothing kept is kept within every place, so none lists all places of the catalog.
		for _, place := range deployment.Locations.Containing(location.None) {
			if region, ok := strings.CutPrefix(place, "aws-"); ok && awsname.Region(region) {
				regions = append(regions, region)
			}
		}
		return regions
	}
	slices.Sort(regions)
	return slices.Compact(regions)
}

// callRegion is the Region in which a credential with the target calls a deployment that its cloud
// runs itself, and whether there is one: the first of the credential's Regions that can call the
// deployment, or the deployment's own first Region when the credential may call every one.
func callRegion(provider schemas.ModelProvider, target *billing.CloudTarget, deployment catalog.Deployment) (string, bool) {
	offered := cloudRegions(provider, deployment)
	chosen := target.Regions
	switch {
	case len(chosen) == 0 && offered == nil:
		chosen = []string{awsDefaultRegion}
	case len(chosen) == 0:
		chosen = offered
	}
	index := slices.IndexFunc(chosen, func(region string) bool {
		return cloudRegion(provider, region) && (offered == nil || slices.Contains(offered, region))
	})
	if index < 0 {
		return "", false
	}
	return chosen[index], true
}

// cloudTargetServes reports whether a target can serve a deployment: it names
// the deployment's hosting, and one of its Regions can call the deployment
// where the cloud itself runs it. What Anthropic runs has no such choice.
func cloudTargetServes(provider schemas.ModelProvider, target *billing.CloudTarget, deployment catalog.Deployment) bool {
	if target == nil || provider != catalog.ProviderAWS && provider != catalog.ProviderGoogleCloud ||
		!slices.Contains(target.Hosting, deployment.Hosting) {
		return false
	}
	if deployment.Hosting == hostingAnthropic {
		return true
	}
	_, ok := callRegion(provider, target, deployment)
	return ok
}

// validateCloudCredential checks a decrypted secret against the public target
// it was registered with: it must serve every hosting that the target names.
// The target may name less, which keeps a credential off a hosting.
func validateCloudCredential(provider schemas.ModelProvider, secret string, registered *billing.CloudTarget, deployment catalog.Deployment) error {
	actual, err := cloudHostings(provider, secret)
	if err != nil || registered == nil {
		return billing.ErrByok
	}
	for _, hosting := range registered.Hosting {
		if !slices.Contains(actual, hosting) {
			return billing.ErrByok
		}
	}
	if !cloudTargetServes(provider, registered, deployment) {
		return billing.ErrByokTarget
	}
	return nil
}

type googleTokenSource interface {
	Token(context.Context, googleauth.Credential) (string, error)
}

type awsRoleSource interface {
	Credentials(context.Context, awsauth.Credential) (aws.Credentials, error)
}

// cloudSignIns are the sign-ins that cloud credentials exchange for tokens.
type cloudSignIns struct {
	google googleTokenSource
	roles  awsRoleSource
}

// cloudRequest is how the calls of one pair reach a deployment on AWS or Google Cloud.
type cloudRequest struct {
	url     string
	headers map[string]string
	signIn  signIn
}

// newCloudRequest builds the URL, headers and sign-in for a deployment from the customer's secret
// and the credential's public target, which says where the account may call it. The secret itself must
// serve the deployment too, whatever the target let routing choose.
func newCloudRequest(provider schemas.ModelProvider, organizationID, secret string, target *billing.CloudTarget, deployment catalog.Deployment, streaming bool, signIns cloudSignIns) (cloudRequest, error) {
	hostings, err := cloudHostings(provider, secret)
	if err != nil {
		return cloudRequest{}, billing.ErrByok
	}
	if !slices.Contains(hostings, deployment.Hosting) || !cloudTargetServes(provider, target, deployment) {
		return cloudRequest{}, billing.ErrByokTarget
	}
	upstream := deployment.Upstream
	switch provider {
	case catalog.ProviderAWS:
		credential, err := parseAWSByokCredential(secret)
		if err != nil {
			return cloudRequest{}, billing.ErrByok
		}
		request := cloudRequest{headers: map[string]string{}}
		var region, service string
		switch deployment.Hosting {
		case hostingAmazon:
			var ok bool
			region, _ = callRegion(provider, target, deployment)
			if request.url, service, ok = deployment.BedrockEndpoint(region); !ok {
				return cloudRequest{}, billing.ErrByokTarget
			}
		case hostingAnthropic:
			region = credential.WorkspaceRegion
			request.url = "https://aws-external-anthropic." + region + ".api.aws/v1/messages"
			request.headers["anthropic-workspace-id"] = credential.WorkspaceID
			service = "aws-external-anthropic"
		default:
			return cloudRequest{}, billing.ErrByokTarget
		}
		// Both offerings take an API key as a bearer token; Bedrock also takes
		// x-api-key, but AWS documents the bearer form for every Bedrock API.
		switch {
		case credential.APIKey != "":
			request.signIn = bearerSignIn(func(context.Context) (string, error) { return credential.APIKey, nil })
		case credential.RoleARN != "":
			if signIns.roles == nil {
				return cloudRequest{}, billing.ErrGatewayUnavailable
			}
			role := awsauth.Credential{OrganizationID: organizationID, Region: region, RoleARN: credential.RoleARN}
			request.signIn = sigV4SignIn(func(ctx context.Context) (aws.Credentials, error) { return signIns.roles.Credentials(ctx, role) }, service, region, request.url)
		default:
			key := aws.Credentials{AccessKeyID: credential.AccessKeyID, SecretAccessKey: credential.SecretAccessKey}
			request.signIn = sigV4SignIn(func(context.Context) (aws.Credentials, error) { return key, nil }, service, region, request.url)
		}
		return request, nil
	case catalog.ProviderGoogleCloud:
		credential, err := parseGoogleCloudByokCredential(secret)
		if err != nil {
			return cloudRequest{}, billing.ErrByok
		}
		request := cloudRequest{headers: map[string]string{}}
		switch deployment.Hosting {
		case hostingGoogle:
			host, ok := vertexHost(upstream.InferenceGeo)
			if !ok {
				return cloudRequest{}, billing.ErrByokTarget
			}
			location := "https://" + host + "/v1/projects/" + credential.ProjectID + "/locations/" + upstream.InferenceGeo
			// Agent Platform serves open models on one Chat Completions endpoint, which takes the
			// publisher and model in the body.
			if deployment.RouteID == string(catalog.CoreProviderGoogleCloudChatCompletions) {
				if !vertexOpenModelPattern.MatchString(upstream.Model) {
					return cloudRequest{}, billing.ErrByokTarget
				}
				request.url = location + "/endpoints/openapi/chat/completions"
				break
			}
			if !vertexModelPattern.MatchString(upstream.Model) {
				return cloudRequest{}, billing.ErrByokTarget
			}
			// Meta's Muse models take Meta's Responses API under the publisher's path, with the
			// model in the body.
			if deployment.RouteID == string(catalog.CoreProviderGoogleCloudMetaResponses) {
				request.url = location + "/publishers/meta/v1/responses"
				break
			}
			// OpenAI's GPT models take OpenAI's Responses API in the same way.
			if deployment.RouteID == string(catalog.CoreProviderGoogleCloudOpenAIResponses) {
				request.url = location + "/publishers/openai/v1/responses"
				break
			}
			// Agent Platform takes Claude's Messages body raw and Gemini's generateContent body.
			publisher, method := "google", ":generateContent"
			switch {
			case deployment.UsesClaudeWire(provider) && streaming:
				publisher, method = "anthropic", ":streamRawPredict"
			case deployment.UsesClaudeWire(provider):
				publisher, method = "anthropic", ":rawPredict"
			case streaming:
				method = ":streamGenerateContent?alt=sse"
			}
			request.url = location + "/publishers/" + publisher + "/models/" + upstream.Model + method
		case hostingAnthropic:
			request.url = "https://claude.googleapis.com/v1/projects/" + credential.ProjectID + "/locations/global/workspaces/" +
				credential.WorkspaceID + "/invoke/v1/messages"
		default:
			return cloudRequest{}, billing.ErrByokTarget
		}
		googleTokens := signIns.google
		if googleTokens == nil {
			return cloudRequest{}, billing.ErrGatewayUnavailable
		}
		account := credential.signIn(organizationID)
		request.signIn = bearerSignIn(func(ctx context.Context) (string, error) { return googleTokens.Token(ctx, account) })
		return request, nil
	}
	return cloudRequest{}, billing.ErrByok
}

// vertexModelPattern keeps a catalog model name to one URL path segment.
var vertexModelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.@-]{0,127}$`)

// vertexOpenModelPattern is an open model's publisher and model, as Agent Platform's Chat
// Completions API names it, such as openai/gpt-oss-120b-maas.
var vertexOpenModelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}/[a-z0-9][a-z0-9.@-]{0,127}$`)

// sigV4SignIn signs the exact body of a call when it is sent, so AWS never sees a signature that is
// too old. It signs only the host, the date and a role's session token, which the gateway and AWS
// both fix.
func sigV4SignIn(current func(context.Context) (aws.Credentials, error), service, region, url string) signIn {
	return func(ctx context.Context) (signer, error) {
		credentials, err := current(ctx)
		if err != nil {
			return nil, err
		}
		return func(body []byte) (map[string]string, error) {
			request, err := http.NewRequest(http.MethodPost, url, nil)
			if err != nil {
				return nil, err
			}
			digest := sha256.Sum256(body)
			if err := v4.NewSigner().SignHTTP(ctx, credentials, request, hex.EncodeToString(digest[:]), service, region, time.Now()); err != nil {
				return nil, err
			}
			headers := map[string]string{"Authorization": request.Header.Get("Authorization"), "X-Amz-Date": request.Header.Get("X-Amz-Date")}
			if token := request.Header.Get("X-Amz-Security-Token"); token != "" {
				headers["X-Amz-Security-Token"] = token
			}
			return headers, nil
		}, nil
	}
}

func bearerSignIn(current func(context.Context) (string, error)) signIn {
	return func(ctx context.Context) (signer, error) {
		token, err := current(ctx)
		if err != nil {
			return nil, err
		}
		headers := map[string]string{"Authorization": "Bearer " + token}
		return func([]byte) (map[string]string, error) { return headers, nil }, nil
	}
}

// signInFailure is the failure of a call that could not sign in: a rejected credential, which moves
// the request to the next pair, or a sign-in service that does not answer, which a retry may pass.
func signInFailure(err error) *schemas.BifrostError {
	// Every sign-in reports a rejected credential as accesstoken.ErrCredential.
	if errors.Is(err, accesstoken.ErrCredential) {
		return unsentFailure(outcome.AuthenticationError)
	}
	return unsentFailure(outcome.ProviderUnavailable)
}

// newCloudAccount is the account of one pair's calls on AWS or Google Cloud. The body was built for
// the deployment's hosting, and this adds what depends on the secret.
func newCloudAccount(ctx *schemas.BifrostContext, state *State, signIns cloudSignIns) (providerAccount, error) {
	resolution, authorization := state.Resolution, state.Authorization
	streaming := resolution.RequestType == schemas.ChatCompletionStreamRequest || resolution.RequestType == schemas.ResponsesStreamRequest
	request, err := newCloudRequest(resolution.Provider, authorization.OrganizationID, authorization.UpstreamByokSecret, authorization.UpstreamByokTarget, resolution.Deployment, streaming, signIns)
	if err != nil {
		return providerAccount{}, err
	}
	// Keep the beta headers that body preparation added for this hosting.
	editExtraHeaders(ctx, func(headers map[string][]string) {
		for name, value := range request.headers {
			headers[name] = []string{value}
		}
	})
	return providerAccount{url: request.url, signIn: request.signIn}, nil
}
