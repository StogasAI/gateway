package stogas

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/googleauth"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

const (
	testAWSAccessKeyID = "AKIAIOSFODNN7EXAMPLE"
	testAWSSecretKey   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	testGoogleKeyID    = "0123456789abcdef0123456789abcdef01234567"
	testWorkspaceID    = "wrkspc_01Test"

	testOrganizationID = "01990000-0000-7000-8000-000000000001"
	testAWSRoleARN     = "arn:aws:iam::123456789012:role/gateways/stogas"
	testGoogleProvider = "projects/123456789012/locations/global/workloadIdentityPools/stogas/providers/stogas"
)

var testGooglePrivateKey = func() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}()

func cloudSecret(t *testing.T, fields map[string]string) string {
	t.Helper()
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// awsSecret is an AWS credential that signs in with the given fields and, with a Region, serves
// the test's workspace there.
func awsSecret(t *testing.T, workspaceRegion string, signIn map[string]string) string {
	fields := map[string]string{"schema": awsByokSchema}
	maps.Copy(fields, signIn)
	if workspaceRegion != "" {
		fields["workspaceId"], fields["workspaceRegion"] = testWorkspaceID, workspaceRegion
	}
	return cloudSecret(t, fields)
}

func awsIAMSecret(t *testing.T, workspaceRegion string) string {
	return awsSecret(t, workspaceRegion, map[string]string{"accessKeyId": testAWSAccessKeyID, "secretAccessKey": testAWSSecretKey})
}

func awsAPIKeySecret(t *testing.T, workspaceRegion string) string {
	return awsSecret(t, workspaceRegion, map[string]string{"apiKey": "customer-api-key"})
}

// awsRoleSecret and googleFederatedSecret hold no secret: the cloud trusts the organization's
// federation issuer.
func awsRoleSecret(t *testing.T, workspaceRegion string) string {
	return awsSecret(t, workspaceRegion, map[string]string{"roleArn": testAWSRoleARN})
}

func googleFederatedSecret(t *testing.T, serviceAccount string) string {
	fields := map[string]string{"schema": googleCloudByokSchema, "projectId": "stogas-test", "workloadIdentityProvider": testGoogleProvider}
	if serviceAccount != "" {
		fields["serviceAccountEmail"] = serviceAccount
	}
	return cloudSecret(t, fields)
}

type awsRoleFunc func(context.Context, awsauth.Credential) (aws.Credentials, error)

func (f awsRoleFunc) Credentials(ctx context.Context, credential awsauth.Credential) (aws.Credentials, error) {
	return f(ctx, credential)
}

func googleSecret(t *testing.T, workspace string) string {
	fields := map[string]string{
		"schema":       googleCloudByokSchema,
		"projectId":    "stogas-test",
		"clientEmail":  "runner@stogas-test.iam.gserviceaccount.com",
		"privateKeyId": testGoogleKeyID,
		"privateKey":   testGooglePrivateKey,
	}
	if workspace != "" {
		fields["workspaceId"] = workspace
	}
	return cloudSecret(t, fields)
}

// resolveCloudState resolves a request to one cataloged cloud deployment.
func resolveCloudState(t *testing.T, path, deploymentID, extra string) *State {
	t.Helper()
	state, err := resolveCloudRequest(t, path, deploymentID, extra)
	if err != nil {
		t.Fatalf("resolve %s: %v", deploymentID, err)
	}
	return state
}

// resolveCloudRequest routes a request for the model of a deployment of AWS, Azure or Google Cloud
// at the deployment's provider with a credential that serves only that deployment.
func resolveCloudRequest(t *testing.T, path, deploymentID, extra string) (*State, error) {
	t.Helper()
	var provider string
	for _, cloud := range []schemas.ModelProvider{catalog.ProviderAWS, schemas.Azure, catalog.ProviderGoogleCloud} {
		if strings.HasPrefix(deploymentID, string(cloud)+"-") {
			provider = string(cloud)
		}
	}
	// The model is the deployment ID without its provider, its offering or geography and its
	// numbered Azure version.
	model := awsRegionPart.ReplaceAllString(strings.TrimPrefix(deploymentID, provider+"-"), "")
	for _, suffix := range []string{"-anthropic-hosted", "-us-east5", "-us", "-eu", "-jp", "-au", "-in", "-ca"} {
		model = strings.TrimSuffix(model, suffix)
	}
	if provider == string(schemas.Azure) {
		model = azureVersionPart.ReplaceAllString(model, "")
	}
	body := `{` + extra + `"model":"provider:` + provider + ` ` + model + `"}`
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Body: []byte(body), Method: "POST", Path: path,
		AvailableCredentials: map[string][]int{provider: {0}},
		CredentialTarget: func(_ schemas.ModelProvider, _ int, deployment catalog.Deployment) (string, bool) {
			return "", deployment.ID == deploymentID
		},
	})
	if err != nil {
		return nil, err
	}
	if resolution.Deployment.ID != deploymentID {
		t.Fatalf("resolved %s, want %s", resolution.Deployment.ID, deploymentID)
	}
	return NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider)), nil
}

// awsRegionPart is the Region that the ID of a deployment in one AWS Region names after the model.
var awsRegionPart = regexp.MustCompile(`-[a-z]{2}-[a-z]+-[1-9]$`)

// azureVersionPart is the numbered Azure version that an Azure deployment ID names after the model.
var azureVersionPart = regexp.MustCompile(`-v[1-9][0-9]*$`)

func cloudDeployment(t *testing.T, deploymentID string) catalog.Deployment {
	t.Helper()
	return resolveCloudState(t, "/v1/responses", deploymentID, `"input":"hi",`).Resolution.Deployment
}

func TestCloudHostingsNameWhatEachSecretServes(t *testing.T) {
	for _, test := range []struct {
		name     string
		provider schemas.ModelProvider
		secret   string
		want     []string
	}{
		{"IAM key", catalog.ProviderAWS, awsIAMSecret(t, ""), []string{"amazon"}},
		{"IAM key with workspace", catalog.ProviderAWS, awsIAMSecret(t, "eu-west-1"), []string{"amazon", "anthropic"}},
		{"Bedrock API key", catalog.ProviderAWS, awsAPIKeySecret(t, ""), []string{"amazon"}},
		{"Claude Platform API key", catalog.ProviderAWS, awsAPIKeySecret(t, "us-east-1"), []string{"anthropic"}},
		{"role", catalog.ProviderAWS, awsRoleSecret(t, ""), []string{"amazon"}},
		{"role with workspace", catalog.ProviderAWS, awsRoleSecret(t, "eu-west-1"), []string{"amazon", "anthropic"}},
		{"workload identity pool", catalog.ProviderGoogleCloud, googleFederatedSecret(t, ""), []string{"google"}},
		{"workload identity pool with service account", catalog.ProviderGoogleCloud, googleFederatedSecret(t, "runner@stogas-test.iam.gserviceaccount.com"), []string{"google"}},
		{"service account", catalog.ProviderGoogleCloud, googleSecret(t, ""), []string{"google"}},
		{"service account with workspace", catalog.ProviderGoogleCloud, googleSecret(t, testWorkspaceID), []string{"anthropic", "google"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, err := cloudHostings(test.provider, test.secret); err != nil || !slices.Equal(got, test.want) {
				t.Fatalf("hostings %v, error %v; want %v", got, err, test.want)
			}
		})
	}
}

func TestCloudCredentialsRejectEveryMalformedSecret(t *testing.T) {
	iam := map[string]string{"schema": awsByokSchema, "accessKeyId": testAWSAccessKeyID, "secretAccessKey": testAWSSecretKey}
	workspace := map[string]string{"workspaceId": testWorkspaceID, "workspaceRegion": "us-east-1"}
	maps.Copy(workspace, iam)
	with := func(base map[string]string, key, value string) map[string]string {
		changed := map[string]string{}
		maps.Copy(changed, base)
		if value == "" {
			delete(changed, key)
		} else {
			changed[key] = value
		}
		return changed
	}
	google := map[string]string{
		"schema": googleCloudByokSchema, "projectId": "stogas-test", "clientEmail": "runner@stogas-test.iam.gserviceaccount.com",
		"privateKeyId": testGoogleKeyID, "privateKey": testGooglePrivateKey,
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallDER, _ := x509.MarshalPKCS8PrivateKey(small)
	for name, test := range map[string]struct {
		provider schemas.ModelProvider
		secret   string
	}{
		"AWS unknown field":          {catalog.ProviderAWS, cloudSecret(t, with(iam, "sessionToken", "token"))},
		"AWS trailing JSON":          {catalog.ProviderAWS, cloudSecret(t, iam) + "{}"},
		"AWS older schema":           {catalog.ProviderAWS, cloudSecret(t, with(iam, "schema", "stogas.aws-byok.v0"))},
		"AWS Region of its own":      {catalog.ProviderAWS, cloudSecret(t, with(iam, "region", "us-east-1"))},
		"AWS GovCloud workspace":     {catalog.ProviderAWS, cloudSecret(t, with(workspace, "workspaceRegion", "us-gov-west-1"))},
		"AWS China workspace":        {catalog.ProviderAWS, cloudSecret(t, with(workspace, "workspaceRegion", "cn-north-1"))},
		"AWS workspace, no Region":   {catalog.ProviderAWS, cloudSecret(t, with(workspace, "workspaceRegion", ""))},
		"AWS workspace Region alone": {catalog.ProviderAWS, cloudSecret(t, with(workspace, "workspaceId", ""))},
		"AWS temporary key":          {catalog.ProviderAWS, cloudSecret(t, with(iam, "accessKeyId", "ASIAIOSFODNN7EXAMPLE"))},
		"AWS short secret":           {catalog.ProviderAWS, cloudSecret(t, with(iam, "secretAccessKey", "short"))},
		"AWS key without secret":     {catalog.ProviderAWS, cloudSecret(t, with(iam, "secretAccessKey", ""))},
		"AWS key and API key":        {catalog.ProviderAWS, cloudSecret(t, with(iam, "apiKey", "customer-api-key"))},
		"AWS no sign-in":             {catalog.ProviderAWS, cloudSecret(t, map[string]string{"schema": awsByokSchema})},
		"AWS role and access key":    {catalog.ProviderAWS, cloudSecret(t, with(iam, "roleArn", testAWSRoleARN))},
		"AWS role and API key":       {catalog.ProviderAWS, cloudSecret(t, map[string]string{"schema": awsByokSchema, "roleArn": testAWSRoleARN, "apiKey": "customer-api-key"})},
		"AWS user instead of a role": {catalog.ProviderAWS, cloudSecret(t, map[string]string{"schema": awsByokSchema, "roleArn": "arn:aws:iam::123456789012:user/stogas"})},
		"AWS GovCloud role":          {catalog.ProviderAWS, cloudSecret(t, map[string]string{"schema": awsByokSchema, "roleArn": "arn:aws-us-gov:iam::123456789012:role/stogas"})},
		"AWS role with a query":      {catalog.ProviderAWS, cloudSecret(t, map[string]string{"schema": awsByokSchema, "roleArn": testAWSRoleARN + "&Action=GetCallerIdentity"})},
		"Google pool and key":        {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "workloadIdentityProvider", testGoogleProvider))},
		"Google pool by project ID":  {catalog.ProviderGoogleCloud, cloudSecret(t, map[string]string{"schema": googleCloudByokSchema, "projectId": "stogas-test", "workloadIdentityProvider": "projects/stogas-test/locations/global/workloadIdentityPools/stogas/providers/stogas"})},
		"Google pool in a URL":       {catalog.ProviderGoogleCloud, cloudSecret(t, map[string]string{"schema": googleCloudByokSchema, "projectId": "stogas-test", "workloadIdentityProvider": "//iam.googleapis.com/" + testGoogleProvider})},
		"Google pool, user account":  {catalog.ProviderGoogleCloud, cloudSecret(t, map[string]string{"schema": googleCloudByokSchema, "projectId": "stogas-test", "workloadIdentityProvider": testGoogleProvider, "serviceAccountEmail": "person@example.com"})},
		"Google key, second account": {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "serviceAccountEmail", "runner@stogas-test.iam.gserviceaccount.com"))},
		"AWS bad workspace":          {catalog.ProviderAWS, cloudSecret(t, with(workspace, "workspaceId", "workspace-1"))},
		"AWS API key with space":     {catalog.ProviderAWS, cloudSecret(t, map[string]string{"schema": awsByokSchema, "apiKey": "two words"})},
		"AWS short-term API key":     {catalog.ProviderAWS, cloudSecret(t, map[string]string{"schema": awsByokSchema, "apiKey": "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t"})},
		"Google unknown field":       {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "tokenUri", "https://example.com/token"))},
		"Google bad project":         {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "projectId", "Stogas/../x"))},
		"Google user email":          {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "clientEmail", "person@example.com"))},
		"Google bad key ID":          {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "privateKeyId", "key-1"))},
		"Google PEM key":             {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "privateKey", "-----BEGIN PRIVATE KEY-----"))},
		"Google 1024-bit key":        {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "privateKey", base64.StdEncoding.EncodeToString(smallDER)))},
		"Google bad workspace":       {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "workspaceId", "wrkspc_bad/../x"))},
		"Google key as AWS":          {catalog.ProviderAWS, cloudSecret(t, google)},
		"not a cloud provider":       {schemas.Anthropic, cloudSecret(t, iam)},
		"plain API key as AWS":       {catalog.ProviderAWS, "sk-ant-api03-example"},
		"plain API key as Google":    {catalog.ProviderGoogleCloud, "sk-ant-api03-example"},
		"Google missing private key": {catalog.ProviderGoogleCloud, cloudSecret(t, with(google, "privateKey", ""))},
	} {
		if _, err := cloudHostings(test.provider, test.secret); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A credential calls a deployment from the first of its Regions that can, and without a list from
// the first Region that the deployment names.
func TestCloudCredentialsCallEachDeploymentFromOneRegion(t *testing.T) {
	global := cloudDeployment(t, "aws-claude-fable-5-1")
	us := cloudDeployment(t, "aws-claude-fable-5-1-us")
	// A model that runs only in the Region of each request names its Regions.
	inRegion := us
	inRegion.Upstream.Regions = []string{"us-east-1", "us-east-2", "us-west-2"}
	london := us
	london.Upstream.InferenceGeo, london.Upstream.Regions = "eu-west-2", []string{"eu-west-2"}
	govCloud := us
	govCloud.Upstream.Regions = []string{"us-gov-west-1"}
	eu := cloudDeployment(t, "aws-claude-haiku-5-5-eu")
	canada := cloudDeployment(t, "aws-claude-haiku-5-5-ca")
	platform := cloudDeployment(t, "aws-claude-fable-5-1-anthropic-hosted")
	vertex := cloudDeployment(t, "google-cloud-claude-fable-5-1-eu")
	columbus := cloudDeployment(t, "google-cloud-claude-haiku-4-5-us-east5")
	managed := cloudDeployment(t, "google-cloud-claude-fable-5-1-anthropic-hosted")
	amazon := func(regions ...string) *billing.CloudTarget {
		return &billing.CloudTarget{Hosting: []string{hostingAmazon}, Regions: regions}
	}
	google := func(regions ...string) *billing.CloudTarget {
		return &billing.CloudTarget{Hosting: []string{hostingGoogle}, Regions: regions}
	}
	for _, test := range []struct {
		name       string
		provider   schemas.ModelProvider
		target     *billing.CloudTarget
		deployment catalog.Deployment
		// want is the Region of the call, or "" where the credential does not serve the deployment.
		want string
	}{
		{"global from Europe", catalog.ProviderAWS, amazon("eu-west-1"), global, "eu-west-1"},
		{"global from the first of several Regions", catalog.ProviderAWS, amazon("eu-west-1", "us-east-1"), global, "eu-west-1"},
		{"global from any Region", catalog.ProviderAWS, amazon(), global, "us-east-1"},
		{"the US from a US Region", catalog.ProviderAWS, amazon("us-east-2"), us, "us-east-2"},
		{"the US from any Region", catalog.ProviderAWS, amazon(), us, us.Upstream.Regions[0]},
		{"the US from the first Region that can, not the first of the list", catalog.ProviderAWS, amazon("eu-west-1", "us-west-2", "us-east-1"), us, "us-west-2"},
		{"the US from Canada", catalog.ProviderAWS, amazon("ca-central-1"), us, ""},
		{"the US from two Regions of Europe", catalog.ProviderAWS, amazon("eu-west-1", "eu-west-2"), us, ""},
		{"the EU from Ireland", catalog.ProviderAWS, amazon("eu-west-1"), eu, "eu-west-1"},
		{"the EU from London, which adds the UK", catalog.ProviderAWS, amazon("eu-west-2"), eu, ""},
		{"Canada from Canada (Central)", catalog.ProviderAWS, amazon("ca-central-1"), canada, "ca-central-1"},
		{"Canada from Calgary, an opt-in Region", catalog.ProviderAWS, amazon("ca-west-1"), canada, "ca-west-1"},
		{"the Region of the request, one that it lists", catalog.ProviderAWS, amazon("us-west-2"), inRegion, "us-west-2"},
		{"the Region of the request, a US Region that it does not list", catalog.ProviderAWS, amazon("us-west-1"), inRegion, ""},
		{"London alone from London", catalog.ProviderAWS, amazon("eu-west-2"), london, "eu-west-2"},
		{"London alone from any Region", catalog.ProviderAWS, amazon(), london, "eu-west-2"},
		{"London alone from Ireland", catalog.ProviderAWS, amazon("eu-west-1"), london, ""},
		{"another partition of AWS from any Region", catalog.ProviderAWS, amazon(), govCloud, ""},
		{"another partition of AWS, though the credential names it", catalog.ProviderAWS, amazon("us-gov-west-1"), govCloud, ""},
		{"a Region that is no Region of AWS", catalog.ProviderAWS, amazon("example.com/"), global, ""},
		{"a Region that is none before one that is", catalog.ProviderAWS, amazon("example.com/", "eu-west-1"), global, "eu-west-1"},
		{"Google's location from any location", catalog.ProviderGoogleCloud, google(), vertex, "eu"},
		{"Google's location among those of the project", catalog.ProviderGoogleCloud, google("global", "eu"), vertex, "eu"},
		{"Google's location that the project may not call", catalog.ProviderGoogleCloud, google("global", "us"), vertex, ""},
		{"a single region of Google", catalog.ProviderGoogleCloud, google("us-east5"), columbus, "us-east5"},
		{"a single region of Google inside a multi-region that the project may call", catalog.ProviderGoogleCloud, google("us"), columbus, ""},
	} {
		region, ok := callRegion(test.provider, test.target, test.deployment)
		if region != test.want || ok != (test.want != "") || cloudTargetServes(test.provider, test.target, test.deployment) != ok {
			t.Errorf("%s: calls it from %q, want %q", test.name, region, test.want)
		}
	}

	// The company that runs a deployment decides first, and Anthropic answers in one place that no
	// Region of the credential changes.
	for _, test := range []struct {
		name       string
		provider   schemas.ModelProvider
		target     *billing.CloudTarget
		deployment catalog.Deployment
		want       bool
	}{
		{"Claude Platform without the hosting", catalog.ProviderAWS, amazon("us-east-1"), platform, false},
		{"Claude Platform", catalog.ProviderAWS, &billing.CloudTarget{Hosting: []string{"anthropic"}}, platform, true},
		{"Claude Platform beside Regions for Bedrock", catalog.ProviderAWS, &billing.CloudTarget{Hosting: []string{"amazon", "anthropic"}, Regions: []string{"eu-west-2"}}, platform, true},
		{"Bedrock without the hosting", catalog.ProviderAWS, &billing.CloudTarget{Hosting: []string{"anthropic"}}, global, false},
		{"Claude on Google Cloud without a workspace", catalog.ProviderGoogleCloud, google(), managed, false},
		{"Claude on Google Cloud", catalog.ProviderGoogleCloud, &billing.CloudTarget{Hosting: []string{"anthropic", "google"}, Regions: []string{"eu"}}, managed, true},
		{"no target", catalog.ProviderAWS, nil, global, false},
		{"an AWS target for Azure", schemas.Azure, amazon("us-east-1"), global, false},
	} {
		if got := cloudTargetServes(test.provider, test.target, test.deployment); got != test.want {
			t.Errorf("%s: serves=%v, want %v", test.name, got, test.want)
		}
	}
}

func TestValidateCloudCredentialHoldsTheSecretToItsRegisteredTarget(t *testing.T) {
	global := cloudDeployment(t, "aws-claude-fable-5-1")
	us := cloudDeployment(t, "aws-claude-fable-5-1-us")
	platform := cloudDeployment(t, "aws-claude-fable-5-1-anthropic-hosted")
	secret := awsIAMSecret(t, "us-east-1")
	for _, test := range []struct {
		name       string
		registered *billing.CloudTarget
		deployment catalog.Deployment
		want       error
	}{
		{"everything it serves", &billing.CloudTarget{Hosting: []string{"amazon", "anthropic"}}, global, nil},
		{"a narrower target", &billing.CloudTarget{Hosting: []string{"amazon"}}, global, nil},
		{"a hosting the narrower target leaves out", &billing.CloudTarget{Hosting: []string{"amazon"}}, platform, billing.ErrByokTarget},
		{"a Region that can't call the deployment", &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"eu-west-1"}}, us, billing.ErrByokTarget},
		{"a hosting the secret cannot serve", &billing.CloudTarget{Hosting: []string{"amazon", "anthropic", "google"}}, global, billing.ErrByok},
		{"no target", nil, global, billing.ErrByok},
	} {
		if err := validateCloudCredential(catalog.ProviderAWS, secret, test.registered, test.deployment); !errors.Is(err, test.want) {
			t.Errorf("%s: error %v, want %v", test.name, err, test.want)
		}
	}
	if err := validateCloudCredential(catalog.ProviderAWS, "not json", &billing.CloudTarget{Hosting: []string{"amazon"}}, global); !errors.Is(err, billing.ErrByok) {
		t.Fatalf("malformed secret error %v", err)
	}
}

type googleTokenFunc func(context.Context, googleauth.Credential) (string, error)

func (f googleTokenFunc) Token(ctx context.Context, credential googleauth.Credential) (string, error) {
	return f(ctx, credential)
}

// sigV4Authorization recomputes a SigV4 Authorization header that signs only
// host and x-amz-date, as AWS checks it.
func sigV4Authorization(t *testing.T, rawURL, amzDate, service, region string, body []byte) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	mac := func(key []byte, data string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	payload := sha256.Sum256(body)
	canonical := strings.Join([]string{
		http.MethodPost, parsed.EscapedPath(), "",
		"host:" + parsed.Host, "x-amz-date:" + amzDate, "",
		"host;x-amz-date", hex.EncodeToString(payload[:]),
	}, "\n")
	canonicalDigest := sha256.Sum256([]byte(canonical))
	scope := amzDate[:8] + "/" + region + "/" + service + "/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(canonicalDigest[:])
	key := mac(mac(mac(mac([]byte("AWS4"+testAWSSecretKey), amzDate[:8]), region), service), "aws4_request")
	return "AWS4-HMAC-SHA256 Credential=" + testAWSAccessKeyID + "/" + scope +
		", SignedHeaders=host;x-amz-date, Signature=" + hex.EncodeToString(mac(key, stringToSign))
}

func TestCloudClaudeRequestReachesEachOfferingWithItsOwnSignIn(t *testing.T) {
	catalogtest.UseFallback(t)
	body := []byte(`{"model":"global.anthropic.claude-fable-5-1","max_tokens":16}`)
	tokens := googleTokenFunc(func(_ context.Context, credential googleauth.Credential) (string, error) {
		if credential.ClientEmail != "runner@stogas-test.iam.gserviceaccount.com" || credential.PrivateKeyID != testGoogleKeyID {
			t.Fatal("incorrect Google sign-in")
		}
		return "ya29.test", nil
	})
	for _, test := range []struct {
		name     string
		provider schemas.ModelProvider
		secret   string
		// region is the only one that the credential names, or "" when it names none.
		region     string
		deployment string
		streaming  bool
		url        string
		headers    map[string]string
		sigV4      string
		auth       map[string]string
	}{
		{
			name: "Bedrock with an IAM key", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, ""), region: "eu-west-1",
			deployment: "aws-claude-fable-5-1", url: "https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic/v1/messages",
			headers: map[string]string{}, sigV4: "bedrock",
		},
		{
			name: "Bedrock with an API key", provider: catalog.ProviderAWS, secret: awsAPIKeySecret(t, ""), region: "us-east-1",
			deployment: "aws-claude-fable-5-1-us", url: "https://bedrock-runtime.us-east-1.amazonaws.com/anthropic/v1/messages",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer customer-api-key"},
		},
		{
			name: "Bedrock in one Region", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, ""), region: "eu-west-2",
			deployment: "aws-claude-opus-5-5-eu-west-2", url: "https://bedrock-runtime.eu-west-2.amazonaws.com/anthropic/v1/messages",
			headers: map[string]string{}, sigV4: "bedrock",
		},
		{
			name: "an open model on Bedrock", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, ""), region: "ap-south-1",
			deployment: "aws-kimi-k3-in", url: "https://bedrock-runtime.ap-south-1.amazonaws.com/openai/v1/chat/completions",
			headers: map[string]string{}, sigV4: "bedrock",
		},
		{
			name: "Grok on Bedrock", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, ""), region: "us-east-2",
			deployment: "aws-grok-4.7-us", streaming: true, url: "https://bedrock-runtime.us-east-2.amazonaws.com/openai/v1/responses",
			headers: map[string]string{}, sigV4: "bedrock",
		},
		{
			name: "Claude at bedrock-mantle", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, ""), region: "eu-north-1",
			deployment: "aws-claude-opus-5-eu-north-1", url: "https://bedrock-mantle.eu-north-1.api.aws/anthropic/v1/messages",
			headers: map[string]string{}, sigV4: "bedrock-mantle",
		},
		{
			name: "Claude at bedrock-mantle with an API key", provider: catalog.ProviderAWS, secret: awsAPIKeySecret(t, ""), region: "us-east-1",
			deployment: "aws-claude-opus-5-5-us-east-1", streaming: true, url: "https://bedrock-mantle.us-east-1.api.aws/anthropic/v1/messages",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer customer-api-key"},
		},
		{
			name: "an open model at bedrock-mantle", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, ""), region: "eu-west-2",
			deployment: "aws-mistral-large-2512-eu-west-2", url: "https://bedrock-mantle.eu-west-2.api.aws/v1/chat/completions",
			headers: map[string]string{}, sigV4: "bedrock-mantle",
		},
		{
			name: "Grok at bedrock-mantle", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, ""), region: "us-west-2",
			deployment: "aws-grok-4.6-us-west-2", url: "https://bedrock-mantle.us-west-2.api.aws/openai/v1/responses",
			headers: map[string]string{}, sigV4: "bedrock-mantle",
		},
		{
			name: "Gemma at bedrock-mantle with an API key", provider: catalog.ProviderAWS, secret: awsAPIKeySecret(t, ""), region: "eu-central-1",
			deployment: "aws-gemma-4-31b-eu-central-1", url: "https://bedrock-mantle.eu-central-1.api.aws/openai/v1/responses",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer customer-api-key"},
		},
		{
			name: "Claude Platform with an IAM key", provider: catalog.ProviderAWS, secret: awsIAMSecret(t, "us-west-2"),
			deployment: "aws-claude-fable-5-1-anthropic-hosted", url: "https://aws-external-anthropic.us-west-2.api.aws/v1/messages",
			headers: map[string]string{"anthropic-workspace-id": testWorkspaceID}, sigV4: "aws-external-anthropic",
		},
		{
			name: "Claude Platform with an API key", provider: catalog.ProviderAWS, secret: awsAPIKeySecret(t, "us-east-1"),
			deployment: "aws-claude-fable-5-1-anthropic-hosted", url: "https://aws-external-anthropic.us-east-1.api.aws/v1/messages",
			headers: map[string]string{"anthropic-workspace-id": testWorkspaceID}, auth: map[string]string{"Authorization": "Bearer customer-api-key"},
		},
		{
			name: "Vertex global", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-claude-fable-5-1",
			url:        "https://aiplatform.googleapis.com/v1/projects/stogas-test/locations/global/publishers/anthropic/models/claude-fable-5-1:rawPredict",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "Vertex eu streaming", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-claude-fable-5-1-eu", streaming: true,
			url:     "https://aiplatform.eu.rep.googleapis.com/v1/projects/stogas-test/locations/eu/publishers/anthropic/models/claude-fable-5-1:streamRawPredict",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "Vertex us", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-claude-fable-5-1-us",
			url:        "https://aiplatform.us.rep.googleapis.com/v1/projects/stogas-test/locations/us/publishers/anthropic/models/claude-fable-5-1:rawPredict",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "Vertex single region", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-claude-haiku-4-5-us-east5",
			url:        "https://us-east5-aiplatform.googleapis.com/v1/projects/stogas-test/locations/us-east5/publishers/anthropic/models/claude-haiku-4-5:rawPredict",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "Gemini global", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-gemini-3.8-flash",
			url:        "https://aiplatform.googleapis.com/v1/projects/stogas-test/locations/global/publishers/google/models/gemini-3.8-flash:generateContent",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "Gemini eu streaming", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-gemini-3.8-flash-eu", streaming: true,
			url:     "https://aiplatform.eu.rep.googleapis.com/v1/projects/stogas-test/locations/eu/publishers/google/models/gemini-3.8-flash:streamGenerateContent?alt=sse",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "Gemini us", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-gemini-3.8-flash-us",
			url:        "https://aiplatform.us.rep.googleapis.com/v1/projects/stogas-test/locations/us/publishers/google/models/gemini-3.8-flash:generateContent",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "an open model on Google Cloud", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-glm-5.2",
			url:        "https://aiplatform.googleapis.com/v1/projects/stogas-test/locations/global/endpoints/openapi/chat/completions",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "an open model on Google Cloud streaming", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-gpt-oss-120b", streaming: true,
			url:     "https://aiplatform.googleapis.com/v1/projects/stogas-test/locations/global/endpoints/openapi/chat/completions",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "a Muse model on Google Cloud", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-muse-spark-1.3",
			url:        "https://aiplatform.googleapis.com/v1/projects/stogas-test/locations/global/publishers/meta/v1/responses",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "a Muse model on Google Cloud streaming", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-muse-wonder-1.0", streaming: true,
			url:     "https://aiplatform.googleapis.com/v1/projects/stogas-test/locations/global/publishers/meta/v1/responses",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "a GPT model on Google Cloud", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-gpt-6.3-astra",
			url:        "https://aiplatform.googleapis.com/v1/projects/stogas-test/locations/global/publishers/openai/v1/responses",
			headers:    map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "a GPT model on Google Cloud us streaming", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, ""),
			deployment: "google-cloud-gpt-6.2-sol-us", streaming: true,
			url:     "https://aiplatform.us.rep.googleapis.com/v1/projects/stogas-test/locations/us/publishers/openai/v1/responses",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
		{
			name: "Claude on Google Cloud", provider: catalog.ProviderGoogleCloud, secret: googleSecret(t, testWorkspaceID),
			deployment: "google-cloud-claude-fable-5-1-anthropic-hosted", streaming: true,
			url:     "https://claude.googleapis.com/v1/projects/stogas-test/locations/global/workspaces/" + testWorkspaceID + "/invoke/v1/messages",
			headers: map[string]string{}, auth: map[string]string{"Authorization": "Bearer ya29.test"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			hostings, err := cloudHostings(test.provider, test.secret)
			if err != nil {
				t.Fatal(err)
			}
			target := &billing.CloudTarget{Hosting: hostings}
			if test.region != "" {
				target.Regions = []string{test.region}
			}
			request, err := newCloudRequest(test.provider, testOrganizationID, test.secret, target, cloudDeployment(t, test.deployment), test.streaming, cloudSignIns{google: tokens})
			if err != nil || request.url != test.url || request.signIn == nil || len(request.headers) != len(test.headers) {
				t.Fatalf("request %+v, error %v", request, err)
			}
			for name, value := range test.headers {
				if request.headers[name] != value {
					t.Fatalf("header %s = %q, want %q", name, request.headers[name], value)
				}
			}
			signed, bifrostErr := signCall(request.signIn, body)
			if bifrostErr != nil {
				t.Fatalf("sign: %v", bifrostErr.Error.Message)
			}
			if test.sigV4 == "" {
				if len(signed) != len(test.auth) {
					t.Fatalf("signed headers %v", slices.Collect(func(yield func(string) bool) {
						for name := range signed {
							yield(name)
						}
					}))
				}
				for name, value := range test.auth {
					if signed[name] != value {
						t.Fatalf("auth header %s is wrong", name)
					}
				}
				return
			}
			amzDate := signed["X-Amz-Date"]
			if _, err := time.Parse("20060102T150405Z", amzDate); err != nil || len(signed) != 2 {
				t.Fatalf("X-Amz-Date %q, %d headers", amzDate, len(signed))
			}
			region := strings.Split(strings.TrimPrefix(test.url, "https://"), ".")[1]
			if signed["Authorization"] != sigV4Authorization(t, test.url, amzDate, test.sigV4, region, body) {
				t.Fatalf("Authorization %q does not match SigV4 for %s in %s", signed["Authorization"], test.sigV4, region)
			}
			again, _ := signCall(request.signIn, []byte(`{"other":true}`))
			if again["Authorization"] == signed["Authorization"] {
				t.Fatal("signature does not cover the body")
			}
		})
	}
}

// Whatever the registered target says, a secret calls only what it can sign in to.
func TestCloudRequestRefusesSecretsThatCannotServeTheHosting(t *testing.T) {
	bedrock := cloudDeployment(t, "aws-claude-fable-5-1")
	platform := cloudDeployment(t, "aws-claude-fable-5-1-anthropic-hosted")
	managed := cloudDeployment(t, "google-cloud-claude-fable-5-1-anthropic-hosted")
	both := &billing.CloudTarget{Hosting: []string{"amazon", "anthropic"}}
	for _, test := range []struct {
		name       string
		provider   schemas.ModelProvider
		secret     string
		target     *billing.CloudTarget
		deployment catalog.Deployment
		want       error
	}{
		{"Claude Platform without a workspace", catalog.ProviderAWS, awsIAMSecret(t, ""), both, platform, billing.ErrByokTarget},
		{"Bedrock with the API key of a workspace", catalog.ProviderAWS, awsAPIKeySecret(t, "us-east-1"), both, bedrock, billing.ErrByokTarget},
		{"Claude on Google Cloud without a workspace", catalog.ProviderGoogleCloud, googleSecret(t, ""), &billing.CloudTarget{Hosting: []string{"anthropic", "google"}}, managed, billing.ErrByokTarget},
		{"a Google key for AWS", catalog.ProviderAWS, googleSecret(t, ""), both, platform, billing.ErrByok},
		{"no target", catalog.ProviderAWS, awsIAMSecret(t, ""), nil, bedrock, billing.ErrByokTarget},
	} {
		if _, err := newCloudRequest(test.provider, testOrganizationID, test.secret, test.target, test.deployment, false, cloudSignIns{google: googleTokenFunc(nil)}); !errors.Is(err, test.want) {
			t.Errorf("%s: error %v, want %v", test.name, err, test.want)
		}
	}
}

func TestGoogleSignInSeparatesRejectedKeysFromOutages(t *testing.T) {
	vertex := cloudDeployment(t, "google-cloud-claude-fable-5-1")
	target := &billing.CloudTarget{Hosting: []string{"google"}}
	if _, err := newCloudRequest(catalog.ProviderGoogleCloud, testOrganizationID, googleSecret(t, ""), target, vertex, false, cloudSignIns{}); !errors.Is(err, billing.ErrGatewayUnavailable) {
		t.Fatalf("no token cache: %v", err)
	}

	// Each attempt reads the token, so a late retry gets a fresh one, and a rejected key answers
	// as the provider would, from the first attempt on. No attempt that fails to sign in sent the
	// request.
	calls := 0
	request, err := newCloudRequest(catalog.ProviderGoogleCloud, testOrganizationID, googleSecret(t, ""), target, vertex, false,
		cloudSignIns{google: googleTokenFunc(func(context.Context, googleauth.Credential) (string, error) {
			calls++
			switch calls {
			case 1:
				return "ya29.first", nil
			case 2:
				return "ya29.second", nil
			case 3:
				return "", googleauth.ErrCredential
			}
			return "", googleauth.ErrUnavailable
		})})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("signed in %d times before the first attempt", calls)
	}
	first, _ := signCall(request.signIn, nil)
	second, _ := signCall(request.signIn, nil)
	_, rejected := signCall(request.signIn, nil)
	_, unavailable := signCall(request.signIn, nil)
	if first["Authorization"] != "Bearer ya29.first" || second["Authorization"] != "Bearer ya29.second" ||
		outcome.Of(rejected) != outcome.AuthenticationError || !providerutils.RequestNotSent(rejected.Error.Error) ||
		outcome.Of(unavailable) != outcome.ProviderUnavailable || !providerutils.RequestNotSent(unavailable.Error.Error) {
		t.Fatalf("attempts = %v, %v, %+v, %+v", first, second, rejected, unavailable)
	}
}

func TestFederatedCredentialsSignInAsTheOrganization(t *testing.T) {
	bedrock := cloudDeployment(t, "aws-claude-fable-5-1")
	vertex := cloudDeployment(t, "google-cloud-claude-fable-5-1-eu")

	// A role's credentials are read for each attempt, so a retry late in a long request signs
	// with the current ones, and the session token travels with the signature.
	var asked []awsauth.Credential
	roles := awsRoleFunc(func(_ context.Context, credential awsauth.Credential) (aws.Credentials, error) {
		asked = append(asked, credential)
		switch len(asked) {
		case 1:
			return aws.Credentials{AccessKeyID: "ASIAFIRST", SecretAccessKey: "first", SessionToken: "session-1"}, nil
		case 2:
			return aws.Credentials{AccessKeyID: "ASIASECOND", SecretAccessKey: "second", SessionToken: "session-2"}, nil
		case 3:
			return aws.Credentials{}, awsauth.ErrCredential
		}
		return aws.Credentials{}, awsauth.ErrUnavailable
	})
	target := &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"eu-west-1", "us-east-1"}}
	request, err := newCloudRequest(catalog.ProviderAWS, testOrganizationID, awsRoleSecret(t, ""), target, bedrock, false, cloudSignIns{roles: roles})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := signCall(request.signIn, []byte("{}"))
	// The role signs in where it is used.
	if want := (awsauth.Credential{OrganizationID: testOrganizationID, Region: "eu-west-1", RoleARN: testAWSRoleARN}); asked[0] != want {
		t.Fatalf("assumed %+v", asked[0])
	}
	second, _ := signCall(request.signIn, []byte("{}"))
	_, rejected := signCall(request.signIn, []byte("{}"))
	_, unavailable := signCall(request.signIn, []byte("{}"))
	if first["X-Amz-Security-Token"] != "session-1" || !strings.Contains(first["Authorization"], "Credential=ASIAFIRST/") ||
		second["X-Amz-Security-Token"] != "session-2" || !strings.Contains(second["Authorization"], "Credential=ASIASECOND/") {
		t.Fatalf("signatures %v, %v", first, second)
	}
	if !strings.Contains(first["Authorization"], "SignedHeaders=host;x-amz-date;x-amz-security-token") {
		t.Fatalf("the signature leaves the session token out: %s", first["Authorization"])
	}
	if outcome.Of(rejected) != outcome.AuthenticationError || !providerutils.RequestNotSent(rejected.Error.Error) {
		t.Fatalf("a role that AWS stopped trusting answered %+v", rejected)
	}
	if outcome.Of(unavailable) != outcome.ProviderUnavailable || !providerutils.RequestNotSent(unavailable.Error.Error) {
		t.Fatalf("an AWS outage answered %+v", unavailable)
	}
	if _, err := newCloudRequest(catalog.ProviderAWS, testOrganizationID, awsRoleSecret(t, ""), target, bedrock, false, cloudSignIns{}); !errors.Is(err, billing.ErrGatewayUnavailable) {
		t.Fatalf("no role cache: %v", err)
	}

	// Google signs in through the pool as the organization, and as the service account when the
	// credential names one.
	var signIn googleauth.Credential
	tokens := googleTokenFunc(func(_ context.Context, credential googleauth.Credential) (string, error) {
		signIn = credential
		return "ya29.federated", nil
	})
	for _, account := range []string{"", "runner@stogas-test.iam.gserviceaccount.com"} {
		request, err := newCloudRequest(catalog.ProviderGoogleCloud, testOrganizationID, googleFederatedSecret(t, account), &billing.CloudTarget{Hosting: []string{"google"}}, vertex, false, cloudSignIns{google: tokens})
		if err != nil {
			t.Fatal(err)
		}
		if headers, _ := signCall(request.signIn, nil); headers["Authorization"] != "Bearer ya29.federated" {
			t.Fatalf("headers %v", headers)
		}
		if want := (googleauth.Credential{ClientEmail: account, OrganizationID: testOrganizationID, Provider: testGoogleProvider}); signIn != want {
			t.Fatalf("signed in as %+v", signIn)
		}
	}
}

func TestApplyCloudClaudeRequestKeepsBetaHeadersAndSendsNoKey(t *testing.T) {
	state := resolveCloudState(t, "/v1/responses", "aws-claude-fable-5-1-anthropic-hosted", `"input":"hi","stream":true,`)
	state.Authorization = &billing.Authorization{
		UpstreamByok:       "00000000-0000-8000-8000-000000000001",
		UpstreamByokSecret: awsIAMSecret(t, "us-east-1"),
		UpstreamByokTarget: &billing.CloudTarget{Hosting: []string{"amazon", "anthropic"}, Regions: []string{"eu-west-2"}},
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	beta := map[string][]string{"anthropic-beta": {"compact-2026-01-12"}}
	ctx.SetValue(schemas.BifrostContextKeyExtraHeaders, beta)
	if err := applyUpstreamCredentials(ctx, state, nil, cloudSignIns{}); err != nil {
		t.Fatal(err)
	}
	headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	if !slices.Equal(headers["anthropic-beta"], []string{"compact-2026-01-12"}) ||
		!slices.Equal(headers["anthropic-workspace-id"], []string{testWorkspaceID}) || len(beta) != 1 {
		t.Fatalf("headers %v, original %v", headers, beta)
	}
	account, ok := providerAccountFrom(ctx)
	if !ok || account.url != "https://aws-external-anthropic.us-east-1.api.aws/v1/messages" || account.signIn == nil ||
		account.key.Value.GetValue() != signedByGateway || account.key.ID != state.Authorization.UpstreamByok {
		t.Fatalf("account %#v", account)
	}

	// Indented JSON is the same credential.
	var indented bytes.Buffer
	if err := json.Indent(&indented, []byte(awsIAMSecret(t, "us-east-1")), "", "  "); err != nil {
		t.Fatal(err)
	}
	state.Authorization.UpstreamByokSecret = indented.String()
	if err := applyUpstreamCredentials(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), state, nil, cloudSignIns{}); err != nil {
		t.Fatalf("indented credential: %v", err)
	}

	// A secret that cannot serve the routed deployment is refused before any
	// provider call, whatever the registered target claimed.
	state.Authorization.UpstreamByokSecret = awsIAMSecret(t, "")
	if err := applyUpstreamCredentials(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), state, nil, cloudSignIns{}); !errors.Is(err, billing.ErrByokTarget) {
		t.Fatalf("error %v", err)
	}
}

func TestCloudCredentialEligibilityUsesThePublicTarget(t *testing.T) {
	snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{
		"aws": {
			{Credential: &billing.CachedCredential{Target: &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"eu-west-1"}}}},
			{Credential: &billing.CachedCredential{}},
		},
		"google-cloud": {{Credential: &billing.CachedCredential{Target: &billing.CloudTarget{Hosting: []string{"google"}}}}},
	}}
	target := CredentialTarget(snapshot)
	eligible := func(provider schemas.ModelProvider, index int, deployment catalog.Deployment) bool {
		storage, serves := target(provider, index, deployment)
		if storage != "" {
			t.Fatalf("a cloud target narrowed storage to %s", storage)
		}
		return serves
	}
	if !eligible(catalog.ProviderAWS, 0, cloudDeployment(t, "aws-claude-fable-5-1")) ||
		eligible(catalog.ProviderAWS, 0, cloudDeployment(t, "aws-claude-fable-5-1-us")) ||
		eligible(catalog.ProviderAWS, 0, cloudDeployment(t, "aws-claude-fable-5-1-anthropic-hosted")) ||
		eligible(catalog.ProviderAWS, 1, cloudDeployment(t, "aws-claude-fable-5-1")) {
		t.Fatal("AWS eligibility ignored the public target")
	}
	if !eligible(catalog.ProviderGoogleCloud, 0, cloudDeployment(t, "google-cloud-claude-fable-5-1-eu")) ||
		eligible(catalog.ProviderGoogleCloud, 0, cloudDeployment(t, "google-cloud-claude-fable-5-1-anthropic-hosted")) {
		t.Fatal("Google Cloud eligibility ignored the public target")
	}
}

func TestCloudClaudeAdapterRefusesWhatTheCloudLacks(t *testing.T) {
	for _, test := range []struct {
		deployment string
		path       string
		body       string
		want       string
	}{
		{"aws-claude-fable-5-1", "/v1/responses", `"input":"hi","task_budget":{"type":"tokens","total":20000},`, ""},
		{"aws-claude-fable-5-1-anthropic-hosted", "/v1/responses", `"input":"hi","task_budget":{"type":"tokens","total":20000},`, ""},
		// A Claude file ID names a file in Anthropic's Files API, which only Anthropic's hosting has.
		{"aws-claude-fable-5-1", "/v1/responses", `"input":[{"role":"user","content":[{"type":"input_file","file_id":"file_123"}]}],`, "input[0].content[0] file IDs are not supported by any deployment that this request can use"},
		{"azure-claude-haiku-5-5-v2", "/v1/responses", `"input":[{"role":"user","content":[{"type":"input_file","file_id":"file_123"}]}],`, "input[0].content[0] file IDs are not supported by any deployment that this request can use"},
		{"aws-claude-fable-5-1-anthropic-hosted", "/v1/responses", `"input":[{"role":"user","content":[{"type":"input_file","file_id":"file_123"}]}],`, "input[0].content[0] is a provider file ID, which only a BYOK credential can read"},
		{"azure-claude-haiku-5-5-v1-anthropic-hosted", "/v1/responses", `"input":[{"role":"user","content":[{"type":"input_file","file_id":"file_123"}]}],`, "input[0].content[0] is a provider file ID, which only a BYOK credential can read"},
		// Gemini on Google Cloud has no Files API either, and reads the objects of Cloud Storage that a
		// credential reaches.
		{"google-cloud-gemini-3.8-flash", "/v1/chat/completions", `"messages":[{"role":"user","content":[{"type":"text","text":"Summarize."},{"type":"file","file":{"file_id":"gs://bucket/doc.pdf"}}]}],`, "messages[0].content[1] is a provider file ID, which only a BYOK credential can read"},
		{"google-cloud-gemini-3.8-flash", "/v1/responses", `"input":[{"role":"user","content":[{"type":"input_file","file_id":"file_123"}]}],`, "input[0].content[0] file IDs are not supported by any deployment that this request can use"},
		// Google fetches a URL for Gemini, on a deployment that reads audio and video.
		{"google-cloud-gemini-3.8-flash-eu", "/v1/chat/completions", `"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}],`, ""},
		{"aws-claude-fable-5-1-us", "/v1/responses", `"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/a.png"}]}],`, "input[0].content[0] URLs are not supported by any deployment that this request can use; send the content inline"},
		{"google-cloud-claude-fable-5-1-us", "/v1/chat/completions", `"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}],`, "messages[0].content[0] URLs are not supported by any deployment that this request can use; send the content inline"},
		// Of file IDs and URL sources, Claude that Azure hosts lacks only file IDs, which need the
		// Files API.
		{"azure-claude-haiku-5-5-v2", "/v1/chat/completions", `"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}],`, ""},
		{"google-cloud-claude-fable-5-1-anthropic-hosted", "/v1/chat/completions", `"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}],`, ""},
	} {
		// The model's deployments at AWS and Google read attachments differently, so routing
		// refuses a part that the cloud cannot read before the adapter does.
		state, err := resolveCloudRequest(t, test.path, test.deployment, test.body)
		if err == nil {
			err = ValidateRequest(state)
		}
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s %s: error %v, want %q", test.deployment, test.body, err, test.want)
		}
	}
}

func TestCloudClaudeAdapterSendsGeographyOnlyToAnthropic(t *testing.T) {
	for deployment, want := range map[string]any{
		"aws-claude-fable-5-1":                           nil,
		"aws-claude-fable-5-1-us":                        nil,
		"google-cloud-claude-fable-5-1-eu":               nil,
		"aws-claude-fable-5-1-anthropic-hosted":          "global",
		"google-cloud-claude-fable-5-1-anthropic-hosted": "global",
	} {
		state := resolveCloudState(t, "/v1/responses", deployment, `"input":"hi",`)
		if err := ValidateRequest(state); err != nil {
			t.Fatal(err)
		}
		if err := state.Adapter.SanitizeRequest(state); err != nil {
			t.Fatal(err)
		}
		request, err := state.Resolution.ToBifrost(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline))
		if err != nil {
			t.Fatal(err)
		}
		params := request.ResponsesRequest.Params
		if got := params.ExtraParams["inference_geo"]; got != want || params.ExtraParams["speed"] != nil || params.ServiceTier != nil {
			t.Errorf("%s: params %v, tier %v, want inference_geo %v", deployment, params.ExtraParams, params.ServiceTier, want)
		}
	}
}

// Every hosting gets the output format natively and keeps the client's strict
// tools, although core's tables drop strict where AWS or Google runs Claude.
// Every hosting also gets fine-grained tool streaming on each function tool,
// which core would add on some hostings and models only, with a beta header.
func TestCloudClaudeKeepsStrictToolsOnEveryHosting(t *testing.T) {
	format := `"type":"json_schema","strict":true,"schema":{"type":"object","properties":{"a":{"type":"string"}},"required":["a"],"additionalProperties":false}`
	parameters := `"parameters":{"type":"object","properties":{"q":{"type":"string"}},"required":["q"],"additionalProperties":false}`
	routes := map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"answer",` + format[len(`"type":"json_schema",`):] + `}},` +
			`"tools":[{"type":"function","function":{"name":"lookup","strict":true,` + parameters + `}},{"type":"function","function":{"name":"loose",` + parameters + `}}],`,
		"/v1/responses": `"input":"hi","text":{"format":{"name":"answer",` + format + `}},` +
			`"tools":[{"type":"function","name":"lookup","strict":true,` + parameters + `},{"type":"function","name":"loose","strict":false,` + parameters + `}],`,
	}
	for path, body := range routes {
		for _, deployment := range []string{
			"aws-claude-fable-5-1",
			"aws-claude-fable-5-1-us",
			"google-cloud-claude-fable-5-1",
			"aws-claude-fable-5-1-anthropic-hosted",
			"google-cloud-claude-fable-5-1-anthropic-hosted",
		} {
			for _, streaming := range []bool{false, true} {
				state := resolveCloudState(t, path, deployment, body)
				if err := ValidateRequest(state); err != nil {
					t.Fatalf("%s %s: %v", path, deployment, err)
				}
				if err := state.Adapter.SanitizeRequest(state); err != nil {
					t.Fatalf("%s %s: %v", path, deployment, err)
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				request, err := state.Resolution.ToBifrost(ctx)
				if err != nil {
					t.Fatalf("%s %s: %v", path, deployment, err)
				}
				hosting := state.Resolution.Deployment.Hosting
				var wire []byte
				var bifrostErr *schemas.BifrostError
				if request.ChatRequest != nil {
					wire, bifrostErr = prepareChatProviderBody(ctx, state.Resolution, request.ChatRequest, streaming)
				} else {
					wire, bifrostErr = prepareResponsesProviderBody(ctx, state.Resolution, request.ResponsesRequest, streaming)
				}
				if bifrostErr != nil {
					t.Fatalf("%s %s: %v", path, deployment, bifrostErr.Error)
				}
				tools := providerutils.GetJSONField(wire, "tools").Array()
				if len(tools) != 2 || !providerutils.JSONFieldExists(wire, "output_config.format") || strings.Contains(string(wire), `"bf_so_`) {
					t.Fatalf("%s %s: wire %s", path, deployment, wire)
				}
				lookup, loose := tools[0], tools[1]
				if lookup.Get("name").String() != "lookup" || !lookup.Get("strict").Bool() || loose.Get("strict").Bool() {
					t.Errorf("%s %s: strict lost or added: %s", path, deployment, wire)
				}
				// A whole request carries the same tools as a stream, because Claude compares them before it
				// accepts earlier reasoning.
				for _, tool := range tools {
					if !tool.Get("eager_input_streaming").Bool() {
						t.Errorf("%s %s streaming %v: eager_input_streaming: %s", path, deployment, streaming, wire)
					}
				}
				if strings.Contains(string(wire), "structured-outputs-") || strings.Contains(string(wire), "fine-grained-tool-streaming-") ||
					hosting == hostingAmazon && strings.Contains(string(wire), "anthropic_beta") {
					t.Errorf("%s %s: unneeded beta: %s", path, deployment, wire)
				}
			}
		}
	}
}

// Claude's own fields reach every hosting as the client sent them, on both routes: a top-level
// cache_control, which Bedrock's Messages API took and cached in the capture, context_management,
// and task_budget with its beta, which Anthropic documents everywhere but on Bedrock, whose
// validation refuses it.
func TestClaudeFieldsReachEveryHosting(t *testing.T) {
	var taken bytes.Buffer
	if err := json.Compact(&taken, []byte(providerutils.GetJSONField(exchange(t, providerCapture(t, "aws/automatic-prompt-caching"), "first request").Request.Body, "cache_control").Raw)); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"cache_control":             taken.String(),
		"context_management":        `{"edits":[{"type":"clear_tool_uses_20250919"}]}`,
		"output_config.task_budget": `{"type":"tokens","total":20000}`,
	}
	for _, deployment := range []string{
		"aws-claude-fable-5-1", "aws-claude-fable-5-1-anthropic-hosted",
		"google-cloud-claude-fable-5-1", "google-cloud-claude-fable-5-1-anthropic-hosted",
		"azure-claude-haiku-5-5-v2", "azure-claude-haiku-5-5-v1-anthropic-hosted",
	} {
		budget := deployment != "aws-claude-fable-5-1"
		fields := `"cache_control":` + want["cache_control"] + `,"context_management":` + want["context_management"] + `,`
		if budget {
			fields += `"task_budget":` + want["output_config.task_budget"] + `,`
		}
		for path, input := range map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],`,
			"/v1/responses":        `"input":"hi",`,
		} {
			state := resolveCloudState(t, path, deployment, input+fields)
			if err := ValidateRequest(state); err != nil {
				t.Fatalf("%s %s: %v", path, deployment, err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("%s %s: %v", path, deployment, err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.RequestType)
			request, err := state.Resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("%s %s: %v", path, deployment, err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("%s %s: %v", path, deployment, err)
			}
			var wire []byte
			if request.ChatRequest != nil {
				wire = preparedProviderBody(t, ctx)
			} else {
				wire = preparedProviderBody(t, ctx)
			}
			for field, value := range want {
				if sent := providerutils.GetJSONField(wire, field).Raw; sent != value && (budget || field != "output_config.task_budget") {
					t.Errorf("%s %s: %s %s, want %s: %s", path, deployment, field, sent, value, wire)
				}
			}
			// Every hosting takes betas in the anthropic-beta header. Agent Platform ignores a body
			// field, which only Bedrock's legacy InvokeModel API reads.
			headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
			betas := strings.Join(headers["anthropic-beta"], ",")
			if providerutils.JSONFieldExists(wire, "anthropic_beta") || budget && !strings.Contains(betas, "task-budgets-2026-03-13") {
				t.Errorf("%s %s: betas %q, body %s", path, deployment, betas, wire)
			}
		}
	}
}
