package stogas

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/googleauth"
)

// fakeStoredOpener opens the envelope "sealed" as secret, as the gateway opens a stored credential,
// and refuses any other envelope. It seals a secret as "sealed " and the secret.
type fakeStoredOpener struct {
	secret string
	opened int
}

func (o *fakeStoredOpener) SealStoredByok(_ *billing.StoredByokGrant, secret string) (string, error) {
	return "sealed " + secret, nil
}

func (o *fakeStoredOpener) OpenStoredByok(_ *billing.StoredByokGrant, envelope string) (string, error) {
	if envelope != "sealed" {
		return "", billing.ErrStoredByokSecret
	}
	o.opened++
	return o.secret, nil
}

func storedTestGrant(provider, scope string) *billing.StoredByokGrant {
	return &billing.StoredByokGrant{
		OrganizationID: "0196f0f4-0000-7000-8000-000000000001", ByokID: "0196f0f4-0000-7000-8000-000000000002",
		Provider: provider, Scope: scope,
	}
}

const (
	storedTestApp = `{"clientId":"00000000-0000-4000-8000-000000000002","clientSecret":"azure-client-secret","schema":"stogas.azure-byok.v1","tenantId":"00000000-0000-4000-8000-000000000001"}`
)

func encodeJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestProbeStoredByokSealsOnlyASecretThatItsProviderAccepts(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	checker := newTestByokChecker(server, nil, time.Now())
	ctx := context.Background()
	grant := storedTestGrant("openai", billing.StoredByokProbe)
	opener := &fakeStoredOpener{secret: "sk-stored"}

	// A new secret comes back sealed, and a saved one, which is probed for other Regions, as it is.
	for name, c := range map[string]struct {
		request          StoredByokProbeRequest
		sealed, provider string
	}{
		"a new secret":   {StoredByokProbeRequest{Secret: "sk-new"}, "sealed sk-new", "Bearer sk-new"},
		"a saved secret": {StoredByokProbeRequest{EncryptedSecret: "sealed"}, "sealed", "Bearer sk-stored"},
	} {
		for code, want := range map[int]string{
			http.StatusOK:                 `{"outcome":"accepted","message":null,"encryptedSecret":"` + c.sealed + `"}`,
			http.StatusUnauthorized:       `{"outcome":"rejected","message":"` + byokRejected("openai") + `"}`,
			http.StatusServiceUnavailable: `{"outcome":"unavailable","message":"` + byokUnavailable("openai") + `"}`,
		} {
			status = code
			got, err := probeStoredByok(ctx, opener, checker, grant, c.request)
			if err != nil {
				t.Fatal(err)
			}
			if encoded := encodeJSON(t, got); encoded != want {
				t.Fatalf("%s, status %d: %s, want %s", name, code, encoded, want)
			}
			if r := seen()[len(seen())-1]; r.path != "/v1/models" || r.header.Get("Authorization") != c.provider {
				t.Fatalf("%s: the provider got %+v", name, r)
			}
		}
	}

	// The gateway refuses a request that does not fit its grant before it opens the secret.
	status = http.StatusOK
	before, opened := len(seen()), opener.opened
	azure := storedTestGrant("azure", billing.StoredByokProbe)
	for name, c := range map[string]struct {
		grant   *billing.StoredByokGrant
		request StoredByokProbeRequest
		want    error
	}{
		"no grant":                    {nil, StoredByokProbeRequest{Secret: "sk-new"}, billing.ErrStoredByokGrant},
		"a check grant":               {storedTestGrant("openai", billing.StoredByokCheck), StoredByokProbeRequest{Secret: "sk-new"}, billing.ErrStoredByokGrant},
		"no secret":                   {grant, StoredByokProbeRequest{}, billing.ErrStoredByokRequest},
		"two secrets":                 {grant, StoredByokProbeRequest{Secret: "sk-new", EncryptedSecret: "sealed"}, billing.ErrStoredByokRequest},
		"Azure without a target":      {azure, StoredByokProbeRequest{Secret: "sk-new"}, billing.ErrStoredByokRequest},
		"another credential's secret": {grant, StoredByokProbeRequest{EncryptedSecret: "other"}, billing.ErrStoredByokSecret},
		"AWS without a target":        {storedTestGrant("aws", billing.StoredByokProbe), StoredByokProbeRequest{Secret: "sk-new"}, billing.ErrStoredByokRequest},
		"a target for OpenAI": {grant, StoredByokProbeRequest{
			Secret: "sk-new", Target: &billing.CloudTarget{Hosting: []string{"amazon"}},
		}, billing.ErrStoredByokRequest},
	} {
		if _, err := probeStoredByok(ctx, opener, checker, c.grant, c.request); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	if len(seen()) != before || opener.opened != opened {
		t.Fatal("a refused request opened its secret or reached the provider")
	}

	// The probe holds a cloud secret to the target that Control would store beside it, as requests
	// do, and reaches the target's own host.
	awsTarget := &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"eu-west-1"}}
	got, err := probeStoredByok(ctx, opener, checker, storedTestGrant("aws", billing.StoredByokProbe), StoredByokProbeRequest{Secret: awsIAMSecret(t, ""), Target: awsTarget})
	if err != nil || got.Outcome != storedByokAccepted || seen()[len(seen())-1].host != "sts.eu-west-1.amazonaws.com" {
		t.Fatalf("AWS: %+v, %v", got, err)
	}
	var signIns []googleauth.Credential
	checker.google = googleSignInFunc(func(_ context.Context, credential googleauth.Credential) error {
		signIns = append(signIns, credential)
		return nil
	})
	googleTarget := &billing.CloudTarget{Hosting: []string{"anthropic", "google"}}
	got, err = probeStoredByok(ctx, opener, checker, storedTestGrant("google-cloud", billing.StoredByokProbe), StoredByokProbeRequest{Secret: googleSecret(t, testWorkspaceID), Target: googleTarget})
	if err != nil || got.Outcome != storedByokAccepted || len(signIns) != 1 {
		t.Fatalf("Google Cloud: %+v, %v", got, err)
	}
	// Control derives the stored target from the secret as gateways do, so a secret that cannot
	// serve it means that the two read it differently, which is ours to fix, and no call follows.
	before = len(seen())
	for name, c := range map[string]struct {
		provider, secret string
		target           *billing.CloudTarget
	}{
		"a workspace's API key for Bedrock": {"aws", awsAPIKeySecret(t, "us-east-1"), awsTarget},
		"Google without Claude":             {"google-cloud", googleSecret(t, ""), googleTarget},
		"AWS without a workspace":           {"aws", awsIAMSecret(t, ""), &billing.CloudTarget{Hosting: []string{"amazon", "anthropic"}}},
	} {
		got, err := probeStoredByok(ctx, opener, checker, storedTestGrant(c.provider, billing.StoredByokProbe), StoredByokProbeRequest{Secret: c.secret, Target: c.target})
		if got != nil || !errors.Is(err, billing.ErrStoredByokTarget) {
			t.Fatalf("%s: %+v, %v", name, got, err)
		}
	}
	if len(seen()) != before || len(signIns) != 1 {
		t.Fatal("a secret that cannot serve its target reached the provider")
	}
	// Control reads only the form of a new secret, so a secret that is not its provider's credential
	// is refused as the member's to replace, without a call. Control's contract takes this Google key,
	// which is base64 but not an RSA key.
	notRSA := cloudSecret(t, map[string]string{
		"schema": googleCloudByokSchema, "projectId": "stogas-test", "clientEmail": "runner@stogas-test.iam.gserviceaccount.com",
		"privateKeyId": testGoogleKeyID, "privateKey": base64.StdEncoding.EncodeToString([]byte("not an RSA key")),
	})
	before = len(seen())
	for provider, test := range map[string]struct {
		secret, want string
		target       *billing.CloudTarget
	}{
		"aws":          {"not json", "The secret is not a valid AWS credential.", awsTarget},
		"google-cloud": {notRSA, "The secret is not a valid Google Cloud credential.", googleTarget},
		"openai":       {"sk stored", "The secret is not a valid OpenAI API key.", nil},
	} {
		got, err := probeStoredByok(ctx, opener, checker, storedTestGrant(provider, billing.StoredByokProbe), StoredByokProbeRequest{Secret: test.secret, Target: test.target})
		if err != nil || got.Outcome != storedByokRejected || got.Message == nil || *got.Message != test.want || got.EncryptedSecret != "" {
			t.Fatalf("an invalid %s secret: %+v, %v", provider, got, err)
		}
	}
	if len(seen()) != before || len(signIns) != 1 {
		t.Fatal("an invalid secret reached the provider")
	}
}

// OpenAI refuses a restricted key that may not list models with a 401 that names the missing
// permission. It knows the key, which serves what its permissions allow, so the check accepts it,
// with or without the refusal's code, and still rejects a key that OpenAI does not know.
func TestByokCheckAcceptsAnOpenAIKeyThatMayNotListModels(t *testing.T) {
	body := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	checker := newTestByokChecker(server, nil, time.Now())
	for name, test := range map[string]struct {
		body     string
		rejected bool
	}{
		"a missing permission":              {`{"error":{"message":"You have insufficient permissions for this operation. Missing scopes: api.model.read.","type":"invalid_request_error","code":"missing_scope"}}`, false},
		"a missing permission without code": {`{"error":{"message":"You have insufficient permissions for this operation. Missing scopes: api.model.read.","type":"invalid_request_error"}}`, false},
		"an unknown key":                    {`{"error":{"message":"Incorrect API key provided: sk-store*.","type":"invalid_request_error","code":"invalid_api_key"}}`, true},
		"no JSON":                           {`unauthorized`, true},
	} {
		body = test.body
		failure := checker.check(context.Background(), "0196f0f4-0000-7000-8000-000000000001", "openai", "sk-stored", nil)
		if failure.rejected != test.rejected || (failure.message == "") == test.rejected {
			t.Fatalf("%s: %+v", name, failure)
		}
	}
	// Other providers' refusals with the same words stay refusals.
	body = `{"error":{"message":"You have insufficient permissions for this operation.","code":"missing_scope"}}`
	if failure := checker.check(context.Background(), "0196f0f4-0000-7000-8000-000000000001", "anthropic", "sk-ant-stored", nil); !failure.rejected {
		t.Fatalf("Anthropic: %+v", failure)
	}
}

// A probe of an Azure credential asks the endpoint that Control would store: an API key lists its
// models, and an application that Entra accepts is saved whatever the resource answers a request
// without its token.
func TestProbeStoredByokReadsTheAzureResource(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	grant := storedTestGrant("azure", billing.StoredByokProbe)
	target := &billing.CloudTarget{Endpoint: "https://stogas-east.services.ai.azure.com", StorageLocation: "europe", InstantProject: "stogas"}
	for _, test := range []struct {
		secret string
		signIn azureSignIn
		status int
		want   string
	}{
		{storedTestApp, &fakeAzureSignIn{}, 200, `{"outcome":"accepted","message":null,"encryptedSecret":"sealed"}`},
		{`{"apiKey":"azure-api-key","schema":"stogas.azure-byok.v1"}`, nil, 200, `{"outcome":"accepted","message":null,"encryptedSecret":"sealed"}`},
		{storedTestApp, &fakeAzureSignIn{}, 403, `{"outcome":"accepted","message":null,"encryptedSecret":"sealed"}`},
		{`{"apiKey":"azure-api-key","schema":"stogas.azure-byok.v1"}`, nil, 404, `{"outcome":"accepted","message":"` + azureModelsUnlisted + `","encryptedSecret":"sealed"}`},
		{`{"apiKey":"azure-api-key","schema":"stogas.azure-byok.v1"}`, nil, 401, `{"outcome":"rejected","message":"` + azureKeyRejected + `"}`},
		{storedTestApp, &fakeAzureSignIn{err: azureauth.ErrCredential}, 200, `{"outcome":"rejected","message":"` + azureAppRejected + `"}`},
		{storedTestApp, &fakeAzureSignIn{err: azureauth.ErrUnavailable}, 200, `{"outcome":"unavailable","message":"` + byokUnavailable("azure") + `"}`},
		{`{"apiKey":"azure-api-key","schema":"stogas.azure-byok.v1"}`, nil, 503, `{"outcome":"unavailable","message":"` + byokUnavailable("azure") + `"}`},
		{`{"clientId":"x"}`, &fakeAzureSignIn{}, 200, `{"outcome":"rejected","message":"The secret is not a valid Azure credential."}`},
	} {
		status = test.status
		checker := newTestByokChecker(server, nil, time.Now())
		checker.client = &http.Client{Transport: redirectAll{server}, CheckRedirect: checker.client.CheckRedirect}
		if test.signIn != nil {
			checker.azure = test.signIn
		}
		got, err := probeStoredByok(context.Background(), &fakeStoredOpener{secret: test.secret}, checker, grant, StoredByokProbeRequest{EncryptedSecret: "sealed", Target: target})
		if err != nil || encodeJSON(t, got) != test.want {
			t.Fatalf("status %d: %s, %v, want %s", test.status, encodeJSON(t, got), err, test.want)
		}
	}
	if r := seen()[0]; r.host != "stogas-east.services.ai.azure.com" || r.path != "/openai/v1/models" {
		t.Fatalf("the probe read %+v", r)
	}
}

// fakeStoredCheck is the database's stored credential that Control's grant names, whose envelope
// "sealed" opens as secret, and what its checks recorded.
type fakeStoredCheck struct {
	fakeStoredOpener
	target   billing.ByokCheckTarget
	recorded []string
	ours     int
}

func (s *fakeStoredCheck) StoredByokCheckTarget(_ context.Context, grant *billing.StoredByokGrant) (*billing.ByokCheckTarget, error) {
	if grant == nil || grant.Scope != billing.StoredByokCheck {
		return nil, billing.ErrStoredByokGrant
	}
	target := s.target
	return &target, nil
}

func (s *fakeStoredCheck) RecordByokCheck(_ context.Context, _ *billing.ByokCheckTarget, failure string) (time.Time, error) {
	s.recorded = append(s.recorded, failure)
	return time.Now(), nil
}

func (s *fakeStoredCheck) RecordByokCheckFailure(context.Context, *billing.ByokCheckTarget) (time.Time, error) {
	s.ours++
	return time.Now(), nil
}

// Control's check of a stored credential reads it from the database, checks it as a member's
// check of an encrypted one does and records the result, which Control then reads from the credential. A secret that this
// gateway cannot open, or that cannot serve the target stored beside it, records our failure
// without reaching the provider.
func TestCheckStoredByokRecordsTheResult(t *testing.T) {
	status := http.StatusUnauthorized
	server, seen := byokCheckTestServer(t, &status)
	checker := newTestByokChecker(server, nil, time.Now())
	grant := storedTestGrant("openai", billing.StoredByokCheck)
	store := &fakeStoredCheck{secret: "sk-stored", target: billing.ByokCheckTarget{
		Grant: billing.ByokCheckGrant{OrganizationID: grant.OrganizationID, ByokID: grant.ByokID}, Provider: "openai", EncryptedSecret: "sealed",
	}}
	if result, err := checkStoredByok(context.Background(), store, checker, grant); err != nil || result.CheckedAt.IsZero() ||
		len(store.recorded) != 1 || store.recorded[0] != byokRejected("openai") {
		t.Fatalf("check = %+v, %v; recorded %q", result, err, store.recorded)
	}
	if r := seen()[len(seen())-1]; r.path != "/v1/models" || r.header.Get("Authorization") != "Bearer sk-stored" {
		t.Fatalf("the provider got %+v", r)
	}
	if _, err := checkStoredByok(context.Background(), store, checker, storedTestGrant("openai", billing.StoredByokProbe)); !errors.Is(err, billing.ErrStoredByokGrant) {
		t.Fatalf("a probe grant: %v", err)
	}

	before := len(seen())
	unreadable := *store
	unreadable.target.EncryptedSecret = "other"
	mismatched := *store
	mismatched.secret, mismatched.target.Provider = awsAPIKeySecret(t, "us-east-1"), "aws"
	mismatched.target.Target = &billing.CloudTarget{Hosting: []string{"amazon"}}
	for name, failing := range map[string]*fakeStoredCheck{"unreadable": &unreadable, "mismatched": &mismatched} {
		failing.recorded, failing.ours = nil, 0
		if result, err := checkStoredByok(context.Background(), failing, checker, grant); err != nil || result.CheckedAt.IsZero() ||
			failing.ours != 1 || len(failing.recorded) != 0 {
			t.Fatalf("%s: check = %+v, %v; recorded %q and %d failures of ours", name, result, err, failing.recorded, failing.ours)
		}
	}
	if len(seen()) != before {
		t.Fatal("a check that cannot run reached the provider")
	}
}
