package stogas

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/googleauth"
)

// seenRequest is what a provider received, with the host that the gateway dialed.
type seenRequest struct {
	method, host, path, query string
	header                    http.Header
	body                      string
}

// redirectAll sends every request to server, keeping the host that the gateway asked for, as the
// fixed AWS hosts cannot be reached from a test.
type redirectAll struct{ server *httptest.Server }

func (r redirectAll) RoundTrip(request *http.Request) (*http.Response, error) {
	target, _ := url.Parse(r.server.URL)
	copied := request.Clone(request.Context())
	copied.Header.Set("X-Test-Host", request.URL.Host)
	copied.URL.Scheme, copied.URL.Host = target.Scheme, target.Host
	return http.DefaultTransport.RoundTrip(copied)
}

type googleSignInFunc func(context.Context, googleauth.Credential) error

func (f googleSignInFunc) SignIn(ctx context.Context, credential googleauth.Credential) error {
	return f(ctx, credential)
}

func byokCheckTestServer(t *testing.T, status *int) (*httptest.Server, func() []seenRequest) {
	t.Helper()
	var mu sync.Mutex
	var seen []seenRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		host := r.Header.Get("X-Test-Host")
		if host == "" {
			host = r.Host
		}
		mu.Lock()
		seen = append(seen, seenRequest{method: r.Method, host: host, path: r.URL.Path, query: r.URL.RawQuery, header: r.Header.Clone(), body: string(body)})
		mu.Unlock()
		if *status >= 300 && *status < 400 {
			w.Header().Set("Location", "https://example.com/")
		}
		w.WriteHeader(*status)
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(server.Close)
	return server, func() []seenRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenRequest(nil), seen...)
	}
}

func newTestByokChecker(server *httptest.Server, google googleSignIn, now time.Time) *byokChecker {
	client := &http.Client{Transport: http.DefaultTransport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	fallback := &http.Client{Transport: redirectAll{server}, CheckRedirect: client.CheckRedirect}
	return &byokChecker{
		openAIBaseURL: server.URL, anthropicBaseURL: server.URL, chutesAPIBaseURL: server.URL, googleAIStudioBaseURL: server.URL,
		client: client, hybridOrP384: fallback, google: google, now: func() time.Time { return now },
		slots: newCheckSlots(byokCheckLimit),
	}
}

func TestByokCheckReadsEachProvider(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	now := time.Date(2026, time.November, 3, 12, 0, 0, 0, time.UTC)
	checker := newTestByokChecker(server, nil, now)
	ctx := context.Background()

	for _, provider := range []string{"openai", "anthropic", "chutes", "google-ai-studio"} {
		if failure := checker.check(ctx, testOrganizationID, provider, "secret-"+provider, nil); failure != (byokFailure{}) {
			t.Fatalf("%s: %+v", provider, failure)
		}
	}
	requests := seen()
	if len(requests) != 4 {
		t.Fatalf("requests = %d", len(requests))
	}
	if r := requests[0]; r.method != http.MethodGet || r.path != "/v1/models" || r.header.Get("Authorization") != "Bearer secret-openai" {
		t.Fatalf("OpenAI request = %+v", r)
	}
	if r := requests[1]; r.path != "/v1/models" || r.query != "limit=1" || r.header.Get("x-api-key") != "secret-anthropic" ||
		r.header.Get("anthropic-version") != "2023-06-01" || r.header.Get("Authorization") != "" {
		t.Fatalf("Anthropic request = %+v", r)
	}
	if r := requests[2]; r.path != "/users/me/quotas" || r.header.Get("Authorization") != "Bearer secret-chutes" {
		t.Fatalf("Chutes request = %+v", r)
	}
	if r := requests[3]; r.path != "/v1beta/models" || r.query != "pageSize=1" || r.header.Get("x-goog-api-key") != "secret-google-ai-studio" ||
		r.header.Get("x-goog-api-client") != "stogas-gateway/dev" || r.header.Get("Authorization") != "" {
		t.Fatalf("Google AI Studio request = %+v", r)
	}

	// Only a provider's refusal rejects the credential; a refusal that a retry can clear, an outage
	// or a redirect leaves it unverified.
	rejected, unavailable := refusal(byokRejected("openai")), unverified(byokUnavailable("openai"))
	for code, want := range map[int]byokFailure{
		200: {}, 204: {},
		400: rejected, 401: rejected, 403: rejected, 404: rejected,
		408: unavailable, 409: unavailable, 425: unavailable, 429: unavailable,
		302: unavailable, 500: unavailable, 503: unavailable,
	} {
		status = code
		if got := checker.check(ctx, testOrganizationID, "openai", "sk-test", nil); got != want {
			t.Fatalf("status %d: %+v, want %+v", code, got, want)
		}
	}
	// A secret that no request could send is refused before any provider call.
	before := len(seen())
	if got := checker.check(ctx, testOrganizationID, "openai", "sk test", nil); got != invalidSecret("openai") {
		t.Fatalf("invalid secret: %+v", got)
	}
	if len(seen()) != before {
		t.Fatal("an invalid secret reached the provider")
	}

	unreachable := newTestByokChecker(server, nil, now)
	unreachable.openAIBaseURL = "http://127.0.0.1:1"
	status = http.StatusOK
	if got := unreachable.check(ctx, testOrganizationID, "openai", "sk-test", nil); got != unavailable {
		t.Fatalf("unreachable provider: %+v", got)
	}
}

// verifySigV4 recomputes a SigV4 signature over the headers that it names, as AWS does.
func verifySigV4(t *testing.T, r seenRequest, service, region string) {
	t.Helper()
	authorization := r.header.Get("Authorization")
	prefix := "AWS4-HMAC-SHA256 Credential=" + testAWSAccessKeyID + "/"
	if !strings.HasPrefix(authorization, prefix) {
		t.Fatalf("Authorization = %q", authorization)
	}
	parts := strings.Split(strings.TrimPrefix(authorization, "AWS4-HMAC-SHA256 "), ", ")
	if len(parts) != 3 {
		t.Fatalf("Authorization = %q", authorization)
	}
	scope := strings.TrimPrefix(parts[0], "Credential="+testAWSAccessKeyID+"/")
	signed := strings.Split(strings.TrimPrefix(parts[1], "SignedHeaders="), ";")
	amzDate := r.header.Get("X-Amz-Date")
	if scope != amzDate[:8]+"/"+region+"/"+service+"/aws4_request" {
		t.Fatalf("scope = %q", scope)
	}
	var canonicalHeaders []string
	for _, name := range signed {
		value := r.header.Get(name)
		if name == "host" {
			value = r.host
		}
		canonicalHeaders = append(canonicalHeaders, name+":"+strings.TrimSpace(value))
	}
	payload := sha256.Sum256([]byte(r.body))
	canonical := strings.Join([]string{r.method, r.path, r.query, strings.Join(canonicalHeaders, "\n") + "\n", strings.Join(signed, ";"), hex.EncodeToString(payload[:])}, "\n")
	digest := sha256.Sum256([]byte(canonical))
	mac := func(key []byte, data string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	key := mac(mac(mac(mac([]byte("AWS4"+testAWSSecretKey), amzDate[:8]), region), service), "aws4_request")
	want := hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256\n"+amzDate+"\n"+scope+"\n"+hex.EncodeToString(digest[:])))
	if parts[2] != "Signature="+want {
		t.Fatalf("signature = %q, want %q", parts[2], want)
	}
}

func TestByokCheckSignsInToAWSWithEachKindOfCredential(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	now := time.Date(2026, time.November, 3, 12, 0, 0, 0, time.UTC)
	checker := newTestByokChecker(server, nil, now)
	ctx := context.Background()

	cases := []struct {
		secret   string
		target   billing.CloudTarget
		method   string
		host     string
		path     string
		query    string
		bearer   string
		workpace string
	}{
		{awsIAMSecret(t, ""), billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"eu-west-1", "us-east-1"}},
			http.MethodPost, "sts.eu-west-1.amazonaws.com", "/", "", "", ""},
		{awsAPIKeySecret(t, ""), billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"ap-south-1"}},
			http.MethodGet, "bedrock.ap-south-1.amazonaws.com", "/foundation-models", "byProvider=Anthropic", "customer-api-key", ""},
		{awsAPIKeySecret(t, "us-west-2"), billing.CloudTarget{Hosting: []string{"anthropic"}},
			http.MethodGet, "aws-external-anthropic.us-west-2.api.aws", "/v1/models", "limit=1", "customer-api-key", testWorkspaceID},
		// A credential that names no Region is checked in one that every account has.
		{awsIAMSecret(t, ""), billing.CloudTarget{Hosting: []string{"amazon"}},
			http.MethodPost, "sts.us-east-1.amazonaws.com", "/", "", "", ""},
		{awsAPIKeySecret(t, ""), billing.CloudTarget{Hosting: []string{"amazon"}},
			http.MethodGet, "bedrock.us-east-1.amazonaws.com", "/foundation-models", "byProvider=Anthropic", "customer-api-key", ""},
	}
	for i, c := range cases {
		if failure := checker.check(ctx, testOrganizationID, "aws", c.secret, &c.target); failure != (byokFailure{}) {
			t.Fatalf("case %d: %+v", i, failure)
		}
		r := seen()[i]
		if r.method != c.method || r.host != c.host || r.path != c.path || r.query != c.query {
			t.Fatalf("case %d request = %+v", i, r)
		}
		if c.bearer != "" && r.header.Get("Authorization") != "Bearer "+c.bearer {
			t.Fatalf("case %d Authorization = %q", i, r.header.Get("Authorization"))
		}
		if r.header.Get("anthropic-workspace-id") != c.workpace {
			t.Fatalf("case %d workspace = %q", i, r.header.Get("anthropic-workspace-id"))
		}
	}
	sts := seen()[0]
	if sts.body != stsRequestBody || sts.header.Get("Content-Type") != "application/x-www-form-urlencoded; charset=utf-8" {
		t.Fatalf("STS request = %+v", sts)
	}
	verifySigV4(t, sts, "sts", "eu-west-1")

	status = http.StatusForbidden
	if got := checker.check(ctx, testOrganizationID, "aws", awsIAMSecret(t, ""), &billing.CloudTarget{Hosting: []string{"amazon"}}); got != refusal(byokRejected("aws")) {
		t.Fatalf("rejected access key: %+v", got)
	}
}

type awsRoleSignInFunc func(context.Context, awsauth.Credential) error

func (f awsRoleSignInFunc) SignIn(ctx context.Context, credential awsauth.Credential) error {
	return f(ctx, credential)
}

// A role holds no secret, so its check assumes it anew as the organization.
func TestByokCheckAssumesARoleAsTheOrganization(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	checker := newTestByokChecker(server, nil, time.Now())
	target := &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"eu-west-1"}}
	secret := awsRoleSecret(t, "")
	ctx := context.Background()
	if got := checker.check(ctx, testOrganizationID, "aws", secret, target); got != unverified(byokUnavailable("aws")) {
		t.Fatalf("a gateway without a role cache answered %+v", got)
	}
	var assumed awsauth.Credential
	var answer error
	checker.roles = awsRoleSignInFunc(func(_ context.Context, credential awsauth.Credential) error {
		assumed = credential
		return answer
	})
	for _, test := range []struct {
		answer error
		want   byokFailure
	}{
		{nil, byokFailure{}},
		{awsauth.ErrCredential, refusal(byokRejected("aws"))},
		// A refusal names the part of the trust to correct.
		{awsauth.ErrIssuer, refusal(awsIssuerRejected)},
		{awsauth.ErrRole, refusal(awsRoleRejected)},
		{awsauth.ErrUnavailable, unverified(byokUnavailable("aws"))},
	} {
		answer = test.answer
		if got := checker.check(ctx, testOrganizationID, "aws", secret, target); got != test.want {
			t.Errorf("answer %v: %+v, want %+v", test.answer, got, test.want)
		}
	}
	if want := (awsauth.Credential{OrganizationID: testOrganizationID, Region: "eu-west-1", RoleARN: testAWSRoleARN}); assumed != want {
		t.Fatalf("assumed %+v", assumed)
	}
	if requests := seen(); len(requests) != 0 {
		t.Fatalf("a role's check made %d other requests", len(requests))
	}
}

// AWS answers for a Region that an account has not turned on as it does for a credential that it
// does not know. us-east-1, which every account has, tells one from the other.
func TestByokCheckTellsARegionThatIsOffFromAWrongCredential(t *testing.T) {
	regionOff := refusal("AWS accepts this credential in us-east-1 but not in ap-east-1. Turn on the Region in your AWS account, or list another Region first in the credential's account options.")
	for name, test := range map[string]struct {
		regions []string
		// What AWS answers in ap-east-1 and in us-east-1.
		first, everyAccount error
		asked               []string
		want                byokFailure
	}{
		"the Region is off": {
			[]string{"ap-east-1", "eu-west-1"}, awsauth.ErrIssuer, nil, []string{"ap-east-1", "us-east-1"}, regionOff},
		"its STS endpoint is off": {
			[]string{"ap-east-1"}, awsauth.ErrCredential, nil, []string{"ap-east-1", "us-east-1"}, regionOff},
		"AWS does not know the issuer": {
			[]string{"ap-east-1"}, awsauth.ErrIssuer, awsauth.ErrIssuer, []string{"ap-east-1", "us-east-1"}, refusal(awsIssuerRejected)},
		"the Region is off and the role refuses": {
			[]string{"ap-east-1"}, awsauth.ErrIssuer, awsauth.ErrRole, []string{"ap-east-1", "us-east-1"}, refusal(awsRoleRejected)},
		"us-east-1 does not answer": {
			[]string{"ap-east-1"}, awsauth.ErrIssuer, awsauth.ErrUnavailable, []string{"ap-east-1", "us-east-1"}, refusal(awsIssuerRejected)},
		"the Region does not answer": {
			[]string{"ap-east-1"}, awsauth.ErrUnavailable, nil, []string{"ap-east-1"}, unverified(byokUnavailable("aws"))},
		"the Region accepts": {
			[]string{"ap-east-1", "us-east-1"}, nil, awsauth.ErrRole, []string{"ap-east-1"}, byokFailure{}},
		"us-east-1 is first and refuses": {
			[]string{"us-east-1", "ap-east-1"}, nil, awsauth.ErrIssuer, []string{"us-east-1"}, refusal(awsIssuerRejected)},
		"no Regions": {
			nil, nil, awsauth.ErrIssuer, []string{"us-east-1"}, refusal(awsIssuerRejected)},
	} {
		// A role and an access key go by the same rule.
		var asked []string
		answer := func(region string) error {
			asked = append(asked, region)
			if region == awsDefaultRegion {
				return test.everyAccount
			}
			return test.first
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch err := answer(strings.Split(r.Header.Get("X-Test-Host"), ".")[1]); {
			case errors.Is(err, awsauth.ErrUnavailable):
				w.WriteHeader(http.StatusServiceUnavailable)
			case err != nil:
				w.WriteHeader(http.StatusForbidden)
			}
		}))
		checker := newTestByokChecker(server, nil, time.Now())
		checker.roles = awsRoleSignInFunc(func(_ context.Context, credential awsauth.Credential) error { return answer(credential.Region) })
		target := &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: test.regions}
		if got := checker.check(t.Context(), testOrganizationID, "aws", awsRoleSecret(t, ""), target); got != test.want || !slices.Equal(asked, test.asked) {
			t.Errorf("%s: a role got %+v from %v, want %+v from %v", name, got, asked, test.want, test.asked)
		}
		// An access key's refusal has one message.
		want := test.want
		if want.rejected && want != regionOff {
			want = refusal(byokRejected("aws"))
		}
		asked = nil
		if got := checker.check(t.Context(), testOrganizationID, "aws", awsIAMSecret(t, ""), target); got != want || !slices.Equal(asked, test.asked) {
			t.Errorf("%s: an access key got %+v from %v, want %+v from %v", name, got, asked, want, test.asked)
		}
		server.Close()
	}
}

func TestByokCheckHoldsCloudSecretsToTheirTarget(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	var signIns []googleauth.Credential
	google := googleSignInFunc(func(_ context.Context, credential googleauth.Credential) error {
		signIns = append(signIns, credential)
		return nil
	})
	checker := newTestByokChecker(server, google, time.Now())
	ctx := context.Background()

	for name, c := range map[string]struct {
		provider, secret string
		target           *billing.CloudTarget
	}{
		"no workspace":              {"aws", awsIAMSecret(t, ""), &billing.CloudTarget{Hosting: []string{"amazon", "anthropic"}}},
		"no target":                 {"aws", awsIAMSecret(t, ""), nil},
		"a host in place of Region": {"aws", awsIAMSecret(t, ""), &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"example.com/"}}},
		"a location of Google":      {"aws", awsIAMSecret(t, ""), &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"us-east-1", "eu"}}},
		"Google workspace":          {"google-cloud", googleSecret(t, ""), &billing.CloudTarget{Hosting: []string{"anthropic", "google"}}},
		"a Region of AWS":           {"google-cloud", googleSecret(t, ""), &billing.CloudTarget{Hosting: []string{"google"}, Regions: []string{"us-east-1"}}},
	} {
		if got := checker.check(ctx, testOrganizationID, c.provider, c.secret, c.target); !got.rejected || !strings.Contains(got.message, "stogas encrypt printed") {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	if len(seen()) != 0 || len(signIns) != 0 {
		t.Fatal("a secret that cannot serve its target reached the provider")
	}

	// Requests parse a secret the same way, so these would fail at every request too.
	for _, secret := range []string{`{"schema":"stogas.aws-byok.v1"}`, "not json", awsIAMSecret(t, "mars-north-1"), strings.Replace(awsIAMSecret(t, ""), `"schema"`, `"region":"us-east-1","schema"`, 1)} {
		if got := checker.check(ctx, testOrganizationID, "aws", secret, &billing.CloudTarget{Hosting: []string{"amazon"}}); got != invalidSecret("aws") {
			t.Fatalf("invalid AWS secret: %+v", got)
		}
	}

	target := &billing.CloudTarget{Hosting: []string{"google"}, Regions: []string{"global", "eu", "us-east5"}}
	if got := checker.check(ctx, testOrganizationID, "google-cloud", googleSecret(t, ""), target); got != (byokFailure{}) {
		t.Fatalf("Google: %+v", got)
	}
	if len(signIns) != 1 || signIns[0].ClientEmail != "runner@stogas-test.iam.gserviceaccount.com" || signIns[0].PrivateKeyID != testGoogleKeyID {
		t.Fatalf("sign-ins = %+v", signIns)
	}
	for err, want := range map[error]byokFailure{
		googleauth.ErrCredential: refusal(byokRejected("google-cloud")),
		// A refusal names the part of the trust to correct.
		googleauth.ErrProvider:       refusal(googleProviderRejected),
		googleauth.ErrServiceAccount: refusal(googleServiceAccountRejected),
		googleauth.ErrUnavailable:    unverified(byokUnavailable("google-cloud")),
	} {
		checker.google = googleSignInFunc(func(context.Context, googleauth.Credential) error { return err })
		if got := checker.check(ctx, testOrganizationID, "google-cloud", googleSecret(t, ""), target); got != want {
			t.Fatalf("%v: %+v", err, got)
		}
	}
}

type fakeByokCheckStore struct {
	target   *billing.ByokCheckTarget
	readErr  error
	recorded []string
	record   error
}

func (s *fakeByokCheckStore) ByokCheckTarget(context.Context, *billing.ByokCheckGrant) (*billing.ByokCheckTarget, error) {
	return s.target, s.readErr
}

func (s *fakeByokCheckStore) RecordByokCheck(_ context.Context, _ *billing.ByokCheckTarget, failure string) (time.Time, error) {
	s.recorded = append(s.recorded, failure)
	if s.record != nil {
		return time.Time{}, s.record
	}
	return time.Date(2026, time.November, 3, 12, 0, 1, 0, time.UTC), nil
}

func TestCheckByokRecordsWhatTheProviderAnswered(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	checker := newTestByokChecker(server, nil, time.Now())
	ctx := context.Background()
	grant := &billing.ByokCheckGrant{}

	// A target whose key the request lacks fails before any provider call and records nothing.
	store := &fakeByokCheckStore{target: &billing.ByokCheckTarget{Provider: "openai", EncryptionKeyID: strings.Repeat("a", 128)}}
	if _, err := checkByok(ctx, store, checker, grant, customerkey.Keys{}); !errors.Is(err, billing.ErrByokKeyUnregistered) {
		t.Fatalf("unregistered key: %v", err)
	}
	if len(store.recorded) != 0 || len(seen()) != 0 {
		t.Fatal("a check that could not open its credential went on")
	}
	store = &fakeByokCheckStore{readErr: billing.ErrByokCheckStored}
	if _, err := checkByok(ctx, store, checker, grant, customerkey.Keys{}); !errors.Is(err, billing.ErrByokCheckStored) {
		t.Fatalf("stored credential: %v", err)
	}

	root := make([]byte, 32)
	keys, err := customerkey.ParseKeys(map[string]string{"prod": base64.RawURLEncoding.EncodeToString(root)})
	if err != nil {
		t.Fatal(err)
	}
	organizationID := "0196f0f4-0000-7000-8000-000000000001"
	target := &billing.ByokCheckTarget{
		Grant:    billing.ByokCheckGrant{OrganizationID: organizationID},
		Provider: "openai", EncryptionKeyID: keys["prod"].ID(),
		EncryptedSecret: sealTestByokSecret(t, root, keys["prod"].ID(), organizationID, "byok/openai", "sk-sealed"),
		Registered:      map[string]string{"prod": keys["prod"].ID()},
	}
	for code, want := range map[int]string{http.StatusOK: "", http.StatusUnauthorized: byokRejected("openai")} {
		status = code
		store = &fakeByokCheckStore{target: target}
		result, err := checkByok(ctx, store, checker, grant, keys)
		if err != nil {
			t.Fatal(err)
		}
		if len(store.recorded) != 1 || store.recorded[0] != want || result.CheckedAt.IsZero() ||
			(want == "") != (result.CheckError == nil) || (result.CheckError != nil && *result.CheckError != want) {
			t.Fatalf("status %d: recorded %q, result %+v", code, store.recorded, result)
		}
	}
	if r := seen()[len(seen())-1]; r.header.Get("Authorization") != "Bearer sk-sealed" {
		t.Fatalf("the provider got %q", r.header.Get("Authorization"))
	}
	store = &fakeByokCheckStore{target: target, record: billing.ErrByokCheckChanged}
	if _, err := checkByok(ctx, store, checker, grant, keys); !errors.Is(err, billing.ErrByokCheckChanged) {
		t.Fatalf("changed during the check: %v", err)
	}
}

// sealTestByokSecret seals plaintext as stogas encrypt does.
func sealTestByokSecret(t *testing.T, root []byte, keyID, organizationID, purpose, plaintext string) string {
	t.Helper()
	salt, nonce := make([]byte, 32), make([]byte, 12)
	context := strings.Join([]string{"stogas.customer-content.v1", organizationID, purpose, keyID}, "\x00")
	derived, err := hkdf.Key(sha512.New, root, salt, context, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(customerkey.Envelope{
		Version: 1, KeyID: keyID,
		Salt:  base64.RawURLEncoding.EncodeToString(salt),
		Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		Blob:  base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nonce, []byte(plaintext), []byte(context))),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

type fakeAzureSignIn struct {
	err   error
	calls []azureauth.Credential
}

func (s *fakeAzureSignIn) SignIn(_ context.Context, credential azureauth.Credential) (string, error) {
	s.calls = append(s.calls, credential)
	if s.err != nil {
		return "", s.err
	}
	return "azure-token", nil
}

// An Azure credential's check lists the models of the resource at its endpoint with the API key.
// An application signs in anew and asks the endpoint without its token, because a refusal of the
// token would lock the application out of the resource. The check reads nothing else of the account.
func TestByokCheckTestsAnAzureSignInAndItsEndpoint(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	ctx := context.Background()
	const (
		app       = `{"clientId":"00000000-0000-4000-8000-000000000002","clientSecret":"azure-client-secret","schema":"stogas.azure-byok.v1","tenantId":"00000000-0000-4000-8000-000000000001"}`
		federated = `{"clientId":"00000000-0000-4000-8000-000000000002","schema":"stogas.azure-byok.v1","tenantId":"00000000-0000-4000-8000-000000000001"}`
		key       = `{"apiKey":"azure-api-key","schema":"stogas.azure-byok.v1"}`
	)
	target := &billing.CloudTarget{Endpoint: "https://stogas-east.openai.azure.com", StorageLocation: "US"}
	checker := func(signIn azureSignIn) *byokChecker {
		// Only the client that also takes P-384 reaches the server here, as only it reaches Azure.
		c := newTestByokChecker(server, nil, time.Now())
		if signIn != nil {
			c.azure = signIn
		}
		return c
	}

	if failure := checker(nil).check(ctx, testOrganizationID, "azure", key, target); failure != (byokFailure{}) {
		t.Fatalf("API key: %+v", failure)
	}
	if r := seen()[0]; r.method != http.MethodGet || r.host != "stogas-east.openai.azure.com" || r.path != "/openai/v1/models" ||
		r.header.Get("api-key") != "azure-api-key" || r.header.Get("Authorization") != "" {
		t.Fatalf("API key request = %+v", r)
	}
	signIn := &fakeAzureSignIn{}
	if failure := checker(signIn).check(ctx, testOrganizationID, "azure", app, target); failure != (byokFailure{}) {
		t.Fatalf("application: %+v", failure)
	}
	if r := seen()[1]; r.path != "/openai/v1/models" || r.header.Get("Authorization") != "" || r.header.Get("api-key") != "" {
		t.Fatalf("application request = %+v", r)
	}
	// The sign-in asks for the scope that requests use and names the organization, whose token a
	// federated application accepts.
	if len(signIn.calls) != 1 || signIn.calls[0] != (azureauth.Credential{
		TenantID: "00000000-0000-4000-8000-000000000001", ClientID: "00000000-0000-4000-8000-000000000002",
		Secret: "azure-client-secret", Scope: azureDataScope, OrganizationID: testOrganizationID,
	}) {
		t.Fatalf("sign-ins = %+v", signIn.calls)
	}

	unavailable := unverified(byokUnavailable("azure"))
	for _, test := range []struct {
		name   string
		secret string
		signIn azureSignIn
		status int
		want   byokFailure
		// The check stops before it reaches the resource.
		unsent bool
	}{
		{"a key that the resource does not know", key, nil, 401, refusal(azureKeyRejected), false},
		{"a key that the resource refuses", key, nil, 403, refusal(azureKeyRefused), false},
		// Entra accepted the application, and the resource answered a request without its token.
		{"an application at a resource that asks for a sign-in", app, &fakeAzureSignIn{}, 401, byokFailure{}, false},
		{"an application at a resource that a firewall closes", federated, &fakeAzureSignIn{}, 403, byokFailure{}, false},
		{"a resource without the model list", key, nil, 404, byokFailure{message: azureModelsUnlisted, usable: true}, false},
		{"a throttled read", key, nil, 429, unavailable, false},
		{"an outage", key, nil, 503, unavailable, false},
		{"a redirect", key, nil, 302, unavailable, false},
		{"a rejected secret", app, &fakeAzureSignIn{err: azureauth.ErrCredential}, 200, refusal(azureAppRejected), true},
		{"a rejected organization token", federated, &fakeAzureSignIn{err: azureauth.ErrCredential}, 200, refusal(azureFederationRejected), true},
		{"Entra unavailable", app, &fakeAzureSignIn{err: azureauth.ErrUnavailable}, 200, unavailable, true},
		{"a gateway without sign-ins", app, nil, 200, unavailable, true},
		{"a secret that is no credential", `{"clientId":"x"}`, &fakeAzureSignIn{}, 200, invalidSecret("azure"), true},
	} {
		status = test.status
		before := len(seen())
		if got := checker(test.signIn).check(ctx, testOrganizationID, "azure", test.secret, target); got != test.want {
			t.Fatalf("%s: %+v, want %+v", test.name, got, test.want)
		}
		if sent := len(seen()) - before; (sent == 0) != test.unsent {
			t.Fatalf("%s: %d requests reached the resource", test.name, sent)
		}
	}

	// A credential reaches only the endpoint that Azure gives a resource, and needs one.
	status = http.StatusOK
	before := len(seen())
	for _, registered := range []*billing.CloudTarget{
		nil, {}, {Endpoint: "https://example.com"}, {Endpoint: "https://stogas-east.openai.azure.com/path"},
		{Endpoint: "http://stogas-east.openai.azure.com"}, {Endpoint: "https://a.b.openai.azure.com"},
	} {
		if got := checker(nil).check(ctx, testOrganizationID, "azure", key, registered); !got.rejected || !got.target {
			t.Fatalf("target %+v: %+v", registered, got)
		}
	}
	if len(seen()) != before {
		t.Fatal("a credential without a valid endpoint reached a host")
	}

	// Azure names each resource in DNS, so a name that does not resolve is no resource.
	absent := checker(nil)
	absent.hybridOrP384 = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "stogas-east.openai.azure.com", IsNotFound: true}
	})}
	if got := absent.check(ctx, testOrganizationID, "azure", key, target); got != refusal(azureEndpointAbsent) {
		t.Fatalf("an absent resource: %+v", got)
	}
}

// The last free slot stays for an organization that holds none, and a freed slot goes to the
// waiting organization that holds the fewest, so one organization's checks never hold back
// another's, and a check that stops waiting holds nothing.
func TestCheckSlotsShareBetweenOrganizations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slots := newCheckSlots(4)
		type check struct {
			started chan struct{}
			release func()
			err     error
			cancel  context.CancelFunc
		}
		start := func(organizationID string) *check {
			ctx, cancel := context.WithCancel(t.Context())
			c := &check{started: make(chan struct{}), cancel: cancel}
			go func() {
				c.release, c.err = slots.take(ctx, organizationID)
				close(c.started)
			}()
			synctest.Wait()
			return c
		}
		runs := func(c *check) bool {
			select {
			case <-c.started:
				return c.err == nil
			default:
				return false
			}
		}
		end := func(c *check) {
			c.release()
			synctest.Wait()
		}
		expect := func(step string, want map[*check]bool) {
			t.Helper()
			for c, running := range want {
				if runs(c) != running {
					t.Fatalf("%s: a check ran %v, want %v", step, !running, running)
				}
			}
		}

		a1, a2, a3, a4 := start("a"), start("a"), start("a"), start("a")
		expect("an organization alone", map[*check]bool{a1: true, a2: true, a3: true, a4: false})
		b1 := start("b")
		expect("the slot kept for an organization that holds none", map[*check]bool{b1: true})
		c1, b2 := start("c"), start("b")
		expect("a full gateway", map[*check]bool{c1: false, b2: false})
		end(a1)
		expect("the organization that holds none goes first", map[*check]bool{c1: true, a4: false, b2: false})
		end(a2)
		expect("the last free slot stays", map[*check]bool{a4: false, b2: false})
		d1 := start("d")
		expect("the kept slot", map[*check]bool{d1: true})
		end(b1)
		expect("fewest slots before the longest wait", map[*check]bool{b2: true, a4: false})
		a4.cancel()
		synctest.Wait()
		if !errors.Is(a4.err, context.Canceled) || runs(a4) {
			t.Fatal("a check that stopped waiting ran")
		}
		for _, c := range []*check{a3, b2, c1, d1} {
			end(c)
		}
		if slots.free != 4 || len(slots.held) != 0 || len(slots.waiting) != 0 {
			t.Fatalf("%d slots free, %d organizations holding and %d waiting after every check ended", slots.free, len(slots.held), len(slots.waiting))
		}
	})
}

// Checks that stop waiting at any moment, also as their slot arrives, leave every slot free, and no
// more than the gateway's slots run at once.
func TestCheckSlotsHoldUnderConcurrency(t *testing.T) {
	slots := newCheckSlots(byokCheckLimit)
	var running atomic.Int32
	var group sync.WaitGroup
	for i := range 2000 {
		group.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Duration(i%5)*100*time.Microsecond)
			defer cancel()
			release, err := slots.take(ctx, fmt.Sprintf("organization-%d", i%7))
			if err != nil {
				return
			}
			if running.Add(1) > byokCheckLimit {
				t.Error("more checks ran than the gateway has slots")
			}
			time.Sleep(time.Duration(i%3) * 50 * time.Microsecond)
			running.Add(-1)
			release()
		})
	}
	group.Wait()
	if slots.free != byokCheckLimit || len(slots.held) != 0 || len(slots.waiting) != 0 {
		t.Fatalf("%d slots free, %d organizations holding and %d waiting after every check ended", slots.free, len(slots.held), len(slots.waiting))
	}
}
