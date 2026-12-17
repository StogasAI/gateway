package stogas

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// A project's list and the older list, as Azure answered them on December 17, 2026, with an entry
// that no target can hold.
const (
	azureProjectList = `{"value":[
		{"name":"gpt-5.6-sol","type":"ModelDeployment","modelName":"gpt-5.6-sol","modelVersion":"2026-07-09","modelPublisher":"OpenAI","sku":{"name":"GlobalStandard","capacity":50}},
		{"name":"mistral-large-3","type":"ModelDeployment","modelName":"Mistral-Large-3","modelVersion":"1","modelPublisher":"Mistral AI","sku":{"name":"GlobalStandard","capacity":1}},
		{"name":"","modelName":"gpt-5.6-luna","modelVersion":"1","modelPublisher":"OpenAI","sku":{"name":"GlobalStandard"}}
	]}`
	azureLegacyList = `{"data":[
		{"id":"gpt-5.6-sol","model":"gpt-5.6-sol","owner":"organization-owner","scale_settings":{"scale_type":"standard"},"status":"succeeded"},
		{"id":"no-model","model":"","status":"succeeded"}
	],"object":"list"}`
)

type azureListServer struct {
	mu       sync.Mutex
	requests []*http.Request
	answer   func(*http.Request) (int, string)
}

func newAzureListServer(t *testing.T, answer func(*http.Request) (int, string)) (*httptest.Server, *azureListServer) {
	t.Helper()
	state := &azureListServer{answer: answer}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = r.Header.Get("X-Test-Host")
		state.mu.Lock()
		state.requests = append(state.requests, r.Clone(context.Background()))
		state.mu.Unlock()
		status, body := state.answer(r)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server, state
}

func (s *azureListServer) seen() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.requests...)
}

const azureListKey = `{"apiKey":"azure-api-key","schema":"stogas.azure-byok.v1"}`

func TestListAzureDeploymentsReadsEitherListWithTheCredentialsSignIn(t *testing.T) {
	server, state := newAzureListServer(t, func(r *http.Request) (int, string) {
		if strings.HasPrefix(r.URL.Path, "/api/projects/") {
			return http.StatusOK, azureProjectList
		}
		return http.StatusOK, azureLegacyList
	})
	checker := newTestByokChecker(server, nil, time.Now())
	signIn := &fakeAzureSignIn{}
	checker.azure = signIn
	ctx := context.Background()
	foundry := &billing.CloudTarget{Endpoint: "https://stogas-east.services.ai.azure.com", StorageLocation: "US", InstantProject: "proj default"}

	// A project's list names versions, publishers and SKUs, and drops what no target can hold.
	list, err := checker.listAzureDeployments(ctx, testOrganizationID, azureListKey, foundry)
	if err != nil {
		t.Fatal(err)
	}
	if got := encodeJSON(t, list); got != `{"deployments":[`+
		`{"name":"gpt-5.6-sol","model":"gpt-5.6-sol","version":"2026-07-09","format":"OpenAI","sku":"GlobalStandard"},`+
		`{"name":"mistral-large-3","model":"Mistral-Large-3","version":"1","format":"Mistral AI","sku":"GlobalStandard"}],`+
		`"detailed":true,"message":null}` {
		t.Fatalf("project list = %s", got)
	}
	request := state.seen()[0]
	if request.Host != "stogas-east.services.ai.azure.com" || request.URL.EscapedPath() != "/api/projects/proj%20default/deployments" ||
		request.URL.RawQuery != "api-version=v1" || request.Header.Get("api-key") != "azure-api-key" || request.Header.Get("Authorization") != "" {
		t.Fatalf("project request = %s %s %v", request.Host, request.URL, request.Header)
	}

	// Without a project, the older list names only each deployment's model. An application sends
	// its token, which it gets for Azure's data plane.
	classic := &billing.CloudTarget{Endpoint: "https://stogas-east.openai.azure.com", StorageLocation: "US"}
	list, err = checker.listAzureDeployments(ctx, testOrganizationID, storedTestApp, classic)
	if err != nil {
		t.Fatal(err)
	}
	if got := encodeJSON(t, list); got != `{"deployments":[{"name":"gpt-5.6-sol","model":"gpt-5.6-sol","version":null,"format":null,"sku":null}],"detailed":false,"message":null}` {
		t.Fatalf("older list = %s", got)
	}
	request = state.seen()[1]
	if request.URL.Path != "/openai/deployments" || request.URL.RawQuery != "api-version=2022-12-01" ||
		request.Header.Get("Authorization") != "Bearer azure-token" || request.Header.Get("api-key") != "" {
		t.Fatalf("older request = %s %v", request.URL, request.Header)
	}
	if len(signIn.calls) != 1 || signIn.calls[0].Scope != azureDataScope || signIn.calls[0].OrganizationID != testOrganizationID {
		t.Fatalf("sign-ins = %+v", signIn.calls)
	}
}

func TestListAzureDeploymentsReportsAzuresRefusal(t *testing.T) {
	status := http.StatusOK
	// Azure answers a refusal with an error, and a success here with a page that is not JSON.
	server, state := newAzureListServer(t, func(*http.Request) (int, string) {
		if status == http.StatusOK {
			return status, "<html>"
		}
		return status, `{"error":{"code":"x"}}`
	})
	checker := newTestByokChecker(server, nil, time.Now())
	signIn := &fakeAzureSignIn{}
	checker.azure = signIn
	ctx := context.Background()
	classic := &billing.CloudTarget{Endpoint: "https://stogas-east.openai.azure.com", StorageLocation: "US"}
	foundry := &billing.CloudTarget{Endpoint: "https://stogas-east.services.ai.azure.com", StorageLocation: "US", InstantProject: "missing"}

	for _, test := range []struct {
		name, secret string
		target       *billing.CloudTarget
		status       int
		want         string
	}{
		{"a key that the resource does not know", azureListKey, classic, http.StatusUnauthorized, azureKeyRejected},
		{"a key that the resource refuses", azureListKey, classic, http.StatusForbidden, azureKeyRefused},
		{"an application without a role", storedTestApp, classic, http.StatusForbidden, azureAppRefused},
		{"an application that Azure refuses", storedTestApp, classic, http.StatusUnauthorized, azureAppRefused},
		{"a project that the resource lacks", azureListKey, foundry, http.StatusNotFound, "Azure has no project named missing at this endpoint. Check the Instant project."},
		{"a resource without the older list", azureListKey, classic, http.StatusNotFound, azureDeploymentsUnlisted},
		{"a list that is not JSON", azureListKey, classic, http.StatusOK, azureDeploymentsUnlisted},
		{"Azure's failure", azureListKey, classic, http.StatusServiceUnavailable, byokUnavailable("azure")},
	} {
		status = test.status
		list, err := checker.listAzureDeployments(ctx, testOrganizationID, test.secret, test.target)
		if err != nil || len(list.Deployments) != 0 || list.Message == nil || *list.Message != test.want {
			t.Fatalf("%s: %+v, %v", test.name, list, err)
		}
	}

	// A sign-in that Entra refuses reaches no resource.
	before := len(state.seen())
	signIn.err = fmt.Errorf("%w: refused", azureauth.ErrCredential)
	if list, err := checker.listAzureDeployments(ctx, testOrganizationID, storedTestApp, classic); err != nil || *list.Message != azureAppRejected {
		t.Fatalf("refused sign-in: %+v, %v", list, err)
	}
	if list, err := checker.listAzureDeployments(ctx, testOrganizationID, "not a credential", classic); err != nil || *list.Message != invalidStoredSecret("azure") {
		t.Fatalf("invalid secret: %+v, %v", list, err)
	}
	// A credential whose endpoint no target can use is our failure.
	if _, err := checker.listAzureDeployments(ctx, testOrganizationID, azureListKey, &billing.CloudTarget{Endpoint: "https://example.com"}); !errors.Is(err, billing.ErrStoredByokTarget) {
		t.Fatalf("unusable endpoint: %v", err)
	}
	if len(state.seen()) != before {
		t.Fatal("a list that cannot run reached Azure")
	}
}

// Azure's next page goes only to the same endpoint, so the sign-in goes nowhere else, and a list
// stops at the most targets that a credential states.
func TestListAzureDeploymentsFollowsPagesAtTheEndpointOnly(t *testing.T) {
	page := func(from, count int, next string) string {
		entries := make([]string, count)
		for index := range entries {
			entries[index] = fmt.Sprintf(`{"name":"d-%d","modelName":"gpt-5.6-sol","modelVersion":"2026-07-09","modelPublisher":"OpenAI","sku":{"name":"GlobalStandard"}}`, from+index)
		}
		return `{"value":[` + strings.Join(entries, ",") + `],"nextLink":"` + next + `"}`
	}
	server, state := newAzureListServer(t, func(r *http.Request) (int, string) {
		switch r.URL.Query().Get("page") {
		case "":
			return http.StatusOK, page(0, 2, "https://stogas-east.services.ai.azure.com/api/projects/p/deployments?api-version=v1&page=2")
		case "2":
			return http.StatusOK, page(2, 1, "https://attacker.example/api/projects/p/deployments?page=3")
		}
		return http.StatusOK, page(0, 0, "")
	})
	checker := newTestByokChecker(server, nil, time.Now())
	foundry := &billing.CloudTarget{Endpoint: "https://stogas-east.services.ai.azure.com", StorageLocation: "US", InstantProject: "p"}
	list, err := checker.listAzureDeployments(context.Background(), testOrganizationID, azureListKey, foundry)
	if err != nil || len(list.Deployments) != 3 || list.Message != nil {
		t.Fatalf("paged list = %+v, %v", list, err)
	}
	for _, request := range state.seen() {
		if request.Host != "stogas-east.services.ai.azure.com" {
			t.Fatalf("a page went to %s", request.Host)
		}
	}

	state.answer = func(r *http.Request) (int, string) {
		return http.StatusOK, page(0, azureListedDeploymentsLimit+5, "")
	}
	list, err = checker.listAzureDeployments(context.Background(), testOrganizationID, azureListKey, foundry)
	if err != nil || len(list.Deployments) != azureListedDeploymentsLimit || list.Message == nil || *list.Message != azureDeploymentsCut {
		t.Fatalf("long list = %d deployments, %v, %v", len(list.Deployments), list.Message, err)
	}
}

// Control's list of a stored credential's deployments reads the credential from the database, and
// only for a grant of that use and an Azure credential.
func TestListStoredAzureDeploymentsNeedsItsGrant(t *testing.T) {
	server, _ := newAzureListServer(t, func(*http.Request) (int, string) { return http.StatusOK, azureLegacyList })
	checker := newTestByokChecker(server, nil, time.Now())
	grant := storedTestGrant("azure", billing.StoredByokDeployments)
	store := &fakeStoredTarget{fakeStoredOpener: fakeStoredOpener{secret: azureListKey}, target: billing.ByokCheckTarget{
		Provider: "azure", EncryptedSecret: "sealed",
		Target: &billing.CloudTarget{Endpoint: "https://stogas-east.openai.azure.com", StorageLocation: "US"},
	}}
	list, err := listStoredAzureDeployments(context.Background(), store, checker, grant)
	if err != nil || len(list.Deployments) != 1 || store.opened != 1 {
		t.Fatalf("list = %+v, %v; opened %d", list, err, store.opened)
	}
	for name, other := range map[string]*billing.StoredByokGrant{
		"a check grant":            storedTestGrant("azure", billing.StoredByokCheck),
		"another provider's grant": storedTestGrant("openai", billing.StoredByokDeployments),
		"no grant":                 nil,
	} {
		if _, err := listStoredAzureDeployments(context.Background(), store, checker, other); !errors.Is(err, billing.ErrStoredByokGrant) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	unreadable := *store
	unreadable.target.EncryptedSecret = "other"
	if _, err := listStoredAzureDeployments(context.Background(), &unreadable, checker, grant); !errors.Is(err, billing.ErrStoredByokSecret) {
		t.Fatalf("unreadable secret: %v", err)
	}
}

type fakeStoredTarget struct {
	fakeStoredOpener
	target billing.ByokCheckTarget
}

func (s *fakeStoredTarget) StoredByokCheckTarget(context.Context, *billing.StoredByokGrant) (*billing.ByokCheckTarget, error) {
	target := s.target
	return &target, nil
}
