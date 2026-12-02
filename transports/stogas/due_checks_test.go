package stogas

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

var dueCheckStartedAt = time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)

// fakeDueChecks is the database: the credentials whose checks are due, which a claim takes, and what
// the checks recorded.
type fakeDueChecks struct {
	mu          sync.Mutex
	due         map[string]bool
	claims      int
	recorded    map[string]string
	discoveries map[string]*billing.AzureDiscoveryResult
	ours        []string
	record      error
}

func newFakeDueChecks() *fakeDueChecks {
	return &fakeDueChecks{due: map[string]bool{}, recorded: map[string]string{}, discoveries: map[string]*billing.AzureDiscoveryResult{}}
}

func (s *fakeDueChecks) ClaimByokCheck(_ context.Context, target *billing.ByokCheckTarget) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims++
	if !s.due[target.Grant.ByokID] {
		return false, nil
	}
	s.due[target.Grant.ByokID] = false
	target.StartedAt = dueCheckStartedAt
	return true, nil
}

func (s *fakeDueChecks) RecordByokCheck(_ context.Context, target *billing.ByokCheckTarget, failure string, discovery *billing.AzureDiscoveryResult) (*billing.ByokCheckRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.record != nil {
		return nil, s.record
	}
	s.recorded[target.Grant.ByokID] = failure
	s.discoveries[target.Grant.ByokID] = discovery
	return &billing.ByokCheckRecord{CheckedAt: time.Now()}, nil
}

func (s *fakeDueChecks) RecordByokCheckFailure(_ context.Context, target *billing.ByokCheckTarget) (*billing.ByokCheckRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ours = append(s.ours, target.Grant.ByokID)
	return &billing.ByokCheckRecord{CheckedAt: time.Now()}, nil
}

// dueAuthorization is a request's hold of a credential whose check is due.
func dueAuthorization(store *fakeDueChecks, provider, secret string) *billing.Authorization {
	store.mu.Lock()
	defer store.mu.Unlock()
	id := fmt.Sprintf("0196f0f4-0000-7000-8000-%012d", len(store.due)+1)
	store.due[id] = true
	return &billing.Authorization{
		OrganizationID: testOrganizationID, ProviderKey: provider, UpstreamByok: id, UpstreamByokSecret: secret,
		UpstreamByokEnvelope: "sealed", UpstreamByokStored: true, CheckDue: true,
	}
}

// A request's check of its credential checks it as a member's check does, and records the result
// with the request's secret.
func TestDueCheckRecordsWhatTheProviderAnswered(t *testing.T) {
	status := http.StatusOK
	server, seen := byokCheckTestServer(t, &status)
	for code, want := range map[int]string{
		http.StatusOK:                 "",
		http.StatusUnauthorized:       byokRejected("openai"),
		http.StatusServiceUnavailable: byokUnavailable("openai"),
	} {
		status = code
		store := newFakeDueChecks()
		checks := newDueChecks(context.Background(), store, newTestByokChecker(server, nil, dueCheckStartedAt))
		authorization := dueAuthorization(store, "openai", "sk-stored")
		checks.start(authorization)
		checks.wait()
		if failure, recorded := store.recorded[authorization.UpstreamByok]; !recorded || failure != want || len(store.ours) != 0 {
			t.Fatalf("status %d recorded %q", code, store.recorded)
		}
	}
	if r := seen()[len(seen())-1]; r.path != "/v1/models" || r.header.Get("Authorization") != "Bearer sk-stored" {
		t.Fatalf("the provider got %+v", r)
	}

	// A stored secret that is not its provider's credential is the member's to replace, and a
	// customer-encrypted one's to encrypt again.
	for stored, want := range map[bool]string{true: invalidStoredSecret("openai"), false: invalidByokSecret("openai")} {
		store := newFakeDueChecks()
		checks := newDueChecks(context.Background(), store, newTestByokChecker(server, nil, dueCheckStartedAt))
		authorization := dueAuthorization(store, "openai", "sk stored")
		authorization.UpstreamByokStored = stored
		checks.start(authorization)
		checks.wait()
		if store.recorded[authorization.UpstreamByok] != want {
			t.Fatalf("stored %t: an invalid secret recorded %q", stored, store.recorded)
		}
	}

	// A stored secret that cannot serve the target stored beside it is our failure: the check
	// reaches no provider and records only that it failed.
	before := len(seen())
	store := newFakeDueChecks()
	checks := newDueChecks(context.Background(), store, newTestByokChecker(server, nil, dueCheckStartedAt))
	mismatched := dueAuthorization(store, "aws", awsIAMSecret(t, "us-east-1", ""))
	mismatched.UpstreamByokTarget = &billing.CloudTarget{Hosting: []string{"amazon"}, Region: "eu-west-1"}
	checks.start(mismatched)
	checks.wait()
	if len(store.recorded) != 0 || len(store.ours) != 1 || len(seen()) != before {
		t.Fatalf("recorded %q and our failures %q", store.recorded, store.ours)
	}

	// A credential that changed while the check ran keeps the newer result, and a check that the
	// gateway stops records nothing, so the check is due again when the claim ends.
	stopped, stop := context.WithCancel(context.Background())
	stop()
	for name, test := range map[string]struct {
		record error
		ctx    context.Context
	}{
		"changed": {billing.ErrByokCheckChanged, context.Background()},
		"stopped": {nil, stopped},
	} {
		store := newFakeDueChecks()
		store.record = test.record
		checks := newDueChecks(test.ctx, store, newTestByokChecker(server, nil, dueCheckStartedAt))
		checks.start(dueAuthorization(store, "openai", "sk-stored"))
		checks.wait()
		if len(store.recorded) != 0 || len(store.ours) != 0 {
			t.Fatalf("%s: recorded %q and our failures %q", name, store.recorded, store.ours)
		}
	}
}

// An Azure credential's check discovers its account's targets from the database's time and records
// them. A missing data role keeps the targets and says why requests fail, and a failure records no
// discovery, so the credential keeps the targets of the last one.
func TestDueCheckDiscoversAzureTargets(t *testing.T) {
	status := http.StatusOK
	server, _ := byokCheckTestServer(t, &status)
	for _, test := range []struct {
		name       string
		signIn     *fakeAzureSignIn
		want       string
		discovered bool
	}{
		{"named-deployments", &fakeAzureSignIn{}, "", true},
		{"no-data-role", &fakeAzureSignIn{}, azureRoleMissing, true},
		{"account-denied", &fakeAzureSignIn{}, azureAccountDenied, false},
		{"account-outage", &fakeAzureSignIn{}, azureDiscoveryUnavailable, false},
		{"named-deployments", &fakeAzureSignIn{err: azureauth.ErrCredential}, azureAppRejected, false},
	} {
		entry := azureDiscoveryCaseNamed(t, test.name)
		_, client := serveAzureDiscoveryCase(t, entry)
		store := newFakeDueChecks()
		checker := newTestByokChecker(server, nil, dueCheckStartedAt)
		checker.arm, checker.azure = client, test.signIn
		checks := newDueChecks(context.Background(), store, checker)
		authorization := dueAuthorization(store, "azure", storedTestApp)
		authorization.AzureAccountID = entry.AccountID
		checks.start(authorization)
		checks.wait()
		failure, recorded := store.recorded[authorization.UpstreamByok]
		discovery := store.discoveries[authorization.UpstreamByok]
		if !recorded || failure != test.want || (discovery != nil) != test.discovered {
			t.Fatalf("%s: recorded %q", test.name, store.recorded)
		}
		if !test.discovered {
			continue
		}
		var bindings []azureDiscoveredBinding
		if err := json.Unmarshal(discovery.Bindings, &bindings); err != nil {
			t.Fatal(err)
		}
		assertSameJSON(t, test.name+" bindings", bindings, entry.Outcome.Result.Bindings)
	}
}

// Requests start a check only when their hold found it due, one at a time for each credential, and
// at most dueCheckLimit at once on a gateway. A request that finds no free slot starts nothing, and
// the check stays due for a later request.
func TestDueChecksRunBesideRequests(t *testing.T) {
	var mu sync.Mutex
	running, most := 0, 0
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		<-release
		mu.Lock()
		running--
		mu.Unlock()
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(server.Close)
	store := newFakeDueChecks()
	checks := newDueChecks(context.Background(), store, newTestByokChecker(server, nil, dueCheckStartedAt))

	// Nothing starts for a managed account, or for a credential whose check is not due.
	checks.start(&billing.Authorization{UpstreamByok: billing.ManagedUpstreamByok, CheckDue: true})
	notDue := dueAuthorization(store, "openai", "sk-stored")
	notDue.CheckDue = false
	checks.start(notDue)
	checks.start(nil)

	authorizations := make([]*billing.Authorization, dueCheckLimit+1)
	for i := range authorizations {
		authorizations[i] = dueAuthorization(store, "openai", "sk-stored")
	}
	for _, authorization := range authorizations {
		// Every request of a credential finds the same due check while the first one runs.
		checks.start(authorization)
		checks.start(authorization)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		mu.Lock()
		busy := running
		mu.Unlock()
		if busy == dueCheckLimit {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d checks run, want %d", busy, dueCheckLimit)
		}
	}
	close(release)
	checks.wait()
	last := authorizations[dueCheckLimit].UpstreamByok
	if most != dueCheckLimit || store.claims != dueCheckLimit || len(store.recorded) != dueCheckLimit || !store.due[last] {
		t.Fatalf("ran %d at once, claimed %d, recorded %d, last still due %t", most, store.claims, len(store.recorded), store.due[last])
	}
	// A later request starts the check that stayed due.
	checks.start(authorizations[dueCheckLimit])
	checks.wait()
	if _, recorded := store.recorded[last]; !recorded {
		t.Fatal("the check that stayed due never ran")
	}
}
