package provision

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
)

func TestControlDeliveryRefusesRedirectsAndMalformedCompletions(t *testing.T) {
	request, node := registrationFixture(t)
	var forwarded atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, destination.URL, status)
			}))
			defer origin.Close()
			client := Client{BaseURL: origin.URL, AllowInsecureLocal: true, AccessClientID: "test-id", AccessClientSecret: "test-secret"}
			if _, err := client.RegisterBoot(t.Context(), request, node); err == nil {
				t.Fatal("followed Control redirect")
			}
		})
	}
	if forwarded.Load() != 0 {
		t.Fatal("redirect destination received a registration or credential")
	}
	for name, body := range map[string]string{
		"unknown field":  `{"status":"pending","node_id":"` + node + `","unrecognized":true}`,
		"trailing value": `{"status":"pending","node_id":"` + node + `"} {}`,
		"truncated":      `{"status":"pending"`,
		"oversized":      strings.Repeat(" ", maxResponseBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer origin.Close()
			client := Client{BaseURL: origin.URL, AllowInsecureLocal: true}
			if _, err := client.RegisterBoot(t.Context(), request, node); err == nil {
				t.Fatal("accepted malformed or oversized completion")
			}
		})
	}
}

const testNode = "amber-anchor-01"

func registrationFixture(t *testing.T) (BootRegistration, string) {
	t.Helper()
	return NewBootRegistration("7700d119-e111-4c67-bfeb-17e127c38100", boottest.Shared(t).Document, []byte("test CSR; server performs possession verification")), testNode
}

// readyReply is complete. What it holds is verified once the boot installs it.
func readyReply(node string) RegistrationResponse {
	return RegistrationResponse{
		Status: "ready", NodeID: node, Archive: json.RawMessage(`{"test":"verified separately"}`),
		CertificatePEM: "chain", Region: RegionUSVA, Settings: map[string]string{"DATABASE_SCHEMA": "public"},
		Secrets: json.RawMessage(`{"sealed":"opened by the node keys"}`),
	}
}

func TestRegistrationChallengeAndExactBootRetry(t *testing.T) {
	request, node := registrationFixture(t)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("CF-Access-Client-Id") != "public-test-id" || r.Header.Get("CF-Access-Client-Secret") != "public-test-secret" {
			t.Error("missing Access admission credential")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/fleet/registration/challenge" {
			json.NewEncoder(w).Encode(RegistrationChallenge{Challenge: strings.Repeat("1", 64), ExpiresAt: time.Now().Add(time.Minute)})
			return
		}
		if r.URL.Path != "/api/fleet/registration" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		got, err := io.ReadAll(r.Body)
		if want, _ := json.Marshal(request); err != nil || !bytes.Equal(got, want) {
			t.Error("boot retry changed request bytes")
		}
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusAccepted)
			json.NewEncoder(w).Encode(RegistrationResponse{Status: "pending", NodeID: node})
			return
		}
		json.NewEncoder(w).Encode(readyReply(node))
	}))
	defer server.Close()
	client := Client{BaseURL: server.URL, AllowInsecureLocal: true, AccessClientID: "public-test-id", AccessClientSecret: "public-test-secret"}
	if _, err := client.RegistrationChallenge(context.Background(), request.InstanceID); err != nil {
		t.Fatal(err)
	}
	pending, err := client.RegisterBoot(context.Background(), request, node)
	if err != nil || pending.Status != "pending" || pending.RetryAfter != 2*time.Minute {
		t.Fatalf("pending: %v, %v", pending, err)
	}
	ready, err := client.RegisterBoot(context.Background(), request, node)
	if err != nil || ready.Status != "ready" || calls != 2 {
		t.Fatalf("ready: %v, %v", ready, err)
	}
}

// verifyBootRequest checks a request's signatures apart from the Rust signer.
func verifyBootRequest(public reference.PublicKey, domain, node string, issued int64, encoded json.RawMessage) bool {
	var signature reference.Signature
	message := binary.BigEndian.AppendUint64(append([]byte(domain+node), 0), uint64(issued))
	return json.Unmarshal(encoded, &signature) == nil && public.Verify(message, signature) == nil
}

func TestCertificateRenewalCompletion(t *testing.T) {
	shared := boottest.Shared(t)
	keys, public := shared.Keys, shared.Public
	node := testNode
	for _, tc := range []struct {
		name       string
		retryAfter string
		response   BootCertificateResponse
		valid      bool
	}{
		{"pending", "5", BootCertificateResponse{Status: "pending", NodeID: node}, true},
		{"ready", "5", BootCertificateResponse{Status: "ready", NodeID: node, CertificatePEM: "public certificate; validated by installer"}, true},
		{"pending without a delay", "", BootCertificateResponse{Status: "pending", NodeID: node}, false},
		{"ready without a delay", "", BootCertificateResponse{Status: "ready", NodeID: node, CertificatePEM: "certificate"}, false},
		{"wrong owner", "5", BootCertificateResponse{Status: "ready", NodeID: "amber-anchor-02", CertificatePEM: "certificate"}, false},
		{"missing", "5", BootCertificateResponse{Status: "ready", NodeID: node}, false},
		{"premature", "5", BootCertificateResponse{Status: "pending", NodeID: node, CertificatePEM: "certificate"}, false},
		{"unknown", "5", BootCertificateResponse{Status: "other", NodeID: node}, false},
		{"oversized", "5", BootCertificateResponse{Status: "ready", NodeID: node, CertificatePEM: strings.Repeat("x", 32*1024+1)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/fleet/registration/certificate" {
					t.Error("wrong certificate endpoint")
				}
				var request struct {
					NodeID    string          `json:"node_id"`
					Issued    int64           `json:"issued_at_ms"`
					Signature json.RawMessage `json:"signature"`
					CSR       string          `json:"csr_der"`
				}
				body := json.NewDecoder(r.Body)
				body.DisallowUnknownFields()
				if err := body.Decode(&request); err != nil {
					t.Error(err)
				}
				if request.CSR != "AQ" {
					t.Error("renewal omitted or changed its CSR")
				}
				if request.NodeID != node || time.Since(time.UnixMilli(request.Issued)).Abs() > time.Minute ||
					!verifyBootRequest(public, "stogas.certificate-renewal.v1\x00", node, request.Issued, request.Signature) {
					t.Error("renewal was not signed by this node")
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				json.NewEncoder(w).Encode(tc.response)
			}))
			defer server.Close()
			client := Client{BaseURL: server.URL, AllowInsecureLocal: true}
			response, err := client.RenewBootCertificate(context.Background(), node, []byte{1}, keys)
			if (err == nil) != tc.valid || tc.valid && response.RetryAfter != 5*time.Second {
				t.Fatalf("valid=%v, response=%+v, error=%v", tc.valid, response, err)
			}
		})
	}
	if _, err := (Client{}).RenewBootCertificate(context.Background(), "", []byte{1}, keys); err == nil {
		t.Fatal("accepted absent node identity")
	}
	if _, err := (Client{}).RenewBootCertificate(context.Background(), node, []byte{1}, nil); err == nil {
		t.Fatal("renewed without node key")
	}
}

func TestRegistrationRejectsInconsistentCompletionAndUntrustedNames(t *testing.T) {
	request, node := registrationFixture(t)
	for _, retryAfter := range []string{"", "0", "-1", "soon", "Wed, 21 Oct 2026 07:28:00 GMT", "4294967296"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			json.NewEncoder(w).Encode(RegistrationResponse{Status: "pending", NodeID: node})
		}))
		client := Client{BaseURL: server.URL, AllowInsecureLocal: true}
		if _, err := client.RegisterBoot(context.Background(), request, node); err == nil {
			t.Fatalf("accepted pending reply with Retry-After %q", retryAfter)
		}
		server.Close()
	}
	ready := func(change func(*RegistrationResponse)) RegistrationResponse {
		response := readyReply(node)
		change(&response)
		return response
	}
	for name, response := range map[string]RegistrationResponse{
		"different node":       {Status: "pending", NodeID: node + "a"},
		"unknown status":       {Status: "approved", NodeID: node},
		"unnamed status":       {Status: "approved"},
		"unnamed archive":      {Status: "pending", Archive: json.RawMessage(`{}`)},
		"pending archive":      {Status: "pending", NodeID: node, Archive: json.RawMessage(`{}`)},
		"pending certificate":  {Status: "pending", NodeID: node, CertificatePEM: "chain"},
		"pending region":       {Status: "pending", NodeID: node, Region: RegionUSVA},
		"pending settings":     {Status: "pending", NodeID: node, Settings: map[string]string{"DATABASE_SCHEMA": "public"}},
		"pending secrets":      {Status: "pending", NodeID: node, Secrets: json.RawMessage(`{}`)},
		"ready unnamed":        ready(func(r *RegistrationResponse) { r.NodeID = "" }),
		"ready no archive":     ready(func(r *RegistrationResponse) { r.Archive = nil }),
		"ready null archive":   ready(func(r *RegistrationResponse) { r.Archive = json.RawMessage(`null`) }),
		"ready no certificate": ready(func(r *RegistrationResponse) { r.CertificatePEM = "" }),
		"ready no region":      ready(func(r *RegistrationResponse) { r.Region = "" }),
		"ready another region": ready(func(r *RegistrationResponse) { r.Region = "unregistered-region" }),
		"ready no settings":    ready(func(r *RegistrationResponse) { r.Settings = nil }),
		"ready no secrets":     ready(func(r *RegistrationResponse) { r.Secrets = nil }),
		"ready null secrets":   ready(func(r *RegistrationResponse) { r.Secrets = json.RawMessage(`null`) }),
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", "5")
				json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			client := Client{BaseURL: server.URL, AllowInsecureLocal: true}
			if _, err := client.RegisterBoot(context.Background(), request, node); err == nil {
				t.Fatal("accepted inconsistent completion")
			}
		})
	}
}

func TestRegistrationWaitsWhileControlCannotVerifyTheBoot(t *testing.T) {
	request, node := registrationFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"pending"}`))
	}))
	defer server.Close()
	client := Client{BaseURL: server.URL, AllowInsecureLocal: true}
	// A boot that could not appraise itself does not know its node either.
	for _, expected := range []string{node, ""} {
		pending, err := client.RegisterBoot(t.Context(), request, expected)
		if err != nil || pending.NodeID != expected || pending.RetryAfter != 5*time.Second {
			t.Fatalf("expected node %q: %+v, %v", expected, pending, err)
		}
	}
}

func TestRegistrationRejectsInvalidLocalInputsBeforeSending(t *testing.T) {
	request, node := registrationFixture(t)
	client := Client{BaseURL: "https://unreachable.invalid"}
	for _, change := range []func(*BootRegistration){
		func(v *BootRegistration) { v.InstanceID = "not-an-instance" },
		func(v *BootRegistration) { v.CSRDER += "=" },
		func(v *BootRegistration) { v.CSRDER = strings.Repeat("A", 21847) },
		func(v *BootRegistration) { v.Boot = json.RawMessage(`{`) },
	} {
		altered := request
		change(&altered)
		if _, err := client.RegisterBoot(context.Background(), altered, node); err == nil {
			t.Fatal("accepted invalid local boot")
		}
	}
}

func TestRegistrationCancellationAndTypedFailure(t *testing.T) {
	request, node := registrationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cancel(); <-release }))
	defer func() { close(release); server.Close() }()
	client := Client{BaseURL: server.URL, AllowInsecureLocal: true}
	if _, err := client.RegisterBoot(ctx, request, node); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	failure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		w.Write([]byte(`{"error":"challenge_expired"}`))
	}))
	defer failure.Close()
	client.BaseURL = failure.URL
	_, err := client.RegisterBoot(context.Background(), request, node)
	var responseError *HTTPResponseError
	if !errors.As(err, &responseError) || responseError.Code != "challenge_expired" {
		t.Fatalf("typed failure: %v", err)
	}
}

func TestRegistrationChallengeRejectsExpiredAndNoncanonicalValues(t *testing.T) {
	for name, response := range map[string]RegistrationChallenge{
		"expired":        {Challenge: strings.Repeat("1", 64), ExpiresAt: time.Now().Add(-time.Second)},
		"missing expiry": {Challenge: strings.Repeat("1", 64)},
		"uppercase":      {Challenge: strings.Repeat("A", 64), ExpiresAt: time.Now().Add(time.Minute)},
		"short":          {Challenge: "11", ExpiresAt: time.Now().Add(time.Minute)},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(response) }))
			defer server.Close()
			client := Client{BaseURL: server.URL, AllowInsecureLocal: true}
			if _, err := client.RegistrationChallenge(context.Background(), "7700d119-e111-4c67-bfeb-17e127c38100"); err == nil {
				t.Fatal("accepted invalid challenge")
			}
		})
	}
}

func TestRegistrationAcknowledgementBindsPurposeAndNode(t *testing.T) {
	shared := boottest.Shared(t)
	keys, public := shared.Keys, shared.Public
	node := testNode
	for _, status := range []string{"complete", "pending", "wrong-node"} {
		t.Run(status, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/fleet/registration/complete" {
					t.Error("wrong completion endpoint")
				}
				var request bootRequest
				body := json.NewDecoder(r.Body)
				body.DisallowUnknownFields()
				if err := body.Decode(&request); err != nil {
					t.Error(err)
					return
				}
				if request.NodeID != node || !verifyBootRequest(public, "stogas.registration-complete.v1\x00", node, request.IssuedAtMS, request.Signature) {
					t.Error("invalid completion signature")
				}
				responseNode := node
				if status == "wrong-node" {
					responseNode = "amber-anchor-99"
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"status": status, "node_id": responseNode})
			}))
			defer server.Close()
			err := (Client{BaseURL: server.URL, AllowInsecureLocal: true}).CompleteBootRegistration(t.Context(), node, keys)
			if (err == nil) != (status == "complete") {
				t.Fatalf("completion result: %v", err)
			}
		})
	}
}

// A retried registration must not wait on an HTTP/2 connection that stopped answering.
func TestDefaultClientChecksItsHTTP2Connections(t *testing.T) {
	if transport, ok := defaultClient.Transport.(*http.Transport); !ok || transport.HTTP2 == nil || transport.HTTP2.SendPingTimeout == 0 {
		t.Fatal("the Control client does not check its HTTP/2 connections")
	}
}
