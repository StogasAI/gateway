package chutese2ee

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/retry"
	"github.com/maximhq/bifrost/transports/stogas/tee"
	"github.com/valyala/fasthttp"
)

func TestTransportEncryptsAndTargetsVerifiedInstance(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	var invokeCalls atomic.Int32
	caller, stopWaiting := context.WithCancel(t.Context())
	defer stopWaiting()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != invocationPath {
			response.WriteHeader(http.StatusTooManyRequests)
			return
		}
		invokeCalls.Add(1)
		stopWaiting()
		if request.URL.Path != invocationPath || request.Method != http.MethodPost {
			t.Errorf("invoke request = %s %s", request.Method, request.URL.Path)
		}
		wantHeaders := map[string]string{
			"Authorization":            "Bearer managed-key",
			"Content-Type":             "application/octet-stream",
			"X-Chute-Id":               testChuteID,
			"X-Instance-Id":            testInstanceID,
			"X-E2E-Nonce":              strings.Repeat("T", 32),
			"X-E2E-Stream":             "false",
			"X-E2E-Path":               "/v1/chat/completions",
			"X-E2EE-Usage-Passthrough": "false",
		}
		for name, want := range wantHeaders {
			if got := request.Header.Get(name); got != want {
				t.Errorf("header %s = %q, want %q", name, got, want)
			}
		}
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Errorf("read encrypted request: %v", readErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		if bytes.Contains(body, []byte("private prompt")) {
			t.Error("outer request contains plaintext prompt")
		}
		object, decryptErr := decryptRequestObjectForTest(instanceKey, body)
		if decryptErr != nil {
			t.Errorf("decrypt request: %v", decryptErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		var responsePublicKey string
		if decodeErr := json.Unmarshal(object["e2e_response_pk"], &responsePublicKey); decodeErr != nil {
			t.Errorf("decode response public key: %v", decodeErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		response.Header().Set("Content-Type", "application/octet-stream")
		_, _ = response.Write(encryptUnaryResponseForTest(t, responsePublicKey, []byte(`{"id":"private-response","choices":[],"usage":{"total_tokens":3}}`)))
	}))
	defer server.Close()

	transport := transportWithPoolForTest(
		t,
		server.URL,
		instanceKey,
		strings.Repeat("T", 32),
		strings.Repeat("U", 32),
		strings.Repeat("V", 32),
		strings.Repeat("W", 32),
		strings.Repeat("X", 32),
	)
	defer transport.Close()
	// Keep the test limited to the single-use invocation. Background ticket
	// replenishment has its own retry tests and can use the same test origin.
	transport.pools.mu.Lock()
	transport.pools.warming[testChuteID] = true
	transport.pools.mu.Unlock()
	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.Header.SetMethod(http.MethodPost)
	request.Header.SetContentType("application/json")
	request.Header.Set("Authorization", "Bearer managed-key")
	request.SetRequestURI("http://provider.invalid/v1/chat/completions")
	request.SetBodyString(`{"model":"upstream-model","messages":[{"role":"user","content":"private prompt"}]}`)

	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	defer ctx.Cancel()
	SetInvocation(ctx, testModelTarget, 3, func() bool { return caller.Err() == nil })
	if err := transport.DoRequestWithContext(ctx, request, response); err != nil {
		t.Fatal(err)
	}
	instance := InvocationInstance(ctx)
	digest := sha256.Sum256(instanceKey.EncapsulationKey().Bytes())
	if instance.ID != testInstanceID || instance.EncryptionKeySHA256 != hex.EncodeToString(digest[:]) ||
		instance.MeasurementSHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("the record differs from the selected instance: %v", instance)
	}
	if InvocationInstance(t.Context()) != (Instance{}) {
		t.Fatal("an instance leaked across contexts")
	}
	if NotSent(ctx) {
		t.Fatal("dispatched request reported as unsent")
	}
	if response.StatusCode() != http.StatusOK {
		t.Fatalf("response status = %d, body=%s", response.StatusCode(), response.Body())
	}
	if got := string(response.Body()); got != `{"id":"private-response","choices":[],"usage":{"total_tokens":3}}` {
		t.Fatalf("decrypted response = %s", got)
	}
	if ctx.Err() != nil || caller.Err() == nil {
		t.Fatalf("provider context = %v, stopped caller = %v", ctx.Err(), caller.Err())
	}
	if invokeCalls.Load() != 1 {
		t.Fatalf("invoke calls = %d", invokeCalls.Load())
	}
	if snapshot := transport.Diagnostics(); len(snapshot.Chutes) != 1 || snapshot.Chutes[0].UsableTickets != 4 ||
		snapshot.Chutes[0].Tickets.Reserved != 1 || snapshot.Chutes[0].ManagedTicketsReserved != 1 {
		t.Fatalf("unexpected diagnostics: %#v", snapshot)
	}
}

func TestTransportEncryptedStreamOwnsCredentialAndNeverReplays(t *testing.T) {
	for _, outcome := range []string{"complete", "truncated", "provider error"} {
		t.Run(outcome, func(t *testing.T) {
			instanceKey, err := mlkem.GenerateKey768()
			if err != nil {
				t.Fatal(err)
			}
			var invokes atomic.Int32
			caller, stopWaiting := context.WithCancel(t.Context())
			defer stopWaiting()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != invocationPath {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				invokes.Add(1)
				stopWaiting()
				if r.Header.Get("X-E2E-Stream") != "true" {
					t.Error("stream invocation was not marked encrypted streaming")
				}
				if outcome == "provider error" {
					w.Header().Set("Retry-After", "2")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":{"code":"upstream_failed"}}`)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				object, err := decryptRequestObjectForTest(instanceKey, body)
				if err != nil {
					t.Error(err)
					return
				}
				var encodedKey string
				if err := json.Unmarshal(object["e2e_response_pk"], &encodedKey); err != nil {
					t.Error(err)
					return
				}
				keyBytes, err := base64.StdEncoding.DecodeString(encodedKey)
				if err != nil {
					t.Error(err)
					return
				}
				publicKey, err := mlkem.NewEncapsulationKey768(keyBytes)
				if err != nil {
					t.Error(err)
					return
				}
				shared, ciphertext := publicKey.Encapsulate()
				streamKey, err := deriveKey(shared, ciphertext, streamKeyInfo)
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, sseEnvelopeForTest(t, map[string]any{"e2e_init": base64.StdEncoding.EncodeToString(ciphertext)}))
				_, _ = io.WriteString(w, sseEnvelopeForTest(t, map[string]any{"e2e": encryptStreamEventForTest(t, streamKey, `data: {"choices":[],"usage":{"total_tokens":3}}`)}))
				if outcome == "complete" {
					_, _ = io.WriteString(w, sseEnvelopeForTest(t, map[string]any{"e2e": encryptStreamEventForTest(t, streamKey, "data: [DONE]\n\n")}))
					// Authenticated completion must close without leaking outer framing.
					_, _ = io.WriteString(w, "data: [DONE]\n\n")
				}
			}))
			defer server.Close()
			transport := transportWithPoolForTest(t, server.URL, instanceKey, strings.Repeat("T", 32))
			defer transport.Close()
			transport.pools.mu.Lock()
			transport.pools.warming[testChuteID] = true
			transport.pools.mu.Unlock()
			request := fasthttp.AcquireRequest()
			response := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseRequest(request)
			defer fasthttp.ReleaseResponse(response)
			request.SetRequestURI("http://provider.invalid/v1/chat/completions")
			request.Header.SetMethod(http.MethodPost)
			request.Header.Set("Authorization", "Bearer managed-key")
			request.SetBodyString(`{"model":"upstream-model","stream":true,"messages":[{"role":"user","content":"private prompt"}]}`)
			ctx := schemas.NewBifrostContext(t.Context(), time.Now().Add(2*time.Second))
			defer ctx.Cancel()
			SetInvocation(ctx, testModelTarget, 3, func() bool { return caller.Err() == nil })
			if err := transport.DoRequestWithContext(ctx, request, response); err != nil {
				t.Fatal(err)
			}
			if ctx.Err() != nil || caller.Err() == nil {
				t.Fatalf("provider context = %v, stopped caller = %v", ctx.Err(), caller.Err())
			}
			if outcome == "provider error" {
				if response.StatusCode() != http.StatusServiceUnavailable || string(response.Header.Peek("Retry-After")) != "2" || string(response.Body()) != `{"error":{"code":"upstream_failed"}}` {
					t.Fatalf("provider error changed: %s", response)
				}
			} else {
				transport.credentialsMu.Lock()
				active := transport.managedCredential.active
				transport.credentialsMu.Unlock()
				if active != 1 {
					t.Fatalf("live stream holds %d credentials, want 1", active)
				}
				plaintext, readErr := io.ReadAll(response.BodyStream())
				want := "data: {\"choices\":[],\"usage\":{\"total_tokens\":3}}\n\n"
				if outcome == "complete" {
					want += "data: [DONE]\n\n"
					if readErr != nil {
						t.Fatal(readErr)
					}
				} else if !errors.Is(readErr, ErrInvalidE2EEResponse) {
					t.Fatalf("truncated encrypted stream = %v, want authenticated completion failure", readErr)
				}
				if string(plaintext) != want {
					t.Fatalf("decrypted stream = %q, want %q", plaintext, want)
				}
			}
			transport.credentialsMu.Lock()
			active := transport.managedCredential.active
			transport.credentialsMu.Unlock()
			if active != 0 || invokes.Load() != 1 {
				t.Fatalf("terminal stream retains %d credentials or replays inference: calls=%d", active, invokes.Load())
			}
			wantFailures := uint64(0)
			if outcome == "truncated" {
				wantFailures = 1
			}
			if snapshot := transport.Diagnostics(); len(snapshot.Chutes) != 1 || snapshot.Chutes[0].ProtocolFailures != wantFailures {
				t.Fatalf("stream protocol failure count changed: %#v", snapshot)
			}
		})
	}
}

func TestStreamErrorResponseBodyBound(t *testing.T) {
	for _, test := range []struct {
		name      string
		reader    io.Reader
		valid     bool
		wantBytes int
	}{
		{"empty", strings.NewReader(""), true, 0},
		{"exact limit", strings.NewReader(strings.Repeat("x", 2<<20)), true, 2 << 20},
		{"over limit", strings.NewReader(strings.Repeat("x", (2<<20)+1)), false, 0},
		{"broken body", io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF)), false, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			source, target := fasthttp.AcquireResponse(), fasthttp.AcquireResponse()
			defer fasthttp.ReleaseResponse(source)
			defer fasthttp.ReleaseResponse(target)
			source.SetStatusCode(http.StatusServiceUnavailable)
			source.Header.Set("Retry-After", "2")
			source.SetBodyStream(test.reader, -1)
			copyStreamErrorResponse(source, target)
			if test.valid {
				if target.StatusCode() != http.StatusServiceUnavailable || string(target.Header.Peek("Retry-After")) != "2" {
					t.Fatalf("valid error response lost status or retry delay: %s", target)
				}
				if len(target.Body()) != test.wantBytes || bytes.Count(target.Body(), []byte("x")) != test.wantBytes {
					t.Fatal("valid provider error body changed")
				}
			} else if target.StatusCode() != http.StatusBadGateway || !bytes.Contains(target.Body(), []byte(`"code":"upstream_protocol_error"`)) || len(target.Body()) > 1024 {
				t.Fatalf("invalid error body did not fail within a bounded response: status=%d bytes=%d", target.StatusCode(), len(target.Body()))
			}
		})
	}
}

func TestTransportUsesCredentialScopedBYOKPool(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	var invokeCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != invocationPath {
			response.WriteHeader(http.StatusTooManyRequests)
			return
		}
		invokeCalls.Add(1)
		if got := request.Header.Get("Authorization"); got != "Bearer user-key" {
			t.Errorf("authorization = %q, want customer key", got)
		}
		if got := request.Header.Get("X-E2E-Nonce"); got != strings.Repeat("B", 32) {
			t.Errorf("ticket = %q, want customer-scoped ticket", got)
		}
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Errorf("read encrypted request: %v", readErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		object, decryptErr := decryptRequestObjectForTest(instanceKey, body)
		if decryptErr != nil {
			t.Errorf("decrypt request: %v", decryptErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		var responsePublicKey string
		if decodeErr := json.Unmarshal(object["e2e_response_pk"], &responsePublicKey); decodeErr != nil {
			t.Errorf("decode response public key: %v", decodeErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		response.Header().Set("Content-Type", "application/octet-stream")
		_, _ = response.Write(encryptUnaryResponseForTest(t, responsePublicKey, []byte(`{"id":"byok-response","choices":[]}`)))
	}))
	defer server.Close()

	transport := transportWithPoolForTest(t, server.URL, instanceKey, strings.Repeat("M", 32))
	defer transport.Close()
	credential, release, err := transport.acquireCredential("user-key")
	if err != nil {
		t.Fatal(err)
	}
	installPoolForTest(credential.pools, instanceKey, strings.Repeat("B", 32))
	release()

	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.Header.SetMethod(http.MethodPost)
	request.Header.Set("Authorization", "Bearer user-key")
	request.SetRequestURI("http://provider.invalid/v1/chat/completions")
	request.SetBodyString(`{"model":"upstream-model","messages":[{"role":"user","content":"private prompt"}]}`)

	if retry, roundTripErr := transport.roundTrip(invocationForTest(t), request, response); roundTripErr != nil || retry {
		t.Fatalf("round trip retry=%t error=%v", retry, roundTripErr)
	}
	if response.StatusCode() != http.StatusOK || string(response.Body()) != `{"id":"byok-response","choices":[]}` {
		t.Fatalf("response status=%d body=%s", response.StatusCode(), response.Body())
	}
	if invokeCalls.Load() != 1 {
		t.Fatalf("invoke calls = %d", invokeCalls.Load())
	}
	if _, ok := transport.pools.take(testModelTarget, time.Now()); !ok {
		t.Fatal("customer invocation consumed the managed ticket pool")
	}
	snapshot := transport.Diagnostics()
	if snapshot.CredentialPools != 2 || snapshot.BYOKCredentialPools != 1 ||
		len(snapshot.Chutes) != 1 || snapshot.Chutes[0].CredentialPools != 2 ||
		snapshot.Chutes[0].VerifiedInstances != 1 || snapshot.Chutes[0].Tickets.Reserved != 2 ||
		snapshot.Chutes[0].ManagedTicketsReserved != 1 {
		t.Fatalf("customer pool health was not safely aggregated: %#v", snapshot)
	}
}

// A credential's pool goes when the credential is idle, but the attestor keeps its verifications
// for every credential, so diagnostics still report them.
func TestDiagnosticsReportVerificationsWithoutPools(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	transport := transportWithPoolForTest(t, "http://provider.invalid", instanceKey, "ticket")
	defer transport.Close()
	transport.pools.mu.Lock()
	clear(transport.pools.pools)
	clear(transport.pools.verified)
	transport.pools.mu.Unlock()

	snapshot := transport.Diagnostics()
	if len(snapshot.Chutes) != 1 {
		t.Fatalf("chutes = %#v", snapshot.Chutes)
	}
	chute := snapshot.Chutes[0]
	if chute.PooledTickets != 0 || chute.VerifiedInstances != 1 ||
		chute.VerificationExpirySeconds < 1 || chute.VerificationExpirySeconds > 60 ||
		!slices.Equal(chute.MeasurementVersions, []string{"fixture-image@fixture-v1"}) {
		t.Fatalf("verifications without pools = %#v", chute)
	}
}

func TestTransportNeverRetriesInvokeAndAppliesCooldown(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == invocationPath {
			calls.Add(1)
		}
		response.Header().Set("Retry-After", "30")
		response.WriteHeader(http.StatusTooManyRequests)
		_, _ = response.Write([]byte(`{"detail":"busy"}`))
	}))
	defer server.Close()

	transport := transportWithPoolForTest(
		t,
		server.URL,
		instanceKey,
		strings.Repeat("A", 32),
		strings.Repeat("B", 32),
		strings.Repeat("C", 32),
		strings.Repeat("D", 32),
		strings.Repeat("E", 32),
	)
	defer transport.Close()
	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.Header.SetMethod(http.MethodPost)
	request.Header.Set("Authorization", "Bearer managed-key")
	request.SetRequestURI("http://provider.invalid/v1/chat/completions")
	request.SetBodyString(`{"model":"upstream-model","messages":[]}`)

	if retry, err := transport.roundTrip(invocationForTest(t), request, response); err != nil || retry {
		t.Fatalf("round trip retry=%t error=%v", retry, err)
	}
	if response.StatusCode() != http.StatusTooManyRequests || calls.Load() != 1 {
		t.Fatalf("status=%d calls=%d", response.StatusCode(), calls.Load())
	}
	if _, ok := transport.pools.take(testModelTarget, time.Now()); ok {
		t.Fatal("expected rate-limited instance to remain in cooldown")
	}
	transport.pools.mu.Lock()
	remaining := len(transport.pools.pools[testChuteID].Instances[testInstanceID].Values)
	transport.pools.mu.Unlock()
	if remaining != 4 {
		t.Fatalf("remaining tickets = %d, want 4", remaining)
	}
}

func TestTransportNeverRetriesAmbiguousInvokeFailure(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if request.URL.Path != invocationPath {
					response.WriteHeader(http.StatusNotFound)
					return
				}
				calls.Add(1)
				_, _ = io.Copy(io.Discard, request.Body)
				connection, _, hijackErr := response.(http.Hijacker).Hijack()
				if hijackErr != nil {
					t.Errorf("hijack invoke connection: %v", hijackErr)
					return
				}
				_ = connection.Close()
			}))
			defer server.Close()

			transport := transportWithPoolForTest(
				t,
				server.URL,
				instanceKey,
				strings.Repeat("A", 32),
				strings.Repeat("B", 32),
				strings.Repeat("C", 32),
				strings.Repeat("D", 32),
				strings.Repeat("E", 32),
			)
			defer transport.Close()
			transport.pools.mu.Lock()
			transport.pools.warming[testChuteID] = true
			transport.pools.mu.Unlock()

			request := fasthttp.AcquireRequest()
			response := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseRequest(request)
			defer fasthttp.ReleaseResponse(response)
			request.Header.SetMethod(http.MethodPost)
			request.Header.Set("Authorization", "Bearer managed-key")
			request.SetRequestURI("http://provider.invalid/v1/chat/completions")
			request.SetBodyString(fmt.Sprintf(`{"model":"upstream-model","messages":[],"stream":%t}`, stream))

			retry, roundTripErr := transport.roundTrip(invocationForTest(t), request, response)
			if roundTripErr == nil || retry {
				t.Fatalf("round trip retry=%t error=%v", retry, roundTripErr)
			}
			if calls.Load() != 1 {
				t.Fatalf("ambiguous invoke calls = %d, want 1", calls.Load())
			}
		})
	}
}

func TestTransportRetriesPreComputeInstanceFailureWithFreshTicket(t *testing.T) {
	firstKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	secondKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	const secondInstanceID = "33333333-3333-4333-8333-333333333333"
	var calls atomic.Int32
	var nonces []string
	var instanceIDs []string
	var ciphertexts [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != invocationPath {
			response.WriteHeader(http.StatusTooManyRequests)
			return
		}
		call := calls.Add(1)
		nonces = append(nonces, request.Header.Get("X-E2E-Nonce"))
		instanceIDs = append(instanceIDs, request.Header.Get("X-Instance-Id"))
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Errorf("read request: %v", readErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		ciphertexts = append(ciphertexts, append([]byte(nil), body...))
		if call == 1 {
			response.WriteHeader(http.StatusTooManyRequests)
			_, _ = response.Write([]byte(`{"detail":"Instance is at maximum capacity, try again later"}`))
			return
		}
		if request.Header.Get("X-Instance-Id") != secondInstanceID {
			t.Errorf("fallback instance = %q", request.Header.Get("X-Instance-Id"))
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		object, decryptErr := decryptRequestObjectForTest(secondKey, body)
		if decryptErr != nil {
			t.Errorf("decrypt fallback request: %v", decryptErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		var responsePublicKey string
		if decodeErr := json.Unmarshal(object["e2e_response_pk"], &responsePublicKey); decodeErr != nil {
			t.Errorf("decode fallback response key: %v", decodeErr)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = response.Write(encryptUnaryResponseForTest(t, responsePublicKey, []byte(`{"id":"fallback","choices":[]}`)))
	}))
	defer server.Close()

	transport, err := New(Options{
		APIKey:         "managed-key",
		APIBaseURL:     server.URL,
		RequestTimeout: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	now := time.Now()
	firstPublicKey := base64.StdEncoding.EncodeToString(firstKey.EncapsulationKey().Bytes())
	secondPublicKey := base64.StdEncoding.EncodeToString(secondKey.EncapsulationKey().Bytes())
	transport.pools.install(testModelTarget, []discoveredInstance{
		{ID: testInstanceID, PublicKey: firstPublicKey, Tickets: []string{strings.Repeat("A", 32)}},
		{ID: secondInstanceID, PublicKey: secondPublicKey, Tickets: []string{strings.Repeat("B", 32)}},
	}, now.Add(time.Minute))
	transport.attestor.storeCachedInstances(testModelTarget, map[string]verifiedInstance{
		testInstanceID:   {InstanceID: testInstanceID, PublicKey: firstPublicKey, GPUCount: testGPUCount, MeasurementRecord: fixtureMeasurementRecord, ValidUntil: now.Add(time.Minute)},
		secondInstanceID: {InstanceID: secondInstanceID, PublicKey: secondPublicKey, GPUCount: testGPUCount, MeasurementRecord: fixtureMeasurementRecord, ValidUntil: now.Add(time.Minute)},
	})
	transport.pools.mu.Lock()
	transport.pools.warming[testChuteID] = true
	transport.pools.mu.Unlock()
	listFixtureMeasurement(transport.pools)

	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.Header.SetMethod(http.MethodPost)
	request.Header.Set("Authorization", "Bearer managed-key")
	request.SetRequestURI("http://provider.invalid/v1/chat/completions")
	request.SetBodyString(`{"model":"upstream-model","messages":[{"role":"user","content":"private prompt"}]}`)
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	defer ctx.Cancel()
	SetInvocation(ctx, testModelTarget, 2, nil)
	if roundTripErr := transport.DoRequestWithContext(ctx, request, response); roundTripErr != nil {
		t.Fatalf("round trip error=%v", roundTripErr)
	}
	if response.StatusCode() != http.StatusOK || string(response.Body()) != `{"id":"fallback","choices":[]}` {
		t.Fatalf("fallback response status=%d body=%s", response.StatusCode(), response.Body())
	}
	if calls.Load() != 2 || len(nonces) != 2 || nonces[0] == nonces[1] ||
		len(instanceIDs) != 2 || instanceIDs[0] == instanceIDs[1] ||
		len(ciphertexts) != 2 || bytes.Equal(ciphertexts[0], ciphertexts[1]) {
		t.Fatalf("calls=%d nonces=%v instances=%v ciphertexts=%d", calls.Load(), nonces, instanceIDs, len(ciphertexts))
	}
}

func TestTransportStopsAtInvocationBudget(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		for _, test := range []struct {
			limit       int
			stopWaiting bool
			want        int
		}{{want: 1}, {limit: 2, want: 2}, {limit: 3, want: 3}, {limit: 3, stopWaiting: true, want: 1}} {
			t.Run(fmt.Sprintf("stream=%t/limit=%d/stopped=%t", streaming, test.limit, test.stopWaiting), func(t *testing.T) {
				instanceKey, err := mlkem.GenerateKey768()
				if err != nil {
					t.Fatal(err)
				}
				var calls atomic.Int32
				caller, stopWaiting := context.WithCancel(t.Context())
				defer stopWaiting()
				instanceIDs := make(map[string]struct{})
				var invoked []string
				nonces := make(map[string]struct{})
				server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
					if request.URL.Path != invocationPath {
						response.WriteHeader(http.StatusTooManyRequests)
						return
					}
					calls.Add(1)
					if test.stopWaiting {
						stopWaiting()
					}
					instanceIDs[request.Header.Get("X-Instance-Id")] = struct{}{}
					invoked = append(invoked, request.Header.Get("X-Instance-Id"))
					nonces[request.Header.Get("X-E2E-Nonce")] = struct{}{}
					response.WriteHeader(http.StatusTooManyRequests)
					_, _ = response.Write([]byte(`{"detail":"Instance is at maximum capacity, try again later"}`))
				}))
				defer server.Close()

				transport, err := New(Options{
					APIKey:         "managed-key",
					APIBaseURL:     server.URL,
					RequestTimeout: 10 * time.Minute,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer transport.Close()
				now := time.Now()
				publicKey := base64.StdEncoding.EncodeToString(instanceKey.EncapsulationKey().Bytes())
				discovered := make([]discoveredInstance, 0, maximumDiscoveredInstances)
				verified := make(map[string]verifiedInstance, maximumDiscoveredInstances)
				for index := 1; index <= maximumDiscoveredInstances; index++ {
					instanceID := fmt.Sprintf("10000000-0000-4000-8000-%012d", index)
					ticket := strings.Repeat(string(rune('A'+index-1)), 32)
					discovered = append(discovered, discoveredInstance{
						ID: instanceID, PublicKey: publicKey, Tickets: []string{ticket},
					})
					verified[instanceID] = verifiedInstance{
						InstanceID: instanceID, PublicKey: publicKey, GPUCount: testGPUCount, MeasurementRecord: fixtureMeasurementRecord, ValidUntil: now.Add(time.Minute),
					}
				}
				transport.pools.install(testModelTarget, discovered, now.Add(time.Minute))
				transport.attestor.storeCachedInstances(testModelTarget, verified)
				transport.pools.mu.Lock()
				transport.pools.warming[testChuteID] = true
				transport.pools.mu.Unlock()
				listFixtureMeasurement(transport.pools)

				request := fasthttp.AcquireRequest()
				response := fasthttp.AcquireResponse()
				defer fasthttp.ReleaseRequest(request)
				defer fasthttp.ReleaseResponse(response)
				request.Header.SetMethod(http.MethodPost)
				request.Header.Set("Authorization", "Bearer managed-key")
				request.SetRequestURI("http://provider.invalid/v1/chat/completions")
				request.SetBodyString(fmt.Sprintf(`{"model":"upstream-model","messages":[],"stream":%t}`, streaming))
				ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
				defer ctx.Cancel()
				var retries []int
				var rejectedBy []string
				SetRetryObserver(ctx, func(status int, instanceID string, completedAt, nextStartedAt time.Time) {
					if status != http.StatusTooManyRequests || completedAt.IsZero() || nextStartedAt.Before(completedAt) {
						t.Errorf("retry observation: status=%d completed=%v next=%v", status, completedAt, nextStartedAt)
					}
					retries = append(retries, status)
					rejectedBy = append(rejectedBy, instanceID)
				})
				SetInvocation(ctx, testModelTarget, test.limit, func() bool { return caller.Err() == nil })
				if roundTripErr := transport.DoRequestWithContext(ctx, request, response); roundTripErr != nil {
					t.Fatalf("round trip error=%v", roundTripErr)
				}
				if response.StatusCode() != http.StatusTooManyRequests ||
					string(response.Body()) != `{"detail":"Instance is at maximum capacity, try again later"}` ||
					calls.Load() != int32(test.want) ||
					len(retries) != test.want-1 ||
					len(instanceIDs) != test.want ||
					len(nonces) != test.want {
					t.Fatalf(
						"status=%d calls=%d instances=%d nonces=%d",
						response.StatusCode(), calls.Load(), len(instanceIDs), len(nonces),
					)
				}
				// Each rejection names the instance that the rejected call went to, and the
				// request's metadata names the last one.
				if !slices.Equal(rejectedBy, invoked[:len(invoked)-1]) || InvocationInstance(ctx).ID != invoked[len(invoked)-1] {
					t.Fatalf("rejected by %v, latest %q, invoked %v", rejectedBy, InvocationInstance(ctx).ID, invoked)
				}
			})
		}
	}
}

func TestInvokeFallbackRequiresExactPreComputeFailure(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{name: "consumed nonce", status: http.StatusForbidden, body: `{"detail":"Invalid, expired, or already-used nonce"}`, want: true},
		{name: "missing instance", status: http.StatusNotFound, body: `{"detail":"Instance not found"}`, want: true},
		{name: "inactive instance", status: http.StatusGone, body: `{"detail":"Instance is no longer active"}`, want: true},
		{name: "instance needs key exchange", status: http.StatusBadGateway, body: `{"detail":"Instance requires key exchange, try a different instance"}`, want: true},
		{name: "relayed forbidden", status: http.StatusForbidden, body: `{"detail":"Instance returned status 403"}`},
		{name: "hidden inaccessible chute", status: http.StatusNotFound, body: `{"detail":"Chute not found"}`},
		{name: "lookalike inactive detail", status: http.StatusGone, body: `{"detail":"instance is no longer active"}`},
		{name: "capacity before compute", status: http.StatusTooManyRequests, body: `{"detail":"Instance is at maximum capacity, try again later"}`, want: true},
		{name: "generic rate limit", status: http.StatusTooManyRequests, body: `{"detail":"Rate limit exceeded. Try again later."}`},
		{name: "ambiguous unavailable", status: http.StatusBadGateway, body: `{"detail":"Instance returned status 502"}`},
		{name: "malformed", status: http.StatusForbidden, body: `{`},
		{name: "empty", status: http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseResponse(response)
			response.SetStatusCode(test.status)
			response.SetBodyString(test.body)
			if got := safeInvokeFallbackResponse(response); got != test.want {
				t.Fatalf("safe fallback = %t, want %t", got, test.want)
			}
		})
	}
}

func TestTicketReservationErrorClassification(t *testing.T) {
	tests := []struct {
		name           string
		err            error
		managed        bool
		wantStatus     int
		wantCode       string
		wantRetryAfter string
	}{
		{
			name:       "BYOK authentication",
			err:        errors.Join(ErrNoUsableTicket, &retry.StatusError{StatusCode: http.StatusUnauthorized}),
			wantStatus: http.StatusUnauthorized,
			wantCode:   "upstream_authentication_failed",
		},
		{
			name:       "BYOK access",
			err:        errors.Join(ErrNoUsableTicket, &retry.StatusError{StatusCode: http.StatusForbidden}),
			wantStatus: http.StatusForbidden,
			wantCode:   "upstream_access_denied",
		},
		{
			name:       "managed authentication is an operator failure",
			err:        errors.Join(ErrNoUsableTicket, &retry.StatusError{StatusCode: http.StatusUnauthorized}),
			managed:    true,
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "upstream_configuration_error",
		},
		{
			name: "rate limit retains bounded retry advice, rounded up",
			err: errors.Join(ErrNoUsableTicket, &ticketRefillBackoffError{
				Cause:      &retry.StatusError{StatusCode: http.StatusTooManyRequests},
				RetryAfter: 6*time.Second + 200*time.Millisecond,
			}),
			wantStatus:     http.StatusTooManyRequests,
			wantCode:       "upstream_rate_limit_error",
			wantRetryAfter: "7",
		},
		{
			// The gateway's own credential reads the evidence, so its refusal is never the
			// customer's.
			name: "a refused evidence read during a BYOK request is an operator failure",
			err: errors.Join(ErrNoUsableTicket, fmt.Errorf("%w: fetch Chutes evidence: %w",
				ErrVerifierUnavailable, &retry.StatusError{StatusCode: http.StatusUnauthorized})),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "upstream_configuration_error",
		},
		{
			name: "a rate limited verifier leaves no capacity, with its retry advice",
			err: errors.Join(ErrNoUsableTicket, fmt.Errorf("%w: fetch Chutes evidence: %w",
				ErrVerifierUnavailable, &retry.StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 6*time.Second + 200*time.Millisecond})),
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "upstream_capacity_unavailable",
			wantRetryAfter: "7",
		},
		{
			name:       "an unavailable NVIDIA service leaves no capacity",
			err:        errors.Join(ErrNoUsableTicket, fmt.Errorf("%w: %w", ErrVerifierUnavailable, tee.ErrNVIDIAUnavailable)),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "upstream_capacity_unavailable",
		},
		{
			name:       "an instance without evidence leaves no capacity",
			err:        errors.Join(ErrNoUsableTicket, errEvidenceMissing),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "upstream_capacity_unavailable",
		},
		{
			name:       "attestation failure is unavailable",
			err:        errors.Join(ErrNoUsableTicket, ErrAttestationFailed),
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "upstream_verification_failed",
		},
		{
			name:       "empty verified capacity is unavailable",
			err:        ErrNoUsableTicket,
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "upstream_capacity_unavailable",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseResponse(response)
			setTicketReservationError(response, test.err, test.managed)
			if response.StatusCode() != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.StatusCode(), test.wantStatus)
			}
			var body struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(response.Body(), &body); err != nil || body.Error.Code != test.wantCode {
				t.Fatalf("body = %s error=%v", response.Body(), err)
			}
			if test.wantRetryAfter != "" && string(response.Header.Peek("Retry-After")) != test.wantRetryAfter {
				t.Fatalf("Retry-After = %q, want %q", response.Header.Peek("Retry-After"), test.wantRetryAfter)
			}
		})
	}
}

func TestTransportRejectsUnsupportedWireRequestsBeforeDispatch(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		response.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	transport := transportWithPoolForTest(t, server.URL, instanceKey, strings.Repeat("T", 32))
	defer transport.Close()

	tests := []struct {
		name          string
		method        string
		path          string
		authorization string
		body          string
		target        ModelTarget
		wantStatus    int
	}{
		{name: "wrong route", method: http.MethodPost, path: "/v1/responses", authorization: "Bearer managed-key", body: `{"model":"upstream-model"}`, target: testModelTarget, wantStatus: http.StatusBadGateway},
		{name: "wrong method", method: http.MethodGet, path: "/v1/chat/completions", authorization: "Bearer managed-key", body: `{"model":"upstream-model"}`, target: testModelTarget, wantStatus: http.StatusBadGateway},
		{name: "no chute", method: http.MethodPost, path: "/v1/chat/completions", authorization: "Bearer managed-key", body: `{"model":"upstream-model"}`, wantStatus: http.StatusServiceUnavailable},
		{name: "invalid chute", method: http.MethodPost, path: "/v1/chat/completions", authorization: "Bearer managed-key", body: `{"model":"upstream-model"}`, target: ModelTarget{ChuteID: testChuteID, GPUCount: 9}, wantStatus: http.StatusServiceUnavailable},
		{name: "invalid JSON", method: http.MethodPost, path: "/v1/chat/completions", authorization: "Bearer managed-key", body: `{`, target: testModelTarget, wantStatus: http.StatusBadGateway},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := fasthttp.AcquireRequest()
			response := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseRequest(request)
			defer fasthttp.ReleaseResponse(response)
			request.Header.SetMethod(test.method)
			request.Header.Set("Authorization", test.authorization)
			request.SetRequestURI("http://provider.invalid" + test.path)
			request.SetBodyString(test.body)
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			defer ctx.Cancel()
			if test.target != (ModelTarget{}) {
				SetInvocation(ctx, test.target, 1, nil)
			}
			if err := transport.DoRequestWithContext(ctx, request, response); err != nil {
				t.Fatalf("round trip: %v", err)
			}
			if response.StatusCode() != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.StatusCode(), test.wantStatus)
			}
			if !NotSent(ctx) {
				t.Fatal("rejection before dispatch was not reported as unsent")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatalf("upstream calls = %d", calls.Load())
	}
}

func TestCredentialPoolsAreReusedIsolatedAndRetired(t *testing.T) {
	transport, err := New(Options{
		APIKey:         "managed-key",
		APIBaseURL:     "http://provider.invalid",
		RequestTimeout: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()

	first, releaseFirst, err := transport.acquireCredential("customer-a")
	if err != nil {
		t.Fatal(err)
	}
	again, releaseAgain, err := transport.acquireCredential("customer-a")
	if err != nil {
		t.Fatal(err)
	}
	second, releaseSecond, err := transport.acquireCredential("customer-b")
	if err != nil {
		t.Fatal(err)
	}
	managed, releaseManaged, err := transport.acquireCredential("managed-key")
	if err != nil {
		t.Fatal(err)
	}
	if first != again {
		t.Fatal("the same customer key did not reuse its credential state")
	}
	if first == second || first.pools == second.pools {
		t.Fatal("different customer keys shared credential state")
	}
	if first.diagnostics != second.diagnostics || first.diagnostics != transport.diagnostics {
		t.Fatal("node diagnostics were not safely aggregated")
	}
	if managed != transport.managedCredential || managed.pools != transport.pools {
		t.Fatal("managed key did not reuse managed fleet state")
	}
	releaseFirst()
	releaseAgain()
	releaseSecond()
	releaseManaged()

	transport.credentialsMu.Lock()
	first.lastUsed = time.Now().Add(-credentialIdleLifetime)
	transport.credentialsMu.Unlock()
	transport.expireCredentials()
	third, releaseThird, err := transport.acquireCredential("customer-c")
	if err != nil {
		t.Fatal(err)
	}
	releaseThird()
	if third == first {
		t.Fatal("different key reused retired state")
	}
	if first.api.apiKey != "" {
		t.Fatal("retired credential secret was not cleared")
	}
	transport.credentialsMu.Lock()
	_, retained := transport.credentials[fingerprintCredential("customer-a")]
	transport.credentialsMu.Unlock()
	if retained {
		t.Fatal("idle customer credential was retained")
	}
}

func TestOwnedInvokeStreamRetainsCredentialUntilClosed(t *testing.T) {
	var releases atomic.Int32
	upstream := fasthttp.AcquireResponse()
	upstream.SetBodyStream(io.NopCloser(strings.NewReader("stream")), -1)
	stream := &ownedInvokeStream{
		source:   upstream.BodyStream(),
		response: upstream,
		onClose:  func() { releases.Add(1) },
	}

	if releases.Load() != 0 {
		t.Fatal("stream released its credential before close")
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close stream: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close stream twice: %v", err)
	}
	if releases.Load() != 1 {
		t.Fatalf("credential release count = %d, want 1", releases.Load())
	}
}

func TestAuthorizationIsStrictlyParsed(t *testing.T) {
	invalidAuthorizations := []string{
		"",
		"Basic abc",
		"Bearer ",
		"Bearer  key",
		"Bearer key with-space",
		"Bearer key\twith-tab",
		"Bearer kéy",
		"Bearer " + strings.Repeat("a", maximumChutesAPIKeyLength+1),
	}
	for _, authorization := range invalidAuthorizations {
		if _, parseErr := chutesAPIKeyFromAuthorization(authorization); parseErr == nil {
			t.Fatalf("accepted invalid authorization of length %d", len(authorization))
		}
	}
	if apiKey, parseErr := chutesAPIKeyFromAuthorization("bearer valid-key_123"); parseErr != nil || apiKey != "valid-key_123" {
		t.Fatalf("valid authorization rejected: key=%q err=%v", apiKey, parseErr)
	}
}

func TestInvokeClientKeepsRequestWriteTimeoutForStreams(t *testing.T) {
	client := newInvokeClient(&tls.Config{MinVersion: tls.VersionTLS13}, true, 10*time.Minute)
	if client.WriteTimeout != 5*time.Minute {
		t.Fatalf("stream write timeout = %s, want 5m", client.WriteTimeout)
	}
	if client.ReadTimeout != 10*time.Minute {
		t.Fatalf("stream read timeout = %s, want 10m", client.ReadTimeout)
	}
	if client.MaxConnDuration != 0 {
		t.Fatalf("stream maximum connection duration = %s, want unlimited", client.MaxConnDuration)
	}
}

func TestInvokeClientBoundsAStalledUnaryResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		time.Sleep(250 * time.Millisecond)
		_, _ = response.Write([]byte("late\n"))
	}))
	defer server.Close()

	client := newInvokeClient(&tls.Config{MinVersion: tls.VersionTLS13}, false, 25*time.Millisecond)
	defer client.CloseIdleConnections()
	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.SetRequestURI(server.URL)

	// A longer route deadline must not replace the configured read bound.
	err := client.DoDeadline(request, response, time.Now().Add(time.Second))
	if !errors.Is(err, fasthttp.ErrTimeout) {
		t.Fatalf("stalled unary response error = %v, want timeout", err)
	}
}

func TestInvokeClientBoundsAStalledStream(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_, _ = response.Write([]byte("first\n"))
		response.(http.Flusher).Flush()
		time.Sleep(250 * time.Millisecond)
		_, _ = response.Write([]byte("late\n"))
	}))
	defer server.Close()

	client := newInvokeClient(&tls.Config{MinVersion: tls.VersionTLS13}, true, 25*time.Millisecond)
	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.SetRequestURI(server.URL)
	response.StreamBody = true

	if err := client.Do(request, response); err != nil {
		t.Fatalf("stream request returned before response headers: %v", err)
	}
	reader := bufio.NewReader(response.BodyStream())
	if first, err := reader.ReadString('\n'); err != nil || first != "first\n" {
		t.Fatalf("first stream read = %q, %v", first, err)
	}
	_, err := reader.ReadString('\n')
	var networkError net.Error
	if !errors.As(err, &networkError) || !networkError.Timeout() {
		t.Fatalf("stalled stream error = %v, want network timeout", err)
	}
}

func TestContextAwareStreamStopsBeforeChutesResponseHeaders(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != invocationPath {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		time.Sleep(250 * time.Millisecond)
		response.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := transportWithPoolForTest(t, server.URL, instanceKey, strings.Repeat("D", 32))
	defer transport.Close()
	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.SetRequestURI("http://provider.invalid/v1/chat/completions")
	request.Header.SetMethod(http.MethodPost)
	request.Header.Set("Authorization", "Bearer managed-key")
	request.SetBodyString(`{"model":"upstream-model","stream":true}`)
	response.StreamBody = true

	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	provider := schemas.NewBifrostContext(ctx, schemas.NoDeadline)
	defer provider.Cancel()
	SetInvocation(provider, testModelTarget, 1, nil)
	startedAt := time.Now()
	err = transport.DoRequestWithContext(provider, request, response)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stream request error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(startedAt); elapsed > 200*time.Millisecond {
		t.Fatalf("stream response-header deadline took %s, want a bounded wait", elapsed)
	}
}

func TestContextAwareUnaryStopsSafeInstanceRetriesAtRouteDeadline(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != invocationPath {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		calls.Add(1)
		time.Sleep(15 * time.Millisecond)
		response.WriteHeader(http.StatusTooManyRequests)
		_, _ = response.Write([]byte(`{"detail":"Instance is at maximum capacity, try again later"}`))
	}))
	defer server.Close()

	transport := transportWithPoolForTest(
		t,
		server.URL,
		instanceKey,
		strings.Repeat("A", 32),
		strings.Repeat("B", 32),
		strings.Repeat("C", 32),
		strings.Repeat("D", 32),
		strings.Repeat("E", 32),
	)
	defer transport.Close()
	request := fasthttp.AcquireRequest()
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.SetRequestURI("http://provider.invalid/v1/chat/completions")
	request.Header.SetMethod(http.MethodPost)
	request.Header.Set("Authorization", "Bearer managed-key")
	request.SetBodyString(`{"model":"upstream-model","stream":false}`)

	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	provider := schemas.NewBifrostContext(ctx, schemas.NoDeadline)
	defer provider.Cancel()
	SetInvocation(provider, testModelTarget, 3, nil)
	startedAt := time.Now()
	err = transport.DoRequestWithContext(provider, request, response)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unary request error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(startedAt); elapsed > 200*time.Millisecond {
		t.Fatalf("unary request deadline took %s, want a bounded wait", elapsed)
	}
	if got := calls.Load(); got >= 3 {
		t.Fatalf("unary invocations = %d, want route deadline to stop safe retries before 3", got)
	}
}

func TestProductionOriginPolicyDoesNotDependOnPostQuantumTLS(t *testing.T) {
	for _, requirePostQuantumTLS := range []bool{false, true} {
		if client, err := newAPIClient("managed-key", "https://example.com", true, requirePostQuantumTLS); err == nil {
			client.close()
			t.Fatalf("non-production origin accepted with post-quantum TLS=%t", requirePostQuantumTLS)
		}
	}
	client, err := newAPIClient("managed-key", productionAPIBaseURL, true, false)
	if err != nil {
		t.Fatalf("production origin rejected: %v", err)
	}
	client.close()
}

// invocationForTest is a provider call to the test chute.
func invocationForTest(t *testing.T) context.Context {
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	t.Cleanup(ctx.Cancel)
	SetInvocation(ctx, testModelTarget, 1, nil)
	return ctx
}

func transportWithPoolForTest(t *testing.T, baseURL string, instanceKey *mlkem.DecapsulationKey768, tickets ...string) *Transport {
	t.Helper()
	transport, err := New(Options{
		APIKey:         "managed-key",
		APIBaseURL:     baseURL,
		RequestTimeout: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	installPoolForTest(transport.pools, instanceKey, tickets...)
	return transport
}

func installPoolForTest(pool *poolState, instanceKey *mlkem.DecapsulationKey768, tickets ...string) {
	now := time.Now()
	publicKey := base64.StdEncoding.EncodeToString(instanceKey.EncapsulationKey().Bytes())
	pool.install(
		testModelTarget,
		[]discoveredInstance{{ID: testInstanceID, PublicKey: publicKey, Tickets: tickets}},
		now.Add(time.Minute),
	)
	verified := map[string]verifiedInstance{
		testInstanceID: {
			InstanceID:         testInstanceID,
			PublicKey:          publicKey,
			GPUCount:           testGPUCount,
			VerifiedAt:         now,
			ValidUntil:         now.Add(time.Minute),
			MeasurementName:    "fixture-image",
			MeasurementVersion: "fixture-v1",
			MeasurementSHA256:  strings.Repeat("ab", 32),
			MeasurementRecord:  fixtureMeasurementRecord,
		},
	}
	pool.attestor.storeCachedInstances(testModelTarget, verified)
	listFixtureMeasurement(pool)
}

const fixtureMeasurementRecord = "fixture-record"

// listFixtureMeasurement makes the pool's measurement list hold the fixtures' record.
func listFixtureMeasurement(pool *poolState) {
	if pool.attestor == nil {
		return
	}
	pool.attestor.policies.mu.Lock()
	pool.attestor.policies.value = &policySnapshot{
		records:   map[string]struct{}{fixtureMeasurementRecord: {}},
		ExpiresAt: time.Now().Add(time.Hour),
	}
	pool.attestor.policies.mu.Unlock()
}
