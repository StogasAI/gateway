package stogashttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/google/uuid"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof/prooftest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proofhttp"
	confidentialruntime "github.com/maximhq/bifrost/transports/stogas/confidential/runtime"
	"net/http"
	"net/http/httptest"
)

func TestNewRequestContextAlwaysGeneratesRequestID(t *testing.T) {
	ctx := newTestRequest(t)
	ctx.request.Header.Set("x-request-id", "client-controlled")

	bifrostCtx, _, cancel, err := newRequestContext(ctx, time.Now(), testResolution(), apiCredential{Raw: "sk-test"}, "")
	if err != nil {
		t.Fatalf("newRequestContext returned error: %v", err)
	}
	defer cancel()

	requestID, ok := bifrostCtx.Value(schemas.BifrostContextKeyRequestID).(string)
	if !ok || requestID == "" {
		t.Fatalf("expected generated request ID, got %q", requestID)
	}
	if requestID == "client-controlled" {
		t.Fatal("expected server-generated request ID to ignore inbound x-request-id")
	}
	if _, err := uuid.Parse(requestID); err != nil {
		t.Fatalf("expected UUID request ID, got %q: %v", requestID, err)
	}
	state, ok := stogas.StateFrom(bifrostCtx)
	if !ok || state.RawAPIKey != "sk-test" || state.Resolution == nil {
		t.Fatalf("expected request state with credential and resolution, got %#v", state)
	}
	deadline, ok := bifrostCtx.Deadline()
	if !ok {
		t.Fatal("expected gateway request lifetime deadline")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > billing.GatewayRequestLifetime {
		t.Fatalf("request lifetime remaining = %s, want within %s", remaining, billing.GatewayRequestLifetime)
	}
}

func TestProofKeyHeaderGivesTheRequestItsSaltsAndLeavesTheRequest(t *testing.T) {
	const key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	ctx := newTestRequest(t)
	ctx.request.Header.Set(stogasHeaderProofKey, key)
	bifrostCtx, state, cancel, err := newRequestContext(ctx, time.Now(), testResolution(), apiCredential{Raw: "sk-test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	want, err := verifier.ProofSalts(key, state.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if salts := proofSalts(bifrostCtx); salts == nil || *salts != want || !wantsCommitments(bifrostCtx) || wantsMetadata(bifrostCtx) {
		t.Fatalf("salts %x do not come from the key and the request's ID", salts)
	}
	if ctx.request.Header.Get(stogasHeaderProofKey) != "" {
		t.Fatal("the proof key stayed in the request's headers")
	}
	for _, values := range [][]string{{key + "="}, {key[:42]}, {key + "A"}, {strings.Replace(key, "-", "+", 1) + "+"}, {key, key}, {""}} {
		ctx := newTestRequest(t)
		for _, value := range values {
			ctx.request.Header.Add(stogasHeaderProofKey, value)
		}
		_, _, cancel, err := newRequestContext(ctx, time.Now(), testResolution(), apiCredential{Raw: "sk-test"}, "")
		if cancel != nil {
			cancel()
		}
		if err == nil || err.Error() != "Stogas-Proof-Key must be one key of 32 bytes in unpadded base64url" {
			t.Fatalf("%q: %v", values, err)
		}
	}
}

// A close of a hold that the database may have made keeps the request's
// memory after the request ends, until the close ends.
func TestNewRequestContextKeepsTheRequestsMemoryForACloseOfItsHold(t *testing.T) {
	ctx := newTestRequest(t)
	_, state, cancel, err := newRequestContext(ctx, time.Now(), testResolution(), apiCredential{Raw: "sk-test"}, "")
	if err != nil {
		t.Fatalf("newRequestContext returned error: %v", err)
	}
	defer cancel()
	admission := ctx.memory.admission
	release := state.KeepMemory()
	if got := admission.databaseWaitReserved.Load(); got != minimumRequestWeightBytes {
		t.Fatalf("a close kept %d bytes of the request's memory", got)
	}
	ctx.memory.release()
	if got := admission.reserved.Load(); got != minimumRequestWeightBytes {
		t.Fatalf("an ended request with a close holds %d bytes", got)
	}
	release()
	if admission.reserved.Load() != 0 || admission.databaseWaitReserved.Load() != 0 {
		t.Fatalf("an ended close left %d bytes, %d waiting for the database", admission.reserved.Load(), admission.databaseWaitReserved.Load())
	}
}

func TestNewRequestContextDoesNotExposeClientHeadersToBifrost(t *testing.T) {
	ctx := newTestRequest(t)
	ctx.request.Header.Set("Authorization", "Bearer sk-secret")
	ctx.request.Header.Set("X-OpenAI-Agents-SDK", "client-controlled")
	ctx.request.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")

	bifrostCtx, state, cancel, err := newRequestContext(ctx, time.Now(), testResolution(), apiCredential{Raw: "sk-test"}, "")
	if err != nil {
		t.Fatalf("newRequestContext returned error: %v", err)
	}
	defer cancel()

	if headers, ok := bifrostCtx.Value(schemas.BifrostContextKeyRequestHeaders).(map[string]string); ok && len(headers) > 0 {
		t.Fatalf("Stogas inference context must not expose raw client headers to Bifrost, got %#v", headers)
	}
	// Core keys each request's stream buffers by its trace ID, which requests
	// of one client trace share, so the client's trace only reaches the log.
	if trace := bifrostCtx.Value(schemas.BifrostContextKeyTraceID); trace != nil {
		t.Fatalf("client trace reached Bifrost's tracer: %#v", trace)
	}
	if state.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("state trace ID = %q", state.TraceID)
	}
}

// servedEvent is the finished record of a request that one provider call served, which is the
// only record that a receipt can sign.
func servedEvent(requestID string) *billing.RequestEvent {
	if requestID == "" {
		requestID = "018f4f70-7c88-7b9a-baf8-31a93d2cf610"
	}
	return &billing.RequestEvent{
		RequestID: requestID, CreatedAt: "2026-08-24T12:34:56.789Z", CatalogVersion: new(uint64(7)),
		ProviderAttempts: []billing.ProviderAttempt{{CatalogChainHash: billing.NullableString("sha256:" + strings.Repeat("a", 64)), Provider: "openai", Status: "success"}},
		Usage:            billing.RequestUsage{BilledCostUSD: "0", UpstreamCostUSD: "0", Meters: billing.EventMeters{}},
	}
}

func testResolution() *catalog.ResolvedRequest {
	return &catalog.ResolvedRequest{
		Route:       catalog.RouteChat,
		RequestType: schemas.ChatCompletionRequest,
		Provider:    schemas.OpenAI,
		Model:       "gpt-5.5",
	}
}

func mustResolvedRequest(t *testing.T, path, body string) *catalog.ResolvedRequest {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: http.MethodPost,
		Path:   path,
		Body:   []byte(body),
	})
	if err != nil {
		t.Fatalf("resolve catalog request: %v", err)
	}
	return resolution
}

// startTestStream delivers a stream whose provider call has succeeded.
func startTestStream(server *Server, ctx *requestContext, request *schemas.BifrostContext, state *stogas.State, stream chan *schemas.BifrostStreamChunk, cancel context.CancelFunc, completion func()) *sseStreamReader {
	if completion == nil {
		completion = func() {}
	}
	run := &providerRun{server: server, client: ctx, request: request, state: state, cancel: cancel}
	return server.startSSEStream(ctx, run, providerStreamStart{response: stream, ctx: request, called: true}, nil, nil, completion)
}

func TestNewRequestContextUsesSharedInferenceLifetime(t *testing.T) {
	ctx := newTestRequest(t)
	resolution := testResolution()
	resolution.Route = catalog.RouteResponses
	resolution.RequestType = schemas.ResponsesStreamRequest

	bifrostCtx, _, cancel, err := newRequestContext(ctx, time.Now(), resolution, apiCredential{Raw: "sk-test"}, "")
	if err != nil {
		t.Fatalf("newRequestContext returned error: %v", err)
	}
	defer cancel()

	deadline, ok := bifrostCtx.Deadline()
	if !ok {
		t.Fatal("expected gateway request lifetime deadline")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > billing.GatewayRequestLifetime {
		t.Fatalf("responses request lifetime remaining = %s, want within %s", remaining, billing.GatewayRequestLifetime)
	}
	state, ok := stogas.StateFrom(bifrostCtx)
	if !ok || state.RequestLifetime != billing.GatewayRequestLifetime {
		t.Fatalf("expected response request state lifetime %s, got %#v", billing.GatewayRequestLifetime, state)
	}
	if idle, ok := bifrostCtx.Value(schemas.BifrostContextKeyStreamIdleTimeout).(time.Duration); !ok || idle != billing.GatewayRequestLifetime {
		t.Fatalf("provider stream idle timeout = %s, want %s", idle, billing.GatewayRequestLifetime)
	}
}

func mustCatalogPath(t *testing.T, route catalog.Route) string {
	t.Helper()
	for _, path := range catalog.InferencePaths() {
		if candidate, ok := catalog.RouteForPath(path); ok && candidate == route {
			return path
		}
	}
	t.Fatalf("missing catalog path for route %s", route)
	return ""
}

func TestPrivateReadinessProbeIsHealthyWhenConfidentialRuntimeIsDisabled(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	if err := server.routes(); err != nil {
		t.Fatal(err)
	}
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodGet
	testRequestURI(ctx, "/ready")

	server.readinessServer.Handler.ServeHTTP(ctx.writer, ctx.request)

	if testResponse(ctx).Code != http.StatusNoContent {
		t.Fatalf("expected 204 readiness, got %d", testResponse(ctx).Code)
	}
	if len(testResponse(ctx).Body.Bytes()) != 0 {
		t.Fatalf("readiness probe should not return a body on success, got %q", testResponse(ctx).Body.Bytes())
	}
}

func TestPrivateReadinessProbeFailsClosedForIncompleteConfidentialRuntime(t *testing.T) {
	server := &Server{
		config: stogas.Config{MaxRequestBodyMiB: 1},
		secure: &confidentialruntime.Runtime{},
	}
	if err := server.routes(); err != nil {
		t.Fatal(err)
	}
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodGet
	testRequestURI(ctx, "/ready")

	server.readinessServer.Handler.ServeHTTP(ctx.writer, ctx.request)

	if testResponse(ctx).Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 readiness, got %d", testResponse(ctx).Code)
	}
	if got := string(testResponse(ctx).Body.Bytes()); got != `{"ok":false}` {
		t.Fatalf("readiness probe should not leak private reasons, got %q", got)
	}
}

func TestTransientMemoryPressureShedsWorkWithoutFailingReadiness(t *testing.T) {
	server := &Server{memory: &requestMemoryAdmission{budget: minimumRequestWeightBytes}}
	lease, ok := server.memory.acquire(0)
	if !ok {
		t.Fatal("initial memory reservation failed")
	}
	defer lease.release()
	ready := newTestRequest(t)
	server.readiness(ready)
	if testResponse(ready).Code != http.StatusNoContent {
		t.Fatal("memory pressure ejected a healthy member")
	}
	request := newTestRequest(t)
	request.memory = nil
	request.body = []byte(`{}`)
	server.inference(request)
	if testResponse(request).Code != http.StatusServiceUnavailable || !strings.Contains(testResponse(request).Body.String(), "gateway_capacity_exceeded") {
		t.Fatal("memory admission did not shed new work")
	}
	if !server.privateDiagnosticsSnapshot(true).Requests.Memory.Saturated {
		t.Fatal("memory pressure was not observable")
	}
}

// Requests that clients still run never close readiness. It closes only when
// requests that wait for the database alone hold so much memory that the
// smallest request cannot fit, and opens again as soon as one fits.
func TestReadinessClosesOnlyWhenDatabaseWaitsFillMemory(t *testing.T) {
	const requests = 4
	server := &Server{memory: &requestMemoryAdmission{budget: requests * minimumRequestWeightBytes}}
	leases := make([]*requestMemoryLease, requests)
	for i := range leases {
		lease, ok := server.memory.acquire(0)
		if !ok {
			t.Fatal("initial memory reservation failed")
		}
		leases[i] = lease
	}
	ready := func() bool {
		ctx := newTestRequest(t)
		server.readiness(ctx)
		return testResponse(ctx).Code == http.StatusNoContent && server.admissionReady()
	}
	if !server.memory.saturated() || !ready() {
		t.Fatal("running requests that fill memory closed readiness")
	}
	waits := make([]func(), requests)
	for i := range requests - 1 {
		waits[i] = leases[i].awaitDatabase()
	}
	if !ready() {
		t.Fatal("readiness closed although a request fits once the running one ends")
	}
	waits[requests-1] = leases[requests-1].awaitDatabase()
	if ready() {
		t.Fatal("requests waiting for the database fill memory, and the gateway stayed ready")
	}
	if got := server.privateDiagnosticsSnapshot(true).Requests.Memory.DatabaseWaitReservedBytes; got != requests*minimumRequestWeightBytes {
		t.Fatalf("diagnostics report %d bytes waiting for the database", got)
	}
	waits[0]()
	waits[0]()
	leases[0].release()
	if !ready() {
		t.Fatal("readiness stayed closed after a wait ended")
	}
	for i := 1; i < requests; i++ {
		waits[i]()
		leases[i].release()
	}
	if server.memory.reserved.Load() != 0 || server.memory.databaseWaitReserved.Load() != 0 {
		t.Fatalf("reserved %d bytes, %d waiting for the database", server.memory.reserved.Load(), server.memory.databaseWaitReserved.Load())
	}
}

func TestDenseJSONIsRejectedBeforeConfigurationFetchOrPolicyCompilation(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", policyValidationPath, policySimulationPath, policyReachPath} {
		t.Run(path, func(t *testing.T) {
			server := &Server{memory: &requestMemoryAdmission{budget: minimumRequestWeightBytes}}
			ctx := newTestRequest(t)
			ctx.memory.release()
			ctx.request.Method = http.MethodPost
			testRequestURI(ctx, path)
			field := map[string]string{policyValidationPath: "policySources", policySimulationPath: "policy", policyReachPath: "interfaces"}[path]
			if field == "" {
				field = "messages"
			}
			testRequestBody(ctx, `{"`+field+`":[`+strings.Repeat(`{},`, 6000)+`{}]}`)
			ctx.memory, _ = server.memory.acquire(cap(ctx.body))
			t.Cleanup(ctx.memory.release)
			ctx.credential = &apiCredential{Raw: "authenticated-fixture"}
			// No runtime/database is installed: reaching configuration fetch
			// instead of admission would fail this test.
			switch path {
			case policyValidationPath:
				server.validatePolicy(ctx)
			case policySimulationPath:
				ctx.credential = &apiCredential{Token: &billing.TokenCredential{}}
				server.simulatePolicy(ctx)
			case policyReachPath:
				ctx.credential = &apiCredential{Token: &billing.TokenCredential{}}
				server.reachPolicy(ctx)
			default:
				server.inference(ctx)
			}
			if testResponse(ctx).Code != http.StatusServiceUnavailable || !strings.Contains(testResponse(ctx).Body.String(), "gateway_capacity_exceeded") {
				t.Fatalf("dense JSON bypassed admission: %d, %s", testResponse(ctx).Code, testResponse(ctx).Body.String())
			}
			ctx.memory.release()
			if server.memory.reserved.Load() != 0 {
				t.Fatal("rejected JSON structure retained memory")
			}
		})
	}
}

func TestPausedAdmissionDoesNotReadRequestBody(t *testing.T) {
	server := &Server{secure: &confidentialruntime.Runtime{}, memory: newRequestMemoryAdmission()}
	request := newTestRequest(t)
	request.request.Method = http.MethodPost
	testRequestURI(request, "/v1/chat/completions")
	reader := &countingRequestReader{reader: strings.NewReader("request body")}
	request.request.Body = io.NopCloser(reader)
	server.publicAdmission(server.requestBodyAdmission(func(*requestContext) { t.Fatal("paused request reached dispatch") }))(request)
	if reader.reads != 0 || server.memory.reserved.Load() != 0 || testResponse(request).Code != http.StatusServiceUnavailable {
		t.Fatal("policy pause did not reject before request work")
	}
}

func TestInferenceStopsBeforeParsingWhenConfidentialReadinessIsUnhealthy(t *testing.T) {
	server := &Server{
		config: stogas.Config{MaxRequestBodyMiB: 1},
		secure: &confidentialruntime.Runtime{},
	}
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodPost
	ctx.request.Header.Set("Authorization", "Bearer sk-test")
	ctx.request.Header.Set("Content-Type", "application/json")
	testRequestURI(ctx, "/v1/chat/completions")

	server.inference(ctx)

	if testResponse(ctx).Code != http.StatusServiceUnavailable {
		t.Fatalf("expected policy rejection before body validation, got %d", testResponse(ctx).Code)
	}
	if !strings.Contains(string(testResponse(ctx).Body.Bytes()), "gateway_unavailable") {
		t.Fatalf("unexpected inference response %q", testResponse(ctx).Body.Bytes())
	}
}

func TestPrivateDiagnosticsV1ExposeActionableReasons(t *testing.T) {
	server := &Server{
		config: stogas.Config{MaxRequestBodyMiB: 1},
		secure: &confidentialruntime.Runtime{},
	}
	if err := server.routes(); err != nil {
		t.Fatal(err)
	}
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodGet
	testRequestURI(ctx, "/diagnostics/v1")

	server.diagnosticsServer.Handler.ServeHTTP(ctx.writer, ctx.request)

	if testResponse(ctx).Code != http.StatusOK {
		t.Fatalf("expected 200 diagnostics, got %d", testResponse(ctx).Code)
	}
	var payload struct {
		Maintenance *confidentialruntime.MaintenanceDiagnostics `json:"maintenance"`
		Node        privateNodeDiagnostics                      `json:"node"`
		Ready       bool                                        `json:"ready"`
		Reasons     []string                                    `json:"reasons"`
		Schema      string                                      `json:"schema"`
	}
	if err := json.Unmarshal(testResponse(ctx).Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode readiness details: %v", err)
	}
	if payload.Ready || len(payload.Reasons) == 0 {
		t.Fatalf("expected actionable non-ready reasons, got %#v", payload)
	}
	if payload.Schema != "stogas.node-diagnostics.v1" {
		t.Fatalf("unexpected diagnostics schema %q", payload.Schema)
	}
	if payload.Maintenance != nil || !bytes.Contains(testResponse(ctx).Body.Bytes(), []byte(`"maintenance":null`)) {
		t.Fatalf("uninitialized maintenance should report null diagnostics, got %#v", payload.Maintenance)
	}
	if payload.Node.GeneratedAt.IsZero() || payload.Node.Process.NumCPU < 1 || payload.Node.Process.GOMAXPROCS < 1 {
		t.Fatalf("private node diagnostics are incomplete: %#v", payload.Node)
	}
	if payload.Node.Process.CPUTimeMicros == nil || payload.Node.Process.AllocatedBytes < payload.Node.Process.HeapAllocBytes || payload.Node.Process.Allocations == 0 {
		t.Fatalf("process cost diagnostics are incomplete: %#v", payload.Node.Process)
	}
	process := payload.Node.Process
	if process.GCPercent == nil || process.HeapLiveBytes == nil || process.HeapGoalBytes == nil || *process.HeapGoalBytes < *process.HeapLiveBytes {
		t.Fatalf("GC tuning diagnostics are incomplete: %#v", process)
	}
	if process.GoManagedBytes != process.HeapAllocBytes+process.HeapUnusedBytes+process.HeapFreeBytes+process.StackSystemBytes+process.RuntimeMetadataBytes {
		t.Fatalf("Go memory breakdown does not reconcile: %#v", process)
	}
	if process.GoCPUCapacitySeconds == nil || process.GoGCCPUSeconds == nil || process.GoGCIdleCPUSeconds == nil || process.GCLimiterLastEnabledCycle == nil ||
		*process.GoCPUCapacitySeconds <= 0 || *process.GoGCCPUSeconds < *process.GoGCIdleCPUSeconds || *process.GoCPUCapacitySeconds < *process.GoGCCPUSeconds {
		t.Fatalf("interval GC diagnostics are incomplete or inconsistent: %#v", process)
	}
	if payload.Node.Listeners.Public.MaximumConnections != 0 ||
		payload.Node.Listeners.Private.MaximumConnections != readinessConcurrency {
		t.Fatalf("listener diagnostics are incomplete: %#v", payload.Node.Listeners)
	}
}

// The shared pools check /ready and stop sending new connections to a node
// that drains or cannot finalize billing or prove its runtime. Memory pressure
// refuses single requests and leaves the node ready. The owner pool checks
// /live, which stays up while the node serves, so its sessions' requests keep
// arriving and get refusals that the SDK can verify instead of the load
// balancer's own 503.
func TestLiveOutlastsEveryReadinessFailure(t *testing.T) {
	for _, test := range []struct {
		name  string
		setup func(t *testing.T, server *Server)
		ready bool
	}{
		{name: "serving", setup: func(*testing.T, *Server) {}, ready: true},
		{name: "memory pressure", ready: true, setup: func(t *testing.T, server *Server) {
			server.memory = &requestMemoryAdmission{budget: minimumRequestWeightBytes}
			lease, ok := server.memory.acquire(0)
			if !ok {
				t.Fatal("initial memory reservation failed")
			}
			t.Cleanup(lease.release)
		}},
		{name: "draining", setup: func(_ *testing.T, server *Server) { server.requests.start() }},
		{name: "incomplete confidential runtime", setup: func(_ *testing.T, server *Server) {
			server.secure = &confidentialruntime.Runtime{}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}, requests: newRequestDrain()}
			test.setup(t, server)
			if err := server.routes(); err != nil {
				t.Fatal(err)
			}
			probe := func(handler http.Handler, method, path string) *httptest.ResponseRecorder {
				ctx := newTestRequest(t)
				ctx.request.Method = method
				testRequestURI(ctx, path)
				handler.ServeHTTP(ctx.writer, ctx.request)
				return testResponse(ctx)
			}
			if live := probe(server.readinessServer.Handler, http.MethodGet, "/live"); live.Code != http.StatusNoContent || live.Body.Len() != 0 {
				t.Fatalf("GET /live = %d %q", live.Code, live.Body.Bytes())
			}
			ready := probe(server.readinessServer.Handler, http.MethodGet, "/ready")
			if test.ready && (ready.Code != http.StatusNoContent || ready.Body.Len() != 0) {
				t.Fatalf("GET /ready = %d %q, want 204", ready.Code, ready.Body.Bytes())
			}
			if !test.ready && (ready.Code != http.StatusServiceUnavailable || ready.Body.String() != `{"ok":false}`) {
				t.Fatalf("GET /ready = %d %q, want 503 without reasons", ready.Code, ready.Body.Bytes())
			}
			// The public listener refuses or does not know the probe; under memory
			// pressure it refuses before routing.
			if public := probe(server.server.Handler, http.MethodGet, "/live"); public.Code == http.StatusNoContent {
				t.Fatal("public GET /live answered as a probe")
			}
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
				if other := probe(server.readinessServer.Handler, method, "/live"); other.Code == http.StatusNoContent {
					t.Fatalf("%s /live answered as a probe", method)
				}
			}
		})
	}
}

func TestReadinessRouteIsPrivateAndExclusive(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	if err := server.routes(); err != nil {
		t.Fatal(err)
	}

	public := newTestRequest(t)
	public.request.Method = http.MethodGet
	testRequestURI(public, "/ready")
	server.server.Handler.ServeHTTP(public.writer, public.request)
	if testResponse(public).Code != http.StatusNotFound {
		t.Fatalf("public GET /ready status = %d, want 404", testResponse(public).Code)
	}
	publicDetails := newTestRequest(t)
	publicDetails.request.Method = http.MethodGet
	testRequestURI(publicDetails, "/diagnostics/v1")
	server.server.Handler.ServeHTTP(publicDetails.writer, publicDetails.request)
	if testResponse(publicDetails).Code != http.StatusNotFound {
		t.Fatalf("public GET /diagnostics/v1 status = %d, want 404", testResponse(publicDetails).Code)
	}

	for _, request := range []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/diagnostics/v1"},
		{method: http.MethodGet, path: "/v1/models"},
		{method: http.MethodPost, path: "/ready"},
	} {
		ctx := newTestRequest(t)
		ctx.request.Method = request.method
		testRequestURI(ctx, request.path)
		server.readinessServer.Handler.ServeHTTP(ctx.writer, ctx.request)
		if testResponse(ctx).Code == http.StatusNoContent {
			t.Fatalf("private %s %s unexpectedly served readiness", request.method, request.path)
		}
	}
}

func TestRequestDecompressionGzip(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	ctx := newTestRequest(t)
	ctx.request.Header.Set("Content-Encoding", "gzip")
	testRequestBody(ctx, gzipBody(t, `{"model":"gpt-5"}`))

	called := false
	server.requestDecompression(func(ctx *requestContext) {
		called = true
		if got := string(ctx.body); got != `{"model":"gpt-5"}` {
			t.Fatalf("expected decompressed body, got %q", got)
		}
		if encoding := string(ctx.request.Header.Get("Content-Encoding")); encoding != "" {
			t.Fatalf("expected content encoding to be removed, got %q", encoding)
		}
	})(ctx)

	if !called {
		t.Fatal("expected next handler to be called")
	}
}

func TestRequestBodyAdmissionAuthenticatesBeforeReadingStream(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}, memory: &requestMemoryAdmission{}}
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
	ctx.request.Method = http.MethodPost
	ctx.request.Header.Set("Content-Type", "application/json")
	reader := &countingRequestReader{reader: strings.NewReader(`{"model":"gpt-5"}`)}
	testRequestBodyStream(ctx, reader, reader.reader.Len())

	server.requestBodyAdmission(func(*requestContext) {
		t.Fatal("next handler should not be called")
	})(ctx)

	if reader.reads != 0 {
		t.Fatalf("unauthenticated request body was read %d times", reader.reads)
	}
	if testResponse(ctx).Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", testResponse(ctx).Code)
	}
	if !(ctx.writer.Header().Get("Connection") == "close") {
		t.Fatal("rejected streamed request must close its connection")
	}
	if used := server.memory.reserved.Load(); used != 0 {
		t.Fatalf("rejected request retained %d memory bytes", used)
	}
}

func TestRequestBodyAdmissionBoundsAndTransfersStreamLease(t *testing.T) {
	body := `{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`
	for _, test := range []struct {
		name     string
		bodySize int
	}{
		{name: "fixed length", bodySize: len(body)},
		{name: "chunked", bodySize: -1},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}, memory: &requestMemoryAdmission{}}
			ctx := newTestRequest(t)
			testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
			ctx.request.Method = http.MethodPost
			ctx.request.Header.Set("Authorization", "Bearer test-key")
			ctx.request.Header.Set("Content-Type", "application/json")
			testRequestBodyStream(ctx, strings.NewReader(body), test.bodySize)

			called := false
			server.requestBodyAdmission(func(ctx *requestContext) {
				called = true
				if ctx.body == nil {
					t.Fatal("admitted body remained a stream")
				}
				if got := string(ctx.body); got != body {
					t.Fatalf("body = %q, want %q", got, body)
				}
				lease := requestMemoryLeaseForInference(ctx)
				if lease == nil {
					t.Fatal("request memory lease was not transferred")
				}
				lease.release()
			})(ctx)

			if !called {
				t.Fatal("next handler was not called")
			}
			if used := server.memory.reserved.Load(); used != 0 {
				t.Fatalf("completed request retained %d memory bytes", used)
			}
		})
	}
}

func TestRequestBodyAdmissionRejectsDeclaredOversizeWithoutReading(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}, memory: &requestMemoryAdmission{}}
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteResponses))
	ctx.request.Method = http.MethodPost
	ctx.request.Header.Set("Authorization", "Bearer test-key")
	ctx.request.Header.Set("Content-Type", "application/json")
	reader := &countingRequestReader{reader: strings.NewReader("x")}
	testRequestBodyStream(ctx, reader, 1024*1024+1)

	server.requestBodyAdmission(func(*requestContext) {
		t.Fatal("next handler should not be called")
	})(ctx)

	if reader.reads != 0 {
		t.Fatalf("oversized request body was read %d times", reader.reads)
	}
	if testResponse(ctx).Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", testResponse(ctx).Code)
	}
	if !(ctx.writer.Header().Get("Connection") == "close") {
		t.Fatal("oversized streamed request must close its connection")
	}
}

func TestCompressedBodyKeepsMaximumReservationUntilBoundedDecompression(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}, memory: &requestMemoryAdmission{}}
	compressed := gzipBody(t, `{"model":"gpt-5"}`)
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
	ctx.request.Method = http.MethodPost
	ctx.request.Header.Set("Authorization", "Bearer test-key")
	ctx.request.Header.Set("Content-Type", "application/json")
	ctx.request.Header.Set("Content-Encoding", "gzip")
	testRequestBodyStream(ctx, bytes.NewReader(compressed), len(compressed))

	server.requestBodyAdmission(func(ctx *requestContext) {
		if got, want := server.memory.reserved.Load(), minimumRequestWeightBytes; got != want {
			t.Fatalf("pre-decompression reservation = %d, want %d", got, want)
		}
		server.requestDecompression(func(ctx *requestContext) {
			if got, want := server.memory.reserved.Load(), minimumRequestWeightBytes; got != want {
				t.Fatalf("post-decompression reservation = %d, want %d", got, want)
			}
			lease := requestMemoryLeaseForInference(ctx)
			if lease == nil {
				t.Fatal("request memory lease was not transferred")
			}
			lease.release()
		})(ctx)
	})(ctx)

	if used := server.memory.reserved.Load(); used != 0 {
		t.Fatalf("completed compressed request retained %d memory bytes", used)
	}
}

func TestRequestDecompressionRejectsInvalidCompressedBody(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	ctx := newTestRequest(t)
	ctx.request.Header.Set("Content-Encoding", "gzip")
	testRequestBody(ctx, "not gzip")

	server.requestDecompression(func(ctx *requestContext) {
		t.Fatal("next handler should not be called")
	})(ctx)

	if testResponse(ctx).Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", testResponse(ctx).Code)
	}
	if !strings.Contains(string(testResponse(ctx).Body.Bytes()), "Invalid compressed request body") {
		t.Fatalf("expected invalid compression error, got %s", testResponse(ctx).Body.Bytes())
	}
}

func TestRequestDecompressionEnforcesDecompressedSize(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	ctx := newTestRequest(t)
	ctx.request.Header.Set("Content-Encoding", "gzip")
	testRequestBody(ctx, gzipBody(t, strings.Repeat("a", 1024*1024+1)))

	server.requestDecompression(func(ctx *requestContext) {
		t.Fatal("next handler should not be called")
	})(ctx)

	if testResponse(ctx).Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", testResponse(ctx).Code)
	}
}

func TestRequestDecompressionChecksAPIKeyBeforeCompressedBody(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	ctx := newTestRequest(t)
	testRequestURI(ctx, "/v1/chat/completions")
	ctx.request.Header.Set("Content-Encoding", "gzip")
	ctx.request.Header.Set("Content-Type", "text/plain")
	testRequestBody(ctx, "not gzip")

	server.requestDecompression(func(ctx *requestContext) {
		t.Fatal("next handler should not be called")
	})(ctx)

	if testResponse(ctx).Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before decompression, got %d", testResponse(ctx).Code)
	}
}

func TestRequestDecompressionChecksContentTypeBeforeCompressedBody(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	ctx := newTestRequest(t)
	testRequestURI(ctx, "/v1/responses")
	ctx.request.Header.Set("Authorization", "Bearer test-key")
	ctx.request.Header.Set("Content-Encoding", "gzip")
	ctx.request.Header.Set("Content-Type", "text/plain")
	testRequestBody(ctx, "not gzip")

	server.requestDecompression(func(ctx *requestContext) {
		t.Fatal("next handler should not be called")
	})(ctx)

	if testResponse(ctx).Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 before decompression, got %d", testResponse(ctx).Code)
	}
}

func TestRequestDecompressionCachesInferenceCredential(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
	ctx.request.Header.Set("Authorization", "Bearer test-key")
	ctx.request.Header.Set("Content-Encoding", "gzip")
	ctx.request.Header.Set("Content-Type", "application/json")
	testRequestBody(ctx, gzipBody(t, `{}`))

	called := false
	server.requestDecompression(func(ctx *requestContext) {
		called = true
		ctx.request.Header.Set("Content-Type", "text/plain")
		credential, ok := server.requireInferenceEnvelope(ctx)
		if !ok {
			t.Fatalf("expected cached inference credential to pass, got status %d body %s", testResponse(ctx).Code, testResponse(ctx).Body.Bytes())
		}
		if credential.Raw != "test-key" {
			t.Fatalf("expected cached token, got %q", credential.Raw)
		}
	})(ctx)

	if !called {
		t.Fatal("expected next handler to be called")
	}
}

func TestWriteInferenceJSONAddsContentReceipt(t *testing.T) {
	service, publicKey, boot := testProofService(t)
	server := &Server{proofs: service}
	ctx := newTestRequest(t)
	testRequestBody(ctx, `{"model":"provider:openai gpt-5.5"}`)
	bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	bifrostCtx.SetValue(stogasMetadataKey, true)
	state := &stogas.State{Pair: stogas.Pair{Resolution: mustResolvedRequest(t, "/v1/chat/completions", string(ctx.body))}, RequestID: "req_1", FinalEvent: servedEvent("req_1")}
	state.FinalEvent.Usage.Meters = billing.EventMeters{
		"input_tokens":        billing.PricedMeter("1000", "per_mill_tokens", "2", "0.002"),
		"cached_input_tokens": billing.PricedMeter("300", "per_mill_tokens", "0", "0"),
		"total_input_tokens":  {Quantity: "1300"},
	}
	state.FinalEvent.Usage.UpstreamCostUSD, state.FinalEvent.Usage.BilledCostUSD = "0.002", "0.00004"
	state.FinalEvent.Usage.CacheReadSavingsUSD, state.FinalEvent.Usage.CacheWriteOverheadUSD = schemas.Ptr("0.0006"), schemas.Ptr("0")
	request := bytes.Clone(ctx.body)
	if _, err := ctx.receiptRequestDigest(); err != nil {
		t.Fatal(err)
	}
	ctx.body = nil
	server.writeInferenceJSON(ctx, bifrostCtx, state, http.StatusOK, map[string]any{"ok": true})
	sent := testResponse(ctx).Body.Bytes()
	var response struct {
		OK     bool         `json:"ok"`
		Stogas proof.Object `json:"stogas"`
	}
	if err := json.Unmarshal(sent, &response); err != nil {
		t.Fatal(err)
	}
	if !response.OK || response.Stogas.CreatedAt != state.FinalEvent.CreatedAt {
		t.Fatal("missing response metadata")
	}
	wantMeters, _ := json.Marshal(state.FinalEvent.Usage.Meters)
	usage := response.Stogas.Usage
	gotMeters, _ := json.Marshal(usage.Meters)
	if !bytes.Equal(wantMeters, gotMeters) || usage.UpstreamCostUSD != "0.002" || usage.BilledCostUSD != "0.00004" ||
		usage.CacheReadSavingsUSD == nil || *usage.CacheReadSavingsUSD != "0.0006" ||
		usage.CacheWriteOverheadUSD == nil || *usage.CacheWriteOverheadUSD != "0" {
		t.Fatal("response metadata differs from final request history")
	}
	if !prooftest.VerifyReceipt(publicKey, response.Stogas, boot, request, sent) {
		t.Fatal("receipt does not bind exact request and response")
	}
	if prooftest.VerifyReceipt(publicKey, response.Stogas, boot, []byte(`{}`), sent) {
		t.Fatal("receipt accepted another request")
	}
	if prooftest.VerifyReceipt(publicKey, response.Stogas, boot, request, []byte(`{"ok":false}`)) {
		t.Fatal("receipt accepted another response")
	}
	response.Stogas.Usage.Meters["total_input_tokens"] = billing.EventMeter{Quantity: "1301"}
	if prooftest.VerifyReceipt(publicKey, response.Stogas, boot, request, sent) {
		t.Fatal("receipt accepted a changed informational meter")
	}
}

func TestWriteInferenceJSONFailsClosedWhenProofCannotBeBuilt(t *testing.T) {
	server := &Server{proofs: &proofhttp.Service{}}
	ctx := newTestRequest(t)
	bifrostCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	bifrostCtx.SetValue(stogasMetadataKey, true)
	state := &stogas.State{
		Pair: stogas.Pair{
			Resolution:    testResolution(),
			Authorization: &billing.Authorization{AuthorizedBilledCostUSD: new(money.USD)},
		},
		FinalEvent:      &billing.RequestEvent{CreatedAt: "2026-08-24T12:34:56.789Z"},
		StartedAt:       time.Now().Add(-time.Second),
		UpstreamCostUSD: "0",
		Response:        &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "response"}},
	}

	server.writeInferenceJSON(ctx, bifrostCtx, state, http.StatusOK, map[string]any{"ok": true})

	if testResponse(ctx).Code != http.StatusInternalServerError {
		t.Fatalf("expected proof failure to return 500, got %d body=%s", testResponse(ctx).Code, testResponse(ctx).Body.Bytes())
	}
	if !strings.Contains(string(testResponse(ctx).Body.Bytes()), "Failed to build confidential response proof") {
		t.Fatalf("unexpected proof failure body: %s", testResponse(ctx).Body.Bytes())
	}
	if !strings.Contains(string(testResponse(ctx).Body.Bytes()), responseProofErrorCode) {
		t.Fatalf("proof failure did not include its stable code: %s", testResponse(ctx).Body.Bytes())
	}
	if state.FinalEvent != nil {
		t.Fatalf("proof failure retained a prepared success event: %#v", state.FinalEvent)
	}
	if state.BifrostError != nil || state.ProcessingError == nil || state.ProcessingError.Error == nil ||
		state.ProcessingError.Error.Code == nil || *state.ProcessingError.Error.Code != responseProofErrorCode {
		t.Fatalf("proof failure overwrote the successful provider result: %#v", state.BifrostError)
	}
	if event := stogas.PrepareFinalState(state); event == nil || event.GatewayError == nil {
		t.Fatalf("proof failure is missing from the request event: %#v", event)
	}
}

func TestWriteSSEStreamCompletesDrainTrackingWhenProofCannotBeBuilt(t *testing.T) {
	server := &Server{proofs: &proofhttp.Service{}}
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodPost
	testRequestURI(ctx, "/v1/chat/completions")
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	bifrostCtx.SetValue(stogasMetadataKey, true)
	completed := make(chan struct{})
	state := &stogas.State{Pair: stogas.Pair{Resolution: testResolution()}}
	stream := make(chan *schemas.BifrostStreamChunk)
	close(stream)

	_ = startTestStream(server, ctx, bifrostCtx, state, stream, cancel, func() { close(completed) })

	if testResponse(ctx).Code != http.StatusInternalServerError {
		t.Fatalf("expected proof failure to return 500, got %d", testResponse(ctx).Code)
	}
	if state.BifrostError != nil || state.ProcessingError == nil || state.ProcessingError.Error == nil ||
		state.ProcessingError.Error.Code == nil || *state.ProcessingError.Error.Code != responseProofErrorCode {
		t.Fatalf("proof failure was not retained separately from provider errors: %#v", state.ProcessingError)
	}
	select {
	case <-completed:
	case <-time.After(time.Second):
		t.Fatal("proof failure left request drain tracking active")
	}
}

func TestWriteSSEStreamRetainsProofFailureAtCompletion(t *testing.T) {
	service, _, _ := testProofService(t)
	server := &Server{proofs: service}
	ctx := newTestRequest(t)
	testRequestBody(ctx, `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	bifrostCtx.SetValue(stogasMetadataKey, true)
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{
		Pair: stogas.Pair{
			Resolution: mustResolvedRequest(t, "/v1/chat/completions", string(ctx.body)),
		},
		RequestID:  "", // Invalid final metadata must not become a successful receipt.
		NodeID:     strings.Repeat("3", 64),
		FinalEvent: &billing.RequestEvent{CreatedAt: "2026-08-24T12:34:56.789Z", Usage: billing.RequestUsage{BilledCostUSD: "0", UpstreamCostUSD: "0", Meters: billing.EventMeters{}}},
	}

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
	close(stream)
	body := readResponseBodyStream(t, streamBodyReader)
	payload := requireSSEErrorPayload(t, body)
	if payload["code"] != responseProofErrorCode {
		t.Fatalf("proof failure code = %#v, want %q", payload["code"], responseProofErrorCode)
	}
	if state.BifrostError != nil || state.ProcessingError == nil || state.ProcessingError.Error == nil ||
		state.ProcessingError.Error.Code == nil || *state.ProcessingError.Error.Code != responseProofErrorCode {
		t.Fatalf("completed proof failure was not retained separately from provider errors: %#v", state.ProcessingError)
	}
	if state.FinalEvent != nil {
		t.Fatalf("completed proof failure retained a prepared success event: %#v", state.FinalEvent)
	}
}

func testProofService(t *testing.T) (*proofhttp.Service, []byte, [32]byte) {
	t.Helper()
	keys, document, nodeID, err := fixtureNode("testdata/node-boot-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Close)
	service, err := proofhttp.New(sha256.Sum256(document), nodeID, keys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	// Go derives the same composite key independently from the public fixture seeds.
	seed := bytes.Repeat([]byte{42}, 32)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		t.Fatal(err)
	}
	curve, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), bytes.Repeat([]byte{42}, 48))
	if err != nil {
		t.Fatal(err)
	}
	point, err := curve.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return service, append(key.PublicKey().Bytes(), point...), sha256.Sum256(document)
}

func TestRequireInferenceEnvelopeChecksAPIKeyBeforeBodyValidation(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
	ctx.request.Header.Set("Content-Type", "text/plain")
	testRequestBody(ctx, "{}")

	if _, ok := server.requireInferenceEnvelope(ctx); ok {
		t.Fatal("expected missing API key to fail")
	}
	if testResponse(ctx).Code != http.StatusUnauthorized {
		t.Fatalf("expected auth to be checked before content type, got %d", testResponse(ctx).Code)
	}
}

func TestRequireInferenceEnvelopeRejectsNonJSONContentType(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
	ctx.request.Header.Set("Authorization", "Bearer test-key")
	ctx.request.Header.Set("Content-Type", "text/plain")
	testRequestBody(ctx, "{}")

	if _, ok := server.requireInferenceEnvelope(ctx); ok {
		t.Fatal("expected unsupported content type to fail")
	}
	if testResponse(ctx).Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", testResponse(ctx).Code)
	}
}

func TestRequireInferenceEnvelopeAcceptsJSONContentTypeWithParameters(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
	ctx.request.Header.Set("Authorization", "Bearer test-key")
	ctx.request.Header.Set("Content-Type", "application/json; charset=utf-8")
	testRequestBody(ctx, "{}")

	if _, ok := server.requireInferenceEnvelope(ctx); !ok {
		t.Fatalf("expected JSON envelope to pass, got status %d body %s", testResponse(ctx).Code, testResponse(ctx).Body.Bytes())
	}
}

func TestRequireInferenceEnvelopeRejectsAmbiguousJSONContentTypeParameters(t *testing.T) {
	for name, contentType := range map[string]string{
		"duplicate charset":   `application/json; charset=utf-8; charset=us-ascii`,
		"invalid syntax":      `application/json; charset`,
		"unsupported charset": `application/json; charset=iso-8859-1`,
		"unknown parameter":   `application/json; boundary=request`,
	} {
		t.Run(name, func(t *testing.T) {
			server := &Server{}
			ctx := newTestRequest(t)
			testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
			ctx.request.Header.Set("Authorization", "Bearer test-key")
			ctx.request.Header.Set("Content-Type", contentType)
			testRequestBody(ctx, "{}")

			if _, ok := server.requireInferenceEnvelope(ctx); ok {
				t.Fatalf("ambiguous Content-Type %q was accepted", contentType)
			}
			if testResponse(ctx).Code != http.StatusUnsupportedMediaType {
				t.Fatalf("status = %d, want 415", testResponse(ctx).Code)
			}
		})
	}
}

func TestRequireInferenceEnvelopeRejectsEmptyBody(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
	ctx.request.Header.Set("Authorization", "Bearer test-key")
	ctx.request.Header.Set("Content-Type", "application/json")

	if _, ok := server.requireInferenceEnvelope(ctx); ok {
		t.Fatal("expected empty body to fail")
	}
	if testResponse(ctx).Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", testResponse(ctx).Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	ctx := newTestRequest(t)
	ctx.request.Header.Set("X-Forwarded-Proto", "https")

	securityHeaders(func(ctx *requestContext) {})(ctx)

	expected := map[string]string{
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "strict-origin-when-cross-origin",
		"Content-Security-Policy":   "frame-ancestors 'none'",
		"Permissions-Policy":        "camera=(), microphone=(), geolocation=()",
		"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
	}
	for header, value := range expected {
		if got := string(ctx.writer.Header().Get(header)); got != value {
			t.Fatalf("expected %s=%q, got %q", header, value, got)
		}
	}
}

func TestPublicBifrostErrorDoesNotClassifyMessageText(t *testing.T) {
	for _, message := range []string{
		"failed to marshal request: missing required field messages",
		"failed to unmarshal provider response: invalid json",
		"provider do request failed: dial tcp: connection refused",
		"timeout reading private database",
		"panic: database DSN leaked",
	} {
		status, payload := publicBifrostError(testBifrostError(0, message, "", ""))
		errorObject := publicErrorObject(t, payload)
		if status != http.StatusInternalServerError || errorObject["type"] != "internal_error" ||
			errorObject["message"] != "Internal server error" {
			t.Fatalf("message %q affected the public classification: status=%d error=%#v", message, status, errorObject)
		}
	}
}

func TestPublicBifrostErrorUsesStructuredErrors(t *testing.T) {
	for _, tt := range []struct {
		name    string
		err     *schemas.BifrostError
		status  int
		message string
	}{
		{"Bifrost validation", providerutils.NewBifrostBadRequestError("messages.0.content is required"), 400, "messages.0.content is required"},
		{"Bifrost connection", providerutils.NewBifrostUpstreamConnectionError("private host", errors.New("private network details")), 502, "Upstream provider error"},
		{"Bifrost timeout", providerutils.NewBifrostTimeoutError("private host", errors.New("private network details")), 504, "Upstream request timed out"},
		{"validation without status", testBifrostError(0, "messages.0.content is required", "invalid_request_error", ""), 400, "messages.0.content is required"},
		{"connection without status", testBifrostError(0, "private network details", schemas.ProviderConnectionFailed, ""), 502, "Upstream provider error"},
		{"timeout without status", testBifrostError(0, "private network details", schemas.RequestTimedOut, ""), 504, "Upstream request timed out"},
		{"timeout code without status", testBifrostError(0, "private network details", "", schemas.RequestTimedOut), 504, "Upstream request timed out"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, payload := publicBifrostError(tt.err)
			errorObject := publicErrorObject(t, payload)
			if status != tt.status || errorObject["message"] != tt.message {
				t.Fatalf("status=%d error=%#v, want status=%d message=%q", status, errorObject, tt.status, tt.message)
			}
		})
	}
}

func TestPublicBifrostErrorClassifiesProviderDependencyFailures(t *testing.T) {
	for _, tt := range []struct {
		name        string
		status      int
		msg         string
		code        string
		wantCode    string
		wantMessage string
	}{
		{name: "provider auth", status: http.StatusUnauthorized, msg: "OpenAI API key is invalid", code: "invalid_api_key", wantCode: "upstream_authentication_failed", wantMessage: "The configured provider credential was rejected"},
		{name: "provider quota", status: http.StatusPaymentRequired, msg: "upstream account quota exceeded", code: "insufficient_quota", wantCode: "upstream_quota_exceeded", wantMessage: "The configured provider account has insufficient quota"},
		{name: "provider quota code overrides rate-limit status", status: http.StatusTooManyRequests, msg: "quota exhausted", code: "insufficient_quota", wantCode: "upstream_quota_exceeded", wantMessage: "The configured provider account has insufficient quota"},
		{name: "provider permission", status: http.StatusForbidden, msg: "organization policy disabled provider access", code: "permission_denied", wantCode: "upstream_access_denied", wantMessage: "The configured provider credential cannot access the requested model"},
		{name: "provider refuses the gateway's region", status: http.StatusForbidden, msg: "Country, region, or territory not supported", code: "unsupported_country_region_territory", wantCode: "upstream_access_denied", wantMessage: "The configured provider credential cannot access the requested model"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, payload := publicBifrostError(testBifrostError(tt.status, tt.msg, "", tt.code))

			if status != http.StatusFailedDependency {
				t.Fatalf("expected 424, got %d", status)
			}
			errorObject := publicErrorObject(t, payload)
			if errorObject["type"] != "upstream_error" {
				t.Fatalf("expected upstream_error, got %#v", errorObject)
			}
			if errorObject["message"] != tt.wantMessage {
				t.Fatalf("expected %q, got %#v", tt.wantMessage, errorObject)
			}
			if errorObject["code"] != tt.wantCode {
				t.Fatalf("expected code %q, got %#v", tt.wantCode, errorObject["code"])
			}
		})
	}
}

func TestPublicBifrostErrorRoutesOtherProviderAuthStatusesByIdentifier(t *testing.T) {
	for _, tt := range []struct {
		name       string
		status     int
		code       string
		wantStatus int
	}{
		{name: "content filter on 403", status: http.StatusForbidden, code: "content_policy_violation", wantStatus: http.StatusBadRequest},
		{name: "context length on 401", status: http.StatusUnauthorized, code: "context_length_exceeded", wantStatus: http.StatusBadRequest},
		{name: "invalid image on 402", status: http.StatusPaymentRequired, code: "invalid_image", wantStatus: http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, payload := publicBifrostError(testBifrostError(tt.status, "provider detail", "", tt.code))
			if status != tt.wantStatus {
				t.Fatalf("status = %d, want %d", status, tt.wantStatus)
			}
			if code := publicErrorObject(t, payload)["code"]; status < 500 && code != tt.code {
				t.Fatalf("code = %#v, want %q", code, tt.code)
			}
		})
	}
}

func TestPublicBifrostErrorExposesOnlySafePrivateProviderCategories(t *testing.T) {
	for _, tt := range []struct {
		code        string
		status      int
		wantMessage string
	}{
		{code: "upstream_verification_failed", status: http.StatusServiceUnavailable, wantMessage: "Provider verification failed; the request was not sent"},
		{code: "upstream_capacity_unavailable", status: http.StatusServiceUnavailable, wantMessage: "Provider temporarily unavailable."},
		{code: "upstream_configuration_error", status: http.StatusServiceUnavailable, wantMessage: "The managed provider configuration is unavailable"},
		{code: "upstream_protocol_error", status: http.StatusBadGateway, wantMessage: "The provider returned an invalid private response"},
		{code: "gateway_capacity_exceeded", status: http.StatusServiceUnavailable, wantMessage: "Gateway capacity is temporarily exhausted"},
	} {
		t.Run(tt.code, func(t *testing.T) {
			status, payload := publicBifrostError(testBifrostError(
				http.StatusServiceUnavailable,
				"sensitive backend detail",
				tt.code,
				tt.code,
			))
			if status != tt.status {
				t.Fatalf("status = %d, want %d", status, tt.status)
			}
			errorObject := publicErrorObject(t, payload)
			if errorObject["code"] != tt.code || errorObject["message"] != tt.wantMessage {
				t.Fatalf("unexpected public error: %#v", errorObject)
			}
		})
	}
}

func TestPublicBifrostErrorMapsProviderRateLimitAndTimeout(t *testing.T) {
	for _, tt := range []struct {
		name        string
		status      int
		msg         string
		wantStatus  int
		wantType    string
		wantMessage string
	}{
		{name: "provider rate limit", status: http.StatusTooManyRequests, msg: "provider rate_limit exceeded", wantStatus: http.StatusTooManyRequests, wantType: "rate_limit_error", wantMessage: "The upstream provider rate limit was exceeded"},
		{name: "provider timeout", status: http.StatusGatewayTimeout, msg: "upstream timed out", wantStatus: http.StatusGatewayTimeout, wantType: schemas.RequestTimedOut, wantMessage: "Upstream request timed out"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, payload := publicBifrostError(testBifrostError(tt.status, tt.msg, "", ""))

			if status != tt.wantStatus {
				t.Fatalf("expected %d, got %d", tt.wantStatus, status)
			}
			errorObject := publicErrorObject(t, payload)
			if errorObject["type"] != tt.wantType {
				t.Fatalf("expected %s, got %#v", tt.wantType, errorObject)
			}
			if errorObject["message"] != tt.wantMessage {
				t.Fatalf("expected %q, got %#v", tt.wantMessage, errorObject)
			}
		})
	}
}

func TestPublicBifrostErrorPreservesSafeClientProviderError(t *testing.T) {
	bifrostErr := testBifrostError(http.StatusBadRequest, "messages.0.content is required", "invalid_request_error", "missing_required_parameter")
	bifrostErr.Error.Param = "messages[0].content"
	status, payload := publicBifrostError(bifrostErr)

	if status != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", status)
	}
	errorObject := publicErrorObject(t, payload)
	if errorObject["type"] != "invalid_request_error" {
		t.Fatalf("expected invalid_request_error, got %#v", errorObject)
	}
	if errorObject["message"] != "messages.0.content is required" {
		t.Fatalf("expected provider validation message, got %#v", errorObject)
	}
	if errorObject["code"] != "missing_required_parameter" {
		t.Fatalf("expected provider error code, got %#v", errorObject)
	}
	if errorObject["param"] != "messages[0].content" {
		t.Fatalf("expected provider error param, got %#v", errorObject)
	}
}

func TestPublicBifrostErrorBoundsUntrustedProviderFields(t *testing.T) {
	bifrostErr := testBifrostError(
		http.StatusBadRequest,
		strings.Repeat("x", 1025),
		"invalid_request_error",
		"invalid code with spaces",
	)
	bifrostErr.Error.Param = map[string]any{"attacker": strings.Repeat("x", 4096)}
	status, payload := publicBifrostError(bifrostErr)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
	errorObject := publicErrorObject(t, payload)
	if errorObject["message"] != "Invalid request" || errorObject["code"] != nil || errorObject["param"] != nil {
		t.Fatalf("untrusted provider fields were reflected: %#v", errorObject)
	}
}

func TestPublicBifrostErrorMapsProviderOverload(t *testing.T) {
	status, payload := publicBifrostError(testBifrostError(529, "overloaded", "", ""))

	if status != 529 {
		t.Fatalf("expected 529, got %d", status)
	}
	errorObject := publicErrorObject(t, payload)
	if errorObject["type"] != "overloaded_error" {
		t.Fatalf("expected overloaded_error, got %#v", errorObject)
	}
	if errorObject["message"] != "Upstream provider is overloaded" {
		t.Fatalf("expected overload message, got %#v", errorObject)
	}
}

func TestPublicBifrostErrorMapsRequestTooLarge(t *testing.T) {
	status, payload := publicBifrostError(testBifrostError(http.StatusRequestEntityTooLarge, "request exceeds maximum size", "", ""))

	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", status)
	}
	errorObject := publicErrorObject(t, payload)
	if errorObject["type"] != "request_too_large" {
		t.Fatalf("expected request_too_large, got %#v", errorObject)
	}
	if errorObject["message"] != "request exceeds maximum size" {
		t.Fatalf("expected safe provider size message, got %#v", errorObject)
	}
}

func TestPublicBifrostErrorMapsRequestCancelled(t *testing.T) {
	status, payload := publicBifrostError(testBifrostError(0, "client cancelled before provider response", schemas.RequestCancelled, ""))

	if status != 499 {
		t.Fatalf("expected 499, got %d", status)
	}
	errorObject := publicErrorObject(t, payload)
	if errorObject["type"] != schemas.RequestCancelled {
		t.Fatalf("expected request_cancelled, got %#v", errorObject)
	}
	if errorObject["message"] != "client cancelled before provider response" {
		t.Fatalf("expected safe cancellation message, got %#v", errorObject)
	}
}

func TestPublicBifrostErrorHidesProviderServerDetails(t *testing.T) {
	status, payload := publicBifrostError(testBifrostError(http.StatusInternalServerError, "provider stack trace: token=secret", "api_error", ""))

	if status != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", status)
	}
	errorObject := publicErrorObject(t, payload)
	if errorObject["type"] != "upstream_error" {
		t.Fatalf("expected upstream_error, got %#v", errorObject)
	}
	if errorObject["message"] != "Upstream provider error" {
		t.Fatalf("expected scrubbed provider error message, got %#v", errorObject)
	}
}

func testBifrostError(status int, message string, errorType string, code string) *schemas.BifrostError {
	var statusPtr *int
	if status > 0 {
		statusPtr = &status
	}
	var typePtr *string
	if errorType != "" {
		typePtr = &errorType
	}
	var codePtr *string
	if code != "" {
		codePtr = &code
	}
	return &schemas.BifrostError{
		StatusCode: statusPtr,
		Error: &schemas.ErrorField{
			Type:    typePtr,
			Code:    codePtr,
			Message: message,
		},
	}
}

func publicErrorObject(t *testing.T, payload any) map[string]any {
	t.Helper()
	object := publicPayloadObject(t, payload)
	errorObject, ok := object["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected error object, got %#v", object)
	}
	return errorObject
}

func TestCorsAllowsAnyOrigin(t *testing.T) {
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodOptions
	ctx.request.Header.Set("Origin", "https://example.com")
	ctx.request.Header.Set("Access-Control-Request-Headers", "authorization,content-type,dnt,x-future-ai-sdk-feature")

	called := false
	cors(func(ctx *requestContext) { called = true })(ctx)

	if called {
		t.Fatal("preflight should not call next handler")
	}
	if testResponse(ctx).Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", testResponse(ctx).Code)
	}
	if got := string(ctx.writer.Header().Get("Access-Control-Allow-Origin")); got != "*" {
		t.Fatalf("expected wildcard CORS origin, got %q", got)
	}
	allowedHeaders := string(ctx.writer.Header().Get("Access-Control-Allow-Headers"))
	for _, expected := range []string{
		"authorization",
		"content-type",
		"dnt",
		"x-future-ai-sdk-feature",
	} {
		if !strings.Contains(strings.ToLower(allowedHeaders), expected) {
			t.Fatalf("expected CORS headers to include %q, got %q", expected, allowedHeaders)
		}
	}
	if got := string(ctx.writer.Header().Get("Vary")); !strings.Contains(strings.ToLower(got), "access-control-request-headers") {
		t.Fatalf("expected dynamic CORS response to vary by requested headers, got %q", got)
	}
}

// A preflight that names no headers gets the fixed list, which must keep every Stogas header that
// a request may carry when one of them is renamed.
func TestCorsFallbackListsEveryStogasRequestHeader(t *testing.T) {
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodOptions
	cors(func(*requestContext) {})(ctx)
	allowed := strings.Split(string(ctx.writer.Header().Get("Access-Control-Allow-Headers")), ", ")
	for _, name := range []string{acceptPoliciesHeader, dryRunHeader, stogasHeaderMetadata, stogasHeaderProofKey, stogas.MetadataHeader} {
		if !slices.Contains(allowed, strings.ToLower(name)) {
			t.Fatalf("fallback CORS headers %q lack %s", allowed, name)
		}
	}
}

func TestAPIKeyTokenAcceptsCatalogAuthAliases(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		want    string
		wantErr error
	}{
		{
			name:    "authorization bearer",
			headers: map[string]string{"Authorization": "Bearer sk-sto-bearer"},
			want:    "sk-sto-bearer",
		},
		{
			name:    "authorization bare key",
			headers: map[string]string{"Authorization": "sk-sto-raw"},
			want:    "sk-sto-raw",
		},
		{
			name:    "authorization lower-case scheme",
			headers: map[string]string{"Authorization": "bearer sk-sto-lower"},
			want:    "sk-sto-lower",
		},
		{
			name:    "authorization other scheme",
			headers: map[string]string{"Authorization": "Basic c2stc3RvLWJhc2lj"},
			wantErr: errMalformedAPIKeyHeader,
		},
		{
			name:    "authorization scheme without key",
			headers: map[string]string{"Authorization": "Bearer "},
			wantErr: errMalformedAPIKeyHeader,
		},
		{
			name:    "authorization blank",
			headers: map[string]string{"Authorization": " "},
			wantErr: errMalformedAPIKeyHeader,
		},
		{
			name:    "authorization bare key beside the same alias",
			headers: map[string]string{"Authorization": "sk-sto-same", "x-api-key": "sk-sto-same"},
			want:    "sk-sto-same",
		},
		{
			name:    "api-key",
			headers: map[string]string{"api-key": "sk-sto-api-key"},
			want:    "sk-sto-api-key",
		},
		{
			name:    "x-api-key",
			headers: map[string]string{"x-api-key": "sk-sto-x-api-key"},
			want:    "sk-sto-x-api-key",
		},
		{
			name:    "x-goog-api-key",
			headers: map[string]string{"x-goog-api-key": "sk-sto-google"},
			want:    "sk-sto-google",
		},
		{
			name: "same token aliases",
			headers: map[string]string{
				"Authorization": "Bearer sk-sto-same",
				"x-api-key":     "sk-sto-same",
			},
			want: "sk-sto-same",
		},
		{
			name: "conflicting aliases",
			headers: map[string]string{
				"Authorization": "Bearer sk-sto-primary",
				"x-api-key":     "sk-sto-secondary",
			},
			wantErr: errConflictingAPIKeyHeader,
		},
		{
			name: "missing",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := newTestRequest(t)
			for key, value := range tt.headers {
				ctx.request.Header.Set(key, value)
			}

			got, err := apiKeyToken(ctx, catalog.RouteChat)
			if got != tt.want || !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected token=%q error=%v, got token=%q error=%v", tt.want, tt.wantErr, got, err)
			}
		})
	}
}

func TestInferenceHeadersRejectConflictingAuthAliases(t *testing.T) {
	ctx := newTestRequest(t)
	testRequestURI(ctx, "/v1/chat/completions")
	ctx.request.Method = http.MethodPost
	ctx.request.Header.Set("Authorization", "Bearer sk-test-primary")
	ctx.request.Header.Set("X-API-Key", "sk-test-secondary")
	ctx.request.Header.Set("Content-Type", "application/json")

	server := &Server{}
	if _, ok := server.requireInferenceHeaders(ctx); ok {
		t.Fatal("expected conflicting API key aliases to be rejected")
	}
	if testResponse(ctx).Code != http.StatusBadRequest {
		t.Fatalf("expected 400 conflicting API key response, got %d", testResponse(ctx).Code)
	}
	if !strings.Contains(string(testResponse(ctx).Body.Bytes()), "Conflicting API key headers") {
		t.Fatalf("expected conflict message, got %s", string(testResponse(ctx).Body.Bytes()))
	}
}

func TestInferenceHeadersRejectInvalidContentHeaders(t *testing.T) {
	for _, test := range []struct {
		name       string
		headers    [][2]string
		statusCode int
	}{
		{
			name: "stacked content encoding",
			headers: [][2]string{
				{"Content-Type", "application/json"},
				{"Content-Encoding", "gzip"},
				{"Content-Encoding", "br"},
			},
			statusCode: http.StatusBadRequest,
		},
		{
			name: "unsupported content encoding",
			headers: [][2]string{
				{"Content-Type", "application/json"},
				{"Content-Encoding", "compress"},
			},
			statusCode: http.StatusBadRequest,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := newTestRequest(t)
			testRequestURI(ctx, "/v1/chat/completions")
			ctx.request.Method = http.MethodPost
			ctx.request.Header.Set("Authorization", "Bearer sk-test")
			for _, header := range test.headers {
				ctx.request.Header.Add(header[0], header[1])
			}
			if _, ok := (&Server{}).requireInferenceHeaders(ctx); ok {
				t.Fatal("ambiguous headers were accepted")
			}
			if testResponse(ctx).Code != test.statusCode {
				t.Fatalf("status = %d, want %d: %s", testResponse(ctx).Code, test.statusCode, testResponse(ctx).Body.Bytes())
			}
		})
	}
}

func TestAPIKeyTokenRejectsConflictingRepeatedHeaderValues(t *testing.T) {
	ctx := newTestRequest(t)
	ctx.request.Header.Add("Authorization", "Bearer sk-sto-one")
	ctx.request.Header.Add("Authorization", "Bearer sk-sto-two")
	if token, err := apiKeyToken(ctx, catalog.RouteChat); token != "" || !errors.Is(err, errConflictingAPIKeyHeader) {
		t.Fatalf("conflicting repeated authorization values returned token=%q error=%v", token, err)
	}

	ctx = newTestRequest(t)
	ctx.request.Header.Add("Authorization", "Bearer sk-sto-same")
	ctx.request.Header.Add("Authorization", "sk-sto-same")
	if token, err := apiKeyToken(ctx, catalog.RouteChat); token != "sk-sto-same" || err != nil {
		t.Fatalf("the same key with and without the scheme returned token=%q error=%v", token, err)
	}

	ctx = newTestRequest(t)
	ctx.request.Header.Add("Authorization", "Bearer sk-sto-one")
	ctx.request.Header.Add("Authorization", "sk-sto-two")
	if token, err := apiKeyToken(ctx, catalog.RouteChat); token != "" || !errors.Is(err, errConflictingAPIKeyHeader) {
		t.Fatalf("different keys with and without the scheme returned token=%q error=%v", token, err)
	}
}

func TestAPIKeyTokenRejectsEmptyWhitespaceAndNonASCIICredentials(t *testing.T) {
	if validCredentialValue("") {
		t.Fatal("empty credential passed value validation")
	}
	for name, value := range map[string]string{
		"space":        "sk-sto two",
		"tab":          "sk-sto\ttwo",
		"non ascii":    "sk-sto-é",
		"control":      "sk-sto-\x1f",
		"too long":     strings.Repeat("a", billing.MaxCredentialLength+1),
		"wrong scheme": "Basic c2stdGVzdA==",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := newTestRequest(t)
			ctx.request.Header.Set("Authorization", value)
			if token, err := apiKeyToken(ctx, catalog.RouteChat); token != "" || !errors.Is(err, errMalformedAPIKeyHeader) {
				t.Fatalf("invalid credential returned token=%q error=%v", token, err)
			}
		})
	}
}

func TestReceiptHeaderRejectsRepeatedValues(t *testing.T) {
	ctx := newTestRequest(t)
	ctx.request.Header.Add(stogasHeaderMetadata, "v1")
	ctx.request.Header.Add(stogasHeaderMetadata, "v1")
	if _, err := metadataHeader(ctx); err == nil {
		t.Fatal("repeated receipt header was accepted")
	}
}

func TestInferenceHeadersIgnoreClientMetadata(t *testing.T) {
	ctx := newTestRequest(t)
	testRequestURI(ctx, "/v1/responses")
	ctx.request.Method = http.MethodPost
	ctx.request.Header.Set("Authorization", "Bearer sk-test")
	ctx.request.Header.Set("Content-Type", "application/json")
	ctx.request.Header.Set("Accept", "text/event-stream")
	ctx.request.Header.Set("Accept-Language", "en-US,en;q=0.9")
	ctx.request.Header.Set("DNT", "1")
	ctx.request.Header.Set("HTTP-Referer", "https://client.example")
	ctx.request.Header.Set("Origin", "https://app.stogas.ai")
	ctx.request.Header.Set("Anthropic-Version", "2023-06-01")
	ctx.request.Header.Set("OpenAI-Organization", "org_client")
	ctx.request.Header.Set("OpenAI-Project", "proj_client")
	ctx.request.Header.Set("Priority", "u=1, i")
	ctx.request.Header.Set("Sec-GPC", "1")
	ctx.request.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
	ctx.request.Header.Set("X-Datadog-Trace-Id", "123")
	ctx.request.Header.Set("X-Request-ID", "client-controlled")
	ctx.request.Header.Set("X-Stainless-Arch", "x64")
	ctx.request.Header.Set("X-Stainless-Lang", "js")
	ctx.request.Header.Set("X-Stainless-Package-Version", "6.0.0")
	ctx.request.Header.Set("X-Stainless-Retry-Count", "0")
	ctx.request.Header.Set("X-Stainless-Runtime", "node")
	ctx.request.Header.Set("X-Stainless-Runtime-Version", "24.0.0")
	ctx.request.Header.Set("X-Stainless-Timeout", "600")
	ctx.request.Header.Set("X-Future-AI-SDK-Feature", "client-controlled")
	ctx.request.Header.Set("X-OpenRouter-Title", "client")

	server := &Server{}
	if _, ok := server.requireInferenceHeaders(ctx); !ok {
		t.Fatalf("expected client metadata headers to be ignored, got status %d body %s", testResponse(ctx).Code, string(testResponse(ctx).Body.Bytes()))
	}
}

func TestCatalogErrorResponseNamesTheParameter(t *testing.T) {
	named := catalogErrorResponse(catalog.APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: catalog.ErrorTypeInvalidRequest, Message: "Unknown parameter: 'sdk_extension'.", Param: "sdk_extension"})
	detail := named.payload["error"].(map[string]any)
	if named.status != http.StatusBadRequest || detail["code"] != "invalid_request" || detail["param"] != "sdk_extension" {
		t.Fatalf("unexpected unknown-parameter response: %d %#v", named.status, detail)
	}
	unnamed := catalogErrorResponse(catalog.ErrModelUnavailable).payload["error"].(map[string]any)
	if param, ok := unnamed["param"]; !ok || param != nil {
		t.Fatalf("an error without a field must have a null param: %#v", unnamed)
	}
}

func TestInferenceHeadersRejectInternalControlHeaders(t *testing.T) {
	tests := []string{
		"Anthropic-Beta",
		"X-BF-Direct-Key",
		"X-BF-EH-Authorization",
		"X-BF-EH-OpenAI-Organization",
		"X-Stogas-Internal-Mode",
	}

	for _, header := range tests {
		t.Run(header, func(t *testing.T) {
			ctx := newTestRequest(t)
			testRequestURI(ctx, "/v1/responses")
			ctx.request.Method = http.MethodPost
			ctx.request.Header.Set("Authorization", "Bearer sk-test")
			ctx.request.Header.Set("Content-Type", "application/json")
			ctx.request.Header.Set(header, "client-controlled")

			server := &Server{}
			if _, ok := server.requireInferenceHeaders(ctx); ok {
				t.Fatalf("expected %s to be rejected", header)
			}
			if testResponse(ctx).Code != http.StatusBadRequest {
				t.Fatalf("expected 400 unsupported header response, got %d", testResponse(ctx).Code)
			}
			if !strings.Contains(string(testResponse(ctx).Body.Bytes()), strings.ToLower(header)) {
				t.Fatalf("expected rejected header in response, got %s", string(testResponse(ctx).Body.Bytes()))
			}
		})
	}
}

func TestInferenceHeadersNameTheFirstRefusedHeaderInByteOrder(t *testing.T) {
	ctx := newTestRequest(t)
	testRequestURI(ctx, "/v1/responses")
	ctx.request.Method = http.MethodPost
	ctx.request.Header.Set("Authorization", "Bearer sk-test")
	ctx.request.Header.Set("Content-Type", "application/json")
	ctx.request.Header.Set("X-Stogas-Internal-Mode", "client-controlled")
	ctx.request.Header.Set("X-BF-Direct-Key", "client-controlled")
	ctx.request.Header.Set("Anthropic-Beta", "client-controlled")

	if _, ok := (&Server{}).requireInferenceHeaders(ctx); ok {
		t.Fatal("expected refused headers to be rejected")
	}
	if body := string(testResponse(ctx).Body.Bytes()); !strings.Contains(body, "Unsupported request header: anthropic-beta\"") {
		t.Fatalf("expected the first refused header in byte order, got %s", body)
	}
}

func TestInferenceHeadersValidateAcceptValues(t *testing.T) {
	tests := []struct {
		accept []string
		ok     bool
	}{
		{nil, true},
		{[]string{""}, true},
		{[]string{"application/json"}, true},
		{[]string{"text/event-stream"}, true},
		{[]string{"application/json, text/event-stream"}, true},
		{[]string{"*/*"}, true},
		{[]string{"application/*"}, true},
		{[]string{"text/*;q=0.5"}, true},
		// axios sends this list by default.
		{[]string{"application/json, text/plain, */*"}, true},
		{[]string{"text/html", "Application/JSON; charset=utf-8"}, true},
		{[]string{"text/html"}, false},
		{[]string{"text/html, image/png", "text/plain"}, false},
	}

	for _, tt := range tests {
		t.Run(strings.Join(tt.accept, " | "), func(t *testing.T) {
			ctx := newTestRequest(t)
			testRequestURI(ctx, "/v1/responses")
			ctx.request.Method = http.MethodPost
			ctx.request.Header.Set("Authorization", "Bearer sk-test")
			ctx.request.Header.Set("Content-Type", "application/json")
			for _, value := range tt.accept {
				ctx.request.Header.Add("Accept", value)
			}

			_, ok := (&Server{}).requireInferenceHeaders(ctx)
			if ok != tt.ok {
				t.Fatalf("expected ok=%v for Accept %q, got %v with status %d", tt.ok, tt.accept, ok, testResponse(ctx).Code)
			}
			if !ok && testResponse(ctx).Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for Accept %q, got %d", tt.accept, testResponse(ctx).Code)
			}
		})
	}
}

func TestPublicResponsePayloadRemovesExtraFields(t *testing.T) {
	response := &schemas.BifrostChatResponse{
		ID:      "chatcmpl_test",
		Object:  "chat.completion",
		Model:   "gpt-5",
		Choices: []schemas.BifrostResponseChoice{},
		ExtraFields: schemas.BifrostResponseExtraFields{
			Provider:               schemas.OpenAI,
			OriginalModelRequested: "gpt-5",
			Latency:                12,
		},
	}

	object := publicPayloadObject(t, publicResponsePayload(response, ""))
	if _, exists := object["extra_fields"]; exists {
		t.Fatal("default public payload should not include Bifrost extra_fields")
	}
	if _, exists := object["stogas"]; exists {
		t.Fatal("default public payload should not include Stogas metadata")
	}
}

func TestReceiptHeaderAcceptsOnlyV1(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  bool
		valid bool
	}{
		{name: "absent", valid: true},
		{name: "v1", value: "v1", want: true, valid: true},
		{name: "whitespace", value: " v1 ", want: true, valid: true},
		{name: "case", value: "V1"},
		{name: "newer", value: "v2"},
		{name: "boolean", value: "true"},
		{name: "field list", value: "provider,latency"},
		{name: "number", value: "1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := newTestRequest(t)
			if test.value != "" {
				ctx.request.Header.Set(stogasHeaderMetadata, test.value)
			}
			got, err := metadataHeader(ctx)
			if (err == nil) != test.valid || got != test.want {
				t.Fatalf("metadataHeader() = (%v, %v), want (%v, valid=%v)", got, err, test.want, test.valid)
			}
		})
	}
}

func TestReceiptRequestDigestRefusesNumbersAReceiptCannotHold(t *testing.T) {
	for _, test := range []struct {
		body, message string
	}{
		{body: `{"seed":9007199254740992}`, message: "Your request has an integer beyond -9007199254740991 to 9007199254740991"},
		{body: `{"seed":-9007199254740992}`, message: "Your request has an integer beyond -9007199254740991 to 9007199254740991"},
		{body: `{"metadata":{"x":1e400}}`, message: "Your request has a number beyond -1.7976931348623157e308 to 1.7976931348623157e308"},
	} {
		ctx := newTestRequest(t)
		testRequestBody(ctx, test.body)
		_, err := ctx.receiptRequestDigest()
		refusal, ok := receiptContentError(err, stogasHeaderProofKey)
		if !ok || refusal.StatusCode != http.StatusBadRequest || refusal.Type != catalog.ErrorTypeInvalidRequest || !strings.HasPrefix(refusal.Message, test.message) ||
			!strings.HasSuffix(refusal.Message, "send the request without Stogas-Proof-Key.") {
			t.Fatalf("%s: refusal = %#v, %v (from %v)", test.body, refusal, ok, err)
		}
	}
	ctx := newTestRequest(t)
	testRequestBody(ctx, `{"seed":9007199254740991,"low":-9007199254740991,"x":1.7976931348623157e308,"y":9007199254740993.5}`)
	if _, err := ctx.receiptRequestDigest(); err != nil {
		t.Fatalf("a receipt refused numbers that it holds: %v", err)
	}
	if _, ok := receiptContentError(errors.New("signer unavailable"), stogasHeaderMetadata); ok {
		t.Fatal("a failure that is not the request's was reported as the request's")
	}
}

func TestPublicResponsePayloadNeverEmbedsUnsignedStogasFields(t *testing.T) {
	payload := publicResponsePayload(map[string]any{"id": "response_1"}, "gpt-5.6-sol")
	object := publicPayloadObject(t, payload)
	if object["id"] != "response_1" {
		t.Fatalf("normalized response changed: %#v", object)
	}
	if _, exists := object["stogas"]; exists {
		t.Fatalf("unsigned Stogas fields must not be embedded in the response: %#v", object)
	}
	if _, exists := object["extra_fields"]; exists {
		t.Fatalf("Bifrost fields must not be embedded in the response: %#v", object)
	}
}

func publicPayloadObject(t *testing.T, payload any) map[string]any {
	t.Helper()
	data, err := marshalPayload(payload)
	if err != nil {
		t.Fatalf("marshal public payload: %v", err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatalf("decode public payload %s: %v", string(data), err)
	}
	return object
}

func TestServerConnectionPolicy(t *testing.T) {
	server := &Server{config: stogas.Config{MaxRequestBodyMiB: 1}}
	if err := server.routes(); err != nil {
		t.Fatal(err)
	}
	if server.server.WriteTimeout != 0 || server.server.HTTP2.WriteByteTimeout <= 0 {
		t.Fatal("quiet model time and blocked writes need separate deadlines")
	}
	if !server.server.Protocols.HTTP1() || !server.server.Protocols.HTTP2() || server.server.Protocols.UnencryptedHTTP2() {
		t.Fatal("public server must support H1 and TLS H2 without h2c")
	}
	if server.server.MaxHeaderBytes <= 0 || server.server.HTTP2.MaxReceiveBufferPerConnection <= 0 || server.server.HTTP2.MaxReceiveBufferPerStream <= 0 {
		t.Fatal("transport allocations must be bounded")
	}
}

func TestPrepareProviderRequestCoversPublicProvidersAndRoutes(t *testing.T) {
	text := "hello"
	maxTokens := 16
	chatContent := &schemas.ChatMessageContent{ContentStr: &text}
	responseRole := schemas.ResponsesInputMessageRoleUser
	responseContent := &schemas.ResponsesMessageContent{ContentStr: &text}

	tests := []struct {
		name string
		req  *schemas.BifrostRequest
	}{
		{
			name: "openai chat completions",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-5-nano",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "openai chat completions stream",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionStreamRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-5-nano",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "anthropic chat completions",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.Anthropic,
					Model:    "claude-sonnet-4-6",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "anthropic chat completions stream",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionStreamRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.Anthropic,
					Model:    "claude-sonnet-4-6",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "azure chat completions",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.Azure,
					Model:    "gpt-5.6-terra",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "azure chat completions stream",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionStreamRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.Azure,
					Model:    "gpt-5.6-terra",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "chutes chat completions",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: catalog.ProviderChutes,
					Model:    "deepseek-ai/DeepSeek-V3.2",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "chutes chat completions stream",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionStreamRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: catalog.ProviderChutes,
					Model:    "deepseek-ai/DeepSeek-V3.2",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: chatContent,
					}},
					Params: &schemas.ChatParameters{MaxCompletionTokens: &maxTokens},
				},
			},
		},
		{
			name: "openai responses",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-5-nano",
					Input: []schemas.ResponsesMessage{{
						Role:    &responseRole,
						Content: responseContent,
					}},
					Params: &schemas.ResponsesParameters{MaxOutputTokens: &maxTokens},
				},
			},
		},
		{
			name: "openai responses stream",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ResponsesStreamRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-5-nano",
					Input: []schemas.ResponsesMessage{{
						Role:    &responseRole,
						Content: responseContent,
					}},
					Params: &schemas.ResponsesParameters{MaxOutputTokens: &maxTokens},
				},
			},
		},
		{
			name: "anthropic responses",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Anthropic,
					Model:    "claude-sonnet-4-6",
					Input: []schemas.ResponsesMessage{{
						Role:    &responseRole,
						Content: responseContent,
					}},
					Params: &schemas.ResponsesParameters{MaxOutputTokens: &maxTokens},
				},
			},
		},
		{
			name: "anthropic responses stream",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ResponsesStreamRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Anthropic,
					Model:    "claude-sonnet-4-6",
					Input: []schemas.ResponsesMessage{{
						Role:    &responseRole,
						Content: responseContent,
					}},
					Params: &schemas.ResponsesParameters{MaxOutputTokens: &maxTokens},
				},
			},
		},
		{
			name: "azure responses",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Azure,
					Model:    "gpt-5.6-terra",
					Input: []schemas.ResponsesMessage{{
						Role:    &responseRole,
						Content: responseContent,
					}},
					Params: &schemas.ResponsesParameters{MaxOutputTokens: &maxTokens},
				},
			},
		},
		{
			name: "azure responses stream",
			req: &schemas.BifrostRequest{
				RequestType: schemas.ResponsesStreamRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Azure,
					Model:    "gpt-5.6-terra",
					Input: []schemas.ResponsesMessage{{
						Role:    &responseRole,
						Content: responseContent,
					}},
					Params: &schemas.ResponsesParameters{MaxOutputTokens: &maxTokens},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			defer cancel()
			bifrostCtx.SetValue(schemas.BifrostContextKeyHTTPRequestType, tt.req.RequestType)
			provider, model, _ := tt.req.GetRequestFields()
			// Azure serves each model in its author's format, and these models are OpenAI's.
			deployment := catalog.Deployment{}
			if provider == schemas.Azure {
				deployment.Upstream.ModelFormat = "OpenAI"
			}
			state := &stogas.State{
				Pair: stogas.Pair{
					Resolution: &catalog.ResolvedRequest{
						Provider:    provider,
						Model:       model,
						RequestType: tt.req.RequestType,
						Deployment:  deployment,
					},
				},
			}

			if err := stogas.PrepareProviderRequest(bifrostCtx, state, tt.req); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			var body []byte
			if tt.req.ChatRequest != nil {
				body, _ = providerutils.CheckAndGetPreparedRequestBody(bifrostCtx, tt.req.ChatRequest)
			} else {
				body, _ = providerutils.CheckAndGetPreparedRequestBody(bifrostCtx, tt.req.ResponsesRequest)
			}
			if !json.Valid(body) {
				t.Fatalf("prepared body is not valid JSON: %q", body)
			}
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode prepared body: %v", err)
			}
			streaming := tt.req.RequestType == schemas.ChatCompletionStreamRequest || tt.req.RequestType == schemas.ResponsesStreamRequest
			if streaming && payload["stream"] != true {
				t.Fatalf("stream = %#v, want true", payload["stream"])
			}
			if !streaming && payload["stream"] == true {
				t.Fatal("unary prepared body enabled streaming")
			}
			if streaming && tt.req.ChatRequest != nil && provider != schemas.Anthropic {
				streamOptions, ok := payload["stream_options"].(map[string]any)
				if !ok || streamOptions["include_usage"] != true {
					t.Fatalf("stream_options = %#v, want include_usage=true", payload["stream_options"])
				}
			}
			if (provider == schemas.OpenAI || provider == schemas.Azure) && payload["store"] != false {
				t.Fatalf("%s store = %#v, want false", provider, payload["store"])
			}
		})
	}
}

func TestInferenceStreamResponseLimitIsExactAndOverflowSafe(t *testing.T) {
	cases := []struct {
		name    string
		current int
		next    int
		want    bool
	}{
		{name: "below", current: maxInferenceStreamResponseBytes - 2, next: 1},
		{name: "exact", current: maxInferenceStreamResponseBytes - 1, next: 1},
		{name: "one over", current: maxInferenceStreamResponseBytes, next: 1, want: true},
		{name: "single oversized frame", next: maxInferenceStreamResponseBytes + 1, want: true},
		{name: "negative current", current: -1, want: true},
		{name: "negative next", next: -1, want: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := inferenceStreamResponseLimitExceeded(test.current, test.next); got != test.want {
				t.Fatalf("limit result = %t, want %t", got, test.want)
			}
		})
	}
}

func TestWriteSSEStreamUsesExistingReservationAtSaturation(t *testing.T) {
	admission := &requestMemoryAdmission{budget: minimumRequestWeightBytes}
	lease, ok := admission.acquire(32 << 10)
	if !ok || !lease.ReserveResponse(4096, 20) {
		t.Fatal("admit request and provider response")
	}
	if _, ok := admission.acquire(0); ok {
		t.Fatal("expected saturated admission")
	}
	server := &Server{memory: admission}
	ctx := newTestRequest(t)
	ctx.memory = lease
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk, 1)
	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_capacity", Object: "chat.completion.chunk", Choices: []schemas.BifrostResponseChoice{},
	}}
	close(stream)
	complete := make(chan struct{})
	reader := startTestStream(server, ctx, bifrostCtx, &stogas.State{Pair: stogas.Pair{Resolution: testResolution()}}, stream, cancel, func() { lease.release(); close(complete) })
	body := readResponseBodyStream(t, reader)
	<-complete
	if !strings.Contains(body, "chatcmpl_capacity") || !strings.Contains(body, "[DONE]") || strings.Contains(body, "gateway_capacity_exceeded") {
		t.Fatalf("reserved stream failed under saturation: %q", body)
	}
	if admission.reserved.Load() != 0 {
		t.Fatal("response leaked reservation")
	}
}

func TestWriteSSEStreamKeepsMemoryReservedUntilBodyDrain(t *testing.T) {
	admission := &requestMemoryAdmission{budget: minimumRequestWeightBytes}
	lease, ok := admission.acquire(0)
	if !ok {
		t.Fatal("admit")
	}
	server := &Server{memory: admission}
	ctx := newTestRequest(t)
	ctx.memory = lease
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk, 1)
	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_memory", Object: "chat.completion.chunk", Choices: []schemas.BifrostResponseChoice{},
	}}
	close(stream)
	completed := make(chan struct{})
	reader := startTestStream(server, ctx, bifrostCtx, &stogas.State{Pair: stogas.Pair{Resolution: testResolution()}}, stream, cancel, func() { lease.release(); close(completed) })
	defer reader.Close()
	// Consume the model frame so the producer can queue its terminal frame and
	// finish. The final delivery must keep its own pin after request completion.
	first := make([]byte, 4096)
	n, err := reader.Read(first)
	if err != nil || !strings.Contains(string(first[:n]), "chatcmpl_memory") {
		t.Fatalf("first frame: %q, %v", first[:n], err)
	}
	<-completed
	if got := admission.reserved.Load(); got == 0 || got >= minimumRequestWeightBytes {
		t.Fatalf("delivery tail reservation=%d", got)
	}
	rest := readResponseBodyStream(t, reader)
	if rest != "data: [DONE]\n\n" {
		t.Fatalf("terminal frame=%q", rest)
	}
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("body drain left %d reserved bytes", got)
	}
}

func TestWriteSSEStreamEmitsOpenAIFramesFromBodyStream(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk)

	resolution := testResolution()
	resolution.Deployment.ModelID = "gpt-4o-mini"
	streamBodyReader := startTestStream(server, ctx, bifrostCtx, &stogas.State{Pair: stogas.Pair{Resolution: resolution}}, stream, cancel, nil)
	defer streamBodyReader.Close()

	if !(streamBodyReader != nil) {
		t.Fatal("expected an SSE response reader")
	}
	if got := string(ctx.writer.Header().Get("X-Accel-Buffering")); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", got)
	}

	go func() {
		stream <- &schemas.BifrostStreamChunk{
			BifrostChatResponse: &schemas.BifrostChatResponse{
				ID:      "chatcmpl_stream_test",
				Object:  "chat.completion.chunk",
				Model:   "gpt-4o-mini-2024-07-18",
				Choices: []schemas.BifrostResponseChoice{},
			},
		}
		close(stream)
	}()

	body := readResponseBodyStream(t, streamBodyReader)
	payload := requireSSEDataPayload(t, body, "chatcmpl_stream_test")
	if payload["object"] != "chat.completion.chunk" {
		t.Fatalf("expected streamed chat chunk object, got %v in %q", payload["object"], body)
	}
	if payload["model"] != "gpt-4o-mini" {
		t.Fatalf("chunk model = %v, want the catalog model that served", payload["model"])
	}
	if !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("expected OpenAI done marker, got %q", body)
	}
	if strings.Contains(body, "extra_fields") {
		t.Fatalf("streamed public payload leaked extra_fields: %q", body)
	}
}

func TestWriteSSEStreamKeepsForcedUsagePrivateUnlessClientRequestedIt(t *testing.T) {
	for _, tc := range []struct {
		name          string
		streamOptions string
		wantUsage     bool
	}{
		{name: "omitted", streamOptions: "", wantUsage: false},
		{name: "false", streamOptions: `,"stream_options":{"include_usage":false}`, wantUsage: false},
		{name: "true", streamOptions: `,"stream_options":{"include_usage":true}`, wantUsage: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true` + tc.streamOptions + `}`
			server := &Server{}
			ctx := newTestRequest(t)
			bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			stream := make(chan *schemas.BifrostStreamChunk)
			state := &stogas.State{
				Pair: stogas.Pair{
					Adapter:    stogas.DefaultAdapter{},
					Resolution: mustResolvedRequest(t, "/v1/chat/completions", body),
				},
				StartedAt: time.Now().Add(-5 * time.Millisecond),
			}

			streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
			defer streamBodyReader.Close()

			go func() {
				content := "hello"
				role := string(schemas.ChatMessageRoleAssistant)
				finishReason := "stop"
				serviceTier := schemas.BifrostServiceTier(state.Resolution.Deployment.Upstream.ServiceTier)
				stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
					ID:          "chatcmpl_content",
					Object:      "chat.completion.chunk",
					Model:       state.Resolution.Model,
					ServiceTier: &serviceTier,
					Choices: []schemas.BifrostResponseChoice{{
						Index: 0,
						ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
							Delta: &schemas.ChatStreamResponseChoiceDelta{Role: &role, Content: &content},
						},
					}},
				}}
				stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
					ID:          "chatcmpl_content",
					Object:      "chat.completion.chunk",
					Model:       state.Resolution.Model,
					ServiceTier: &serviceTier,
					Choices: []schemas.BifrostResponseChoice{{
						Index:        0,
						FinishReason: &finishReason,
						ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
							Delta: &schemas.ChatStreamResponseChoiceDelta{},
						},
					}},
				}}
				stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
					ID:          "chatcmpl_content",
					Object:      "chat.completion.chunk",
					Model:       state.Resolution.Model,
					ServiceTier: &serviceTier,
					Choices:     []schemas.BifrostResponseChoice{},
					Usage: &schemas.BifrostLLMUsage{
						PromptTokens:     1,
						CompletionTokens: 1,
						TotalTokens:      2,
					},
				}}
				close(stream)
			}()

			streamBody := readResponseBodyStream(t, streamBodyReader)
			if !strings.Contains(streamBody, "chatcmpl_content") || !strings.Contains(streamBody, "data: [DONE]\n\n") {
				t.Fatalf("stream content or terminator missing: %q", streamBody)
			}
			if got := strings.Contains(streamBody, `"prompt_tokens":1`); got != tc.wantUsage {
				t.Fatalf("usage visibility = %t, want %t: %q", got, tc.wantUsage, streamBody)
			}
			if !state.ProviderOutputObserved {
				t.Fatal("successfully sent content must be recorded as output")
			}
			if state.TTFTMS == nil {
				t.Fatal("successfully sent generated content must record TTFT")
			}
		})
	}
}

func TestWriteSSEStreamIgnoresFramesAfterBillableTerminal(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk, 3)
	state := &stogas.State{
		Pair: stogas.Pair{
			Adapter: stogas.DefaultAdapter{},
			Resolution: mustResolvedRequest(t, "/v1/chat/completions",
				`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"include_usage":true}}`),
		},
	}
	role := string(schemas.ChatMessageRoleAssistant)
	content := "hello"
	finishReason := "stop"
	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_terminal", Object: "chat.completion.chunk",
		Choices: []schemas.BifrostResponseChoice{{
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{Role: &role, Content: &content},
			},
		}},
	}}
	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_terminal", Object: "chat.completion.chunk",
		Choices: []schemas.BifrostResponseChoice{{
			FinishReason: &finishReason,
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{},
			},
		}},
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 1, CompletionTokens: 1, TotalTokens: 2},
	}}
	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "late_invalid_frame", Object: "not-a-chat-chunk",
	}}

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
	defer streamBodyReader.Close()
	body := readResponseBodyStream(t, streamBodyReader)
	if !strings.Contains(body, "chatcmpl_terminal") || !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("terminal response was not completed normally: %q", body)
	}
	if strings.Contains(body, "late_invalid_frame") || strings.Contains(body, `"error"`) {
		t.Fatalf("post-terminal provider noise changed the response: %q", body)
	}
}

func TestWriteSSEStreamCompletesWithoutTerminalTokenUsage(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{
		Pair: stogas.Pair{
			Adapter:    stogas.DefaultAdapter{},
			Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat},
		},
	}

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
	defer streamBodyReader.Close()

	go func() {
		content := "hello"
		role := string(schemas.ChatMessageRoleAssistant)
		finishReason := "stop"
		stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:     "chatcmpl_missing_usage",
			Object: "chat.completion.chunk",
			Choices: []schemas.BifrostResponseChoice{{
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{Role: &role, Content: &content},
				},
			}},
		}}
		stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:     "chatcmpl_missing_usage",
			Object: "chat.completion.chunk",
			Choices: []schemas.BifrostResponseChoice{{
				FinishReason: &finishReason,
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{},
				},
			}},
		}}
		close(stream)
	}()

	body := readResponseBodyStream(t, streamBodyReader)
	if !strings.Contains(body, "chatcmpl_missing_usage") || !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("stream without token usage did not complete normally: %q", body)
	}
	if state.BifrostError != nil {
		t.Fatalf("missing usage changed the provider outcome: %#v", state.BifrostError)
	}
	if stogas.HasMeasuredUsage(state) {
		t.Fatalf("missing usage created chargeable signals: %#v", state.Signals)
	}
}

func TestWriteSSEStreamIgnoresUnusableUsageWithoutFailingOutput(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{
		Pair: stogas.Pair{
			Adapter:    stogas.DefaultAdapter{},
			Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat},
		},
	}

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
	defer streamBodyReader.Close()
	go func() {
		role := string(schemas.ChatMessageRoleAssistant)
		finishReason := "stop"
		stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:     "chatcmpl_invalid_usage",
			Object: "chat.completion.chunk",
			Choices: []schemas.BifrostResponseChoice{{
				Index: 0,
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{Role: &role},
				},
			}},
		}}
		stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:     "chatcmpl_invalid_usage",
			Object: "chat.completion.chunk",
			Choices: []schemas.BifrostResponseChoice{{
				Index:        0,
				FinishReason: &finishReason,
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{},
				},
			}},
		}}
		stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:      "chatcmpl_invalid_usage",
			Object:  "chat.completion.chunk",
			Choices: []schemas.BifrostResponseChoice{},
			Usage:   &schemas.BifrostLLMUsage{PromptTokens: -1},
		}}
		close(stream)
	}()

	body := readResponseBodyStream(t, streamBodyReader)
	if !strings.Contains(body, "chatcmpl_invalid_usage") || !strings.Contains(body, "data: [DONE]\n\n") || strings.Contains(body, `"prompt_tokens":-1`) {
		t.Fatalf("unusable private usage changed the successful stream: %q", body)
	}
	if state.BifrostError != nil {
		t.Fatalf("unusable usage changed the provider outcome: %#v", state.BifrostError)
	}
	if stogas.HasMeasuredUsage(state) {
		t.Fatalf("negative usage created chargeable signals: %#v", state.Signals)
	}
}

func TestWriteSSEStreamEmitsFinalConfidentialProof(t *testing.T) {
	service, publicKey, boot := testProofService(t)
	server := &Server{proofs: service}
	ctx := newTestRequest(t)
	testRequestBody(ctx, `{"messages":[{"role":"user","content":"hi"}],"stream":true}`)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	bifrostCtx.SetValue(stogasMetadataKey, true)
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{
		Pair: stogas.Pair{
			Resolution: mustResolvedRequest(t, "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true}`),
			Adapter:    stogas.DefaultAdapter{},
		},
		RequestID:  "018f4f70-7c88-7b9a-baf8-31a93d2cf613",
		NodeID:     strings.Repeat("3", 64),
		FinalEvent: servedEvent(""),
	}

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
	defer streamBodyReader.Close()

	go func() {
		content := "hello"
		role := string(schemas.ChatMessageRoleAssistant)
		finishReason := "stop"
		serviceTier := schemas.BifrostServiceTier(state.Resolution.Deployment.Upstream.ServiceTier)
		stream <- &schemas.BifrostStreamChunk{
			BifrostChatResponse: &schemas.BifrostChatResponse{
				ID:          "chatcmpl_stream_proof",
				Object:      "chat.completion.chunk",
				Model:       state.Resolution.Model,
				ServiceTier: &serviceTier,
				Choices: []schemas.BifrostResponseChoice{{
					Index:        0,
					FinishReason: &finishReason,
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{Role: &role, Content: &content},
					},
				}},
			},
		}
		stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:          "chatcmpl_stream_proof",
			Object:      "chat.completion.chunk",
			Model:       state.Resolution.Model,
			ServiceTier: &serviceTier,
			Choices:     []schemas.BifrostResponseChoice{},
			Usage: &schemas.BifrostLLMUsage{
				PromptTokens:     1,
				CompletionTokens: 1,
				TotalTokens:      2,
			},
		}}
		close(stream)
	}()

	body := readResponseBodyStream(t, streamBodyReader)
	requireSSEDataFrames(t, body, "chatcmpl_stream_proof")
	// The receipt travels in one more chunk without choices, right before [DONE].
	chunk, proofJSON := streamReceipt(t, body)
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(chunk), &envelope); err != nil || !strings.HasSuffix(body, "data: "+chunk+"\n\ndata: [DONE]\n\n") ||
		string(envelope["id"]) != `"chatcmpl_stream_proof"` || string(envelope["object"]) != `"chat.completion.chunk"` ||
		string(envelope["choices"]) != "[]" || len(envelope) != 5 {
		t.Fatalf("expected the receipt chunk right before [DONE], got %q", body)
	}

	var proofObject proof.Object
	if err := json.Unmarshal(proofJSON, &proofObject); err != nil {
		t.Fatalf("failed to parse the stogas object: %v", err)
	}
	// Go's zero created and empty system_fingerprint set nothing, and null fields are left out.
	completion := []byte(`{"id":"chatcmpl_stream_proof","object":"chat.completion","model":"gpt-5.5-2026-04-23","service_tier":"standard",` +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}]}`)
	if !prooftest.VerifyReceipt(publicKey, proofObject, boot, ctx.body, completion) ||
		!prooftest.VerifyDigests(publicKey, proofObject, boot, prooftest.Digest(ctx.body, "encryption_keys"), streamDigest(t, body)) {
		t.Fatalf("streaming proof did not verify: signature=%q body=%q", proofObject.Receipt.Signature, body)
	}
}

// streamReceipt returns the data of the event that carries a stream's stogas object, and
// that object.
func streamReceipt(t *testing.T, body string) (data string, object []byte) {
	t.Helper()
	for event := range strings.SplitSeq(body, "\n\n") {
		_, data, found := strings.Cut("\n"+event, "\ndata: ")
		var fields struct {
			Stogas json.RawMessage `json:"stogas"`
		}
		if found && json.Unmarshal([]byte(data), &fields) == nil && fields.Stogas != nil {
			return data, fields.Stogas
		}
	}
	t.Fatalf("stream carries no stogas object: %q", body)
	return "", nil
}

// streamDigest reads a stream as it was sent, event by event as a client does, into the
// digest of the response that its receipt signs.
func streamDigest(t *testing.T, body string) *[64]byte {
	t.Helper()
	content := verifier.NewStreamContent()
	defer content.Close()
	for event := range strings.SplitAfterSeq(body, "\n\n") {
		if event == "" {
			continue
		}
		if err := content.Push([]byte(event)); err != nil {
			t.Fatalf("client could not read event %q: %v", event, err)
		}
	}
	digest, err := content.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return (*[64]byte)(&digest)
}

func TestWriteSSEStreamEmitsReceiptBeforeResponsesTerminalEvent(t *testing.T) {
	service, publicKey, boot := testProofService(t)
	server := &Server{proofs: service}
	ctx := newTestRequest(t)
	testRequestBody(ctx, `{"model":"provider:openai gpt-5.5","input":"hi","stream":true}`)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	bifrostCtx.SetValue(stogasMetadataKey, true)
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{
		Pair: stogas.Pair{
			Resolution: mustResolvedRequest(t, "/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hi","stream":true}`),
			Adapter:    stogas.DefaultAdapter{},
		},
		RequestID:  "018f4f70-7c88-7b9a-baf8-31a93d2cf615",
		NodeID:     strings.Repeat("5", 64),
		FinalEvent: servedEvent(""),
	}

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
	defer streamBodyReader.Close()
	go func() {
		inProgress := schemas.ResponsesResponseStatusInProgress
		completed := schemas.ResponsesResponseStatusCompleted
		stream <- &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeCreated,
			Response: &schemas.BifrostResponsesResponse{
				ID: schemas.Ptr("resp_stream_proof"), Object: "response", Status: &inProgress,
			},
		}}
		stream <- &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeCompleted, SequenceNumber: 1,
			Response: &schemas.BifrostResponsesResponse{
				ID: schemas.Ptr("resp_stream_proof"), Object: "response", Status: &completed,
				Usage: &schemas.ResponsesResponseUsage{InputTokens: 1, OutputTokens: 1, TotalTokens: 2},
			},
		}}
		close(stream)
	}()

	body := readResponseBodyStream(t, streamBodyReader)
	signed, proofJSON := streamReceipt(t, body)
	terminalIndex := strings.Index(body, "event: response.completed\n")
	if terminalIndex < 0 || !strings.HasSuffix(body, "event: response.completed\ndata: "+signed+"\n\n") {
		t.Fatalf("expected the receipt on response.completed, got %q", body)
	}
	var proofObject proof.Object
	if err := json.Unmarshal(proofJSON, &proofObject); err != nil {
		t.Fatal(err)
	}
	var terminal struct {
		Response json.RawMessage `json:"response"`
	}
	data, _, _ := strings.Cut(strings.TrimPrefix(body[terminalIndex:], "event: response.completed\ndata: "), "\n")
	if err := json.Unmarshal([]byte(data), &terminal); err != nil {
		t.Fatal(err)
	}
	request := prooftest.Digest(ctx.body, "encryption_keys")
	if !prooftest.VerifyDigests(publicKey, proofObject, boot, request, prooftest.Digest(terminal.Response)) ||
		!prooftest.VerifyDigests(publicKey, proofObject, boot, request, streamDigest(t, body)) {
		t.Fatal("Responses receipt did not cover the response of the terminal event")
	}
}

func TestWriteSSEStreamDoesNotProofMalformedStream(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(chan<- *schemas.BifrostStreamChunk, *stogas.State)
	}{
		{
			name: "response ID changes",
			send: func(stream chan<- *schemas.BifrostStreamChunk, state *stogas.State) {
				content := "partial"
				role := string(schemas.ChatMessageRoleAssistant)
				finishReason := "stop"
				serviceTier := schemas.BifrostServiceTier(state.Resolution.Deployment.Upstream.ServiceTier)
				stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
					ID:          "chatcmpl_unproved",
					Object:      "chat.completion.chunk",
					Model:       state.Resolution.Model,
					ServiceTier: &serviceTier,
					Choices: []schemas.BifrostResponseChoice{{
						ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
							Delta: &schemas.ChatStreamResponseChoiceDelta{Role: &role, Content: &content},
						},
					}},
				}}
				stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
					ID:          "chatcmpl_changed",
					Object:      "chat.completion.chunk",
					Model:       state.Resolution.Model,
					ServiceTier: &serviceTier,
					Choices: []schemas.BifrostResponseChoice{{
						FinishReason: &finishReason,
						ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
							Delta: &schemas.ChatStreamResponseChoiceDelta{},
						},
					}},
				}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, _, _ := testProofService(t)
			server := &Server{proofs: service}
			ctx := newTestRequest(t)
			testRequestBody(ctx, `{"messages":[{"role":"user","content":"hi"}],"stream":true}`)
			bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			bifrostCtx.SetValue(stogasMetadataKey, true)
			stream := make(chan *schemas.BifrostStreamChunk)
			state := &stogas.State{
				Pair: stogas.Pair{
					Resolution: mustResolvedRequest(t, "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"stream":true}`),
					Adapter:    stogas.DefaultAdapter{},
				},
				RequestID: "018f4f70-7c88-7b9a-baf8-31a93d2cf614",
				NodeID:    strings.Repeat("4", 64),
			}

			streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, cancel, nil)
			defer streamBodyReader.Close()
			go func() {
				tc.send(stream, state)
				close(stream)
			}()

			body := readResponseBodyStream(t, streamBodyReader)
			if strings.Contains(body, `"stogas":`) {
				t.Fatalf("invalid stream received a confidential proof: %q", body)
			}
			if strings.Contains(body, "data: [DONE]\n\n") {
				t.Fatalf("invalid stream received a success terminator: %q", body)
			}
			_ = requireSSEErrorPayload(t, body)
		})
	}
}

func TestWriteSSEStreamDrainsUpstreamAfterBodyStreamClose(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, bifrostCancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer bifrostCancel()
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}, StartedAt: time.Now()}
	cancelled := make(chan struct{})
	var once sync.Once

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, func() {
		once.Do(func() { close(cancelled) })
	}, nil)

	closer := streamBodyReader
	if err := closer.Close(); err != nil {
		t.Fatalf("closing body stream failed: %v", err)
	}
	// A closure that is never recorded as a cancellation fails at go test's -timeout.
	clientStoppedAt := state.ClientStopped()
	for clientStoppedAt.IsZero() {
		time.Sleep(time.Millisecond)
		clientStoppedAt = state.ClientStopped()
	}
	if state.ProviderOutputObserved {
		t.Fatal("output must not be recorded after the client closes the stream")
	}
	if state.TTFTMS != nil {
		t.Fatalf("unsent output must not record TTFT: %#v", state.TTFTMS)
	}
	if clientStoppedAt.IsZero() || clientStoppedAt.Before(state.StartedAt) {
		t.Fatalf("client stream closure time was not recorded: %#v", clientStoppedAt)
	}

	select {
	case <-cancelled:
		t.Fatal("body stream close must not cancel upstream before final usage can be drained")
	default:
	}

	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_finish", Object: "chat.completion.chunk", Model: "gpt-4o-mini",
		Choices: []schemas.BifrostResponseChoice{{FinishReason: schemas.Ptr("stop"), ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
			Delta: &schemas.ChatStreamResponseChoiceDelta{},
		}}},
	}}
	stream <- &schemas.BifrostStreamChunk{
		BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:     "chatcmpl_final_usage",
			Object: "chat.completion.chunk",
			Model:  "gpt-4o-mini",
			Usage: &schemas.BifrostLLMUsage{
				PromptTokens:     17,
				CompletionTokens: 23,
				TotalTokens:      40,
			},
		},
	}
	close(stream)

	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("expected upstream cancellation after stream drain completes")
	}
	signals, ok := state.Signals.(*stogas.StandardSignals)
	if !ok || signals.PromptTokens() != 17 || signals.CompletionTokens() != 23 {
		t.Fatalf("expected final usage to be ingested after client disconnect, got %#v", state.Signals)
	}
}

// A failure on the gateway's side ends the client's stream at once, and the provider's stream goes
// on until its final usage bills what the provider produced.
func TestWriteSSEStreamReadsUsageAfterTheGatewayFailsTheStream(t *testing.T) {
	admission := &requestMemoryAdmission{budget: minimumRequestWeightBytes}
	lease, ok := admission.acquire(0)
	if !ok {
		t.Fatal("admit")
	}
	server := &Server{memory: admission}
	ctx := newTestRequest(t)
	ctx.memory = lease
	bifrostCtx, bifrostCancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer bifrostCancel()
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}, StartedAt: time.Now()}
	cancelled := make(chan struct{})
	var once sync.Once
	reader := startTestStream(server, ctx, bifrostCtx, state, stream, func() {
		once.Do(func() { close(cancelled) })
	}, func() { lease.release() })

	// A frame larger than the request's memory fails delivery.
	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_large", Object: "chat.completion.chunk", Model: "gpt-4o-mini",
		Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
			Delta: &schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(strings.Repeat("a", 1<<20))},
		}}},
	}}
	if body := readResponseBodyStream(t, reader); strings.Contains(body, "aaaa") {
		t.Fatal("the frame that failed delivery reached the client")
	}
	select {
	case <-cancelled:
		t.Fatal("a failed delivery must not stop the provider before its final usage")
	default:
	}

	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_finish", Object: "chat.completion.chunk", Model: "gpt-4o-mini",
		Choices: []schemas.BifrostResponseChoice{{FinishReason: schemas.Ptr("stop"), ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
			Delta: &schemas.ChatStreamResponseChoiceDelta{},
		}}},
	}}
	stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_final_usage", Object: "chat.completion.chunk", Model: "gpt-4o-mini",
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 17, CompletionTokens: 23, TotalTokens: 40},
	}}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("expected the provider call to end once its usage arrived")
	}
	signals, ok := state.Signals.(*stogas.StandardSignals)
	if !ok || signals.PromptTokens() != 17 || signals.CompletionTokens() != 23 {
		t.Fatalf("expected the final usage after the failed delivery, got %#v", state.Signals)
	}
	if state.ResponseError() == nil {
		t.Fatal("the request must keep the failure that ended its delivery")
	}
}

func TestWriteSSEStreamDrainsUpstreamAfterBlockedSendClose(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, bifrostCancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer bifrostCancel()
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}}
	cancelled := make(chan struct{})
	var once sync.Once

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, func() {
		once.Do(func() { close(cancelled) })
	}, nil)

	closer := streamBodyReader

	firstSent := make(chan struct{})
	go func() {
		stream <- &schemas.BifrostStreamChunk{
			BifrostChatResponse: &schemas.BifrostChatResponse{
				ID:     "chatcmpl_first",
				Object: "chat.completion.chunk",
				Model:  "gpt-4o-mini",
				Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{Role: schemas.Ptr("assistant")},
				}}},
			},
		}
		close(firstSent)
	}()
	select {
	case <-firstSent:
	case <-time.After(time.Second):
		t.Fatal("timed out sending first stream chunk")
	}

	secondSent := make(chan struct{})
	go func() {
		stream <- &schemas.BifrostStreamChunk{
			BifrostChatResponse: &schemas.BifrostChatResponse{
				ID:     "chatcmpl_second",
				Object: "chat.completion.chunk",
				Model:  "gpt-4o-mini",
				Choices: []schemas.BifrostResponseChoice{{FinishReason: schemas.Ptr("stop"), ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{},
				}}},
			},
		}
		close(secondSent)
	}()
	select {
	case <-secondSent:
	case <-time.After(time.Second):
		t.Fatal("timed out sending second stream chunk")
	}

	if err := closer.Close(); err != nil {
		t.Fatalf("closing body stream failed: %v", err)
	}
	select {
	case <-cancelled:
		t.Fatal("blocked SSE send close must not cancel upstream before final usage can be drained")
	default:
	}

	select {
	case stream <- &schemas.BifrostStreamChunk{
		BifrostChatResponse: &schemas.BifrostChatResponse{
			ID:     "chatcmpl_final_usage",
			Object: "chat.completion.chunk",
			Model:  "gpt-4o-mini",
			Usage: &schemas.BifrostLLMUsage{
				PromptTokens:     31,
				CompletionTokens: 37,
				TotalTokens:      68,
			},
		},
	}:
	case <-time.After(time.Second):
		t.Fatal("stream goroutine stopped draining after blocked SSE send close")
	}
	close(stream)

	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("expected upstream cancellation after stream drain completes")
	}
	signals, ok := state.Signals.(*stogas.StandardSignals)
	if !ok || signals.PromptTokens() != 31 || signals.CompletionTokens() != 37 {
		t.Fatalf("expected final usage to be ingested after blocked send close, got %#v", state.Signals)
	}
	if state.ProviderOutputObserved {
		t.Fatal("unsent protocol-only frames must not be recorded as output")
	}
}

func TestWriteSSEStreamStopsCallWithRunningUsageAfterClientLeaves(t *testing.T) {
	for name, coreCancellationChunk := range map[string]bool{
		"core sends its cancellation": true,
		"core drops its cancellation": false,
	} {
		t.Run(name, func(t *testing.T) {
			server := &Server{}
			ctx := newTestRequest(t)
			request, cancelRequest := schemas.NewBifrostContextWithCancel(t.Context())
			defer cancelRequest()
			call := schemas.NewBifrostContext(request, schemas.NoDeadline)
			reported := &schemas.BifrostLLMUsage{PromptTokens: 11, CompletionTokens: 7, TotalTokens: 18}
			call.SetValue(schemas.BifrostContextKeyStreamAccumulatedUsage, reported)
			stream := make(chan *schemas.BifrostStreamChunk, 1)
			state := &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}, StartedAt: time.Now()}
			completed := make(chan struct{})
			run := &providerRun{server: server, client: ctx, request: request, state: state, cancel: cancelRequest}
			body := server.startSSEStream(ctx, run, providerStreamStart{response: stream, ctx: call, called: true}, nil, nil, func() { close(completed) })

			state.MarkRunningUsage()
			stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
				ID: "chatcmpl_first", Object: "chat.completion.chunk", Model: "gemma-4-31b",
				Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{Role: schemas.Ptr("assistant"), Content: schemas.Ptr("One")},
				}}},
			}}
			if err := body.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-call.Done():
			case <-time.After(time.Second):
				t.Fatal("a call with running usage kept running after its client left")
			}
			if request.Err() != nil {
				t.Fatal("stopping the call ended the request")
			}
			if coreCancellationChunk {
				failure := &schemas.BifrostError{IsBifrostError: true, StatusCode: schemas.Ptr(499), Error: &schemas.ErrorField{Type: schemas.Ptr(schemas.RequestCancelled), Message: "Request cancelled: client disconnected"}}
				providerutils.AttachBilledUsageFromContext(call, failure)
				stream <- &schemas.BifrostStreamChunk{BifrostError: failure}
			}
			close(stream)
			select {
			case <-completed:
			case <-time.After(time.Second):
				t.Fatal("the stopped call never settled")
			}

			if status := billing.NormalizeUpstreamStatus(state.BifrostError); status != "cancelled" || state.ProcessingError != nil {
				t.Fatalf("stopped call ended as %q with processing error %#v", status, state.ProcessingError)
			}
			if signals, ok := state.Signals.(*stogas.StandardSignals); !ok || signals.PromptTokens() != 11 || signals.CompletionTokens() != 7 {
				t.Fatalf("stopped call billed %#v, want the usage that it reported", state.Signals)
			}
			if state.ClientStopped().IsZero() {
				t.Fatal("the client's stop was not recorded")
			}
		})
	}
}

func TestWriteSSEStreamStopsAtRequestLifetime(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, bifrostCancel := schemas.NewBifrostContextWithTimeout(t.Context(), 10*time.Millisecond)
	defer bifrostCancel()
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: &catalog.ResolvedRequest{Route: catalog.RouteResponses}}}
	completed := make(chan struct{})
	var once sync.Once

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, func() {
		once.Do(func() { close(completed) })
	}, nil)

	body := readResponseBodyStream(t, streamBodyReader)
	close(stream)
	select {
	case <-completed:
	case <-time.After(time.Second):
		t.Fatal("request lifetime did not stop the stream")
	}
	payload := requireSSEErrorPayload(t, body)
	if payload["type"] != schemas.RequestTimedOut {
		t.Fatalf("expected request_timed_out stream error, got %#v in %q", payload, body)
	}
	if state.BifrostError == nil || state.BifrostError.Error == nil || state.BifrostError.Error.Code == nil || *state.BifrostError.Error.Code != "request_timeout" {
		t.Fatalf("request lifetime did not mark final state: %#v", state.BifrostError)
	}
}

func TestWriteSSEStreamAllowsQuietChatStream(t *testing.T) {
	server := &Server{}
	ctx := newTestRequest(t)
	bifrostCtx, bifrostCancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer bifrostCancel()
	stream := make(chan *schemas.BifrostStreamChunk)
	state := &stogas.State{Pair: stogas.Pair{Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}}
	cancelled := make(chan struct{})
	var once sync.Once

	streamBodyReader := startTestStream(server, ctx, bifrostCtx, state, stream, func() {
		once.Do(func() { close(cancelled) })
	}, nil)

	go func() {
		time.Sleep(30 * time.Millisecond)
		stream <- &schemas.BifrostStreamChunk{
			BifrostChatResponse: &schemas.BifrostChatResponse{
				ID:      "chatcmpl_quiet_stream_allowed",
				Object:  "chat.completion.chunk",
				Model:   "gpt-5",
				Choices: []schemas.BifrostResponseChoice{},
			},
		}
		close(stream)
	}()

	body := readResponseBodyStream(t, streamBodyReader)
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("expected stream completion to cancel upstream")
	}
	if strings.Contains(body, schemas.RequestTimedOut) {
		t.Fatalf("parsed-chunk silence must not time out a live provider stream, got %q", body)
	}
	payload := requireSSEDataPayload(t, body, "chatcmpl_quiet_stream_allowed")
	if payload["id"] != "chatcmpl_quiet_stream_allowed" {
		t.Fatalf("expected delayed Chat Completions stream chunk, got %#v", payload)
	}
}

// A stream that never ends fails at go test's -timeout, which prints every goroutine's stack. A
// shorter limit here failed streams that a busy machine wrote slowly.
func readResponseBodyStream(t *testing.T, reader io.Reader) string {
	t.Helper()
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("failed to read response body stream: %v", err)
	}
	return string(body)
}

func requireSSEDataPayload(t *testing.T, body string, id string) map[string]any {
	t.Helper()

	data := requireSSEDataFrame(t, body, id)
	var payload map[string]any
	if err := json.Unmarshal([]byte(data), &payload); err != nil {
		t.Fatalf("failed to parse SSE JSON data %q: %v", data, err)
	}
	return payload
}

func requireSSEDataFrame(t *testing.T, body string, id string) string {
	t.Helper()
	return requireSSEDataFrames(t, body, id)[0]
}

func requireSSEDataFrames(t *testing.T, body string, id string) []string {
	t.Helper()

	var matches []string

	for _, frame := range strings.Split(body, "\n\n") {
		data, ok := strings.CutPrefix(strings.TrimSpace(frame), "data: ")
		if !ok || data == "[DONE]" {
			continue
		}

		var payload map[string]any
		if err := json.Unmarshal([]byte(data), &payload); err != nil {
			t.Fatalf("failed to parse SSE JSON frame %q: %v", frame, err)
		}
		matchesID := payload["id"] == id
		if response, ok := payload["response"].(map[string]any); ok && response["id"] == id {
			matchesID = true
		}
		if matchesID {
			matches = append(matches, data)
		}
	}
	if len(matches) > 0 {
		return matches
	}

	t.Fatalf("expected SSE data frame with id %q, got %q", id, body)
	return nil
}

func requireSSEErrorPayload(t *testing.T, body string) map[string]any {
	t.Helper()

	for _, frame := range strings.Split(body, "\n\n") {
		data, ok := strings.CutPrefix(strings.TrimSpace(frame), "data: ")
		if !ok || data == "[DONE]" {
			continue
		}

		var payload map[string]any
		if err := json.Unmarshal([]byte(data), &payload); err != nil {
			t.Fatalf("failed to parse SSE JSON frame %q: %v", frame, err)
		}
		errorObject, ok := payload["error"].(map[string]any)
		if ok {
			return errorObject
		}
	}

	t.Fatalf("expected SSE error frame, got %q", body)
	return nil
}

func gzipBody(t *testing.T, body string) []byte {
	t.Helper()

	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(body)); err != nil {
		t.Fatalf("failed to write gzip body: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("failed to close gzip writer: %v", err)
	}
	return compressed.Bytes()
}

type countingRequestReader struct {
	reader *strings.Reader
	reads  int
}

func (r *countingRequestReader) Read(buffer []byte) (int, error) {
	r.reads++
	return r.reader.Read(buffer)
}

func TestSilentStreamKeepaliveDoesNotCountAsOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{memory: newRequestMemoryAdmission()}
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		defer cancel()
		state := &stogas.State{Pair: stogas.Pair{Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}}
		provider := make(chan *schemas.BifrostStreamChunk)
		finished := make(chan struct{})
		reader := startTestStream(server, ctx, request, state, provider, cancel, func() { close(finished) })
		defer reader.Close()
		time.Sleep(responseKeepaliveInterval)
		keepalive := make([]byte, len(": STOGAS PROCESSING\n\n"))
		if _, err := io.ReadFull(reader, keepalive); err != nil {
			t.Fatal(err)
		}
		if string(keepalive) != ": STOGAS PROCESSING\n\n" {
			t.Fatalf("keepalive = %q", keepalive)
		}
		if got := server.memory.diagnostics().StreamStateReservedBytes; got != 0 {
			t.Fatalf("keepalive counted as model output: %d", got)
		}
		close(provider)
		rest, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		if string(rest) != "data: [DONE]\n\n" {
			t.Fatalf("terminal response = %q", rest)
		}
		<-finished
	})
}

func TestIncrementalUploadAccountsGrowthAndFailsWithoutWaiting(t *testing.T) {
	admission := &requestMemoryAdmission{budget: 2 << 20}
	lease, ok := admission.acquire(0)
	if !ok {
		t.Fatal("initial admission")
	}
	// The next capacity growth needs both old and new storage at once.
	_, err := readAdmittedBody(strings.NewReader(strings.Repeat("s", 1<<20)), 1<<20, lease, 0, -1)
	if !errors.Is(err, errRequestMemoryCapacity) {
		t.Fatalf("growth = %v", err)
	}
	if admission.peakReserved.Load() > admission.budget {
		t.Fatal("allocated beyond admission")
	}
	if admission.reserved.Load() < minimumRequestWeightBytes {
		t.Fatal("failed read released its caller's work reservation")
	}
	lease.release()
	if admission.reserved.Load() != 0 {
		t.Fatal("failed upload leaked admission")
	}
	// Unknown-length short uploads reserve their actual capacity, not the ceiling.
	lease, ok = admission.acquire(0)
	if !ok {
		t.Fatal("next admission")
	}
	body, err := readAdmittedBody(strings.NewReader("{}"), 128<<20, lease, 0, -1)
	if err != nil || string(body) != "{}" || admission.reserved.Load() != minimumRequestWeightBytes {
		t.Fatalf("small upload = %q, %v, %d", body, err, admission.reserved.Load())
	}
	lease.release()
}

func TestHTTP2DisconnectRetainsInferenceAdmissionUntilProviderEnds(t *testing.T) {
	server := &Server{memory: newRequestMemoryAdmission(), requests: newRequestDrain()}
	provider := make(chan *schemas.BifrostStreamChunk, 1)
	provider <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{ID: "first", Object: "chat.completion.chunk", Choices: []schemas.BifrostResponseChoice{}}}
	handlerDone, providerDone := make(chan struct{}), make(chan struct{})
	httpServer := httptest.NewUnstartedServer(requestHandler(func(ctx *requestContext) {
		defer close(handlerDone)
		lease, ok := server.memory.acquire(0)
		if !ok || !server.requests.begin() {
			t.Error("admission failed")
			return
		}
		ctx.memory = lease
		request, cancel := schemas.NewBifrostContextWithTimeout(context.Background(), time.Minute)
		reader := startTestStream(server, ctx, request, &stogas.State{Pair: stogas.Pair{Resolution: testResolution()}}, provider, cancel, func() { lease.release(); server.requests.end(); close(providerDone) })
		server.writeStream(ctx, reader)
	}))
	httpServer.EnableHTTP2 = true
	httpServer.StartTLS()
	defer httpServer.Close()
	response, err := httpServer.Client().Get(httpServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	if response.ProtoMajor != 2 {
		t.Fatal("did not exercise HTTP/2")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("reset did not stop downstream handler")
	}
	if server.requests.diagnostics().Active != 1 || server.memory.reserved.Load() < minimumRequestWeightBytes {
		t.Fatal("handler exit released live provider ownership")
	}
	select {
	case <-providerDone:
		t.Fatal("provider stopped on downstream reset")
	default:
	}
	// Detached provider reading must still consume later work before finalization.
	provider <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{ID: "later", Object: "chat.completion.chunk", Choices: []schemas.BifrostResponseChoice{}}}
	close(provider)
	select {
	case <-providerDone:
	case <-time.After(time.Second):
		t.Fatal("detached provider failed to finish")
	}
	if server.memory.reserved.Load() != 0 || server.requests.diagnostics().Active != 0 {
		t.Fatal("finished provider retained admission")
	}
}

func TestKeepaliveWhileProviderStartupIsSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{memory: newRequestMemoryAdmission()}
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		state := &stogas.State{Pair: stogas.Pair{Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}}
		run := testRun(server, ctx, request, state, cancel)
		open := make(chan struct{})
		provider := make(chan *schemas.BifrostStreamChunk)
		call := func(*schemas.BifrostContext, *schemas.BifrostRequest) (chan *schemas.BifrostStreamChunk, *schemas.BifrostError) {
			<-open
			return provider, nil
		}
		started, pending := runProvider(ctx, run, call, true)
		if pending == nil || started.called {
			t.Fatal("silent startup was not retained")
		}
		finished := make(chan struct{})
		reader := server.startSSEStream(ctx, run, started, pending, call, func() { close(finished) })
		comment := make([]byte, len(": STOGAS PROCESSING\n\n"))
		if _, err := io.ReadFull(reader, comment); err != nil || string(comment) != ": STOGAS PROCESSING\n\n" {
			t.Fatalf("startup keepalive=%q, %v", comment, err)
		}
		_ = reader.Close()
		cancel()
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("cancellation released a still-running startup task")
		default:
		}
		close(open)
		close(provider)
		<-finished
	})
}

func TestUnregisteredUpstreamCredentialsAreUnsupported(t *testing.T) {
	for _, header := range []string{"X-Stogas-Upstream-OpenAI-API-Key", "X-Stogas-Upstream-Anthropic-API-Key", "X-Stogas-Upstream-Chutes-API-Key", "X-Stogas-Upstream-API-Key", "X-Stogas-Upstream-Provider"} {
		ctx := newTestRequest(t)
		ctx.request.Header.Set(header, "sensitive-value")
		if unsupportedInferenceHeader(ctx) == "" {
			t.Fatalf("accepted provider credential header %s", header)
		}
	}
}

// The client gets the store value that the provider got, in a reply and in each event of a stream
// that carries the response.
func TestRepliesReachTheClientWithTheStoreThatTheProviderGot(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		store        bool
	}{
		{"a stored reply", `,"store":true`, true},
		{"a reply", ``, false},
		{"a continued reply", `,"previous_response_id":"resp_1"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolution := mustResolvedRequest(t, "/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hi"`+tc.fields+`}`)
			state := &stogas.State{
				Pair:      stogas.Pair{Resolution: resolution, Adapter: stogas.AdapterFor(resolution.Provider)},
				StartedAt: time.Now().Add(-5 * time.Millisecond),
			}
			bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			defer cancel()
			completed := responsesReply("completed")
			completed.Store = schemas.Ptr(tc.store)
			if tc.store && strings.Contains(tc.fields, "previous_response_id") {
				completed.PreviousResponseID = schemas.Ptr("resp_1")
			}
			completed.Output = []schemas.ResponsesMessage{*responsesTextItem("completed", "Hello")}
			completed.Usage = &schemas.ResponsesResponseUsage{InputTokens: 3, OutputTokens: 1, TotalTokens: 4}
			reply, outcome, failure := ingestProviderResult(nil, bifrostCtx, state, &schemas.BifrostResponse{ResponsesResponse: completed}, nil)
			if outcome != nil || failure != nil || reply == nil || reply.ResponsesResponse == nil {
				t.Fatalf("reply = %#v, outcome = %v, failure = %v", reply, outcome, failure)
			}
			event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: reply.ResponsesResponse}
			for name, payload := range map[string]any{
				"reply": unaryResponsePayload(reply, servedModel(state)),
				"event": responsesStreamPayload(event, servedModel(state)),
			} {
				encoded, err := marshalPayload(payload)
				if err != nil {
					t.Fatal(err)
				}
				var public struct {
					Store    *bool `json:"store"`
					Response struct {
						Store *bool `json:"store"`
					} `json:"response"`
				}
				if err := json.Unmarshal(encoded, &public); err != nil {
					t.Fatal(err)
				}
				store := public.Store
				if name == "event" {
					store = public.Response.Store
				}
				if store == nil || *store != tc.store {
					t.Fatalf("%s store = %v, want %t: %s", name, store, tc.store, encoded)
				}
			}
		})
	}
}
