package stogashttp

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"net/http"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
)

// Readiness and warm-channel admission share policy state. Transient memory
// pressure is handled by request admission, without ejecting healthy LB members.
func (s *Server) admissionReady() bool {
	return s != nil && !s.requests.diagnostics().Draining && s.canServe()
}

// canServe is what readiness asks besides a drain.
func (s *Server) canServe() bool {
	if !s.finalizationReady() {
		return false
	}
	if s.secure != nil && !s.secure.Readiness().Ready {
		return false
	}
	// Access policies and the sanctions check read the network lists, so the
	// load balancer sends the gateway no clients until every list has loaded.
	return s.networkLists.ready()
}

// finalizationReady reports whether settlement takes new requests and whether
// requests that wait only for the database leave room for one more.
func (s *Server) finalizationReady() bool {
	return s.finalizationRefusal() == ""
}

// finalizationRefusal names why finalizationReady is false, or is empty.
func (s *Server) finalizationRefusal() string {
	if s == nil {
		return ""
	}
	if s.runtime != nil {
		if reason := s.runtime.Billing().FinalizationRefusal(); reason != "" {
			return reason
		}
	}
	if s.memory.waitsForDatabase() {
		return "request_finalization_pending"
	}
	return ""
}

func (s *Server) readiness(ctx *requestContext) {
	if !s.admissionReady() {
		writeNotReady(ctx)
		return
	}
	ctx.writer.WriteHeader(http.StatusNoContent)
}

// requireAdmission refuses a request that this gateway may not serve. While it drains, it still serves
// the plain requests that come over its connections, because their clients may not repeat them. The SDK
// repeats an encrypted one in a new session, which leads to another gateway.
func (s *Server) requireAdmission(ctx *requestContext) bool {
	if s.admissionReady() || ctx.encrypted == nil && s.requests.serves() && s.canServe() {
		return true
	}
	s.rejectAdmission(ctx)
	return false
}

// The LB stops sending new connections to an unready gateway, but clients keep
// the ones they have. A refusal tells the SDK that this gateway did not process
// the request, so it retires the session or connection and sends the request
// again through a new one. An encrypted response carries the mark inside the
// session, where no proxy can add it. Otherwise HTTP/1 closes after this
// response and HTTP/2 sends GOAWAY and finishes its other streams.
func (s *Server) rejectAdmission(ctx *requestContext) {
	if response, ok := ctx.writer.(*sessionResponse); ok {
		response.refused = true
	} else {
		ctx.writer.Header().Set("Connection", "close")
		ctx.writer.Header().Set("Stogas-Refused", "?1")
	}
	code, message := "gateway_unavailable", "The gateway is temporarily unavailable. Try again later."
	if s.requests.diagnostics().Draining {
		code, message = "gateway_draining", "The gateway is shutting down. Retry the request."
	}
	s.writeError(ctx, http.StatusServiceUnavailable, map[string]any{
		"error": map[string]any{"message": message, "type": "service_unavailable", "code": code},
	})
}

func writeNotReady(ctx *requestContext) {
	ctx.writer.Header().Set("Content-Type", "application/json")
	ctx.writer.WriteHeader(http.StatusServiceUnavailable)
	_, _ = ctx.writer.Write([]byte(`{"ok":false}`))
}

func (s *Server) diagnostics(ctx *requestContext) {
	// The normal inference budget also accounts for concurrent private snapshots
	// and encoding. Under pressure, keep a small scalar snapshot available.
	details := s == nil || s.memory == nil
	if s != nil && s.memory != nil {
		lease := s.memory.newLease(scratchMemory)
		if lease.grow(maximumDiagnosticResponseBytes * int(replyByteCost)) {
			details = true
			defer lease.release()
		}
	}
	ready := true
	reasons := []string{}
	if s != nil && s.requests.diagnostics().Draining {
		ready = false
		reasons = append(reasons, "draining")
	}
	if s != nil && s.secure != nil {
		result := s.secure.Readiness()
		ready = ready && result.Ready
		reasons = append(reasons, result.Reasons...)
	}
	if reason := s.finalizationRefusal(); reason != "" {
		ready = false
		reasons = append(reasons, reason)
	}
	identity, _ := catalog.ActiveIdentity()
	var maintenanceStatus any
	if s != nil && s.secure != nil {
		maintenanceStatus = s.secure.Diagnostics()
	}
	payload, err := marshalPayload(map[string]any{
		"catalog":     map[string]any{"active": identity},
		"maintenance": maintenanceStatus,
		"node":        s.privateDiagnosticsSnapshot(details),
		"ready":       ready,
		"reasons":     reasons,
		"schema":      "stogas.node-diagnostics.v1",
	})
	if err != nil || len(payload) > maximumDiagnosticResponseBytes {
		s.writeError(ctx, http.StatusInternalServerError, map[string]any{"error": map[string]any{"type": "internal_error", "message": "The diagnostics exceed their size limit."}})
		return
	}
	s.writeResponse(ctx, http.StatusOK, payload)
}

func (s *Server) catalog(ctx *requestContext) {
	root, ok := catalog.ActiveCatalog()
	if !ok {
		s.writeCatalogError(ctx, catalog.ErrCatalogUnavailable)
		return
	}
	s.writeDocument(ctx, root)
}

// catalogPartsPath serves each file that the active release came with, by its SHA-512 in hex.
const catalogPartsPath = "/v1/catalog/parts/"

func (s *Server) catalogPart(ctx *requestContext) {
	file, ok := catalog.ActiveFile(strings.TrimPrefix(ctx.request.URL.Path, catalogPartsPath))
	if !ok {
		s.writeError(ctx, http.StatusNotFound, map[string]any{"error": map[string]any{
			"message": "No catalog file has this SHA-512 hash. If a newer catalog replaced it, get the current hashes from GET /v1/catalog.",
			"type":    "invalid_request_error",
		}})
		return
	}
	// The path names the file's bytes, so they never change.
	ctx.writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	s.writeDocument(ctx, file)
}

func (s *Server) models(ctx *requestContext) {
	models, ok := catalog.PublicModels()
	if !ok {
		s.writeCatalogError(ctx, catalog.ErrCatalogUnavailable)
		return
	}
	s.writeDocument(ctx, models)
}

// modelPath comes before a name that the model field takes, which can hold a slash.
const modelPath = "/v1/models/"

func isModelPath(path string) bool {
	name, ok := strings.CutPrefix(path, modelPath)
	return ok && strings.TrimSpace(name) != ""
}

func (s *Server) model(ctx *requestContext) {
	// A decoded path can hold bytes that are no text, and the error quotes the name.
	name := strings.ToValidUTF8(strings.TrimPrefix(ctx.request.URL.Path, modelPath), "\uFFFD")
	model, err := catalog.DescribeModel(name)
	if err != nil {
		s.writeCatalogError(ctx, err)
		return
	}
	s.writeJSON(ctx, http.StatusOK, model)
}

// writeDocument sends a public document, compressed to a client that accepts gzip, or tells a
// client that holds its current version so. An encrypted session carries no entity tag, so its
// client always gets the document.
func (s *Server) writeDocument(ctx *requestContext, document catalog.Document) {
	header := ctx.writer.Header()
	// The tag names the text, which the compressed form only carries, so it is a weak one.
	tag := `W/"` + document.Tag() + `"`
	header.Set("ETag", tag)
	header.Set("Vary", "Accept-Encoding")
	if ctx.encrypted == nil && namesTag(ctx.request.Header.Values("If-None-Match"), tag) {
		ctx.writer.WriteHeader(http.StatusNotModified)
		return
	}
	header.Set("Content-Type", "application/json")
	if acceptsGzip(ctx.request.Header.Values("Accept-Encoding")) {
		header.Set("Content-Encoding", "gzip")
		header.Set("Content-Length", strconv.Itoa(len(document.Gzip())))
		_, _ = boundedResponse(ctx, noPadding).Write(document.Gzip())
		return
	}
	header.Set("Content-Length", strconv.Itoa(document.Size()))
	_, _ = document.WriteTo(boundedResponse(ctx, noPadding))
}

// namesTag reports whether an If-None-Match header names a weak entity tag.
func namesTag(values []string, tag string) bool {
	for value := range strings.SplitSeq(strings.Join(values, ","), ",") {
		if value = strings.TrimSpace(value); value == "*" || "W/"+strings.TrimPrefix(value, "W/") == tag {
			return true
		}
	}
	return false
}

// acceptsGzip reports whether an Accept-Encoding header accepts gzip: by name, or else with *, and
// with a weight above zero.
func acceptsGzip(values []string) bool {
	accepts := false
	for value := range strings.SplitSeq(strings.Join(values, ","), ",") {
		coding, parameter, _ := strings.Cut(value, ";")
		coding = strings.ToLower(strings.TrimSpace(coding))
		if coding != "gzip" && coding != "*" {
			continue
		}
		name, weight, weighted := strings.Cut(strings.TrimSpace(parameter), "=")
		accepted := !weighted || !strings.EqualFold(strings.TrimSpace(name), "q") || strings.Trim(strings.TrimSpace(weight), "0.") != ""
		if coding == "gzip" {
			return accepted
		}
		accepts = accepted
	}
	return accepts
}

func (s *Server) inference(ctx *requestContext) {
	if !s.requireAdmission(ctx) {
		return
	}
	requestStartedAt := time.Now()
	if s.memory == nil {
		s.memory = newRequestMemoryAdmission()
	}
	lease := requestMemoryLeaseForInference(ctx)
	if lease == nil {
		var admitted bool
		lease, admitted = s.memory.acquire(cap(ctx.body))
		if !admitted {
			s.writeLocalError(ctx, errRequestMemoryCapacity)
			return
		}
	}
	ctx.memory = lease
	requestComplete := true
	defer func() {
		if requestComplete {
			clearBody(ctx.body)
			ctx.body = nil
			lease.release()
		}
	}()

	if !acceptedInferenceQuery(ctx.request) {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"message": "Query parameters are not supported.", "type": "invalid_request_error"}})
		return
	}
	if s.requests == nil {
		s.requests = newRequestDrain()
	}
	if !s.requests.begin() {
		s.rejectAdmission(ctx)
		return
	}
	defer func() {
		if !requestComplete {
			return
		}
		finalize := ctx.finalize
		if finalize == nil {
			s.requests.end()
			return
		}
		// Settlement waits on the database. The caller gets the response first;
		// the request keeps its admission and memory until then.
		requestComplete = false
		body := ctx.body
		ctx.body = nil
		go func() {
			defer lease.release()
			defer s.requests.end()
			finalize()
			clearBody(body)
		}()
	}()

	run := s.startRun(ctx, requestStartedAt)
	if run == nil {
		return
	}
	// Later pairs read the received body until the run releases its plan. The
	// provider's converted request can also borrow it, so it is never cleared.
	ctx.body = nil
	if run.state.Resolution.Streams() {
		started, pending := runProvider(ctx, run, s.runtime.Stream, true)
		if pending == nil && (!started.called || started.failure != nil) {
			s.failRun(ctx, run, started.panic == nil)
			if started.panic != nil {
				panic(started.panic)
			}
			return
		}
		requestComplete = false
		reader := s.startSSEStream(ctx, run, started, pending, s.runtime.Stream, func() {
			s.requests.end()
			lease.release()
		})
		if reader != nil {
			s.writeStream(ctx, reader)
		}
		return
	}
	// A call whose client stopped waiting has an owner of its own, which ends the request.
	requestComplete = !s.serveReply(ctx, run, s.runtime.Call)
}

// serveReply makes the calls of a run that is no stream, and answers its client. It reports whether a call goes on
// after its client stopped waiting for it.
func (s *Server) serveReply(ctx *requestContext, run *providerRun, call providerCall[*schemas.BifrostResponse]) (goesOn bool) {
	defer ctx.finishClientWait()
	result, pending := runProvider(ctx, run, call, false)
	// The client still waits while services check its reply (allowsReply).
	screened := pending == nil && result.called && result.failure == nil && run.pair.screened != nil
	if !screened {
		ctx.finishClientWait()
	}
	if ctx.responseWait.timedOut() {
		retainResponseFailure(run.state, requestTimeoutError())
	}
	if pending != nil {
		// Transfer the provider call, state, and admission together. No
		// response writer or encrypted response survives in this owner.
		go s.finishDetachedUnary(run, ctx.memory, pending, s.requests.end)
		if ctx.responseWait.timedOut() {
			s.writeFailure(ctx, run.state, requestTimeoutError())
		}
		return true
	}
	if !result.called || result.failure != nil {
		s.failRun(ctx, run, result.panic == nil)
		if result.panic != nil {
			panic(result.panic)
		}
		return false
	}
	run.commit()
	s.finalizeAfterResponse(ctx, run, result.ctx)
	reply, providerFailure, failure := ingestProviderResult(ctx.memory, run.request, run.state, result.response, nil)
	if ctx.responseWait.timedOut() {
		failure = requestTimeoutError()
		retainResponseFailure(run.state, failure)
	}
	if failure != nil {
		captureUnaryResult(run.state, ctx.memory, reply, providerFailure)
		s.writeFailure(ctx, run.state, failure)
		return false
	}
	encoded, payload, failure := unaryReplyPayload(run.state, ctx.memory, reply)
	// The client may get another payload than the encoded reply, which writeInferenceJSON clears.
	defer clear(encoded)
	if failure != nil {
		captureExportError(run.state, failure)
		s.writeFailure(ctx, run.state, failure)
		return false
	}
	if screened && !s.allowsReply(ctx, run, encoded) {
		clear(payload)
		return false
	}
	s.writeInferenceJSON(ctx, result.ctx, run.state, http.StatusOK, payload)
	return false
}

// failRun ends a run without a provider response and, when respond is set,
// answers the caller with the failure that the run reports. The export keeps
// the error that the caller gets.
func (s *Server) failRun(ctx *requestContext, run *providerRun, respond bool) {
	ctx.finishClientWait()
	last, call := run.end()
	if last == nil {
		var response *errorResponse
		var recorded errorResponse
		if !cancelledLocally(run.local) {
			recorded = run.failure()
			local := run.exhausted(recorded)
			response = &local
			captureExportResponse(run.state, local)
		}
		if run.state.Authorization != nil {
			s.finalizeAfterResponse(ctx, run, run.request)
		} else {
			// The rejection is recorded before the response, and its export
			// leaves with the request record that holds the rejection.
			if respond && response != nil {
				s.recordAdmissionRejection(ctx, recorded.status, recorded.code(), recorded.refusedBy, stogas.HoldRejectedExport(run.state))
			} else {
				run.state.Export.Discard()
			}
			run.cancel()
		}
		if respond && response != nil {
			s.writeErrorResponse(ctx, *response)
		}
		return
	}
	response := run.report(ctx.memory, last)
	captureExportResponse(run.state, response)
	if ctx.responseWait.timedOut() {
		failure := requestTimeoutError()
		retainResponseFailure(run.state, failure)
		response = failureResponse(run.state, failure)
	}
	s.finalizeAfterResponse(ctx, run, call)
	if respond {
		s.writeErrorResponse(ctx, response)
	}
}

// report ingests the last call's failure and returns what the caller gets:
// the run's reported failure, unless processing the call failed too.
func (r *providerRun) report(memory *requestMemoryLease, last *schemas.BifrostError) errorResponse {
	_, _, failure := ingestProviderResult(memory, r.request, r.state, nil, last)
	if failure != last {
		return failureResponse(r.state, failure)
	}
	response := r.failure()
	if r.reportsLocal() {
		retainResponseFailure(r.state, gatewayFailure(response))
	}
	return r.exhausted(response)
}

// finalizeAfterResponse settles the request once its response is complete.
// call is the context of the call whose result the request reports.
func (s *Server) finalizeAfterResponse(ctx *requestContext, run *providerRun, call *schemas.BifrostContext) {
	ctx.ending = func() { stogas.EndState(s.runtime.Billing(), run.state) }
	ctx.finalize = func() {
		run.cancel()
		s.finalizeState(run, call, ctx.memory)
	}
}

// finalizeState settles a request that has ended, once the models that classify it have answered. What it
// holds from then on waits only for the database.
func (s *Server) finalizeState(run *providerRun, call *schemas.BifrostContext, memory *requestMemoryLease) {
	run.finishClassification()
	defer memory.awaitDatabase()()
	if stogas.FinalizeState(context.WithoutCancel(call), s.runtime.Billing(), run.state) {
		s.markPaid(run.client, run.state.Authorization.OrganizationID)
	} else if conn := ingressConn(run.client.request.Context()); conn != nil {
		conn.Unpaid()
	}
}

// ingestProviderResult returns the reply that the caller gets, the provider's
// failure, nil for a valid response, and the caller's failure, which also
// includes local processing errors. A bridged request's caller gets the
// provider's reply on the interface that the caller called.
func ingestProviderResult(memory *requestMemoryLease, request *schemas.BifrostContext, state *stogas.State, response *schemas.BifrostResponse, failure *schemas.BifrostError) (reply *schemas.BifrostResponse, providerFailure, callerFailure *schemas.BifrostError) {
	state.Attempts.EndLast()
	reply = response
	if err := state.Adapter.IngestResponse(state, response, failure); err != nil {
		failure = stogas.UpstreamProtocolError(err)
		state.BifrostError = failure
	} else if failure == nil {
		err := stogas.ValidateCompletedExecution(state)
		if err == nil {
			reply, err = stogas.BridgedResponse(state, response)
		}
		if err != nil {
			failure = stogas.UpstreamProtocolError(err)
			state.BifrostError = failure
		}
	}
	if request.Err() == context.DeadlineExceeded {
		failure = requestTimeoutError()
		state.BifrostError = failure
	}
	failure = providerResponseMemoryError(memory, state, failure)
	if failure != nil {
		return reply, failure, failure
	}
	return reply, nil, state.ResponseError()
}

func unaryResponsePayload(response *schemas.BifrostResponse, model string) any {
	if response.ChatResponse != nil {
		return publicResponsePayload(response.ChatResponse, model)
	}
	return publicResponsePayload(withStated(response.ResponsesResponse.WithDefaults(), response.ResponsesResponse), model)
}

// finishDetachedUnary owns a unary call after its caller stopped waiting. It
// makes no other call, because nobody waits for one.
func (s *Server) finishDetachedUnary(run *providerRun, memory *requestMemoryLease, pending <-chan providerResult[*schemas.BifrostResponse], complete func()) {
	defer complete()
	defer memory.release()
	defer run.cancel()
	call := run.request
	defer func() { s.finalizeState(run, call, memory) }()
	result := <-pending
	switch {
	case !result.called:
		run.stopped()
	case result.failure != nil:
		run.failed(result.failure, result.ctx)
	default:
		run.commit()
		run.dropScreened()
		call = result.ctx
		reply, failure, _ := ingestProviderResult(memory, run.request, run.state, result.response, nil)
		captureUnaryResult(run.state, memory, reply, failure)
		return
	}
	failure, attempt := run.end()
	if failure == nil {
		return
	}
	call = attempt
	_, failure, _ = ingestProviderResult(memory, run.request, run.state, nil, failure)
	captureUnaryResult(run.state, memory, nil, failure)
}

func streamMemoryCapacityError() *schemas.BifrostError {
	return outcome.Raise(providerio.ErrCapacity.After(fullGuestWait()))
}

func providerResponseMemoryError(memory *requestMemoryLease, state *stogas.State, failure *schemas.BifrostError) *schemas.BifrostError {
	if memory == nil || !memory.responseFailed.Load() {
		return failure
	}
	failure = streamMemoryCapacityError()
	// The transport stopped reading for local capacity, so core's resulting
	// network/decode error is not evidence of an upstream service failure.
	state.BifrostError = nil
	retainResponseFailure(state, failure)
	return failure
}

// errRequestTimeout ends a request whose policy's total time limit passed, or whose caller's did.
var errRequestTimeout = outcome.New(outcome.Timeout).Saying("request_timeout", "The request timed out. The provider may still finish it and bill for it.")

func requestTimeoutError() *schemas.BifrostError { return outcome.Raise(errRequestTimeout) }

func (s *Server) notFound(ctx *requestContext) {
	s.writeError(ctx, http.StatusNotFound, map[string]any{
		"error": map[string]any{"message": "Unknown endpoint: " + ctx.request.URL.EscapedPath() + ". Check the URL.", "type": "invalid_request_error"},
	})
}

func (s *Server) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), guestShutdownHardCap)
	defer cancel()
	s.shutdownWithContext(ctx)
}

func (s *Server) shutdownWithContext(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The last loaded lists keep refusing clients while requests drain.
	s.networkLists.close()
	var idle <-chan struct{}
	if s.requests != nil {
		idle = s.requests.close()
	}
	var shutdowns sync.WaitGroup
	shutdownServer := func(name string, server *http.Server) {
		defer shutdowns.Done()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			slog.Warn("shutdown deadline reached", "server", name)
		}
	}
	// Send GOAWAY and close public listeners immediately. Detached provider work
	// still owns its admission, and private diagnostics remain available for it.
	if s.server != nil {
		shutdowns.Add(1)
		go shutdownServer("gateway", s.server)
	}
	if idle != nil {
		select {
		case <-idle:
		case <-ctx.Done():
		}
	}
	// Once provider work has ended, cleanup gets at most its own allowance,
	// even when most of the overall guest lifetime remains unused.
	cleanup := time.AfterFunc(serverShutdownTimeout, cancel)
	defer cleanup.Stop()
	if s.readinessServer != nil {
		shutdowns.Add(1)
		go shutdownServer("private readiness", s.readinessServer)
	}
	if s.diagnosticsServer != nil {
		shutdowns.Add(1)
		go shutdownServer("private diagnostics", s.diagnosticsServer)
	}
	shutdowns.Wait()

	// Rejection counts end with the requests, so every row now has its place in
	// the signed log, and the boot's key signs the last head of each batch before
	// the confidential runtime erases it. The counts' exports leave before the
	// exporter closes, and the drain below stores the rows with those heads.
	if s.runtime != nil {
		s.runtime.Billing().CloseRejectionLogs()
		s.runtime.Billing().SignLastLogHeads()
	}
	if s.secure != nil {
		closed := make(chan struct{})
		go func() { s.secure.Close(); close(closed) }()
		select {
		case <-closed:
		case <-ctx.Done():
			slog.Warn("confidential runtime shutdown incomplete")
			return
		}
	}
	if s.exports != nil {
		s.exports.Close()
	}
	if s.screening != nil {
		s.screening.Close()
	}
	if s.runtime != nil {
		runtimeClosed := make(chan struct{})
		go func() {
			if err := s.runtime.Billing().DrainFinalizations(ctx); err != nil {
				slog.Warn("gateway finalization drain incomplete", "error", err)
			}
			s.runtime.Close()
			close(runtimeClosed)
		}()
		select {
		case <-runtimeClosed:
		case <-ctx.Done():
			slog.Warn("gateway runtime shutdown incomplete", "error", ctx.Err())
			return
		}
	}
	slog.Info("gateway shutdown complete")
}
