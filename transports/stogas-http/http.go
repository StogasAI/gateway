package stogashttp

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proofhttp"
	"net/http"
)

const maxInferenceStreamResponseBytes = 64 << 20
const responseKeepaliveInterval = 15 * time.Second

// Readiness and warm-channel admission share policy state. Transient memory
// pressure is handled by request admission, without ejecting healthy LB members.
func (s *Server) admissionReady() bool {
	if s == nil || s.requests.diagnostics().Draining {
		return false
	}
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

func (s *Server) requireAdmission(ctx *requestContext) bool {
	if s.admissionReady() {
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
	code, message := "gateway_unavailable", "Gateway is temporarily unavailable"
	if s.requests.diagnostics().Draining {
		code, message = "gateway_draining", "Gateway is draining"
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
		lease := s.memory.newLease(streamStateMemory)
		if lease.grow(maximumDiagnosticResponseBytes * int(requestBodyReservationFactor)) {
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
		s.writeError(ctx, http.StatusInternalServerError, map[string]any{"error": map[string]any{"type": "internal_error", "message": "Diagnostics exceed their encoding budget"}})
		return
	}
	s.writeResponse(ctx, http.StatusOK, "application/json", payload)
}

func (s *Server) catalog(ctx *requestContext) {
	root, ok := catalog.ActiveCatalog()
	if !ok {
		s.writeCatalogError(ctx, catalog.ErrCatalogUnavailable)
		return
	}
	s.writeDocument(ctx, root)
}

// catalogPartsPath serves each file that the active release came with, by its SHA-256 in hex.
const catalogPartsPath = "/v1/catalog/parts/"

func (s *Server) catalogPart(ctx *requestContext) {
	file, ok := catalog.ActiveFile(strings.TrimPrefix(ctx.request.URL.Path, catalogPartsPath))
	if !ok {
		s.notFound(ctx)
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

// writeDocument sends a public document, compressed to a client that accepts gzip, or tells a
// client that holds its current version so. An encrypted session carries no header that names
// either, so its client gets the text.
func (s *Server) writeDocument(ctx *requestContext, document catalog.Document) {
	header := ctx.writer.Header()
	// The tag names the text, which the compressed form only carries, so it is a weak one.
	tag := `W/"` + document.Tag() + `"`
	header.Set("ETag", tag)
	header.Set("Vary", "Accept-Encoding")
	if !ctx.encrypted && namesTag(ctx.request.Header.Values("If-None-Match"), tag) {
		ctx.writer.WriteHeader(http.StatusNotModified)
		return
	}
	header.Set("Content-Type", "application/json")
	if !ctx.encrypted && acceptsGzip(ctx.request.Header.Values("Accept-Encoding")) {
		header.Set("Content-Encoding", "gzip")
		header.Set("Content-Length", strconv.Itoa(len(document.Gzip())))
		_, _ = boundedResponse(ctx).Write(document.Gzip())
		return
	}
	header.Set("Content-Length", strconv.Itoa(document.Size()))
	_, _ = document.WriteTo(boundedResponse(ctx))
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
			s.writeRequestMemoryCapacity(ctx)
			return
		}
	}
	ctx.memory = lease
	// Preparation charges its peak until the run releases its input. A request
	// that fails first keeps that charge until finalization releases its state.
	preparation := s.memory.newLease(requestLifetimeMemory)
	requestComplete := true
	defer func() {
		if requestComplete {
			clear(ctx.body)
			ctx.body = nil
			preparation.release()
			lease.release()
		}
	}()

	if !acceptedInferenceQuery(ctx.request) {
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"message": "Query parameters are not supported", "type": "invalid_request_error"}})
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
			defer preparation.release()
			defer s.requests.end()
			finalize()
			clear(body)
		}()
	}()

	if !preparation.grow(int(requestPreparationWeight(len(ctx.body), cap(ctx.body)))) {
		s.writeRequestMemoryCapacity(ctx)
		return
	}
	run := s.startRun(ctx, requestStartedAt, preparation)
	if run == nil {
		return
	}
	// Later pairs read the received body until the run releases its plan. The
	// provider's converted request can also borrow it, so it is never cleared.
	ctx.body = nil
	if requestType := run.state.Resolution.RequestType; requestType == schemas.ChatCompletionStreamRequest || requestType == schemas.ResponsesStreamRequest {
		started, pending := runProvider(ctx, run, s.openProviderStream, true)
		if pending == nil && (!started.called || started.failure != nil) {
			s.failRun(ctx, run, started.panic == nil)
			if started.panic != nil {
				panic(started.panic)
			}
			return
		}
		requestComplete = false
		reader := s.startSSEStream(ctx, run, started, pending, s.openProviderStream, func() {
			s.requests.end()
			lease.release()
		})
		if reader != nil {
			s.writeStream(ctx, reader)
		}
		return
	}
	result, pending := runProvider(ctx, run, s.callProvider, false)
	ctx.finishClientWait()
	if ctx.responseWait.timedOut() {
		retainResponseFailure(run.state, requestTimeoutError())
	}
	if pending != nil {
		requestComplete = false
		// Transfer the provider call, state, and admission together. No
		// response writer or encrypted response survives in this owner.
		go s.finishDetachedUnary(run, lease, pending, s.requests.end)
		if ctx.responseWait.timedOut() {
			s.writeBifrostError(ctx, requestTimeoutError())
		}
		return
	}
	if !result.called || result.failure != nil {
		s.failRun(ctx, run, result.panic == nil)
		if result.panic != nil {
			panic(result.panic)
		}
		return
	}
	run.commit()
	s.finalizeAfterResponse(ctx, run, result.ctx)
	reply, outcome, failure := ingestProviderResult(lease, run.request, run.state, result.response, nil)
	if ctx.responseWait.timedOut() {
		failure = requestTimeoutError()
	}
	if failure != nil {
		captureUnaryResult(run.state, lease, reply, outcome)
		s.writeProviderError(ctx, run.state, result.ctx, failure)
		return
	}
	payload, failure := unaryReplyPayload(run.state, lease, reply)
	if failure != nil {
		captureExportError(run.state, failure)
		s.writeProviderError(ctx, run.state, result.ctx, failure)
		return
	}
	s.writeInferenceJSON(ctx, result.ctx, run.state, http.StatusOK, payload)
	if changed, ok := payload.([]byte); ok {
		clear(changed)
	}
}

func (s *Server) openProviderStream(ctx *schemas.BifrostContext, request *schemas.BifrostRequest) (chan *schemas.BifrostStreamChunk, *schemas.BifrostError) {
	if request.ChatRequest != nil {
		return s.runtime.Client().ChatCompletionStreamRequest(ctx, request.ChatRequest)
	}
	return s.runtime.Client().ResponsesStreamRequest(ctx, request.ResponsesRequest)
}

func (s *Server) callProvider(ctx *schemas.BifrostContext, request *schemas.BifrostRequest) (*schemas.BifrostResponse, *schemas.BifrostError) {
	if request.ChatRequest != nil {
		response, failure := s.runtime.Client().ChatCompletionRequest(ctx, request.ChatRequest)
		return &schemas.BifrostResponse{ChatResponse: response}, failure
	}
	response, failure := s.runtime.Client().ResponsesRequest(ctx, request.ResponsesRequest)
	return &schemas.BifrostResponse{ResponsesResponse: response}, failure
}

// failRun ends a run without a provider response and, when respond is set,
// answers the caller with the failure that the run reports. The export keeps
// the error that the caller gets.
func (s *Server) failRun(ctx *requestContext, run *providerRun, respond bool) {
	ctx.finishClientWait()
	last, outcome := run.end()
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
				s.recordAdmissionRejection(ctx, recorded.status, recorded.code(), recorded.limit, stogas.HoldRejectedExport(run.state))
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
	response := run.report(ctx.memory, outcome, last)
	captureExportResponse(run.state, response)
	if ctx.responseWait.timedOut() {
		failure := requestTimeoutError()
		retainResponseFailure(run.state, failure)
		response = providerErrorResponse(run.state, failure, outcome)
	}
	s.finalizeAfterResponse(ctx, run, outcome)
	if respond {
		s.writeErrorResponse(ctx, response)
	}
}

// report ingests the last call's failure and returns what the caller gets:
// the run's reported failure, unless processing the call failed too.
func (r *providerRun) report(memory *requestMemoryLease, outcome *schemas.BifrostContext, last *schemas.BifrostError) errorResponse {
	_, _, failure := ingestProviderResult(memory, r.request, r.state, nil, last)
	if failure != last {
		return providerErrorResponse(r.state, failure, outcome)
	}
	response := r.failure()
	if r.reportsLocal() {
		retainResponseFailure(r.state, gatewayFailure(response))
	}
	return r.exhausted(response)
}

// finalizeAfterResponse settles the request once its response is complete.
// outcome is the context of the call whose result the request reports.
func (s *Server) finalizeAfterResponse(ctx *requestContext, run *providerRun, outcome *schemas.BifrostContext) {
	ctx.finalize = func() {
		run.cancel()
		run.state.SetResponsePadding(ctx.paddedBytes)
		s.finalizeState(outcome, run.state, ctx.memory, run.preparation)
	}
}

// finalizeState settles a request that has ended. What its leases hold until
// then waits only for the database.
func (s *Server) finalizeState(outcome *schemas.BifrostContext, state *stogas.State, leases ...*requestMemoryLease) {
	for _, lease := range leases {
		defer lease.awaitDatabase()()
	}
	stogas.FinalizeState(context.WithoutCancel(outcome), s.runtime.Billing(), state)
}

// ingestProviderResult returns the reply that the caller gets, the provider
// outcome, nil for a valid response, and the caller's failure, which also
// includes local processing errors. A bridged request's caller gets the
// provider's reply on the interface that the caller called.
func ingestProviderResult(memory *requestMemoryLease, request *schemas.BifrostContext, state *stogas.State, response *schemas.BifrostResponse, failure *schemas.BifrostError) (reply *schemas.BifrostResponse, outcome, callerFailure *schemas.BifrostError) {
	state.MarkProviderCompleted()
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
	stogas.PrepareFinalState(state)
	if failure != nil {
		return reply, failure, failure
	}
	return reply, nil, state.ResponseError()
}

func unaryResponsePayload(response *schemas.BifrostResponse, model string) any {
	if response.ChatResponse != nil {
		return publicResponsePayload(response.ChatResponse, model)
	}
	return publicResponsePayload(response.ResponsesResponse.WithDefaults(), model)
}

// finishDetachedUnary owns a unary call after its caller stopped waiting. It
// makes no other call, because nobody waits for one.
func (s *Server) finishDetachedUnary(run *providerRun, memory *requestMemoryLease, pending <-chan providerResult[*schemas.BifrostResponse], complete func()) {
	defer complete()
	defer memory.release()
	defer run.cancel()
	outcome := run.request
	defer func() { s.finalizeState(outcome, run.state, memory) }()
	result := <-pending
	switch {
	case !result.called:
		run.stopped()
	case result.failure != nil:
		run.failed(result.failure, result.ctx)
	default:
		run.commit()
		outcome = result.ctx
		reply, failure, _ := ingestProviderResult(memory, run.request, run.state, result.response, nil)
		captureUnaryResult(run.state, memory, reply, failure)
		return
	}
	failure, attempt := run.end()
	if failure == nil {
		return
	}
	outcome = attempt
	_, failure, _ = ingestProviderResult(memory, run.request, run.state, nil, failure)
	captureUnaryResult(run.state, memory, nil, failure)
}

// startSSEStream delivers the run's stream. A pending call is still starting;
// until one starts, the writer makes the retries and fallback calls that the
// run allows while the caller waits.
func (s *Server) startSSEStream(ctx *requestContext, run *providerRun, started providerStreamStart, pending <-chan providerStreamStart, open providerCall[chan *schemas.BifrostStreamChunk], completion func()) *sseStreamReader {
	state, request := run.state, run.request
	stream, outcome := started.response, started.ctx
	if pending == nil {
		run.commit()
	} else {
		outcome = request
	}
	sendDone := state.Resolution.Route == catalog.RouteChat
	includeEventName := !sendDone
	wait, memory, stopObservation := ctx.responseWait, ctx.memory, ctx.stopClientObservation
	deliveryStopped := ctx.request.Context().Err() != nil || wait.timedOut()
	completedAsync := false
	defer func() {
		if !completedAsync {
			completion()
		}
	}()
	var streamProof *proofhttp.Stream
	var deliveryFailure *schemas.BifrostError
	if wait.timedOut() {
		deliveryFailure = requestTimeoutError()
	} else if !deliveryStopped {
		var err error
		streamProof, err = s.newStreamProof(ctx, outcome, state)
		if err != nil {
			deliveryFailure = responseProofFailure()
			deliveryStopped = true
		}
	}
	if deliveryFailure != nil {
		retainResponseFailure(state, deliveryFailure)
	}
	if deliveryStopped {
		ctx.finishClientWait()
	}
	responseMemory := memory.newRetainedLease(streamStateMemory)
	deliveryMemory := memory.newRetainedLease(downstreamDeliveryMemory)
	reader := newSSEStreamReader(deliveryMemory)
	if deliveryStopped {
		_ = reader.Close()
	}
	shapesWrites := ctx.padding.Response || ctx.padding.IntervalMilliseconds > 0
	includeChatUsage := clientRequestedChatStreamUsage(state)
	// A bridged request's client gets the provider's chunks on the interface
	// that the client called.
	var bridge *stogas.BridgedStream
	bridgeChecked := false
	// The chunks of a reply that a redaction changes are held until no later chunk can change
	// their texts. The pair that serves the stream decides, as it does for the bridge.
	var reply *stogas.ReplyRedaction
	replyChecked := false
	var held []heldChunk
	heldBytes := 0
	completedAsync = true

	go func() {
		defer completion()
		defer streamProof.Close()
		defer responseMemory.release()
		defer func() { s.finalizeState(outcome, state, memory) }()
		// The record states what padding added and how long an interval held the first token,
		// which are known when the last write ends. That write has the deadline of every write,
		// so a client cannot hold the record back.
		defer func() {
			if shapesWrites {
				<-reader.sent
				state.SetResponsePadding(reader.paddedBytes)
				state.SetFirstTokenWrite(reader.firstTokenWrittenAt)
			}
		}()
		defer func() { finishProviderStream(run.cancel, pending, stream) }()
		// Finish downstream delivery independently of provider teardown. Provider
		// admission and retained state remain charged until teardown completes.
		finishDelivery := func() {
			wait.stop()
			if stopObservation != nil {
				stopObservation()
			}
			reader.done()
		}
		defer finishDelivery()

		keepalive := time.NewTimer(responseKeepaliveInterval)
		defer keepalive.Stop()
		keepaliveC := keepalive.C
		deliveryContext := wait.deliveryContext(request)
		if pending != nil && !deliveryStopped {
			reader.sendUnreserved(deliveryContext, frameSSEComment("STOGAS PROCESSING"))
		}
		clientConnected := !deliveryStopped
		clientClosed := reader.closed()
		deadlineDone := wait.done()
		if deliveryStopped {
			clientClosed, deadlineDone, keepaliveC = nil, nil, nil
		}
		providerDone := request.Done()
		responseBytes := 0
		// After a failure on the gateway's side, the rest of the provider's stream is read only
		// for its usage (ingestTail).
		ingestOnly := false
		sendClientError := func(bifrostErr *schemas.BifrostError) {
			bifrostErr = providerResponseMemoryError(memory, state, bifrostErr)
			if !clientConnected {
				return
			}
			encoded, err := marshalPayload(bifrostErrorPayload(state, bifrostErr))
			if err == nil {
				_ = reader.sendErrorEvent(request, streamErrorEvent(state), encoded)
				clear(encoded)
			}
		}
		// Export events keep provider output and the failure that ended it.
		// Caller timeouts and receipt failures end only delivery; the canonical
		// event records them.
		sendStreamError := func(bifrostErr *schemas.BifrostError) {
			wait.stop()
			if state.Export.Active() {
				encoded, err := marshalPayload(bifrostErrorPayload(state, providerResponseMemoryError(memory, state, bifrostErr)))
				if err == nil {
					state.Export.Event(encoded)
					clear(encoded)
				}
			}
			if wait.timedOut() && clientConnected {
				bifrostErr = requestTimeoutError()
				retainResponseFailure(state, bifrostErr)
			}
			sendClientError(bifrostErr)
		}
		// A run that no provider served ends with the failure that it reports.
		sendRunFailure := func(response errorResponse) {
			wait.stop()
			encoded, marshalErr := marshalPayload(clientErrorPayload(state, response.status, response.payload))
			if marshalErr != nil {
				return
			}
			defer clear(encoded)
			state.Export.Event(encoded)
			if wait.timedOut() && clientConnected {
				failure := requestTimeoutError()
				retainResponseFailure(state, failure)
				sendClientError(failure)
			} else if clientConnected {
				_ = reader.sendErrorEvent(request, streamErrorEvent(state), encoded)
			}
		}
		finishRequestTimeout := func() {
			bifrostErr := requestTimeoutError()
			state.BifrostError = bifrostErr
			sendStreamError(bifrostErr)
		}
		stopDelivery := func() {
			clientConnected = false
			clientClosed, deadlineDone, keepaliveC = nil, nil, nil
			finishDelivery()
		}
		// ingestTail ends delivery and the export after a failure on the gateway's side, which
		// the client has been told of. Stopping the provider now would lose the usage that most
		// providers report only at the end of the stream, so the stream goes on for that usage
		// alone, unless stopping the call bills what it produced (stogas.State.RunningUsage).
		ingestTail := func() bool {
			ingestOnly = true
			stopDelivery()
			return false
		}
		finishClientTimeout := func() {
			wait.stop()
			failure := requestTimeoutError()
			retainResponseFailure(state, failure)
			sendClientError(failure)
			stopDelivery()
		}
		finishSuccess := func(pendingTerminal []byte) {
			defer func() { clear(pendingTerminal) }()
			wait.stop()
			if wait.timedOut() && clientConnected {
				finishClientTimeout()
			}
			if request.Err() == context.DeadlineExceeded {
				finishRequestTimeout()
				stopDelivery()
			}
			state.MarkProviderCompleted()
			if state.Adapter != nil && state.BifrostError == nil {
				if err := stogas.ValidateCompletedExecution(state); err != nil {
					state.BifrostError = stogas.UpstreamProtocolError(err)
					sendStreamError(state.BifrostError)
					return
				}
			}
			if !clientConnected {
				return
			}
			stogas.PrepareFinalState(state)
			if failure := state.ResponseError(); failure != nil {
				sendStreamError(failure)
				return
			}
			if streamProof != nil {
				if len(pendingTerminal) > 0 {
					streamProof.SentEvent(pendingTerminal)
				}
				if sendDone {
					streamProof.SentEvent(frameSSEDone())
				}
				streamProof.SetMetadata(stogas.FinalMetadata(state))
				output, err := s.proofs.FinishStream(request, streamProof)
				if err != nil || output == nil || (wantsMetadata(request) && len(output.JSON) == 0) {
					proofFailure := responseProofFailure()
					retainResponseFailure(state, proofFailure)
					sendClientError(proofFailure)
					return
				}
				recordCommitments(state, output)
				// The stogas object travels in the stream's own events, where every client of
				// the API reads it: one more chunk before [DONE], or the terminal event.
				if output.JSON != nil {
					var signed []byte
					if sendDone {
						signed, err = streamProof.ReceiptChunk(output.JSON)
					} else {
						signed, err = proofhttp.TerminalEvent(pendingTerminal, output.JSON)
					}
					if err != nil {
						proofFailure := responseProofFailure()
						retainResponseFailure(state, proofFailure)
						sendClientError(proofFailure)
						return
					}
					if sendDone {
						if sent, _ := reader.send(deliveryContext, signed); !sent {
							return
						}
					} else {
						clear(pendingTerminal)
						pendingTerminal = signed
					}
				}
			}
			if len(pendingTerminal) > 0 {
				sent, _ := reader.send(deliveryContext, pendingTerminal)
				if !sent {
					return
				}
				pendingTerminal = nil // The delivery reader now owns the frame.
			}
			if sendDone {
				_ = reader.sendDone(deliveryContext)
			}
		}

		// failStream ends the stream with a failure of the gateway's own processing. A request
		// whose client an earlier failure answered, such as its timeout, keeps that failure.
		failStream := func(failure *schemas.BifrostError) {
			state.MarkProviderCompleted()
			if state.ProcessingError == nil {
				retainResponseFailure(state, failure)
			}
			sendStreamError(failure)
		}
		// observeOutput notes the output of a provider chunk whose events the client got.
		observeOutput := func(provider *schemas.BifrostStreamChunk) {
			switch {
			case provider == nil:
			case provider.BifrostChatResponse != nil:
				state.ObserveChatStreamOutput(provider.BifrostChatResponse)
			case provider.BifrostResponsesStreamResponse != nil:
				state.ObserveResponsesStreamOutput(provider.BifrostResponsesStreamResponse)
			}
		}
		// deliver sends the events of one provider chunk and reports whether the stream has
		// ended. terminal marks the chunk that ends the provider's stream.
		deliver := func(provider *schemas.BifrostStreamChunk, chunks []*schemas.BifrostStreamChunk, terminal bool) bool {
			if ingestOnly {
				return false
			}
			events := clientStreamEvents(state, chunks, includeChatUsage)
			delivered := false
			firstToken := state.FirstTokenIn(provider)
			for index, event := range events {
				encoded, err := marshalPayload(event.payload)
				if err == nil && reply != nil {
					var changed []byte
					if changed, err = reply.Event(event.responses, encoded); err != nil {
						clear(encoded)
						failStream(replyRedactionFailure(err))
						return ingestTail()
					}
					encoded = changed
				}
				if err == nil {
					state.Export.Event(encoded)
					if event.client != nil {
						clear(encoded)
						encoded, err = marshalPayload(event.client)
					}
				}
				if err != nil {
					failStream(responseEncodingFailure())
					return ingestTail()
				}
				if event.exportOnly {
					clear(encoded)
					continue
				}
				frame := frameSSEEvent(streamEventName(includeEventName, event.name), encoded)
				clear(encoded)
				if inferenceStreamResponseLimitExceeded(responseBytes, len(frame)) {
					clear(frame)
					bifrostErr := stogas.UpstreamProtocolError(stogas.ErrProviderResponseTooLarge)
					state.MarkProviderCompleted()
					state.BifrostError = bifrostErr
					sendStreamError(bifrostErr)
					return ingestTail()
				}
				if !responseMemory.grow(len(frame)) {
					clear(frame)
					failStream(streamMemoryCapacityError())
					return ingestTail()
				}
				responseBytes += len(frame)
				if terminal && index == len(events)-1 && !sendDone && streamProof != nil {
					// The terminal event leaves with the signed record, so the record takes
					// the output that the client first gets in this event before it is made.
					if delivered || clientConnected {
						observeOutput(provider)
					}
					finishSuccess(frame)
					return true
				}
				if !clientConnected {
					clear(frame)
					continue
				}
				// Read before handing ownership to the delivery reader, which clears
				// consumed bytes. Failed delivery cannot produce normal completion.
				if streamProof != nil {
					streamProof.SentEvent(frame)
				}
				sent, deliveryCapacityExceeded := reader.sendEvent(deliveryContext, frame, firstToken)
				if !sent {
					if deliveryCapacityExceeded {
						clear(frame)
						failStream(streamMemoryCapacityError())
						return ingestTail()
					}
					if wait.timedOut() {
						finishClientTimeout()
					} else if request.Err() != nil {
						finishRequestTimeout()
						stopDelivery()
					} else {
						state.MarkClientStopped()
						stopDelivery()
					}
					continue
				}
				keepalive.Reset(responseKeepaliveInterval)
				delivered = true
			}
			if delivered {
				observeOutput(provider)
			}
			if terminal {
				finishSuccess(nil)
			}
			return terminal
		}
		// holdChunk keeps a provider chunk of a reply that a redaction changes with the chunks
		// that the client gets for it. The chunk counts toward the response limit and the
		// request's memory while it is held, as its frames do afterwards.
		holdChunk := func(provider *schemas.BifrostStreamChunk, chunks []*schemas.BifrostStreamChunk) *schemas.BifrostError {
			bytes := 0
			for _, event := range clientStreamEvents(state, chunks, includeChatUsage) {
				encoded, err := marshalPayload(event.payload)
				if err != nil {
					return responseEncodingFailure()
				}
				size := len(encoded)
				clear(encoded)
				if inferenceStreamResponseLimitExceeded(responseBytes+heldBytes, size) {
					return stogas.UpstreamProtocolError(stogas.ErrProviderResponseTooLarge)
				}
				if !responseMemory.grow(size) {
					return streamMemoryCapacityError()
				}
				heldBytes += size
				bytes += size
			}
			held = append(held, heldChunk{provider: provider, client: chunks, bytes: bytes})
			return nil
		}
		// flushHeld sends the oldest held chunks, which the reply's redaction has changed, and
		// reports whether the stream has ended. terminal says that the last of them ends the
		// provider's stream.
		flushHeld := func(ready int, terminal bool) bool {
			flushed := held[:ready]
			held = held[ready:]
			for index, chunk := range flushed {
				if deliver(chunk.provider, chunk.client, terminal && index == len(flushed)-1) {
					return true
				}
				// The frames are charged now, and the stream goes on without the chunk.
				responseMemory.shrink(chunk.bytes)
				heldBytes -= chunk.bytes
			}
			return false
		}
		// sendHeld sends the held chunks that the reply's redaction has changed, of which Add
		// reported ready, and reports whether the stream has ended. ended says that the stream
		// has no more chunks, and terminal that the newest chunk ends the provider's stream.
		sendHeld := func(ready int, err error, ended, terminal bool) bool {
			if err == nil && ended {
				var rest int
				rest, err = reply.End()
				ready += rest
			}
			if err != nil {
				failStream(replyRedactionFailure(err))
				return ingestTail()
			}
			return flushHeld(ready, terminal)
		}

		providerStopped := false
		for {
			// A call whose output no client receives stops once stopping it bills what it has
			// produced (stogas.State.RunningUsage).
			if !clientConnected && !providerStopped && stream != nil && state.RunningUsage() {
				providerStopped = true
				outcome.Cancel()
			}
			var chunk *schemas.BifrostStreamChunk
			select {
			case <-providerDone:
				providerDone = nil
				finishRequestTimeout()
				stopDelivery()
				continue
			case <-deadlineDone:
				finishClientTimeout()
				continue
			case started := <-pending:
				pending = nil
				switch {
				case started.panic != nil:
					run.failed(started.failure, started.ctx)
				case !started.called:
					run.stopped()
				case started.failure != nil:
					if delay, again := run.next(started.failure, started.ctx); again {
						pending = startProviderCall(run, delay, open)
						continue
					}
				default:
					run.commit()
					outcome, stream = started.ctx, started.response
					if stream == nil {
						finishSuccess(nil)
						return
					}
					continue
				}
				last, attempt := run.end()
				switch {
				case last != nil:
					outcome = attempt
					sendRunFailure(run.report(memory, outcome, last))
				case cancelledLocally(run.local):
					// A departed caller needs no failure.
					wait.stop()
				default:
					sendRunFailure(run.response())
				}
				return
			case <-keepaliveC:
				if clientConnected {
					sent, _ := reader.send(deliveryContext, frameSSEComment("STOGAS PROCESSING"))
					if sent {
						keepalive.Reset(responseKeepaliveInterval)
					} else {
						keepaliveC = nil
					}
				} else {
					keepaliveC = nil
				}
				continue
			case <-clientClosed:
				state.MarkClientStopped()
				stopDelivery()
				continue
			case next, ok := <-stream:
				if !ok {
					if !providerStopped {
						if !ingestOnly && reply != nil {
							sendHeld(0, nil, true, false)
						}
						if !ingestOnly {
							finishSuccess(nil)
						}
						return
					}
					next = stogas.StoppedCallChunk(outcome)
				}
				chunk = next
			}

			if chunk == nil {
				continue
			}
			if state.Adapter != nil {
				if err := state.Adapter.IngestChunk(state, chunk); err != nil {
					state.MarkProviderCompleted()
					bifrostErr := stogas.UpstreamProtocolError(err)
					state.BifrostError = bifrostErr
					sendStreamError(bifrostErr)
					return
				}
				wait.observe(state.LastOutputAt)
				if wait.timedOut() && clientConnected {
					finishClientTimeout()
				}
				if chunk.BifrostError == nil && state.BifrostError == nil {
					if err := stogas.ValidateStreamExecutionBeforeOutput(state); err != nil {
						state.MarkProviderCompleted()
						bifrostErr := stogas.UpstreamProtocolError(err)
						state.BifrostError = bifrostErr
						sendStreamError(bifrostErr)
						return
					}
				}
			}
			terminal := stogas.ProviderStreamTerminal(state)
			if ingestOnly {
				if terminal || chunk.BifrostError != nil {
					return
				}
				continue
			}

			if chunk.BifrostError != nil {
				state.MarkProviderCompleted()
				sendStreamError(chunk.BifrostError)
				return
			}

			// The pair that serves the stream is the one that sent its first chunk.
			if !bridgeChecked {
				bridge, bridgeChecked = stogas.NewBridgedStream(state), true
			}
			chunks, err := clientStreamChunks(bridge, chunk)
			if err != nil {
				state.MarkProviderCompleted()
				bifrostErr := stogas.UpstreamProtocolError(err)
				state.BifrostError = bifrostErr
				sendStreamError(bifrostErr)
				return
			}
			if !replyChecked {
				reply, replyChecked = stogas.NewReplyRedaction(state, replyGrowth(responseMemory)), true
			}
			if reply == nil {
				if deliver(chunk, chunks, terminal) {
					return
				}
				continue
			}
			// The client gets the chunks of a reply that a redaction changes once no later
			// chunk can change their texts (stogas.ReplyRedaction.Add).
			if failure := holdChunk(chunk, chunks); failure != nil {
				failStream(failure)
				ingestTail()
				continue
			}
			ready, err := reply.Add(chunks)
			if sendHeld(ready, err, terminal, terminal) {
				return
			}
		}
	}()

	if deliveryFailure != nil {
		s.writeBifrostError(ctx, deliveryFailure)
		reader.delivered(0)
		return nil
	}
	if deliveryStopped {
		reader.delivered(0)
		return nil
	}
	ctx.writer.Header().Set("Content-Type", "text/event-stream")
	ctx.writer.Header().Set("Cache-Control", "no-cache")
	ctx.writer.Header().Set("X-Accel-Buffering", "no")
	return reader
}

func inferenceStreamResponseLimitExceeded(current, next int) bool {
	return current < 0 || next < 0 || current > maxInferenceStreamResponseBytes-next
}

// streamEvent is an event of a provider chunk. The export keeps payload. The
// client gets client instead when it is set, and nothing for an export-only
// event.
type streamEvent struct {
	name       string
	payload    any
	client     any
	exportOnly bool
	// responses is the Responses event that payload holds, or the chunk whose Claude event a
	// Messages stream's payload holds.
	responses *schemas.BifrostResponsesStreamResponse
}

// heldChunk is a provider chunk of a held reply with the client's chunks for it, and the bytes
// that it is charged while it is held.
type heldChunk struct {
	provider *schemas.BifrostStreamChunk
	client   []*schemas.BifrostStreamChunk
	bytes    int
}

// clientStreamChunks returns the chunks that the client gets for a chunk that the state took:
// the chunk itself, or the chunks that convert it for a bridged request.
func clientStreamChunks(bridge *stogas.BridgedStream, chunk *schemas.BifrostStreamChunk) ([]*schemas.BifrostStreamChunk, error) {
	if bridge == nil {
		return []*schemas.BifrostStreamChunk{chunk}, nil
	}
	return bridge.Convert(chunk)
}

// clientStreamEvents returns the events of the client's chunks.
func clientStreamEvents(state *stogas.State, chunks []*schemas.BifrostStreamChunk, includeChatUsage bool) []streamEvent {
	model, messages := servedModel(state), usesMessages(state)
	events := make([]streamEvent, 0, len(chunks))
	for _, chunk := range chunks {
		var event streamEvent
		var ok bool
		if messages && chunk.BifrostResponsesStreamResponse != nil {
			event, ok = messagesStreamEvent(chunk.BifrostResponsesStreamResponse, model)
		} else {
			event, ok = clientStreamEvent(chunk, model, includeChatUsage)
		}
		if ok {
			events = append(events, event)
		}
	}
	return events
}

// clientStreamEvent returns the event of a chunk on the client's interface,
// unless the chunk is one that only core uses.
func clientStreamEvent(chunk *schemas.BifrostStreamChunk, model string, includeChatUsage bool) (streamEvent, bool) {
	switch {
	case chunk.BifrostChatResponse != nil:
		chat := chunk.BifrostChatResponse
		event := streamEvent{payload: publicResponsePayload(chat, model)}
		// Exports retain forced upstream usage even when the caller omits it.
		if !includeChatUsage && chat.Usage != nil {
			if len(chat.Choices) == 0 {
				event.exportOnly = true
			} else {
				filtered := *chat
				filtered.Usage = nil
				event.client = publicResponsePayload(&filtered, model)
			}
		}
		return event, true
	case chunk.BifrostResponsesStreamResponse != nil:
		payload := responsesStreamPayload(chunk.BifrostResponsesStreamResponse, model)
		return streamEvent{name: string(chunk.BifrostResponsesStreamResponse.Type), payload: payload, responses: chunk.BifrostResponsesStreamResponse}, payload != nil
	default:
		return streamEvent{}, false
	}
}

// responsesStreamPayload is a Responses event as the client gets it, or nil
// for an event that only core uses.
func responsesStreamPayload(event *schemas.BifrostResponsesStreamResponse, model string) any {
	normalized := event.WithDefaults()
	if normalized == nil {
		return nil
	}
	return publicResponsePayload(normalized, model)
}

func clientRequestedChatStreamUsage(state *stogas.State) bool {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteChat {
		return false
	}
	optionsRaw := state.Resolution.RawBody()["stream_options"]
	if len(optionsRaw) == 0 {
		return false
	}
	var options struct {
		IncludeUsage *bool `json:"include_usage"`
	}
	return json.Unmarshal(optionsRaw, &options) == nil && options.IncludeUsage != nil && *options.IncludeUsage
}

func streamMemoryCapacityError() *schemas.BifrostError {
	statusCode := http.StatusServiceUnavailable
	errorType := "service_unavailable"
	code := "gateway_capacity_exceeded"
	allowFallbacks := false
	return &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     &statusCode,
		Type:           &errorType,
		AllowFallbacks: &allowFallbacks,
		Error: &schemas.ErrorField{
			Type:    &errorType,
			Code:    &code,
			Message: "Gateway capacity is temporarily exhausted",
		},
	}
}

func providerResponseMemoryError(memory *requestMemoryLease, state *stogas.State, failure *schemas.BifrostError) *schemas.BifrostError {
	if memory == nil || !memory.responseFailed.Load() {
		return failure
	}
	failure = streamMemoryCapacityError()
	// The transport stopped reading for local capacity, so core's resulting
	// network/decode error is not evidence of an upstream service failure.
	if state != nil {
		state.BifrostError = nil
		retainResponseFailure(state, failure)
	}
	return failure
}

func requestTimeoutError() *schemas.BifrostError {
	statusCode := http.StatusGatewayTimeout
	errorType := schemas.RequestTimedOut
	code := "request_timeout"
	return &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     &statusCode,
		Type:           &errorType,
		AllowFallbacks: schemas.Ptr(false),
		Error: &schemas.ErrorField{
			Type:    &errorType,
			Code:    &code,
			Message: "The request exceeded its time limit.",
		},
	}
}

func streamEventName(include bool, eventName string) string {
	if include {
		return eventName
	}
	return ""
}

func (s *Server) notFound(ctx *requestContext) {
	s.writeError(ctx, http.StatusNotFound, map[string]any{
		"error": map[string]any{"message": "Route not found: " + ctx.request.URL.Path, "type": "invalid_request_error"},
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
		idle = s.requests.start()
	}
	var shutdowns sync.WaitGroup
	shutdownServer := func(name string, server *http.Server) {
		defer shutdowns.Done()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			if s.logger != nil {
				s.logger.Warn("%s shutdown deadline reached", name)
			}
		}
	}
	// Send GOAWAY and close public listeners immediately. Detached provider work
	// still owns its admission, and private diagnostics remain available for it.
	if s.server != nil {
		shutdowns.Add(1)
		go shutdownServer("gateway server", s.server)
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
		go shutdownServer("private readiness server", s.readinessServer)
	}
	if s.diagnosticsServer != nil {
		shutdowns.Add(1)
		go shutdownServer("private diagnostics server", s.diagnosticsServer)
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
			if s.logger != nil {
				s.logger.Warn("confidential runtime shutdown incomplete")
			}
			return
		}
	}
	if s.exports != nil {
		s.exports.Close()
	}
	if s.runtime != nil {
		runtimeClosed := make(chan struct{})
		go func() {
			if err := s.runtime.Billing().DrainFinalizations(ctx); err != nil && s.logger != nil {
				s.logger.Warn("gateway finalization drain incomplete: %s", err)
			}
			s.runtime.Close()
			close(runtimeClosed)
		}()
		select {
		case <-runtimeClosed:
		case <-ctx.Done():
			if s.logger != nil {
				s.logger.Warn("gateway runtime shutdown incomplete: %s", ctx.Err())
			}
			return
		}
	}
	if s.logger != nil {
		s.logger.Info("gateway shutdown complete")
	}
}
