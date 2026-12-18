package stogashttp

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

// webhookLease charges what outlives a request: the records of exports, and the connections to the
// receivers of exports and screening.
type webhookLease struct{ lease *requestMemoryLease }

func (l webhookLease) Grow(n int) bool { return l.lease.grow(n) }
func (l webhookLease) Release()        { l.lease.release() }
func (s *Server) newWebhookLease() webhookclient.Lease {
	return webhookLease{s.memory.newLease(requestLifetimeMemory)}
}

// Unary exports keep the provider result even when the caller stopped waiting
// or its receipt failed; the canonical event records those outcomes.
func captureUnaryResult(state *stogas.State, memory *requestMemoryLease, response *schemas.BifrostResponse, outcome *schemas.BifrostError) {
	if outcome != nil {
		captureExportError(state, outcome)
		return
	}
	if state == nil || !state.Export.Active() {
		return
	}
	// The export keeps the reply as the caller would have got it.
	payload, failure := unaryReplyPayload(state, memory, response)
	if failure != nil {
		captureExportError(state, failure)
		return
	}
	encoded, err := marshalPayload(payload)
	if err == nil {
		state.Export.Response(encoded)
		clear(encoded)
	}
}

func captureExportError(state *stogas.State, failure *schemas.BifrostError) {
	if state == nil || !state.Export.Active() {
		return
	}
	captureExportPayload(state, bifrostErrorPayload(state, failure))
}

// captureExportResponse keeps the error that the caller gets.
func captureExportResponse(state *stogas.State, response errorResponse) {
	if state == nil || !state.Export.Active() {
		return
	}
	captureExportPayload(state, clientErrorPayload(state, response.status, response.payload))
}

func captureExportPayload(state *stogas.State, payload any) {
	if state == nil || !state.Export.Active() {
		return
	}
	encoded, err := marshalPayload(payload)
	if err == nil {
		state.Export.Response(encoded)
		clear(encoded)
	}
}
