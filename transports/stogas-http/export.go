package stogashttp

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter"
)

// exportLease charges what an export keeps, which stays until its receivers have it.
type exportLease struct{ *requestMemoryLease }

func (l exportLease) Grow(bytes int) bool { return l.charge(heldByteCost*int64(bytes)) == nil }
func (l exportLease) Release()            { l.release() }

func (a *requestMemoryAdmission) newExportLease(organization string) exporter.Lease {
	return exportLease{a.newLeaseFor(organization, exportMemory)}
}

// reclaimExports ends old exports until their cost of needed bytes is free (exporter.Engine.Reclaim).
func (s *Server) reclaimExports(organization string, needed int64) int64 {
	return heldByteCost * s.exports.Reclaim(organization, (needed+heldByteCost-1)/heldByteCost)
}

// Unary exports keep the provider result even when the caller stopped waiting
// or its receipt failed; the canonical event records those outcomes.
func captureUnaryResult(state *stogas.State, memory *requestMemoryLease, response *schemas.BifrostResponse, failure *schemas.BifrostError) {
	if failure != nil {
		captureExportError(state, failure)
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
	captureExportPayload(state, failurePayload(state, failure))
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
