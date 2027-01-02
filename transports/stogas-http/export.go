package stogashttp

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter"
)

// exportLease counts what an export keeps, which stays until its receivers have it.
type exportLease struct{ *requestMemoryLease }

func (l exportLease) Add(bytes int) { l.count(heldByteCost * int64(bytes)) }
func (l exportLease) Release()      { l.release() }

func (a *requestMemoryAdmission) newExportLease(organization string) exporter.Lease {
	return exportLease{a.newLeaseFor(organization, exportMemory)}
}

// exportRoom is how many bytes of finished records may wait for their receivers. They cost an eighth of the budget.
func (a *requestMemoryAdmission) exportRoom() int { return int(a.budgetBytes() / 8 / heldByteCost) }

// Unary exports keep the provider result even when the caller stopped waiting
// or its receipt failed; the canonical event records those outcomes.
func captureUnaryResult(state *stogas.State, memory *requestMemoryLease, response *schemas.BifrostResponse, failure *schemas.BifrostError) {
	if !state.Export.Active() {
		return
	}
	if failure == nil {
		var reply, payload []byte
		reply, payload, failure = unaryReplyPayload(state, memory, response)
		clear(reply)
		clear(payload)
	}
	if failure != nil {
		captureExportError(state, failure)
	}
}

func captureExportError(state *stogas.State, failure *schemas.BifrostError) {
	if !state.Export.Active() {
		return
	}
	captureExportPayload(state, failurePayload(state, failure))
}

// captureExportResponse keeps the error that the caller gets.
func captureExportResponse(state *stogas.State, response errorResponse) {
	if !state.Export.Active() {
		return
	}
	captureExportPayload(state, clientErrorPayload(state, response.status, response.payload))
}

func captureExportPayload(state *stogas.State, payload any) {
	if !state.Export.Active() {
		return
	}
	encoded, err := marshalPayload(payload)
	if err == nil {
		state.Export.Error(encoded)
		clear(encoded)
	}
}
