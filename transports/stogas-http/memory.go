package stogashttp

import (
	"math"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
)

const (
	requestMemoryBudgetBytes = DefaultPayloadMemoryBudgetBytes
	// Admission accounting, not a count of copies: once its input is released, a
	// request kept at most four times its body in October 15 measurements.
	requestBodyReservationFactor = int64(5)
	// Until then it also holds the received body, its re-encoded JSON, Bifrost's
	// decoder copies and the provider body; complete local preparation peaked at
	// 9.05 times the body. TestRequestPreparationFitsItsMemoryCharges checks both.
	requestPreparationReservationFactor = int64(10)
	minimumRequestWeightBytes           = int64(512 * 1024)
	// Wire bytes alone miss dense arrays of empty or short values. Charge each
	// JSON value at the largest fixed input-item size before typed decoding.
	// This is admission accounting, not a bound on every Go allocation or RSS.
	requestJSONValueBytes = int64(max(
		unsafe.Sizeof(openaiprovider.OpenAIMessage{}),
		unsafe.Sizeof(schemas.ChatMessage{}),
		unsafe.Sizeof(schemas.ResponsesMessage{}),
		unsafe.Sizeof(schemas.ChatContentBlock{}),
		unsafe.Sizeof(schemas.ResponsesMessageContentBlock{}),
	))
)

type memoryReservationClass uint8

const (
	requestLifetimeMemory memoryReservationClass = iota
	streamStateMemory
	downstreamDeliveryMemory
	confidentialStateMemory
)

type requestMemoryAdmission struct {
	budget               int64
	confidentialHeadroom int64
	// Installed before serving. It only releases independently owned idle state.
	reclaim   func(needed int64) bool
	reclaimMu sync.Mutex

	reserved     atomic.Int64
	peakReserved atomic.Int64

	requestReserved      atomic.Int64
	streamStateReserved  atomic.Int64
	downstreamReserved   atomic.Int64
	confidentialReserved atomic.Int64
	// What requests hold while they wait only for the database: for their
	// logs to settle, or for closes of holds that the database may have made
	// without answering. It is part of the classes above.
	databaseWaitReserved atomic.Int64

	requestFailures      atomic.Uint64
	responseFailures     atomic.Uint64
	streamStateFailures  atomic.Uint64
	downstreamFailures   atomic.Uint64
	confidentialFailures atomic.Uint64

	// The requests refused because the budget was full, and the latest of
	// them in Unix nanoseconds.
	capacityRefusals    atomic.Uint64
	lastCapacityRefusal atomic.Int64

	share memoryShare
}

type requestMemoryLease struct {
	admission      *requestMemoryAdmission
	parent         *requestMemoryLease
	class          memoryReservationClass
	mu             sync.Mutex
	released       atomic.Bool
	transferred    bool
	weight         int64
	retained       int64
	bodyBytes      int
	structure      int64
	response       int64
	responseFailed atomic.Bool
	// owner is the organization whose request the lease serves, once the
	// request names one. Only a request's own lease has one.
	owner *memoryOwner
}

type requestMemoryDiagnostics struct {
	BudgetBytes                         int64  `json:"budgetBytes"`
	ConfidentialHeadroomBytes           int64  `json:"confidentialHeadroomBytes"`
	ConfidentialReservedBytes           int64  `json:"confidentialReservedBytes"`
	ConfidentialReservationFailures     uint64 `json:"confidentialReservationFailures"`
	DatabaseWaitReservedBytes           int64  `json:"databaseWaitReservedBytes"`
	DownstreamReservationFailures       uint64 `json:"downstreamReservationFailures"`
	DownstreamReservedBytes             int64  `json:"downstreamReservedBytes"`
	MinimumRequestReservationBytes      int64  `json:"minimumRequestReservationBytes"`
	PeakReservedBytes                   int64  `json:"peakReservedBytes"`
	ProviderResponseCapacityFailures    uint64 `json:"providerResponseCapacityFailures"`
	RequestBodyReservationFactor        int64  `json:"requestBodyReservationFactor"`
	RequestPreparationReservationFactor int64  `json:"requestPreparationReservationFactor"`
	JSONValueReservationBytes           int64  `json:"jsonValueReservationBytes"`
	RequestReservationFailures          uint64 `json:"requestReservationFailures"`
	RequestReservedBytes                int64  `json:"requestReservedBytes"`
	ReservedBytes                       int64  `json:"reservedBytes"`
	Saturated                           bool   `json:"saturated"`
	StreamStateReservationFailures      uint64 `json:"streamStateReservationFailures"`
	StreamStateReservedBytes            int64  `json:"streamStateReservedBytes"`

	// CapacityRefusals counts the requests refused because the budget was
	// full, and LastCapacityRefusedAt is the latest. Refusals that keep coming
	// mean the gateway is short of memory for its traffic, which the monitor
	// warns on.
	CapacityRefusals      uint64                 `json:"capacityRefusals"`
	LastCapacityRefusedAt *time.Time             `json:"lastCapacityRefusedAt,omitempty"`
	Share                 memoryShareDiagnostics `json:"share"`
}

func requestMemoryWeight(bodyBytes int, structure int64) int64 {
	if bodyBytes <= 0 {
		bodyBytes = 0
	}
	if structure < 0 || int64(bodyBytes) > math.MaxInt64/requestBodyReservationFactor || structure > math.MaxInt64-int64(bodyBytes)*requestBodyReservationFactor {
		return math.MaxInt64
	}
	weight := int64(bodyBytes)*requestBodyReservationFactor + structure
	if weight < minimumRequestWeightBytes {
		return minimumRequestWeightBytes
	}
	return weight
}

// requestPreparationWeight tops the request charge up to the preparation peak.
func requestPreparationWeight(bodyBytes, capacity int) int64 {
	if bodyBytes <= 0 {
		return 0
	}
	if int64(bodyBytes) > math.MaxInt64/requestPreparationReservationFactor {
		return math.MaxInt64
	}
	return max(0, int64(bodyBytes)*requestPreparationReservationFactor-requestMemoryWeight(capacity, 0))
}

func newRequestMemoryAdmission() *requestMemoryAdmission {
	return &requestMemoryAdmission{budget: requestMemoryBudgetForGoLimit(debug.SetMemoryLimit(-1))}
}

func requestMemoryBudgetForGoLimit(limit int64) int64 {
	return max(1, min(limit, requestMemoryBudgetBytes))
}

func (a *requestMemoryAdmission) budgetBytes() int64 {
	if a == nil || a.budget <= 0 {
		return requestMemoryBudgetBytes
	}
	return a.budget
}

func (a *requestMemoryAdmission) acquire(bodyBytes int) (*requestMemoryLease, bool) {
	weight := requestMemoryWeight(bodyBytes, 0)
	if !a.reserve(requestLifetimeMemory, weight) {
		return nil, false
	}
	return &requestMemoryLease{admission: a, class: requestLifetimeMemory, weight: weight, bodyBytes: bodyBytes}, true
}

func (a *requestMemoryAdmission) newLease(class memoryReservationClass) *requestMemoryLease {
	if a == nil {
		return nil
	}
	return &requestMemoryLease{admission: a, class: class}
}

// A response is already covered by the request's provider reservation. Pin its
// retained state or delivery bytes so those owners can outlive the producer
// without acquiring the same memory again when admission is full.
func (l *requestMemoryLease) newRetainedLease(class memoryReservationClass) *requestMemoryLease {
	if l == nil {
		return nil
	}
	return &requestMemoryLease{admission: l.admission, class: class, parent: l}
}

func (a *requestMemoryAdmission) reserve(class memoryReservationClass, bytes int64) bool {
	return a.reserveWithin(class, bytes, a.budgetBytes())
}

func (a *requestMemoryAdmission) reserveWithin(class memoryReservationClass, bytes, budget int64) bool {
	if a == nil || bytes < 0 {
		return false
	}
	if bytes == 0 {
		return true
	}
	reclaimed := false
	for {
		current := a.reserved.Load()
		if bytes > budget || current > budget-bytes {
			if bytes <= budget && !reclaimed && a.reclaim != nil {
				reclaimed = true
				if a.reclaimMu.TryLock() {
					// Recheck after winning reclamation: another caller may have
					// already released enough idle state for this reservation.
					needed := a.reserved.Load() - (budget - bytes)
					freed := needed <= 0 || a.reclaim(needed)
					a.reclaimMu.Unlock()
					if freed {
						continue
					}
				}
			}
			a.failureCounter(class).Add(1)
			return false
		}
		if a.reserved.CompareAndSwap(current, current+bytes) {
			a.reservedCounter(class).Add(bytes)
			a.recordPeak(current + bytes)
			return true
		}
	}
}

func (a *requestMemoryAdmission) release(class memoryReservationClass, bytes int64) {
	if a == nil || bytes <= 0 {
		return
	}
	a.reservedCounter(class).Add(-bytes)
	a.reserved.Add(-bytes)
}

func (a *requestMemoryAdmission) recordPeak(value int64) {
	for {
		peak := a.peakReserved.Load()
		if value <= peak || a.peakReserved.CompareAndSwap(peak, value) {
			return
		}
	}
}

func (a *requestMemoryAdmission) reservedCounter(class memoryReservationClass) *atomic.Int64 {
	switch class {
	case requestLifetimeMemory:
		return &a.requestReserved
	case streamStateMemory:
		return &a.streamStateReserved
	case downstreamDeliveryMemory:
		return &a.downstreamReserved
	case confidentialStateMemory:
		return &a.confidentialReserved
	default:
		panic("invalid memory reservation class")
	}
}

func (a *requestMemoryAdmission) failureCounter(class memoryReservationClass) *atomic.Uint64 {
	switch class {
	case requestLifetimeMemory:
		return &a.requestFailures
	case streamStateMemory:
		return &a.streamStateFailures
	case downstreamDeliveryMemory:
		return &a.downstreamFailures
	case confidentialStateMemory:
		return &a.confidentialFailures
	default:
		panic("invalid memory reservation class")
	}
}

// resize charges a body of bodyBytes. Only a larger body can be refused.
func (l *requestMemoryLease) resize(bodyBytes int) error {
	if l == nil || l.admission == nil {
		return errRequestMemoryCapacity
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return errRequestMemoryCapacity
	}
	weight := max(requestMemoryWeight(bodyBytes, l.structure+l.response), l.retained)
	if delta := weight - l.weight; delta > 0 {
		if err := l.admit(delta); err != nil {
			return err
		}
	} else if delta < 0 {
		l.give(l.class, -delta)
	}
	l.weight = weight
	l.bodyBytes = bodyBytes
	return nil
}

// The structure charge follows the original request lease through inference,
// including cancellation and provider draining; body resizing cannot release it.
func (l *requestMemoryLease) admitJSON(values int) error {
	if l == nil || l.admission == nil || values < 0 {
		return errRequestMemoryCapacity
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return errRequestMemoryCapacity
	}
	structure := int64(math.MaxInt64)
	if int64(values) <= math.MaxInt64/requestJSONValueBytes {
		structure = int64(values) * requestJSONValueBytes
	}
	structure = max(l.structure, structure)
	if structure > math.MaxInt64-l.response {
		return errRequestMemoryCapacity
	}
	weight := max(requestMemoryWeight(l.bodyBytes, structure+l.response), l.retained)
	if err := l.admit(weight - l.weight); err != nil {
		return err
	}
	l.structure, l.weight = structure, weight
	return nil
}

// growInput reserves bytes that the request needs before its provider call.
func (l *requestMemoryLease) growInput(bytes int64) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return errRequestMemoryCapacity
	}
	if err := l.admit(bytes); err != nil {
		return err
	}
	l.weight += bytes
	return nil
}

func (l *requestMemoryLease) ReserveResponse(bytes, values int64) (ok bool) {
	defer func() {
		if !ok {
			l.recordResponseCapacityFailure()
		}
	}()
	if l == nil || l.admission == nil || bytes < 0 || values < 0 ||
		bytes > requestMemoryBudgetBytes/requestBodyReservationFactor || values > requestMemoryBudgetBytes/requestJSONValueBytes {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return false
	}
	response := l.response + bytes*requestBodyReservationFactor + values*requestJSONValueBytes
	if response < l.response || response > math.MaxInt64-l.structure {
		return false
	}
	weight := max(requestMemoryWeight(l.bodyBytes, l.structure+response), l.retained)
	if !l.take(weight-l.weight, l.admission.budgetBytes()) {
		return false
	}
	l.response, l.weight = response, weight
	return true
}

func (l *requestMemoryLease) ReserveTemporary(bytes int64) (release func(), ok bool) {
	defer func() {
		if !ok {
			l.recordResponseCapacityFailure()
		}
	}()
	if l == nil || l.admission == nil || bytes < 0 || bytes > l.admission.budgetBytes() {
		return nil, false
	}
	lease := l.admission.newLease(streamStateMemory)
	if !lease.grow(int(bytes)) {
		return nil, false
	}
	return lease.release, true
}

// Count affected requests once, including decoder scratch admission. These
// failures can occur after dispatch and overlap the reservation-class counters.
func (l *requestMemoryLease) recordResponseCapacityFailure() {
	if l != nil && l.responseFailed.CompareAndSwap(false, true) && l.admission != nil {
		l.admission.responseFailures.Add(1)
	}
}

// grow reserves one byte for each retained or queued stream payload byte.
// Request parsing uses its separate reservation factor in resize.
func (l *requestMemoryLease) grow(bytes int) bool {
	if l == nil {
		return true
	}
	return l.growWithin(bytes, l.admission.budgetBytes())
}

func (l *requestMemoryLease) growWithin(bytes int, budget int64) bool {
	if l.admission == nil || bytes < 0 {
		return false
	}
	if bytes == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return false
	}
	delta := int64(bytes)
	if l.parent != nil {
		if !l.parent.pin(l.class, delta) {
			return false
		}
	} else if !l.take(delta, budget) {
		return false
	}
	l.weight += delta
	return true
}

func (l *requestMemoryLease) shrink(bytes int) {
	if l == nil || l.admission == nil || bytes <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return
	}
	delta := int64(bytes)
	if delta > l.weight-l.retained {
		delta = l.weight - l.retained
	}
	l.weight -= delta
	if l.parent != nil {
		l.parent.unpin(l.class, delta)
	} else {
		l.give(l.class, delta)
	}
}

func (l *requestMemoryLease) release() { l.reclaim() }

// admit takes bytes that a request needs before its provider call, unless its
// organization holds its part of the budget already. Callers hold l.mu.
func (l *requestMemoryLease) admit(bytes int64) error {
	if !l.admission.fitsPart(l.owner, bytes) {
		return errRequestMemoryShare
	}
	if !l.take(bytes, l.admission.budgetBytes()) {
		return errRequestMemoryCapacity
	}
	return nil
}

// take reserves bytes for the lease and counts them for its organization.
// Callers hold l.mu.
func (l *requestMemoryLease) take(bytes, budget int64) bool {
	if !l.admission.reserveWithin(l.class, bytes, budget) {
		return false
	}
	l.owner.add(bytes)
	return true
}

// give returns bytes of the lease that class counts. Callers hold l.mu.
func (l *requestMemoryLease) give(class memoryReservationClass, bytes int64) {
	l.admission.release(class, bytes)
	l.owner.add(-bytes)
}

// attach counts the lease for o from now on, and no longer for the bearer of a
// token that it counted for. A lease that holds nothing more counts for nobody.
func (l *requestMemoryLease) attach(o *memoryOwner) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() && l.weight == 0 {
		l.admission.detach(o)
		return
	}
	if previous := l.owner; previous != nil {
		previous.add(-l.weight)
		l.admission.detach(previous)
	}
	l.owner = o
	o.add(l.weight)
}

func (l *requestMemoryLease) countsFor(org string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.owner != nil && l.owner.id == org
}

// settle ends the lease's count for its organization once the lease holds
// nothing more. Callers hold l.mu.
func (l *requestMemoryLease) settle() {
	if o := l.owner; o != nil && l.weight == 0 && l.released.Load() {
		l.owner = nil
		l.admission.detach(o)
	}
}

// reclaim releases the lease from any goroutine and returns the bytes it gave
// back to admission. Its owner's later growth fails.
func (l *requestMemoryLease) reclaim() int64 {
	if l == nil || l.admission == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.released.CompareAndSwap(false, true) {
		return 0
	}
	freed := l.weight - l.retained
	l.weight = l.retained
	if l.parent != nil {
		l.parent.unpin(l.class, freed)
		return 0
	}
	l.give(l.class, freed)
	l.settle()
	return freed
}

func (l *requestMemoryLease) pin(class memoryReservationClass, bytes int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() || bytes > l.weight-l.retained {
		return false
	}
	l.retained += bytes
	l.admission.reservedCounter(l.class).Add(-bytes)
	l.admission.reservedCounter(class).Add(bytes)
	return true
}

func (l *requestMemoryLease) unpin(class memoryReservationClass, bytes int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.retained -= bytes
	if l.released.Load() {
		l.weight -= bytes
		l.give(class, bytes)
		l.settle()
	} else {
		l.admission.reservedCounter(class).Add(-bytes)
		l.admission.reservedCounter(l.class).Add(bytes)
	}
}

// retain transfers ownership of part of an existing reservation. The live
// request keeps its full charge until release; afterward only retained bytes
// remain, so the holder never competes for admission again. The returned
// closure retains this small lease, never the request or body.
func (l *requestMemoryLease) retain(bytes int) (func(), bool) {
	if l == nil || l.admission == nil || bytes <= 0 {
		return nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() || int64(bytes) > l.weight-l.retained {
		return nil, false
	}
	return l.retainLocked(int64(bytes)), true
}

// retainLocked retains bytes that the caller found unretained under l.mu.
func (l *requestMemoryLease) retainLocked(bytes int64) func() {
	l.retained += bytes
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.retained -= bytes
			if l.released.Load() {
				l.weight -= bytes
				l.give(l.class, bytes)
				l.settle()
			}
		})
	}
}

// keep retains all that the request itself holds after it ends, until the
// returned function runs, as waiting only for the database. A close of a hold
// that the database may have made without answering keeps it, as a log keeps
// the request's leases until it settles.
func (l *requestMemoryLease) keep() func() {
	if l == nil || l.admission == nil {
		return func() {}
	}
	l.mu.Lock()
	bytes := l.weight - l.retained
	if l.released.Load() || bytes <= 0 {
		l.mu.Unlock()
		return func() {}
	}
	release := l.retainLocked(bytes)
	l.mu.Unlock()
	waited := l.admission.awaitDatabase(bytes)
	return func() {
		waited()
		release()
	}
}

// awaitDatabase counts what the lease holds as waiting only for the database
// until the returned function runs.
func (l *requestMemoryLease) awaitDatabase() func() {
	if l == nil || l.admission == nil {
		return func() {}
	}
	l.mu.Lock()
	bytes := l.weight
	l.mu.Unlock()
	return l.admission.awaitDatabase(bytes)
}

func (a *requestMemoryAdmission) awaitDatabase(bytes int64) func() {
	if bytes <= 0 {
		return func() {}
	}
	a.databaseWaitReserved.Add(bytes)
	var once sync.Once
	return func() { once.Do(func() { a.databaseWaitReserved.Add(-bytes) }) }
}

// waitsForDatabase reports when requests that wait only for the database hold
// so much that the smallest request no longer fits. The gateway cannot serve
// until the database answers them, while other gateways may; requests that
// clients still run never count.
func (a *requestMemoryAdmission) waitsForDatabase() bool {
	if a == nil {
		return false
	}
	return a.databaseWaitReserved.Load() > a.budgetBytes()-minimumRequestWeightBytes
}

// saturated reports only when the admission budget cannot fit the smallest
// request reservation. It does not add a separate speculative headroom rule.
func (a *requestMemoryAdmission) saturated() bool {
	if a == nil {
		return false
	}
	return a.reserved.Load() > a.budgetBytes()-minimumRequestWeightBytes
}

// refusedCapacity records a request refused because the budget was full.
func (a *requestMemoryAdmission) refusedCapacity() {
	if a != nil {
		a.capacityRefusals.Add(1)
		a.lastCapacityRefusal.Store(time.Now().UnixNano())
	}
}

func (a *requestMemoryAdmission) diagnostics() requestMemoryDiagnostics {
	if a == nil {
		return requestMemoryDiagnostics{
			BudgetBytes:                         requestMemoryBudgetBytes,
			MinimumRequestReservationBytes:      minimumRequestWeightBytes,
			RequestBodyReservationFactor:        requestBodyReservationFactor,
			RequestPreparationReservationFactor: requestPreparationReservationFactor,
			JSONValueReservationBytes:           requestJSONValueBytes,
		}
	}
	var lastCapacityRefusal *time.Time
	if at := a.lastCapacityRefusal.Load(); at != 0 {
		refused := time.Unix(0, at).UTC()
		lastCapacityRefusal = &refused
	}
	return requestMemoryDiagnostics{
		BudgetBytes:                         a.budgetBytes(),
		CapacityRefusals:                    a.capacityRefusals.Load(),
		LastCapacityRefusedAt:               lastCapacityRefusal,
		Share:                               a.shareDiagnostics(),
		ConfidentialHeadroomBytes:           a.confidentialHeadroom,
		ConfidentialReservedBytes:           a.confidentialReserved.Load(),
		ConfidentialReservationFailures:     a.confidentialFailures.Load(),
		DatabaseWaitReservedBytes:           a.databaseWaitReserved.Load(),
		DownstreamReservationFailures:       a.downstreamFailures.Load(),
		DownstreamReservedBytes:             a.downstreamReserved.Load(),
		MinimumRequestReservationBytes:      minimumRequestWeightBytes,
		PeakReservedBytes:                   a.peakReserved.Load(),
		ProviderResponseCapacityFailures:    a.responseFailures.Load(),
		RequestBodyReservationFactor:        requestBodyReservationFactor,
		RequestPreparationReservationFactor: requestPreparationReservationFactor,
		JSONValueReservationBytes:           requestJSONValueBytes,
		RequestReservationFailures:          a.requestFailures.Load(),
		RequestReservedBytes:                a.requestReserved.Load(),
		ReservedBytes:                       a.reserved.Load(),
		Saturated:                           a.saturated(),
		StreamStateReservationFailures:      a.streamStateFailures.Load(),
		StreamStateReservedBytes:            a.streamStateReserved.Load(),
	}
}
