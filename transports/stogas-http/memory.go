package stogashttp

import (
	"math/rand/v2"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
)

// What a request takes of the budget. TestRequestPreparationFitsItsMemoryCharges measures the live
// memory that these cover.
const (
	requestMemoryBudgetBytes = DefaultPayloadMemoryBudgetBytes
	// heldByteCost is the cost of a byte that a request holds, such as its body or its provider
	// body. Go lets its heap grow to twice what lives there before it collects, and the budget is
	// all of Go's memory, so a byte that stays costs two.
	heldByteCost = int64(2)
	// preparationByteCost is the cost of a byte of a body while a provider body is made of it. The
	// body, its decoded forms and the provider body then take up to ten times the body for a
	// moment. Few requests prepare at once, so this is their peak and not twice of it.
	preparationByteCost = int64(10)
	// replyByteCost is the cost of a byte of a reply, whose text and decoded form are both held.
	replyByteCost             = int64(5)
	minimumRequestWeightBytes = int64(512 * 1024)
	// usualReplyCost is the cost of a stream of a thousand tokens (providerio.Budget). A request
	// keeps it from its preparation, so that few replies need more once they run.
	usualReplyCost = int64(384 * 1024)
	// Bytes alone miss dense arrays of empty or short values, so each JSON value that is decoded
	// costs the size of the largest fixed input item. That covers every form of it that a
	// preparation holds at once, but for the objects in schemas.
	requestJSONValueBytes = int64(max(
		unsafe.Sizeof(openaiprovider.OpenAIMessage{}),
		unsafe.Sizeof(schemas.ChatMessage{}),
		unsafe.Sizeof(schemas.ResponsesMessage{}),
		unsafe.Sizeof(schemas.ChatContentBlock{}),
		unsafe.Sizeof(schemas.ResponsesMessageContentBlock{}),
	))
	// requestJSONObjectBytes is the cost of an object. Core decodes one of a schema into maps of Go, up
	// to three at once, and a content block of Claude into half a kilobyte for each of its forms.
	requestJSONObjectBytes = int64(1800)
)

// jsonCost is the cost of decoded JSON on top of preparationByteCost. That and the cost of the values
// cover the objects of most bodies. A body of little but objects costs what these do, and 8 for each
// byte, since only text takes 10.
func jsonCost(bytes int64, values, objects int) int64 {
	return max(int64(values)*requestJSONValueBytes, int64(objects)*requestJSONObjectBytes-2*bytes)
}

type memoryReservationClass uint8

const (
	requestLifetimeMemory memoryReservationClass = iota
	// scratchMemory is for the decoders of compressed replies and for snapshots of the diagnostics.
	scratchMemory
	exportMemory
	downstreamDeliveryMemory
	confidentialStateMemory
)

type requestMemoryAdmission struct {
	budget               int64
	confidentialHeadroom int64
	// Installed before serving. It only releases independently owned idle state.
	reclaim   func(needed int64) bool
	reclaimMu sync.Mutex
	// reclaimExports ends old exports and returns the bytes that it freed. It takes those of an
	// organization, or without one, of whichever organization's exports hold the most.
	reclaimExports func(organization string, needed int64) int64

	reserved     atomic.Int64
	peakReserved atomic.Int64

	requestReserved      atomic.Int64
	scratchReserved      atomic.Int64
	exportReserved       atomic.Int64
	downstreamReserved   atomic.Int64
	confidentialReserved atomic.Int64
	// What requests hold for their preparations and for their replies, as part of the classes above.
	preparingReserved atomic.Int64
	replyReserved     atomic.Int64
	// What requests hold while they wait only for the database: for their
	// logs to settle, or for closes of holds that the database may have made
	// without answering. It is part of the classes above.
	databaseWaitReserved atomic.Int64

	requestFailures      atomic.Uint64
	responseFailures     atomic.Uint64
	scratchFailures      atomic.Uint64
	exportFailures       atomic.Uint64
	downstreamFailures   atomic.Uint64
	confidentialFailures atomic.Uint64

	// The requests, connections and encrypted sessions refused because the
	// budget was full, and the latest of them in Unix nanoseconds.
	capacityRefusals    atomic.Uint64
	lastCapacityRefusal atomic.Int64

	share memoryShare
}

type requestMemoryLease struct {
	admission *requestMemoryAdmission
	parent    *requestMemoryLease
	class     memoryReservationClass
	mu        sync.Mutex
	released  atomic.Bool
	// transferred is set once another owner than the handler that took it ends a request's lease.
	transferred bool
	weight      int64
	retained    int64
	// holding is what weight stands for in a request's own lease. The weight of any other lease only
	// grows and shrinks.
	holding        requestHolding
	responseFailed atomic.Bool
	// owner is the organization whose request the lease serves, once the
	// request names one. Only a request's own lease has one.
	owner *memoryOwner
}

// requestHolding is what a request costs, by what it needs the memory for.
type requestHolding struct {
	// held is the cost of what stays while the request waits: for its body to arrive, for its place,
	// or for its provider and client.
	held int64
	// preparing is what decoding its body and making a provider body of it cost on top.
	preparing int64
	// awaited is the cost kept for a reply, and reply the cost of what has come of it.
	awaited, reply int64
	// screened is the cost of the questions to screening services, and of the reply that they are about.
	screened int64
	// values is the cost of the JSON values of its body, which each preparation decodes.
	values int64
	// prepared is set once a provider body was ready.
	prepared bool
}

// forReply is what the request costs for its reply.
func (h requestHolding) forReply() int64 { return max(h.awaited, h.reply) }

func (h requestHolding) weight() int64 {
	return max(minimumRequestWeightBytes, h.held+h.preparing+h.screened+h.forReply())
}

type requestMemoryDiagnostics struct {
	BudgetBytes int64 `json:"budgetBytes"`
	// StartBudgetBytes is the part of the budget that requests may fill before their provider calls.
	StartBudgetBytes                 int64  `json:"startBudgetBytes"`
	ConfidentialHeadroomBytes        int64  `json:"confidentialHeadroomBytes"`
	ConfidentialReservedBytes        int64  `json:"confidentialReservedBytes"`
	ConfidentialReservationFailures  uint64 `json:"confidentialReservationFailures"`
	DatabaseWaitReservedBytes        int64  `json:"databaseWaitReservedBytes"`
	DownstreamReservationFailures    uint64 `json:"downstreamReservationFailures"`
	DownstreamReservedBytes          int64  `json:"downstreamReservedBytes"`
	ExportReservationFailures        uint64 `json:"exportReservationFailures"`
	ExportReservedBytes              int64  `json:"exportReservedBytes"`
	PeakReservedBytes                int64  `json:"peakReservedBytes"`
	ProviderResponseCapacityFailures uint64 `json:"providerResponseCapacityFailures"`
	RequestReservationFailures       uint64 `json:"requestReservationFailures"`
	RequestReservedBytes             int64  `json:"requestReservedBytes"`
	ReservedBytes                    int64  `json:"reservedBytes"`
	Saturated                        bool   `json:"saturated"`
	ScratchReservationFailures       uint64 `json:"scratchReservationFailures"`
	ScratchReservedBytes             int64  `json:"scratchReservedBytes"`

	// What requests hold for their preparations and for their replies. The rest of
	// RequestReservedBytes is what they hold while they wait, or their minimum. With Go's own live
	// bytes beside ReservedBytes, they show which cost below does not fit the traffic.
	PreparingReservedBytes int64 `json:"preparingReservedBytes"`
	ReplyReservedBytes     int64 `json:"replyReservedBytes"`

	// The costs of a request's bytes, JSON values and objects, and the least that a request costs.
	HeldByteCost                   int64 `json:"heldByteCost"`
	PreparationByteCost            int64 `json:"preparationByteCost"`
	ReplyByteCost                  int64 `json:"replyByteCost"`
	JSONValueCost                  int64 `json:"jsonValueCost"`
	JSONObjectCost                 int64 `json:"jsonObjectCost"`
	MinimumRequestReservationBytes int64 `json:"minimumRequestReservationBytes"`

	// CapacityRefusals counts the requests refused because the budget was
	// full, and LastCapacityRefusedAt is the latest. Refusals that keep coming
	// mean the gateway is short of memory for its traffic, which the monitor
	// warns on.
	CapacityRefusals      uint64                 `json:"capacityRefusals"`
	LastCapacityRefusedAt *time.Time             `json:"lastCapacityRefusedAt,omitempty"`
	Share                 memoryShareDiagnostics `json:"share"`
}

// bodyMemoryWeight is what a request costs while all that it holds is a body in a buffer of bytes.
func bodyMemoryWeight(bytes int) int64 {
	return requestHolding{held: heldByteCost * int64(bytes)}.weight()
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

// startBudgetBytes is the part of the budget that requests may fill before their provider calls. The
// rest is for the replies and the later pairs of the requests that run, because a reply that ends
// for want of memory is lost and paid for, while a request that has not started is only sent again.
func (a *requestMemoryAdmission) startBudgetBytes() int64 { return a.budgetBytes() / 16 * 15 }

// acquire charges a new request for a body in a buffer of bodyBytes.
func (a *requestMemoryAdmission) acquire(bodyBytes int) (*requestMemoryLease, bool) {
	weight := bodyMemoryWeight(bodyBytes)
	if !a.reserveWithin(requestLifetimeMemory, weight, a.startBudgetBytes()) {
		return nil, false
	}
	return &requestMemoryLease{admission: a, class: requestLifetimeMemory, weight: weight,
		holding: requestHolding{held: heldByteCost * int64(bodyBytes)}}, true
}

func (a *requestMemoryAdmission) newLease(class memoryReservationClass) *requestMemoryLease {
	if a == nil {
		return nil
	}
	return &requestMemoryLease{admission: a, class: class}
}

// newRetainedLease returns a lease that pins its bytes in the request's own. A pin takes only what
// the request's weight leaves uncovered, because the charge of a reply covers most of its events,
// and it outlives the request when a slow client still reads.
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
	// A request can hold a lock that reclamation needs, so it tries once and only while no other
	// caller reclaims. A connection, a quote and an encrypted session hold none when they start.
	// They wait for their turn, and again while something was freed, because a flood of others
	// can take it first. An export ends nothing but older exports (replaceExports).
	patient, reclaimed := class == confidentialStateMemory, class == exportMemory
	for {
		current := a.reserved.Load()
		if bytes > budget || current > budget-bytes {
			if bytes <= budget && (patient || !reclaimed) && a.free(bytes, budget, patient) {
				reclaimed = true
				continue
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

// free reports whether it made some room for a reservation, or found it made.
func (a *requestMemoryAdmission) free(bytes, budget int64, patient bool) bool {
	if a.reclaim == nil {
		return false
	}
	if patient {
		a.reclaimMu.Lock()
	} else if !a.reclaimMu.TryLock() {
		return false
	}
	defer a.reclaimMu.Unlock()
	needed := a.reserved.Load() - (budget - bytes)
	return needed <= 0 || a.reclaim(needed)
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
	case scratchMemory:
		return &a.scratchReserved
	case exportMemory:
		return &a.exportReserved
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
	case scratchMemory:
		return &a.scratchFailures
	case exportMemory:
		return &a.exportFailures
	case downstreamDeliveryMemory:
		return &a.downstreamFailures
	case confidentialStateMemory:
		return &a.confidentialFailures
	default:
		panic("invalid memory reservation class")
	}
}

// update changes what a request holds and charges the difference. Only more can be refused, and a
// refusal changes nothing.
func (l *requestMemoryLease) update(change func(*requestHolding)) error {
	if l == nil || l.admission == nil {
		return errRequestMemoryCapacity
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return errRequestMemoryCapacity
	}
	holding := l.holding
	change(&holding)
	weight := max(holding.weight(), l.retained)
	if added := weight - l.weight; added > 0 {
		if err := l.admit(added, holding.prepared); err != nil {
			return err
		}
	} else {
		l.give(l.class, -added)
	}
	l.become(holding)
	l.weight = weight
	return nil
}

// become replaces the lease's holding. Callers hold l.mu.
func (l *requestMemoryLease) become(holding requestHolding) {
	l.admission.preparingReserved.Add(holding.preparing - l.holding.preparing)
	l.admission.replyReserved.Add(holding.forReply() - l.holding.forReply())
	l.holding = holding
}

// resize charges a body in buffers of bytes that arrives or waits.
func (l *requestMemoryLease) resize(bytes int) error {
	return l.update(func(h *requestHolding) { h.held, h.preparing = heldByteCost*int64(bytes), 0 })
}

// admitJSON charges the JSON values of the body, and the objects among them, before any step decodes them.
func (l *requestMemoryLease) admitJSON(values, objects int) error {
	return l.update(func(h *requestHolding) {
		h.values = jsonCost(h.held/heldByteCost, values, objects)
		h.preparing = h.values
	})
}

// prepare charges the preparation of a provider body from a request body, and the bytes that stand
// beside it meanwhile. A later pair's is on top of what the request still holds of the earlier ones.
func (l *requestMemoryLease) prepare(body, beside int) error {
	return l.update(func(h *requestHolding) {
		h.preparing = h.values + (preparationByteCost-heldByteCost)*int64(body) + heldByteCost*int64(beside)
	})
}

// hold ends a preparation. From then on the request costs what it keeps and what its reply takes,
// and nothing but a full guest refuses it more. The preparation's charge covers both. A request that
// is almost only tools can keep more than that, and a full guest leaves it with that charge.
func (l *requestMemoryLease) hold(cost int64) {
	ended := func(covered bool) error {
		return l.update(func(h *requestHolding) {
			charged := h.held + h.preparing + h.awaited
			if h.held = cost; covered {
				h.held = min(cost, charged)
			}
			h.awaited = min(usualReplyCost, max(0, charged-h.held))
			h.preparing, h.prepared = 0, true
		})
	}
	if ended(false) != nil {
		_ = ended(true)
	}
}

// ReserveResponse charges bytes of the reply and JSON values that are decoded at once.
func (l *requestMemoryLease) ReserveResponse(bytes, values int64) bool {
	if l.update(func(h *requestHolding) { h.reply += bytes*replyByteCost + values*requestJSONValueBytes }) != nil {
		l.recordResponseCapacityFailure()
		return false
	}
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
	lease := l.admission.newLease(scratchMemory)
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

// grow charges a lease that is no request's own for bytes more, or pins them in its request's.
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
	delta := min(int64(bytes), l.weight-l.retained)
	l.weight -= delta
	if l.parent != nil {
		l.parent.unpin(l.class, delta)
	} else {
		l.give(l.class, delta)
	}
}

func (l *requestMemoryLease) release() { l.reclaim() }

// charge takes bytes more for what is no request's own, such as a connection to a service of a
// customer or an export. It counts for the lease's organization, and gets no more than a request that
// has not started.
func (l *requestMemoryLease) charge(bytes int64) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return errRequestMemoryCapacity
	}
	if err := l.admit(bytes, false); err != nil {
		return err
	}
	l.weight += bytes
	return nil
}

// admit takes bytes more for a request. Until its first provider body is ready, it gets nothing
// beyond its organization's part, nor what the budget keeps for the requests that run. Callers hold
// l.mu.
func (l *requestMemoryLease) admit(bytes int64, runs bool) error {
	budget := l.admission.budgetBytes()
	switch {
	case l.class == exportMemory:
		if !l.admission.replaceExports(bytes) {
			return errRequestMemoryCapacity
		}
	case !runs:
		if !l.admission.fitsPart(l.owner, bytes) {
			return errRequestMemoryShare
		}
		budget = l.admission.startBudgetBytes()
	}
	if !l.take(bytes, budget) {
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
	l.become(requestHolding{})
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
	if l.released.Load() {
		return false
	}
	if uncovered := l.retained + bytes - l.weight; uncovered > 0 {
		if !l.take(uncovered, l.admission.budgetBytes()) {
			return false
		}
		l.weight += uncovered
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
		if unpinned := l.weight - max(l.holding.weight(), l.retained); unpinned > 0 {
			l.weight -= unpinned
			l.give(l.class, unpinned)
		}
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
	return a.databaseWaitReserved.Load() > a.startBudgetBytes()-minimumRequestWeightBytes
}

// saturated reports only that the smallest request no longer fits.
func (a *requestMemoryAdmission) saturated() bool {
	if a == nil {
		return false
	}
	return a.reserved.Load() > a.startBudgetBytes()-minimumRequestWeightBytes
}

// memoryWait is how long the client of a request that found no memory should wait. Memory frees when
// the answers of other requests end, which most do within 20 seconds. Without the spread, the clients
// of a full gateway would come back together, before any of it is free, and give up.
func memoryWait() time.Duration { return 5*time.Second + rand.N(15*time.Second) }

// refusedCapacity records what was refused because the budget was full.
func (a *requestMemoryAdmission) refusedCapacity() {
	if a != nil {
		a.capacityRefusals.Add(1)
		a.lastCapacityRefusal.Store(time.Now().UnixNano())
	}
}

func (a *requestMemoryAdmission) diagnostics() requestMemoryDiagnostics {
	out := requestMemoryDiagnostics{
		BudgetBytes: a.budgetBytes(), StartBudgetBytes: a.startBudgetBytes(),
		HeldByteCost: heldByteCost, PreparationByteCost: preparationByteCost, ReplyByteCost: replyByteCost,
		JSONValueCost: requestJSONValueBytes, JSONObjectCost: requestJSONObjectBytes, MinimumRequestReservationBytes: minimumRequestWeightBytes,
	}
	if a == nil {
		return out
	}
	if at := a.lastCapacityRefusal.Load(); at != 0 {
		refused := time.Unix(0, at).UTC()
		out.LastCapacityRefusedAt = &refused
	}
	out.CapacityRefusals = a.capacityRefusals.Load()
	out.Share = a.shareDiagnostics()
	out.ConfidentialHeadroomBytes = a.confidentialHeadroom
	out.ConfidentialReservedBytes = a.confidentialReserved.Load()
	out.ConfidentialReservationFailures = a.confidentialFailures.Load()
	out.DatabaseWaitReservedBytes = a.databaseWaitReserved.Load()
	out.DownstreamReservationFailures = a.downstreamFailures.Load()
	out.DownstreamReservedBytes = a.downstreamReserved.Load()
	out.ExportReservationFailures = a.exportFailures.Load()
	out.ExportReservedBytes = a.exportReserved.Load()
	out.PeakReservedBytes = a.peakReserved.Load()
	out.PreparingReservedBytes = a.preparingReserved.Load()
	out.ProviderResponseCapacityFailures = a.responseFailures.Load()
	out.ReplyReservedBytes = a.replyReserved.Load()
	out.RequestReservationFailures = a.requestFailures.Load()
	out.RequestReservedBytes = a.requestReserved.Load()
	out.ReservedBytes = a.reserved.Load()
	out.Saturated = a.saturated()
	out.ScratchReservationFailures = a.scratchFailures.Load()
	out.ScratchReservedBytes = a.scratchReserved.Load()
	return out
}
