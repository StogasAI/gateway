package billing

import (
	"crypto/sha512"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

const (
	// Groups cover UTC minutes, the dashboard's smallest chart interval, so
	// chart totals stay exact while a repeating rejection adds at most six
	// rows a minute on each gateway.
	rejectionLogWindow = time.Minute
	// Individual rows and the counts of ended windows leave on the next tick.
	rejectionLogInterval        = time.Second
	rejectionLogIndividualLimit = 5
	// A key's first group in a minute is always kept, so a key refused for one
	// reason keeps an exact count however many other keys and organizations are
	// refused. The gateway holds at most as many groups as it caches keys,
	// about 88 MiB at 2.8 KB a group that lists 32 encryption keys.
	rejectionLogCapacity = 32768
	// A key's further groups, for another error or request shape, share less
	// room: 32 groups a key, 256 an organization and 4,096 on the gateway. So
	// no key or organization can take the room of other keys' first groups.
	rejectionLogPerKeyCapacity         = 32
	rejectionLogFurtherPerOrganization = 256
	rejectionLogFurtherCapacity        = 4096
	// Only an organization's first 32 groups in a minute send individual rows,
	// and the rest send their count alone, so one organization adds at most 160
	// individual rows a minute on each gateway.
	rejectionLogIndividualGroups = 32
	rejectionLogBatchSize        = settlementMaxRejections
)

// Rejections never retain credentials, bodies, provider text, or arbitrary labels.
type RejectionInput struct {
	PolicyVersions *LoggedPolicyVersions
	Claims         *APIKeyClaims
	RequestID      string
	RequestType    string
	// Interface is the interface that the client called, where RequestType names another
	// (EventInput.Interface).
	Interface      string
	Code           string
	StatusCode     int
	RefusedBy      RefusedBy
	CreatedAt      time.Time
	NodeID         string
	GatewayVersion string
	Transport      string
	KeyExchange    string
	ClientCountry  string
	// Token is what the request carried in place of the key's secret, or nil.
	Token *TokenCredential
	// EncryptionKeyIDs are the roots the request needs, and
	// MissingEncryptionKeyIDs those that it did not send and whose pairs left
	// its plan for that.
	EncryptionKeyIDs, MissingEncryptionKeyIDs []string
	// RequestedModels, UserAgent, TraceID and SkippedCandidates go only to the
	// rejection's own row, never to a count, so groups never split by them.
	RequestedModels    []string
	UserAgent, TraceID string
	SkippedCandidates  []SkippedCandidate
}

// windowed names a key or an organization in one window.
type windowed struct {
	id     string
	window int64
}

type rejectionLogKey struct {
	keyID, requestInterface, code, transport, keyExchange, clientCountry string
	// A group's row names one member and one way of proving the key.
	member, authentication, workloadIdentity string
	refusedBy                                RefusedBy
	stream                                   bool
	status                                   int
	window                                   int64
	versions, roots                          [64]byte
}

type RejectionLogDiagnostics struct {
	PendingGroups    int        `json:"pendingGroups"`
	OldestPendingAt  *time.Time `json:"oldestPendingAt,omitempty"`
	RecordedRequests uint64     `json:"recordedRequests"`
	StoredRequests   uint64     `json:"storedRequests"`
	DroppedRequests  uint64     `json:"droppedRequests"`
	LastDroppedAt    *time.Time `json:"lastDroppedAt,omitempty"`
}

type rejectionLogRequest struct {
	id, at, trace, userAgent string
	models                   []string
	skipped                  []SkippedCandidate
	// The row's place in the signed log, given when the rejection arrived.
	place *LogPosition
}

type rejectionLogGroup struct {
	// RequestEvent counts only repeats beyond the individual allowance.
	RequestEvent
	// The export of the first repeat, whose request ID the count keeps. It
	// leaves with the count.
	export RejectionExport
	// The count's row has its place in the signed log: it took it when the
	// window ended, or when the gateway closed while an export waited for it.
	placed bool
	// Individual rows not yet handed to settlement, and how many the window
	// has recorded. They leave at once; only the count waits for the window
	// to end.
	individual []rejectionLogRequest
	recorded   int
	// When the oldest row in individual arrived.
	queuedAt time.Time
	// The group is not its key's first in the window.
	further bool
}

type rejectionLogBuffer struct {
	mu     sync.Mutex
	groups map[rejectionLogKey]*rejectionLogGroup
	// Groups of each key and organization in a window, and further groups.
	perKey, perOrganization, furtherPerOrganization map[windowed]int
	further                                         int
	// The batch being settled.
	pendingAt     time.Time
	pendingGroups int
	diagnostics   RejectionLogDiagnostics
	stop          chan struct{}
	done          chan struct{}
	closed        bool
}

// NewRejectionEvent gives authenticated pre-authorization failures the same
// customer-visible representation in telemetry and optional content exports.
// Rejections share records, so none keeps a request's session ID or metadata,
// and only a rejection's own row keeps the models it asked for, its user agent,
// its trace ID and its skipped candidates.
func NewRejectionEvent(input RejectionInput) RequestEvent {
	at := input.CreatedAt.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	stamp := RecordTime(at)
	zero := ZeroChargeUSD
	requestInterface, stream := requestShape(input.Interface, input.RequestType)
	return RequestEvent{
		Interface: requestInterface, Stream: stream, RequestedModels: []string{},
		SchemaVersion: RequestLogSchemaVersion,
		RequestID:     input.RequestID, CreatedAt: stamp, LastRequestAt: stamp, RequestCount: 1,
		PolicyVersions: input.PolicyVersions,
		APIKeyID:       input.Claims.KeyID, OrganizationID: input.Claims.OrganizationID,
		MemberID: input.Token.member(input.Claims), MemberFolderID: input.Claims.MemberFolderID,
		Authentication: input.Token.Authentication(), WorkloadIdentityID: input.Token.workloadIdentity(),
		Metadata: map[string]string{}, Transport: input.Transport, KeyExchange: input.KeyExchange,
		ClientCountry:           input.ClientCountry,
		EncryptionKeyIDs:        orEmpty(input.EncryptionKeyIDs),
		MissingEncryptionKeyIDs: orEmpty(input.MissingEncryptionKeyIDs),
		ReportOnlyRules:         []ReportOnlyRule{},
		SkippedCandidates:       []SkippedCandidate{},
		GatewayError:            &EventError{NormalizeStogasErrorCode(input.Code, input.StatusCode), input.StatusCode, input.RefusedBy},
		ProviderAttempts:        []ProviderAttempt{},
		Usage: RequestUsage{Meters: EventMeters{}, UpstreamCostUSD: ZeroChargeUSD, BilledCostUSD: ZeroChargeUSD,
			CacheReadSavingsUSD: &zero, CacheWriteOverheadUSD: &zero},
		NodeID: input.NodeID, GatewayVersion: input.GatewayVersion,
	}
}

// RejectionExport is a rejected request's export. It leaves with the row that
// holds the rejection, so a caller cannot make the gateway send more records
// than the request log shows. Finish or Discard runs once, outside the
// buffer's lock.
type RejectionExport interface {
	Finish(row RequestEvent)
	Discard()
}

type countExport struct {
	export RejectionExport
	row    RequestEvent
}

// RecordRejection reports whether the rejection keeps a row of its own, with
// its request ID. Later ones in its group only add to the group's count, and
// a full buffer drops them. An export leaves at once with a row of its own.
// The first repeat's leaves with the count when the minute ends; the other
// repeats' are discarded, as are dropped rejections'.
func (s *Service) RecordRejection(input RejectionInput, export RejectionExport) bool {
	kept, row := s.recordRejection(input, &export)
	if export != nil {
		if row != nil {
			export.Finish(*row)
		} else {
			export.Discard()
		}
	}
	return kept
}

// recordRejection returns the rejection's own row when it keeps one and has
// an export, and clears the export when its group holds it for the count.
func (s *Service) recordRejection(input RejectionInput, export *RejectionExport) (bool, *RequestEvent) {
	if s == nil || input.Claims == nil || input.RequestID == "" || input.StatusCode < 400 || input.StatusCode > 599 {
		return false, nil
	}
	// PostgreSQL holds no such key, so settlement would store nothing.
	if s.unknownKeys.get(input.Claims.KeyID, nil, time.Now()) != nil {
		return false, nil
	}
	input.Code = NormalizeStogasErrorCode(input.Code, input.StatusCode)
	b := &s.rejectionLogs
	b.mu.Lock()
	defer b.mu.Unlock()
	b.diagnostics.RecordedRequests++
	if b.closed {
		b.recordDropped(1)
		return false, nil
	}
	if b.groups == nil {
		b.allocate()
		b.stop, b.done = make(chan struct{}), make(chan struct{})
		go s.runRejectionLogs()
	}
	now := time.Now().UTC()
	at := input.CreatedAt.UTC()
	if at.IsZero() {
		at = now
	}
	var versions [64]byte
	if input.PolicyVersions != nil {
		raw, _ := json.Marshal(input.PolicyVersions)
		versions = sha512.Sum512(raw)
	}
	var roots [64]byte
	if len(input.EncryptionKeyIDs)+len(input.MissingEncryptionKeyIDs) > 0 {
		roots = sha512.Sum512([]byte(strings.Join(input.EncryptionKeyIDs, ",") + ";" + strings.Join(input.MissingEncryptionKeyIDs, ",")))
	}
	requestInterface, stream := requestShape(input.Interface, input.RequestType)
	key := rejectionLogKey{
		input.Claims.KeyID, requestInterface, input.Code, input.Transport, input.KeyExchange, input.ClientCountry,
		input.Token.member(input.Claims), input.Token.Authentication(), input.Token.workloadIdentity(),
		input.RefusedBy, stream, input.StatusCode, at.Truncate(rejectionLogWindow).Unix(), versions, roots,
	}
	stamp := RecordTime(at)
	group := b.groups[key]
	if group == nil {
		keyWindow := windowed{input.Claims.KeyID, key.window}
		organization := windowed{input.Claims.OrganizationID, key.window}
		further := b.perKey[keyWindow] > 0
		if len(b.groups) >= rejectionLogCapacity || b.perKey[keyWindow] >= rejectionLogPerKeyCapacity ||
			further && (b.further >= rejectionLogFurtherCapacity || b.furtherPerOrganization[organization] >= rejectionLogFurtherPerOrganization) {
			b.recordDropped(1)
			return false, nil
		}
		group = &rejectionLogGroup{RequestEvent: NewRejectionEvent(input), further: further}
		group.RequestCount = 0
		if b.perOrganization[organization] >= rejectionLogIndividualGroups {
			group.recorded = rejectionLogIndividualLimit
		}
		b.groups[key] = group
		b.perKey[keyWindow]++
		b.perOrganization[organization]++
		if further {
			b.further++
			b.furtherPerOrganization[organization]++
		}
	}
	if group.recorded < rejectionLogIndividualLimit {
		group.recorded++
		if len(group.individual) == 0 {
			group.queuedAt = now
		}
		// The row that nextBatch sends takes its place in the signed log now, so
		// its export carries the row that analytics stores.
		request := rejectionLogRequest{
			id: input.RequestID, at: stamp, trace: input.TraceID, userAgent: input.UserAgent,
			models: orEmpty(input.RequestedModels), skipped: orEmpty(input.SkippedCandidates),
		}
		row := group.individualRow(request)
		s.placeRow(&row)
		request.place = row.LogBatch
		group.individual = append(group.individual, request)
		if *export == nil {
			return true, nil
		}
		return true, &row
	}
	if group.RequestCount == ^uint32(0) {
		b.recordDropped(1)
		return false, nil
	}
	if group.RequestCount == 0 {
		group.RequestID, group.CreatedAt, group.LastRequestAt = input.RequestID, stamp, stamp
		group.export, *export = *export, nil
	}
	group.RequestCount++
	if stamp > group.LastRequestAt {
		group.LastRequestAt = stamp
	}
	if stamp < group.CreatedAt {
		group.CreatedAt = stamp
	}
	return false, nil
}

func (b *rejectionLogBuffer) allocate() {
	b.groups = make(map[rejectionLogKey]*rejectionLogGroup)
	b.perKey, b.perOrganization, b.furtherPerOrganization = make(map[windowed]int), make(map[windowed]int), make(map[windowed]int)
}

// release returns a sent group's places to its key and organization.
func (b *rejectionLogBuffer) release(key rejectionLogKey, group *rejectionLogGroup) {
	organization := windowed{group.OrganizationID, key.window}
	decrement(b.perKey, windowed{key.keyID, key.window})
	decrement(b.perOrganization, organization)
	if group.further {
		b.further--
		decrement(b.furtherPerOrganization, organization)
	}
}

func decrement(counts map[windowed]int, id windowed) {
	if counts[id]--; counts[id] == 0 {
		delete(counts, id)
	}
}

func (b *rejectionLogBuffer) recordDropped(count uint64) {
	b.diagnostics.DroppedRequests += count
	now := time.Now().UTC()
	b.diagnostics.LastDroppedAt = &now
}

func (b *rejectionLogBuffer) snapshot() RejectionLogDiagnostics {
	b.mu.Lock()
	defer b.mu.Unlock()
	result := b.diagnostics
	result.PendingGroups = len(b.groups) + b.pendingGroups
	now := time.Now()
	oldest := b.pendingAt
	for key, group := range b.groups {
		if at := group.readyAt(key, now); !at.IsZero() && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
	}
	if !oldest.IsZero() {
		result.OldestPendingAt = &oldest
	}
	return result
}

// readyAt reports when the group's oldest row that waits for settlement could
// first be sent, or zero when none waits. A count waits for its window to end.
// A group opened after its window ended holds individual rows until it leaves,
// so its age follows their arrival.
func (g *rejectionLogGroup) readyAt(key rejectionLogKey, now time.Time) time.Time {
	if len(g.individual) > 0 {
		return g.queuedAt
	}
	if ended := time.Unix(key.window, 0).Add(rejectionLogWindow); g.RequestCount > 0 && !ended.After(now) {
		return ended
	}
	return time.Time{}
}

// individualRow is the row of one rejection that keeps its own row.
func (g *rejectionLogGroup) individualRow(request rejectionLogRequest) RequestEvent {
	row := g.RequestEvent
	row.RequestID, row.CreatedAt, row.LastRequestAt, row.RequestCount = request.id, request.at, request.at, 1
	row.RequestedModels, row.UserAgent = request.models, request.userAgent
	row.TraceID, row.SkippedCandidates, row.LogBatch = request.trace, request.skipped, request.place
	return row
}

// placeCount gives the group's count row its place in the signed log, once.
func (s *Service) placeCount(group *rejectionLogGroup) {
	if !group.placed {
		group.placed = true
		s.placeRow(&group.RequestEvent)
	}
}

// nextBatch returns the rows to settle and the exports of its counts. A count's
// row takes its place in the signed log as it leaves.
func (s *Service) nextBatch(now time.Time, closing bool) ([]RequestEvent, []countExport) {
	b := &s.rejectionLogs
	b.mu.Lock()
	defer b.mu.Unlock()
	current := now.Truncate(rejectionLogWindow).Unix()
	var batch []RequestEvent
	var exports []countExport
	for key, group := range b.groups {
		ended := closing || key.window < current
		rows := len(group.individual)
		if ended && group.RequestCount > 0 {
			rows++
		}
		if rows > 0 && len(batch)+rows > rejectionLogBatchSize {
			break
		}
		if at := group.readyAt(key, now); !at.IsZero() && (b.pendingAt.IsZero() || at.Before(b.pendingAt)) {
			b.pendingAt = at
		}
		for _, request := range group.individual {
			batch = append(batch, group.individualRow(request))
		}
		group.individual = nil
		if !ended {
			continue
		}
		if group.RequestCount > 0 {
			s.placeCount(group)
			batch = append(batch, group.RequestEvent)
			if group.export != nil {
				exports = append(exports, countExport{group.export, group.RequestEvent})
			}
		}
		if rows > 0 {
			b.pendingGroups++
		}
		delete(b.groups, key)
		b.release(key, group)
		if len(batch) == rejectionLogBatchSize {
			break
		}
	}
	return batch, exports
}

func (s *Service) runRejectionLogs() {
	b := &s.rejectionLogs
	defer close(b.done)
	ticker := time.NewTicker(rejectionLogInterval)
	defer ticker.Stop()
	closing := false
	for {
		if !closing {
			select {
			case <-ticker.C:
			case <-b.stop:
				closing = true
			}
		}
		for {
			batch, exports := s.nextBatch(time.Now(), closing)
			if len(batch) == 0 {
				break
			}
			// Exports follow the rows that settlement receives, as a row of
			// its own leaves with its request.
			for _, count := range exports {
				count.export.Finish(count.row)
			}
			stored := s.settleRejections(batch)
			b.mu.Lock()
			for i, event := range batch {
				if stored[i] {
					b.diagnostics.StoredRequests += uint64(event.RequestCount)
				} else {
					b.recordDropped(uint64(event.RequestCount))
				}
			}
			b.pendingAt, b.pendingGroups = time.Time{}, 0
			b.mu.Unlock()
		}
		if closing {
			return
		}
	}
}

// CloseRejectionLogs refuses new rejections, gives each count's row its place
// in the signed log, and sends the counts' exports, which can no longer change,
// so that they leave before the exporter closes. DrainFinalizations stores the
// rows.
func (s *Service) CloseRejectionLogs() {
	if s != nil {
		s.stopRejectionLogs()
	}
}

// stopRejectionLogs refuses new rejections, sends the counts' exports, and
// returns a channel that closes once every buffered rejection is settled, or
// nil when none were recorded.
func (s *Service) stopRejectionLogs() <-chan struct{} {
	b := &s.rejectionLogs
	var exports []countExport
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		// No count changes after this, so each count's row takes its place in
		// the signed log now, while the boot's key can still sign its batch.
		for _, group := range b.groups {
			if group.RequestCount > 0 {
				s.placeCount(group)
			}
			if group.export != nil {
				exports = append(exports, countExport{group.export, group.RequestEvent})
				group.export = nil
			}
		}
		if b.stop != nil {
			close(b.stop)
		}
	}
	done := b.done
	b.mu.Unlock()
	for _, count := range exports {
		count.export.Finish(count.row)
	}
	return done
}
