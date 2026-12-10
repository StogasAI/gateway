package billing

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

// A boot's key signs every request log row that the gateway sends to analytics, in numbered
// batches. Each row names its batch and leaf in log_batch before the gateway hashes it, so the
// leaf covers the row's own place. A batch closes at the end of each UTC minute, or once it
// holds maxLogBatchLeaves rows. The gateway stores each signed batch with its leaves through the
// database, which passes it to analytics like the rows, and Control builds a row's proof from
// them. A row's batch can close before the row reaches the database, or the row can fail to
// settle; the batch keeps its leaf either way.
//
// A row must not reach the database before a signature over its leaf, or a gateway that stops
// inside a batch would leave rows that nothing signs. The settlement worker therefore stores the
// sealed batches before each settlement call, and the call carries a head: the open batch signed
// as it stands, with the leaves that the database does not hold yet. The database stores the
// head and the call's logs in one transaction. A head is a batch with fewer leaves, so the same
// check verifies it. The sealed batch replaces its heads, and Control turns the heads of a boot
// that stopped into that boot's last batch.
//
// A signing gateway stores no row without a place in the log. A row that cannot take one fails
// its settlement, and once a batch or a head is lost the gateway settles nothing more and
// takes no new requests: its holds close without a charge when it stops.
const (
	maxLogBatchLeaves = 8192
	// Sealed batches wait here while the database is unreachable, each with at most 683 KiB
	// of encoded leaves. Beyond this, the oldest batch that is not being stored is dropped.
	maxPendingLogBatches = 32
	logBatchStoreTimeout = 5 * time.Second
)

// LogSigner signs this boot's request log batches. The confidential runtime provides one; a
// gateway without it, in development, logs rows without a batch.
type LogSigner interface {
	// NodeID is the attested node that every signed row names.
	NodeID() string
	// LogRowLeaf hashes one encoded row into its batch's tree.
	LogRowLeaf(row []byte) ([64]byte, error)
	// SignLogBatch signs the batch of these leaves and returns it as JSON without them.
	SignLogBatch(sequence uint32, openedAt, sealedAt time.Time, leaves [][64]byte) ([]byte, error)
}

type LogBatchDiagnostics struct {
	Signing bool `json:"signing"`
	// Failed says that a batch or a head was lost, so the gateway settles nothing more.
	Failed bool `json:"failed"`
	// Sequence is the number of the newest batch.
	Sequence       uint32 `json:"sequence"`
	OpenRows       int    `json:"openRows"`
	PendingBatches int    `json:"pendingBatches"`
	SignedRows     uint64 `json:"signedRows"`
	// RefusedRows counts rows that could not take a place in the log and were not stored.
	RefusedRows    uint64     `json:"refusedRows"`
	StoredBatches  uint64     `json:"storedBatches"`
	DroppedBatches uint64     `json:"droppedBatches"`
	StoredHeads    uint64     `json:"storedHeads"`
	LastFailedAt   *time.Time `json:"lastFailedAt,omitempty"`
}

type openLogBatch struct {
	sequence uint32
	openedAt time.Time
	leaves   [][64]byte
	// stored is how many of the leaves the database holds under a signed head.
	stored int
}

// pendingLogBatch is a signed batch with its leaves, as the database stores it.
type pendingLogBatch struct {
	line string
}

type logBatchState struct {
	// flush is held by the one caller that stores batches and heads, so they reach the database
	// in the order of their signatures: a batch's heads, then the sealed batch. Take it before mu.
	flush  sync.Mutex
	mu     sync.Mutex
	signer LogSigner
	// The newest batch's number. Numbers start at 1 and leave no gap: a batch opens only
	// with the row whose leaf it holds first.
	sequence uint32
	open     *openLogBatch
	// Sealed batches, oldest first. Storing the first marks it.
	pending []*pendingLogBatch
	storing *pendingLogBatch
	closed  bool
	// failed is set once a batch or a head is lost. Rows that it signed could then reach the
	// database without their signature, so settlement stops.
	failed bool
	// period is how often the open batch closes, on UTC boundaries: a minute, or less in tests.
	period time.Duration
	wake   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
	diag   LogBatchDiagnostics
}

// The database refused a batch, which another attempt cannot change.
var errLogBatchRefused = errors.New("log batch refused")

// errLogClosed refuses a row that ends after the gateway sealed its last batch.
var errLogClosed = errors.New("the request log is closed")

// errLogUnsigned ends a settlement call whose logs the database cannot hold a signature over.
var errLogUnsigned = errors.New("the request log has no signature")

// errLogHeadBusy is the database's answer while another call holds the head's batch.
var errLogHeadBusy = errors.New("log head busy")

// SetLogSigner makes the gateway sign its request log rows. Call it before serving.
func (s *Service) SetLogSigner(signer LogSigner) {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	b.signer = signer
}

// encodeSignedRow encodes a row as analytics stores it. With a signer, the row first takes the
// next place in the open batch, and its leaf joins the batch. A row that cannot take a place
// fails: after the gateway sealed its last batch (errLogClosed), when it names another node,
// after the last batch number, or when RFC 8785 cannot write it exactly, such as with an
// integer beyond 2^53.
func (s *Service) encodeSignedRow(event *RequestEvent) (string, error) {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	event.LogBatch = nil
	if b.signer == nil {
		return encodeRequestRow(event)
	}
	if b.closed {
		b.diag.RefusedRows++
		return "", errLogClosed
	}
	if event.NodeID != b.signer.NodeID() || (b.open == nil && b.sequence == math.MaxUint32) {
		b.diag.RefusedRows++
		return "", errLogUnsigned
	}
	place := LogPosition{Sequence: b.sequence + 1}
	if b.open != nil {
		place = LogPosition{Sequence: b.open.sequence, Index: uint32(len(b.open.leaves))}
	}
	event.LogBatch = &place
	row, err := encodeRequestRow(event)
	if err != nil {
		event.LogBatch = nil
		return "", err
	}
	leaf, err := b.signer.LogRowLeaf([]byte(row))
	if err != nil {
		event.LogBatch = nil
		b.diag.RefusedRows++
		return "", fmt.Errorf("%w: %w", errLogUnsigned, err)
	}
	now := time.Now()
	if b.open == nil {
		b.sequence = place.Sequence
		b.open = &openLogBatch{sequence: place.Sequence, openedAt: now}
		b.startLocked(s)
	}
	b.open.leaves = append(b.open.leaves, leaf)
	b.diag.SignedRows++
	if len(b.open.leaves) == maxLogBatchLeaves {
		b.sealLocked(now)
	}
	return row, nil
}

// placeRow gives a row its place in the signed log, as encodeSignedRow does, for a row that
// settles later. A row that takes none keeps a null log_batch, and unplaced refuses it.
func (s *Service) placeRow(event *RequestEvent) {
	if s.signsLogs() {
		_, _ = s.encodeSignedRow(event)
	}
}

// logFailed reports that the request log lost a batch or a head.
func (s *Service) logFailed() bool {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.failed
}

func (s *Service) signsLogs() bool {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.signer != nil
}

// unplaced reports a row that a signing gateway must not store: it has no place in the log.
func (s *Service) unplaced(event *RequestEvent) bool {
	return event.LogBatch == nil && s.signsLogs()
}

func (b *logBatchState) startLocked(s *Service) {
	if b.done != nil {
		return
	}
	period := b.period
	if period <= 0 {
		period = time.Minute
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.wake, b.cancel, b.done = make(chan struct{}, 1), cancel, make(chan struct{})
	go s.runLogBatches(ctx, period)
}

// sealLocked signs the open batch and queues it for the database.
func (b *logBatchState) sealLocked(now time.Time) {
	batch := b.open
	if batch == nil {
		return
	}
	b.open = nil
	// The wall clock can step back while a batch is open; a batch never closes before it opened.
	sealedAt := now
	if sealedAt.UnixMilli() < batch.openedAt.UnixMilli() {
		sealedAt = batch.openedAt
	}
	signed, err := b.signer.SignLogBatch(batch.sequence, batch.openedAt, sealedAt, batch.leaves)
	if err != nil || len(signed) < 2 || signed[len(signed)-1] != '}' {
		b.dropLocked()
		return
	}
	if len(b.pending) == maxPendingLogBatches {
		oldest := 0
		if b.pending[0] == b.storing {
			oldest = 1
		}
		b.pending = append(b.pending[:oldest], b.pending[oldest+1:]...)
		b.dropLocked()
	}
	b.pending = append(b.pending, &pendingLogBatch{line: logBatchLine(signed, batch.leaves)})
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func (b *logBatchState) dropLocked() {
	b.diag.DroppedBatches++
	b.failLocked()
}

// failLocked records a lost batch or head, which ends settlement for this boot.
func (b *logBatchState) failLocked() {
	b.failed = true
	now := time.Now().UTC()
	b.diag.LastFailedAt = &now
}

// logBatchLine adds the leaves to a signed batch: base64url without padding of the leaves in
// order, 64 bytes each.
func logBatchLine(signed []byte, leaves [][64]byte) string {
	raw := make([]byte, 0, len(leaves)*64)
	for _, leaf := range leaves {
		raw = append(raw, leaf[:]...)
	}
	return string(signed[:len(signed)-1]) + `,"leaves":"` + base64.RawURLEncoding.EncodeToString(raw) + `"}`
}

// runLogBatches seals the open batch at the end of each period, a UTC minute, and stores sealed
// batches oldest first, as the settlement worker also does before each of its calls. After a
// failed call it waits before the next, as settlement does.
func (s *Service) runLogBatches(ctx context.Context, period time.Duration) {
	b := &s.logBatches
	defer close(b.done)
	untilNext := func() time.Duration { return time.Until(time.Now().Truncate(period).Add(period)) }
	tick := time.NewTimer(untilNext())
	defer tick.Stop()
	var retryAt <-chan time.Time
	delay := retryInitialDelay
	for {
		select {
		case now := <-tick.C:
			b.mu.Lock()
			b.sealLocked(now)
			b.mu.Unlock()
			tick.Reset(untilNext())
		case <-b.wake:
		case <-retryAt:
			retryAt = nil
		case <-ctx.Done():
			return
		}
		if retryAt != nil {
			continue
		}
		b.flush.Lock()
		err := s.storeSealedBatches(ctx, s.db.pool)
		b.flush.Unlock()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			delay = retryInitialDelay
		} else {
			retryAt = time.After(retry.Jitter(delay))
			delay = min(retryMaxDelay, delay*2)
		}
	}
}

// storeSealedBatches stores the sealed batches oldest first. A batch that the database refuses
// is dropped; any other failure ends the call with that batch still first. The caller holds
// b.flush.
func (s *Service) storeSealedBatches(ctx context.Context, pool *pgxpool.Pool) error {
	b := &s.logBatches
	for {
		b.mu.Lock()
		if len(b.pending) == 0 {
			b.mu.Unlock()
			return nil
		}
		batch := b.pending[0]
		b.storing = batch
		b.mu.Unlock()
		err := s.storeLogBatch(ctx, pool, batch.line)
		refused := errors.Is(err, errLogBatchRefused) || contentError(err)
		b.mu.Lock()
		b.storing = nil
		if err == nil || refused {
			if err == nil {
				b.diag.StoredBatches++
			} else {
				b.dropLocked()
			}
			if len(b.pending) > 0 && b.pending[0] == batch {
				b.pending[0] = nil
				b.pending = b.pending[1:]
			}
		}
		b.mu.Unlock()
		if err != nil && !refused {
			return err
		}
	}
}

// logHead is the open batch signed as it stands, for one settlement call.
type logHead struct {
	open   *openLogBatch
	signed []byte
	// leaves are the batch's leaves at the signature, and first is the first that travels.
	leaves [][64]byte
	first  int
	resent bool
}

// line is the head as the database stores it: the signed batch, and its leaves from first on.
func (h *logHead) line() string {
	line := logBatchLine(h.signed, h.leaves[h.first:])
	return fmt.Sprintf(`%s,"first_leaf":%d}`, line[:len(line)-1], h.first)
}

// signLogHead prepares the signatures that a settlement call needs. Every log of the call
// has its place by then. It stores the sealed batches, and it returns the head that the call
// carries, or nil when the database already holds a signature over every placed row. A
// sealed batch that cannot be stored yet fails the call, which then runs again, so no log
// reaches the database before a signature over its leaf. The caller holds b.flush until the
// call has ended, which keeps a batch's heads ahead of the sealed batch.
func (s *Service) signLogHead(ctx context.Context) (*logHead, error) {
	b := &s.logBatches
	if err := s.storeSealedBatches(ctx, s.db.settlement); err != nil {
		return nil, err
	}
	b.mu.Lock()
	open, signer := b.open, b.signer
	if b.failed {
		b.mu.Unlock()
		return nil, errLogUnsigned
	}
	if open == nil || open.stored == len(open.leaves) {
		b.mu.Unlock()
		return nil, nil
	}
	// Later rows append beyond this length, so the head's leaves stay as they are.
	head := &logHead{open: open, leaves: open.leaves[:len(open.leaves):len(open.leaves)], first: open.stored}
	b.mu.Unlock()

	sealedAt := time.Now()
	if sealedAt.UnixMilli() < open.openedAt.UnixMilli() {
		sealedAt = open.openedAt
	}
	signed, err := signer.SignLogBatch(open.sequence, open.openedAt, sealedAt, head.leaves)
	if err != nil || len(signed) < 2 || signed[len(signed)-1] != '}' {
		b.mu.Lock()
		b.failLocked()
		b.mu.Unlock()
		return nil, errLogUnsigned
	}
	head.signed = signed
	return head, nil
}

// logHeadStored records the database's answer to a call's head: status is empty once the
// database holds it. It reports whether the call must run again with the head as changed.
// The database answers `gap` when it holds fewer leaves than this gateway counted, such as
// after its heads were moved to analytics; the head then goes again with the missing leaves.
// `busy` fails the call for another attempt. Any other answer refuses the head for good.
func (s *Service) logHeadStored(head *logHead, status string, held int) (bool, error) {
	if head == nil {
		return false, nil
	}
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case status == "":
		b.diag.StoredHeads++
		head.open.stored = len(head.leaves)
		return false, nil
	case status == "busy":
		return false, errLogHeadBusy
	case status == "gap" && held >= 0 && held < head.first && !head.resent:
		head.first, head.open.stored, head.resent = held, held, true
		return true, nil
	}
	b.failLocked()
	return false, fmt.Errorf("%w: head %s", errLogUnsigned, status)
}

func (s *Service) storeLogBatch(ctx context.Context, pool *pgxpool.Pool, line string) error {
	ctx, cancel := context.WithTimeout(ctx, logBatchStoreTimeout)
	defer cancel()
	var result string
	if err := pool.QueryRow(ctx, s.storeLogBatchQuery, line).Scan(&result); err != nil {
		return fmt.Errorf("store gateway log batch: %w", err)
	}
	if result != "stored" {
		return fmt.Errorf("%w: %s", errLogBatchRefused, result)
	}
	return nil
}

// SealLogBatches signs the open batch once every row has its place, before the boot's key is
// erased. A row after this fails; DrainFinalizations stores the sealed batches.
func (s *Service) SealLogBatches() {
	if s == nil {
		return
	}
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.sealLocked(time.Now())
}

// drainLogBatches waits until the database holds every sealed batch.
func (s *Service) drainLogBatches(ctx context.Context) error {
	s.SealLogBatches()
	b := &s.logBatches
	ticker := time.NewTicker(retryInitialDelay)
	defer ticker.Stop()
	for {
		b.mu.Lock()
		idle := len(b.pending) == 0
		b.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// closeLogBatches stops the worker. Batches that the database does not hold by then are lost.
func (s *Service) closeLogBatches() {
	b := &s.logBatches
	b.mu.Lock()
	b.closed = true
	cancel, done := b.cancel, b.done
	b.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	lost := len(b.pending)
	if b.open != nil {
		lost++
	}
	b.pending, b.open = nil, nil
	for range lost {
		b.dropLocked()
	}
}

func (s *Service) logBatchDiagnostics() LogBatchDiagnostics {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	diagnostics := b.diag
	diagnostics.Signing = b.signer != nil && !b.closed
	diagnostics.Failed = b.failed
	diagnostics.Sequence = b.sequence
	if b.open != nil {
		diagnostics.OpenRows = len(b.open.leaves)
	}
	diagnostics.PendingBatches = len(b.pending)
	return diagnostics
}
