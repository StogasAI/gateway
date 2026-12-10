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
// inside a batch would leave rows that nothing signs. Before each settlement call, the
// settlement worker therefore stores the sealed batches and then a head: the open batch signed
// as it stands, with the leaves that the database does not hold yet. A head is a batch with
// fewer leaves, so the same check verifies it. The sealed batch replaces its heads, and Control
// turns the heads of a boot that stopped into that boot's last batch.
const (
	maxLogBatchLeaves = 8192
	// Sealed batches wait here while the database is unreachable, each with at most 683 KiB
	// of encoded leaves. Beyond this, the oldest batch that is not being stored is dropped.
	maxPendingLogBatches = 32
	logBatchStoreTimeout = 5 * time.Second
)

// LogSigner signs this boot's request log batches. The confidential runtime provides one; a
// gateway without it logs rows without a batch.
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
	// Sequence is the number of the newest batch.
	Sequence       uint32 `json:"sequence"`
	OpenRows       int    `json:"openRows"`
	PendingBatches int    `json:"pendingBatches"`
	SignedRows     uint64 `json:"signedRows"`
	UnsignedRows   uint64 `json:"unsignedRows"`
	StoredBatches  uint64 `json:"storedBatches"`
	DroppedBatches uint64 `json:"droppedBatches"`
	StoredHeads    uint64 `json:"storedHeads"`
	// FailedHeads counts heads that did not reach the database. The logs of the settlement
	// call that followed had no signature there until the next head or the sealed batch.
	FailedHeads  uint64     `json:"failedHeads"`
	LastFailedAt *time.Time `json:"lastFailedAt,omitempty"`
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
	// period is how often the open batch closes, on UTC boundaries: a minute, or less in tests.
	period time.Duration
	wake   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
	diag   LogBatchDiagnostics
}

// The database refused a batch, which another attempt cannot change.
var errLogBatchRefused = errors.New("log batch refused")

// SetLogSigner makes the gateway sign its request log rows. Call it before serving.
func (s *Service) SetLogSigner(signer LogSigner) {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	b.signer = signer
}

// encodeSignedRow encodes a row as analytics stores it. With a signer, the row first takes the
// next place in the open batch, and its leaf joins the batch. A row stays unsigned, with a null
// log_batch, when it names another node, after the gateway drained, or when RFC 8785 cannot
// write it exactly, such as with an integer beyond 2^53.
func (s *Service) encodeSignedRow(event *RequestEvent) (string, error) {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	event.LogBatch = nil
	if b.signer == nil {
		return encodeRequestRow(event)
	}
	if b.closed || event.NodeID != b.signer.NodeID() || (b.open == nil && b.sequence == math.MaxUint32) {
		b.diag.UnsignedRows++
		return encodeRequestRow(event)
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
		b.diag.UnsignedRows++
		return encodeRequestRow(event)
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
// settles later. A row that cannot be encoded stays unsigned and fails settlement.
func (s *Service) placeRow(event *RequestEvent) {
	b := &s.logBatches
	b.mu.Lock()
	signing := b.signer != nil
	b.mu.Unlock()
	if signing {
		_, _ = s.encodeSignedRow(event)
	}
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
		b.failLocked()
		return
	}
	if len(b.pending) == maxPendingLogBatches {
		oldest := 0
		if b.pending[0] == b.storing {
			oldest = 1
		}
		b.pending = append(b.pending[:oldest], b.pending[oldest+1:]...)
		b.failLocked()
	}
	b.pending = append(b.pending, &pendingLogBatch{line: logBatchLine(signed, batch.leaves)})
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func (b *logBatchState) failLocked() {
	b.diag.DroppedBatches++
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
				b.failLocked()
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

// storeLogHead runs before a settlement call, whose logs all have their places by then. It
// stores the sealed batches and then a head of the open batch, so the database holds a
// signature over each of the call's logs before the log itself. It tries once: a failure
// leaves the logs to the next head or to the sealed batch, because a log's proof must not
// keep its hold from settling.
func (s *Service) storeLogHead(ctx context.Context) {
	b := &s.logBatches
	b.mu.Lock()
	idle := len(b.pending) == 0 && (b.open == nil || b.open.stored == len(b.open.leaves))
	b.mu.Unlock()
	if idle {
		return
	}
	b.flush.Lock()
	defer b.flush.Unlock()
	if s.storeSealedBatches(ctx, s.db.settlement) != nil {
		return
	}
	b.mu.Lock()
	open, signer := b.open, b.signer
	if open == nil || open.stored == len(open.leaves) {
		b.mu.Unlock()
		return
	}
	// Later rows append beyond this length, so the head's leaves stay as they are.
	leaves, first := open.leaves[:len(open.leaves):len(open.leaves)], open.stored
	b.mu.Unlock()

	sealedAt := time.Now()
	if sealedAt.UnixMilli() < open.openedAt.UnixMilli() {
		sealedAt = open.openedAt
	}
	result, held := "", 0
	signed, err := signer.SignLogBatch(open.sequence, open.openedAt, sealedAt, leaves)
	if err == nil && (len(signed) < 2 || signed[len(signed)-1] != '}') {
		err = errors.New("malformed signed log batch")
	}
	// The database answers `gap` when it holds fewer leaves than this gateway counted, such as
	// after its heads were moved to analytics. The head then goes again with the missing leaves.
	for attempt := 0; err == nil && attempt < 2; attempt++ {
		result, held, err = s.callStoreLogHead(ctx, logHeadLine(signed, first, leaves[first:]))
		if err != nil || result != "gap" || held < 0 || held >= first {
			break
		}
		first = held
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case err == nil && result == "stored":
		b.diag.StoredHeads++
		open.stored = len(leaves)
		return
	case err == nil && result == "gap" && held >= 0 && held < open.stored:
		open.stored = held
	}
	b.diag.FailedHeads++
	now := time.Now().UTC()
	b.diag.LastFailedAt = &now
}

// logHeadLine is a signed head as the database stores it: the batch signed at its current
// length, and its leaves from first on.
func logHeadLine(signed []byte, first int, leaves [][64]byte) string {
	line := logBatchLine(signed, leaves)
	return fmt.Sprintf(`%s,"first_leaf":%d}`, line[:len(line)-1], first)
}

func (s *Service) callStoreLogHead(ctx context.Context, line string) (string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, logBatchStoreTimeout)
	defer cancel()
	var result string
	var held int32
	if err := s.db.settlement.QueryRow(ctx, s.storeLogHeadQuery, line).Scan(&result, &held); err != nil {
		return "", 0, fmt.Errorf("store gateway log head: %w", err)
	}
	return result, int(held), nil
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
// erased. Rows after this stay unsigned; DrainFinalizations stores the sealed batches.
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
		b.failLocked()
	}
}

func (s *Service) logBatchDiagnostics() LogBatchDiagnostics {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	diagnostics := b.diag
	diagnostics.Signing = b.signer != nil && !b.closed
	diagnostics.Sequence = b.sequence
	if b.open != nil {
		diagnostics.OpenRows = len(b.open.leaves)
	}
	diagnostics.PendingBatches = len(b.pending)
	return diagnostics
}
