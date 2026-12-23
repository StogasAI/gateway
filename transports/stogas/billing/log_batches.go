package billing

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"
)

// A boot's key signs every request log row that the gateway sends to analytics. Rows take
// numbered places in batches: each row names its batch and leaf in log_batch before the gateway
// hashes it, so the leaf covers the row's own place. A batch ends when it holds
// maxLogBatchLeaves or logBatchSpan after it opened, and the next row opens another.
//
// A row must not reach the database before a signature over its leaf, or a gateway that stops
// would leave rows that nothing signs. Every settlement call therefore carries a head for each
// batch with leaves that the database has no signature over: the batch signed as it stands,
// with those leaves. The database writes the heads and the call's logs to the analytics outbox
// in one transaction, so a row reaches analytics only with a signature over it. A head is a
// batch with fewer leaves, so the same check verifies it, and analytics keeps the newest head
// of each batch.
//
// Heads carry the three signatures that take a millisecond together. A batch that ended is
// signed once more, with the hash-based signature as well, so its rows can be proven for as
// long as anyone keeps them. That one takes about half a second of a processor and 40 KB, too
// much for each call, so it is made beside the calls, and the next call carries it, or a call of
// its own. Until then, and for good when the gateway stops without a shutdown, the batch keeps
// its last head.
//
// A row can fail to settle; its batch keeps the leaf either way. The gateway keeps a batch's
// leaves until the database holds the batch's last signature, so a database that does not answer
// costs 64 bytes for each row that waits, beside the row itself.
//
// Signing fails only when the boot's key is gone or broken, and the database refuses a head
// only when it is malformed or names a boot that is not registered. Another attempt changes
// neither, so the gateway then settles nothing more and takes no new requests: its holds close
// without a charge when it stops. A database that does not answer is not such a failure: the
// call runs again with new heads, as settlement does without them.
const (
	// Control rebuilds a row's path to the root from every leaf of its batch, so the size
	// bounds what one proof reads: 512 KiB of leaves, and a path of 13 hashes.
	maxLogBatchLeaves = 8192
	// A row waits for the last signature of its batch about this long at most. A shorter span
	// stores more of them: a gateway with little traffic signs 144 batches a day, 5 MB.
	logBatchSpan = 10 * time.Minute
	// One call carries at most this many heads, each at most 1 MiB of text. More wait only
	// after the database did not answer while more than 65,536 rows ended.
	maxCallLogHeads = 8
)

// LogSigner signs this boot's request log batches. The confidential runtime provides one; a
// gateway without it, in development, logs rows without a batch.
type LogSigner interface {
	// NodeID is the attested node that every signed row names.
	NodeID() string
	// LogRowLeaf hashes one encoded row into its batch's tree.
	LogRowLeaf(row []byte) ([64]byte, error)
	// SignLogBatch signs the batch of these leaves and returns it as JSON without them. A lasting
	// signature has the hash-based part as well.
	SignLogBatch(sequence uint32, openedAt, sealedAt time.Time, leaves [][64]byte, lasting bool) ([]byte, error)
}

type LogBatchDiagnostics struct {
	Signing bool `json:"signing"`
	// Failed says that a head could not be signed or was refused, so the gateway settles
	// nothing more.
	Failed bool `json:"failed"`
	// Sequence is the number of the newest batch.
	Sequence uint32 `json:"sequence"`
	OpenRows int    `json:"openRows"`
	// UnsentRows counts the rows that the database holds no signature over yet, and
	// UnsentBatches the batches that hold them.
	UnsentRows    int `json:"unsentRows"`
	UnsentBatches int `json:"unsentBatches"`
	// EndedBatches counts the batches that take no more rows and whose last signature the
	// database does not hold yet.
	EndedBatches int    `json:"endedBatches"`
	SignedRows   uint64 `json:"signedRows"`
	// RefusedRows counts rows that could not take a place in the log and were not stored.
	RefusedRows  uint64     `json:"refusedRows"`
	StoredHeads  uint64     `json:"storedHeads"`
	LastFailedAt *time.Time `json:"lastFailedAt,omitempty"`
	// LastFailure names what ended signing: `sign`, or the database's refusal of a head.
	LastFailure string `json:"lastFailure,omitempty"`
}

type logBatch struct {
	sequence uint32
	openedAt time.Time
	// end ends the batch at the end of its span.
	end    *time.Timer
	leaves [][64]byte
	// stored is how many of the leaves the database holds under a signed head.
	stored int
	// last is the batch as signed for good, once it ended.
	last []byte
}

// waits reports whether the database lacks something of the batch that a call can carry.
func (batch *logBatch) waits() bool { return batch.last != nil || batch.stored < len(batch.leaves) }

type logBatchState struct {
	// signing is held for reading while a batch is signed, so SignLastLogHeads, which writes,
	// runs after every other signature and before the key is erased. Take it before mu.
	signing sync.RWMutex
	mu      sync.Mutex
	signer  LogSigner
	// The newest batch's number. Numbers start at 1 and leave no gap: a batch opens only
	// with the row whose leaf it holds first.
	sequence uint32
	// open takes the next row. A batch that ends leaves it.
	open *logBatch
	// batches holds each batch from its opening until the database has its last signature,
	// oldest first.
	batches []*logBatch
	closed  bool
	// failed is set once a head cannot be signed or stored. Rows could then reach the database
	// without their signature, so settlement stops.
	failed bool
	// span replaces logBatchSpan in tests.
	span time.Duration
	diag LogBatchDiagnostics
}

// errLogClosed refuses a row that ends after the gateway signed its last heads.
var errLogClosed = errors.New("the request log is closed")

// errLogUnsigned ends a settlement call whose logs the database cannot hold a signature over.
var errLogUnsigned = errors.New("the request log has no signature")

// errLogFailed refuses a row once no head can be signed or stored for the rest of the boot.
var errLogFailed = fmt.Errorf("%w: signing ended for this boot", errLogUnsigned)

// SetLogSigner makes the gateway sign its request log rows. Call it before serving.
func (s *Service) SetLogSigner(signer LogSigner) {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	b.signer = signer
}

// encodeSignedRow encodes a row as analytics stores it. With a signer, the row first takes the
// next place in the open batch, and its leaf joins the batch. A row that cannot take a place
// fails: after the gateway signed its last heads (errLogClosed), after a head failed
// (errLogFailed), since no head can then cover the row, when it names another node, after the
// last batch number, or when RFC 8785 cannot write it exactly, such as with an integer beyond
// 2^53.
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
	if b.failed {
		b.diag.RefusedRows++
		return "", errLogFailed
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
	if b.open == nil {
		b.sequence = place.Sequence
		batch := &logBatch{sequence: place.Sequence, openedAt: time.Now()}
		batch.end = time.AfterFunc(cmp.Or(b.span, logBatchSpan), func() { s.endLogBatch(batch) })
		b.open = batch
		b.batches = append(b.batches, batch)
	}
	batch := b.open
	batch.leaves = append(batch.leaves, leaf)
	b.diag.SignedRows++
	if len(batch.leaves) == maxLogBatchLeaves {
		batch.end.Stop()
		b.open = nil
		go s.finishLogBatch(batch)
	}
	return row, nil
}

// endLogBatch ends the batch at the end of its span.
func (s *Service) endLogBatch(batch *logBatch) {
	b := &s.logBatches
	b.mu.Lock()
	open := b.open == batch
	if open {
		b.open = nil
	}
	b.mu.Unlock()
	if open {
		s.finishLogBatch(batch)
	}
}

// finishLogBatch signs a batch that ended for good and has the signature stored.
func (s *Service) finishLogBatch(batch *logBatch) {
	b := &s.logBatches
	b.signing.RLock()
	defer b.signing.RUnlock()
	b.mu.Lock()
	signer, done := b.signer, b.failed || batch.last != nil
	b.mu.Unlock()
	if done {
		return
	}
	signed, err := signHead(signer, batch, batch.leaves, true)
	b.mu.Lock()
	if err != nil {
		b.failLocked("sign")
	} else {
		batch.last = signed
	}
	b.mu.Unlock()
	s.wakeSettlements()
}

// placeRow gives a row its place in the signed log, as encodeSignedRow does, for a row that
// settles later. A row that takes none keeps a null log_batch, and unplaced refuses it.
func (s *Service) placeRow(event *RequestEvent) {
	if s.signsLogs() {
		_, _ = s.encodeSignedRow(event)
	}
}

// logFailed reports that a head could not be signed or stored.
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

// failLocked records why no head can cover the rows that wait, which ends settlement for this
// boot.
func (b *logBatchState) failLocked(failure string) {
	b.failed = true
	now := time.Now().UTC()
	b.diag.LastFailedAt = &now
	b.diag.LastFailure = failure
}

// logHead is one batch signed as it stands, for one settlement call. The last one of a batch is
// signed for good, and carries no leaves when the database has them all under earlier heads.
type logHead struct {
	batch  *logBatch
	signed []byte
	last   bool
	// leaves are the batch's leaves at the signature, and first is the first that travels.
	leaves [][64]byte
	first  int
}

// line is the head as analytics stores it: the signed batch, its leaves from first on as
// base64url without padding, 64 bytes each, and first.
func (h *logHead) line() []byte {
	raw := make([]byte, 0, (len(h.leaves)-h.first)*64)
	for _, leaf := range h.leaves[h.first:] {
		raw = append(raw, leaf[:]...)
	}
	line := append([]byte{}, h.signed[:len(h.signed)-1]...)
	line = append(line, `,"leaves":"`...)
	line = base64.RawURLEncoding.AppendEncode(line, raw)
	return fmt.Appendf(line, `","first_leaf":%d}`, h.first)
}

// signHead signs the batch over the leaves that it holds now. A batch's signature is never
// dated before the batch opened, also when the wall clock stepped back since.
func signHead(signer LogSigner, batch *logBatch, leaves [][64]byte, lasting bool) ([]byte, error) {
	signedAt := time.Now()
	if signedAt.UnixMilli() < batch.openedAt.UnixMilli() {
		signedAt = batch.openedAt
	}
	signed, err := signer.SignLogBatch(batch.sequence, batch.openedAt, signedAt, leaves, lasting)
	if err != nil {
		return nil, err
	}
	if len(signed) < 2 || signed[len(signed)-1] != '}' {
		return nil, errors.New("the signed batch is not a JSON object")
	}
	return signed, nil
}

// signLogHeads returns the heads that the next settlement call carries, oldest batch first: one
// for each batch with leaves that the database has no signature over, and the last one of each
// batch that was signed for good. Every log of the call has its place by then, so the heads
// cover it. more says that further batches wait, whose heads must be stored before any log.
func (s *Service) signLogHeads() (heads []*logHead, more bool, err error) {
	b := &s.logBatches
	b.signing.RLock()
	defer b.signing.RUnlock()
	b.mu.Lock()
	if b.failed {
		b.mu.Unlock()
		return nil, false, errLogUnsigned
	}
	signer := b.signer
	for _, batch := range b.batches {
		if !batch.waits() {
			continue
		}
		if more = len(heads) == maxCallLogHeads; more {
			break
		}
		// Later rows append beyond this length, so the head's leaves stay as they are.
		leaves := batch.leaves[:len(batch.leaves):len(batch.leaves)]
		heads = append(heads, &logHead{batch: batch, signed: batch.last, last: batch.last != nil, leaves: leaves, first: batch.stored})
	}
	b.mu.Unlock()
	for _, head := range heads {
		if head.last {
			continue
		}
		if head.signed, err = signHead(signer, head.batch, head.leaves, false); err != nil {
			b.mu.Lock()
			b.failLocked("sign")
			b.mu.Unlock()
			return nil, false, errLogUnsigned
		}
	}
	return heads, more, nil
}

// logHeadsStored records the database's answer to a call's heads. refusal is empty once the
// database holds them, and otherwise names why it refused them, which no other attempt changes.
func (s *Service) logHeadsStored(heads []*logHead, refusal string) error {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	if refusal != "" {
		b.failLocked(refusal)
		return fmt.Errorf("%w: head %s", errLogUnsigned, refusal)
	}
	for _, head := range heads {
		head.batch.stored = len(head.leaves)
		b.diag.StoredHeads++
		if head.last {
			b.batches = slices.DeleteFunc(b.batches, func(batch *logBatch) bool { return batch == head.batch })
		}
	}
	return nil
}

// lastHeadsWait reports whether a batch that was signed for good is not stored yet.
func (s *Service) lastHeadsWait() bool {
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.failed && slices.ContainsFunc(b.batches, func(batch *logBatch) bool { return batch.last != nil })
}

// SignLastLogHeads ends the open batch and signs every batch that is not signed for good yet,
// once every row has its place and before the boot's key is erased. A row after this fails, and
// the settlement calls that remain carry these signatures.
func (s *Service) SignLastLogHeads() {
	if s == nil {
		return
	}
	b := &s.logBatches
	defer s.wakeSettlements()
	b.signing.Lock()
	defer b.signing.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open != nil {
		b.open.end.Stop()
	}
	b.closed, b.open = true, nil
	if b.failed {
		return
	}
	for _, batch := range b.batches {
		if batch.last != nil {
			continue
		}
		signed, err := signHead(b.signer, batch, batch.leaves, true)
		if err != nil {
			b.failLocked("sign")
			return
		}
		batch.last = signed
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
	for _, batch := range b.batches {
		if unsent := len(batch.leaves) - batch.stored; unsent > 0 {
			diagnostics.UnsentRows += unsent
			diagnostics.UnsentBatches++
		}
		if batch == b.open {
			diagnostics.OpenRows = len(batch.leaves)
		} else {
			diagnostics.EndedBatches++
		}
	}
	return diagnostics
}
