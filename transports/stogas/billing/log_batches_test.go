package billing

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/StogasAI/stogas/go/reference"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/billing/batchtest"
)

// testLogNode is the attested node of the boots in these tests.
const testLogNode = "amber-anchor-00"

// bootLogSigner signs with a fresh boot's keys through the verifier, as the confidential
// runtime does.
type bootLogSigner struct {
	keys   *verifier.NodeKeys
	boot   [32]byte
	public reference.PublicKey
}

func newBootLogSigner(t *testing.T) *bootLogSigner {
	t.Helper()
	keys, err := verifier.GenerateNodeKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Close)
	report := make([]byte, 0x4a0)
	data, err := keys.ReportData(1, [32]byte{1}, [32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	copy(report[0x50:], data[:])
	document, err := keys.BootDocument(1, [32]byte{1}, [32]byte{2}, report, [32]byte{3})
	if err != nil {
		t.Fatal(err)
	}
	var boot struct {
		ReportData struct {
			SigningPublicKey reference.PublicKey `json:"signing_public_key"`
		} `json:"report_data"`
	}
	if err := json.Unmarshal(document, &boot); err != nil {
		t.Fatal(err)
	}
	return &bootLogSigner{keys: keys, boot: sha256.Sum256(document), public: boot.ReportData.SigningPublicKey}
}

func (s *bootLogSigner) NodeID() string                          { return testLogNode }
func (s *bootLogSigner) LogRowLeaf(row []byte) ([64]byte, error) { return verifier.LogRowLeaf(row) }
func (s *bootLogSigner) SignLogBatch(sequence uint32, openedAt, sealedAt time.Time, leaves [][64]byte, lasting bool) ([]byte, error) {
	return s.keys.SignLogBatch(s.boot, testLogNode, sequence, openedAt, sealedAt, leaves, lasting)
}

// countingLogSigner hashes rows and records each head instead of signing it, so tests follow
// signing without the boot key's cost. Its head JSON names only the batch's number and whether
// the signature is a lasting one.
type countingLogSigner struct {
	mu sync.Mutex
	// fail fails every signature, and failLasting only a lasting one. A lasting signature waits
	// until holdLasting closes, as the real one takes its time.
	fail, failLasting bool
	holdLasting       chan struct{}
	heads             []countedLogHead
}

type countedLogHead struct {
	sequence           uint32
	openedAt, signedAt time.Time
	leaves             int
	lasting            bool
}

func (s *countingLogSigner) NodeID() string                          { return testLogNode }
func (s *countingLogSigner) LogRowLeaf(row []byte) ([64]byte, error) { return sha512.Sum512(row), nil }
func (s *countingLogSigner) SignLogBatch(sequence uint32, openedAt, sealedAt time.Time, leaves [][64]byte, lasting bool) ([]byte, error) {
	if lasting && s.holdLasting != nil {
		<-s.holdLasting
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail || s.failLasting && lasting {
		return nil, errors.New("the boot's signing key is closed")
	}
	s.heads = append(s.heads, countedLogHead{sequence, openedAt, sealedAt, len(leaves), lasting})
	return fmt.Appendf(nil, `{"sequence":%d,"lasting":%t}`, sequence, lasting), nil
}

func (s *countingLogSigner) signed() []countedLogHead {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.heads)
}

// placeTestRow gives a row its place without settling it, and returns the place.
func placeTestRow(t *testing.T, s *Service) *LogPosition {
	t.Helper()
	event := testGatewayRequestEvent()
	event.NodeID = testLogNode
	if _, err := s.encodeSignedRow(&event); err != nil {
		t.Fatal(err)
	}
	return event.LogBatch
}

// openBatch returns the batch that takes the next row. s.endLogBatch ends it, as the end of its
// span does.
func openBatch(t *testing.T, s *Service) *logBatch {
	t.Helper()
	b := &s.logBatches
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open == nil {
		t.Fatal("no batch is open")
	}
	return b.open
}

// settleTestLog settles one log, whose call carries the heads that the database lacks.
func settleTestLog(t *testing.T, s *Service) RequestEvent {
	t.Helper()
	authorization, event := settlementRequest(t, s)
	event.NodeID = testLogNode
	if err := s.FinalizeRequest(authorization, &event); err != nil {
		t.Fatal(err)
	}
	return event
}

// storedHead is the part of a counting signer's head line that says which leaves it carries.
type storedHead struct {
	Sequence  uint32 `json:"sequence"`
	Lasting   bool   `json:"lasting"`
	FirstLeaf int    `json:"first_leaf"`
	Leaves    string `json:"leaves"`
}

// oneLeaf is the length of one leaf in a head line.
const oneLeaf = (256 + 2) / 3

func parseHeads(t *testing.T, lines []string) []storedHead {
	t.Helper()
	heads := make([]storedHead, len(lines))
	for index, line := range lines {
		if err := json.Unmarshal([]byte(line), &heads[index]); err != nil {
			t.Fatal(err)
		}
	}
	return heads
}

// headsAsBatches joins head lines into each batch as analytics holds it: the batch's newest
// head, with the leaves of all its heads at their places. A batch whose heads leave a leaf out
// fails the test.
func headsAsBatches(t *testing.T, lines ...string) map[uint32][]byte {
	t.Helper()
	leaves := map[uint32][]byte{}
	newest := map[uint32]map[string]json.RawMessage{}
	for _, line := range lines {
		fields := map[string]json.RawMessage{}
		var head storedHead
		if json.Unmarshal([]byte(line), &fields) != nil || json.Unmarshal([]byte(line), &head) != nil {
			t.Fatalf("a head is not JSON: %s", line)
		}
		raw, err := base64.RawURLEncoding.DecodeString(head.Leaves)
		if err != nil || len(raw)%64 != 0 {
			t.Fatalf("a head carries %d bytes of leaves: %v", len(raw), err)
		}
		if head.FirstLeaf*64 > len(leaves[head.Sequence]) {
			t.Fatalf("a head of batch %d starts at leaf %d after %d leaves", head.Sequence, head.FirstLeaf, len(leaves[head.Sequence])/64)
		}
		leaves[head.Sequence] = append(leaves[head.Sequence][:head.FirstLeaf*64], raw...)
		newest[head.Sequence] = fields
	}
	batches := map[uint32][]byte{}
	for sequence, fields := range newest {
		delete(fields, "first_leaf")
		fields["leaves"], _ = json.Marshal(base64.RawURLEncoding.EncodeToString(leaves[sequence]))
		batch, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		batches[sequence] = batch
	}
	return batches
}

// settledRows returns each row as settlement stores it, by request ID: a final log without
// its hold binding, re-encoded with other key order and spacing as jsonb would, and a
// rejection as sent.
func settledRows(t *testing.T, db *fakeSettlementDatabase) map[string][]byte {
	t.Helper()
	rows := map[string][]byte{}
	for _, call := range db.recorded() {
		for _, raw := range slices.Concat(call.logs, call.rejections) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, "hold_params_hash")
			row, err := json.MarshalIndent(fields, "", " ")
			if err != nil {
				t.Fatal(err)
			}
			var id string
			if err := json.Unmarshal(fields["request_id"], &id); err != nil {
				t.Fatal(err)
			}
			if _, repeated := rows[id]; repeated {
				t.Fatalf("settlement received the row of %s twice", id)
			}
			rows[id] = row
		}
	}
	return rows
}

// Every row that the gateway stores, a final log or a rejection's own row or count, and every
// export of one, is the leaf at the place it names in a batch that the boot's key signs. The
// checker hashes and verifies apart from the Rust signer, so both must agree on what a row's
// leaf covers. The rows that settle after the boot's key is erased carry the heads that the key
// signed last.
func TestStoredRowsAndTheirExportsAreLeavesOfASignedBatch(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := newBootLogSigner(t)
	service.SetLogSigner(signer)
	exports := newExportLog(t)

	authorization, final := settlementRequest(t, service)
	final.NodeID = testLogNode
	final.ReceiptCommitments = &ReceiptCommitments{Request: strings.Repeat("ab", 32), Response: strings.Repeat("cd", 32)}
	if err := service.FinalizeRequest(authorization, &final); err != nil {
		t.Fatal(err)
	}
	if final.LogBatch == nil || *final.LogBatch != (LogPosition{Sequence: 1}) {
		t.Fatalf("the first row took %+v, want the first place of batch 1", final.LogBatch)
	}
	// One minute has ended, so the sender places its count when it next ticks; the other
	// minute's count takes its place when the gateway closes.
	input := rejectionFixture()
	input.NodeID = testLogNode
	ended, open := input.CreatedAt.Add(-2*time.Minute), input.CreatedAt.Add(time.Hour)
	for _, at := range []time.Time{ended, open} {
		for range rejectionLogIndividualLimit + 2 {
			input.RequestID, input.CreatedAt = uuid.Must(uuid.NewV7()).String(), at
			service.RecordRejection(input, exports.export(input.RequestID))
		}
	}
	rejected := func() (total uint32) {
		for _, raw := range rejectionRows(db) {
			var row RequestEvent
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
			total += row.RequestCount
		}
		return total
	}
	// Everything but the open minute's two counted repeats.
	waitFor(t, func() bool { return rejected() == 2*rejectionLogIndividualLimit+2 })
	service.CloseRejectionLogs()
	service.SignLastLogHeads()
	signer.keys.Close()
	drainSettlements(t, service)
	if total := rejected(); total != 2*(rejectionLogIndividualLimit+2) {
		t.Fatalf("settlement holds %d rejections", total)
	}

	batches := headsAsBatches(t, db.storedHeads()...)
	if len(batches) != 1 {
		t.Fatalf("the database stored heads of %d batches", len(batches))
	}
	stored := settledRows(t, db)
	rows := make([][]byte, 0, len(stored))
	indexes := make([]uint32, 0, len(stored))
	for id, row := range stored {
		var place struct {
			LogBatch           *LogPosition        `json:"log_batch"`
			ReceiptCommitments *ReceiptCommitments `json:"receipt_commitments"`
		}
		if err := json.Unmarshal(row, &place); err != nil {
			t.Fatal(err)
		}
		if place.LogBatch == nil {
			t.Fatalf("the row of %s names no batch: %s", id, row)
		}
		if commitments := place.ReceiptCommitments; (id == final.RequestID) != (commitments != nil) ||
			commitments != nil && *commitments != *final.ReceiptCommitments {
			t.Fatalf("the row of %s holds commitments %+v", id, commitments)
		}
		rows = append(rows, row)
		indexes = append(indexes, place.LogBatch.Index)
	}
	batch, err := batchtest.Verify(signer.public, signer.boot, batches[1], rows...)
	if err != nil {
		t.Fatal(err)
	}
	if batch.Sequence != 1 || batch.NodeID != testLogNode || int(batch.LeafCount) != len(rows) || !batch.Lasting {
		t.Fatalf("the batch is %+v for %d rows", batch, len(rows))
	}
	// Places leave no gap: the batch holds no leaf that settlement never received.
	slices.Sort(indexes)
	for i, index := range indexes {
		if index != uint32(i) {
			t.Fatalf("the rows hold places %v", indexes)
		}
	}

	// An export carries the stored row: the final event, and each rejection's own row or
	// the count that holds it.
	exported := [][]byte{}
	if encoded, err := json.Marshal(final); err != nil {
		t.Fatal(err)
	} else {
		exported = append(exported, encoded)
	}
	exports.mu.Lock()
	for _, row := range exports.rows {
		encoded, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		exported = append(exported, encoded)
	}
	exports.mu.Unlock()
	// Each rejection row leaves with one export: its own, or a count's first repeat's.
	if want := 1 + len(rejectionRows(db)); len(exported) != want {
		t.Fatalf("%d exports left, want %d", len(exported), want)
	}
	if _, err := batchtest.Verify(signer.public, signer.boot, batches[1], exported...); err != nil {
		t.Fatal(err)
	}

	diagnostics := service.logBatchDiagnostics()
	if diagnostics.Signing || diagnostics.Failed || diagnostics.Sequence != 1 || diagnostics.SignedRows != uint64(len(rows)) ||
		diagnostics.RefusedRows != 0 || diagnostics.UnsentRows != 0 || diagnostics.UnsentBatches != 0 || diagnostics.EndedBatches != 0 ||
		diagnostics.OpenRows != 0 {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
}

// A signing gateway stores no row without a place in the log. A row that names another node,
// or that RFC 8785 cannot write exactly, fails as an encoding failure, which also ends the
// gateway's admission. A row that ends after the last heads were signed fails as closed.
func TestRowsThatCannotTakeAPlaceAreNotStored(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := newBootLogSigner(t)
	service.SetLogSigner(signer)
	// A gateway that could not sign a row admits no request, so every request starts first.
	type request struct {
		authorization *Authorization
		event         RequestEvent
	}
	var admitted []request
	for range 4 {
		authorization, event := settlementRequest(t, service)
		event.NodeID = testLogNode
		admitted = append(admitted, request{authorization, event})
	}
	finalize := func(change func(*RequestEvent)) (RequestEvent, error) {
		t.Helper()
		next := admitted[0]
		admitted = admitted[1:]
		change(&next.event)
		return next.event, service.FinalizeRequest(next.authorization, &next.event)
	}
	signed, err := finalize(func(*RequestEvent) {})
	if err != nil || signed.LogBatch == nil || *signed.LogBatch != (LogPosition{Sequence: 1}) {
		t.Fatalf("the signed row took %+v: %v", signed.LogBatch, err)
	}
	if !service.FinalizationReady() {
		t.Fatal("a signed row closed admission")
	}
	huge := uint64(math.MaxUint64)
	refused := map[string]RequestEvent{}
	for name, change := range map[string]func(*RequestEvent){
		"another node's": func(event *RequestEvent) { event.NodeID = "other-anchor-01" },
		"an inexact":     func(event *RequestEvent) { event.CatalogVersion = &huge },
	} {
		event, err := finalize(change)
		var failure *SettlementError
		if !errors.As(err, &failure) || failure.Reason != "encoding_failed" {
			t.Fatalf("%s row finalized with %v", name, err)
		}
		refused[name] = event
	}
	if reason := service.FinalizationRefusal(); reason != "request_log_unencodable" {
		t.Fatalf("the gateway refuses requests after a row that it could not sign with %q", reason)
	}
	service.SignLastLogHeads()
	late, err := finalize(func(*RequestEvent) {})
	var failure *SettlementError
	if !errors.As(err, &failure) || failure.Reason != "closed" {
		t.Fatalf("a late row finalized with %v", err)
	}
	refused["a late"] = late
	drainSettlements(t, service)

	stored := settledRows(t, db)
	for name, event := range refused {
		if _, found := stored[event.RequestID]; found || event.LogBatch != nil {
			t.Errorf("%s row took %+v and was stored: %t", name, event.LogBatch, found)
		}
	}
	batches := headsAsBatches(t, db.storedHeads()...)
	if len(batches) != 1 {
		t.Fatalf("the database stored heads of %d batches", len(batches))
	}
	if _, err := batchtest.Verify(signer.public, signer.boot, batches[1], stored[signed.RequestID]); err != nil {
		t.Fatal(err)
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics.SignedRows != 1 || diagnostics.RefusedRows != 3 || diagnostics.Failed {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
}

// Without a boot key, rows name no batch and no call carries a head.
func TestRowsWithoutABootKeyNameNoBatch(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	authorization, event := settlementRequest(t, service)
	if err := service.FinalizeRequest(authorization, &event); err != nil {
		t.Fatal(err)
	}
	drainSettlements(t, service)
	row := string(settledRows(t, db)[event.RequestID])
	if !strings.Contains(row, `"log_batch": null`) || !strings.Contains(row, `"receipt_commitments": null`) {
		t.Fatalf("the row settled as %s", row)
	}
	if lines := db.storedHeads(); len(lines) != 0 {
		t.Fatalf("the database stored %v", lines)
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics != (LogBatchDiagnostics{}) {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
}

// A batch takes maxLogBatchLeaves rows, and the next row opens the next batch. While the full
// batch is signed for good, calls go on: the next one carries a head of each batch, the full one
// with every leaf. A call of its own then brings the full batch's last signature.
func TestAFullBatchTakesNoMoreRowsAndTheNextRowOpensAnother(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := &countingLogSigner{holdLasting: make(chan struct{})}
	service.SetLogSigner(signer)
	for index := range uint32(maxLogBatchLeaves) {
		if place := placeTestRow(t, service); place == nil || *place != (LogPosition{Sequence: 1, Index: index}) {
			t.Fatalf("row %d took %+v", index, place)
		}
	}
	if event := settleTestLog(t, service); event.LogBatch == nil || *event.LogBatch != (LogPosition{Sequence: 2}) {
		t.Fatalf("the next row took %+v", event.LogBatch)
	}
	heads := parseHeads(t, db.storedHeads())
	if len(heads) != 2 || heads[0].Sequence != 1 || heads[0].FirstLeaf != 0 || heads[0].Lasting ||
		heads[1].Sequence != 2 || heads[1].FirstLeaf != 0 || heads[1].Lasting {
		t.Fatalf("the call carried the heads %+v", heads)
	}
	// 683 KiB of text: the largest head, which the database must take.
	if leaves, err := base64.RawURLEncoding.DecodeString(heads[0].Leaves); err != nil || len(leaves) != maxLogBatchLeaves*64 || len(heads[0].Leaves) != 699051 {
		t.Fatalf("the full batch's head holds %d bytes of leaves: %v", len(leaves), err)
	}
	if signed := signer.signed(); len(signed) != 2 || signed[0].leaves != maxLogBatchLeaves || signed[1].leaves != 1 {
		t.Fatalf("signed %+v", signed)
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics.UnsentBatches != 0 || diagnostics.UnsentRows != 0 ||
		diagnostics.OpenRows != 1 || diagnostics.EndedBatches != 1 {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
	close(signer.holdLasting)
	waitFor(t, func() bool { return service.logBatchDiagnostics().EndedBatches == 0 })
	if signed := signer.signed(); len(signed) != 3 || !signed[2].lasting || signed[2].leaves != maxLogBatchLeaves {
		t.Fatalf("signed %+v", signed)
	}
	calls := db.recorded()
	last := calls[len(calls)-1]
	if heads := parseHeads(t, last.heads); len(calls) != 2 || len(last.logs) != 0 || len(heads) != 1 ||
		heads[0] != (storedHead{Sequence: 1, Lasting: true, FirstLeaf: maxLogBatchLeaves}) {
		t.Fatalf("the last of %d calls carried %d logs and the heads %+v", len(calls), len(last.logs), heads)
	}
}

// Rows from concurrent requests take distinct places that leave no gap.
func TestConcurrentRowsTakeDistinctPlaces(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	// The full batch stays, because its last signature never ends.
	signer := &countingLogSigner{holdLasting: make(chan struct{})}
	defer close(signer.holdLasting)
	service.SetLogSigner(signer)
	const callers, rowsEach = 16, 1000
	places := make(chan LogPosition, callers*rowsEach)
	var group sync.WaitGroup
	for range callers {
		group.Go(func() {
			for range rowsEach {
				event := testGatewayRequestEvent()
				event.NodeID = testLogNode
				if _, err := service.encodeSignedRow(&event); err != nil || event.LogBatch == nil {
					t.Errorf("a row took %+v: %v", event.LogBatch, err)
					return
				}
				places <- *event.LogBatch
			}
		})
	}
	group.Wait()
	close(places)
	seen := map[LogPosition]bool{}
	for place := range places {
		if seen[place] {
			t.Fatalf("two rows took %+v", place)
		}
		seen[place] = true
	}
	total := 0
	for _, batch := range service.logBatches.batches {
		for index := range uint32(len(batch.leaves)) {
			if !seen[LogPosition{batch.sequence, index}] {
				t.Fatalf("batch %d holds a leaf at %d that no row took", batch.sequence, index)
			}
		}
		total += len(batch.leaves)
	}
	if total != callers*rowsEach || len(seen) != total {
		t.Fatalf("%d rows took %d places in batches of %d leaves", callers*rowsEach, len(seen), total)
	}
}

// A batch ends with its span. The gateway then signs it for good and stores that signature by
// itself, so the last rows before a quiet time have it too, and the next row opens a batch.
func TestABatchEndsWithItsSpanWithoutAnotherRow(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := &countingLogSigner{holdLasting: make(chan struct{})}
	service.SetLogSigner(signer)
	service.logBatches.span = 50 * time.Millisecond
	first := settleTestLog(t, service)
	close(signer.holdLasting)
	waitFor(t, func() bool { return len(db.storedHeads()) == 2 })
	if heads := parseHeads(t, db.storedHeads()); heads[0].Sequence != 1 || heads[0].Lasting || len(heads[0].Leaves) != oneLeaf ||
		heads[1] != (storedHead{Sequence: 1, Lasting: true, FirstLeaf: 1}) {
		t.Fatalf("the database stored the heads %+v", heads)
	}
	waitFor(t, func() bool { return service.logBatchDiagnostics().EndedBatches == 0 })
	service.logBatches.mu.Lock()
	service.logBatches.span = 0
	service.logBatches.mu.Unlock()
	second := settleTestLog(t, service)
	if *first.LogBatch != (LogPosition{Sequence: 1}) || *second.LogBatch != (LogPosition{Sequence: 2}) {
		t.Fatalf("the rows took %+v and %+v", first.LogBatch, second.LogBatch)
	}
	if signed := signer.signed(); len(signed) != 3 || signed[0].lasting || !signed[1].lasting || signed[2].lasting || signed[2].sequence != 2 {
		t.Fatalf("signed %+v", signed)
	}
}

// A batch that ends while the database lacks some of its leaves needs no other head: its last
// signature carries them, in the call that stores their logs.
func TestALastSignatureCarriesTheLeavesThatTheDatabaseLacks(t *testing.T) {
	ended := make(chan struct{})
	var calls atomic.Int32
	db := newFakeSettlementDatabase(t, func(call settlementCall) settlementReply {
		if calls.Add(1) == 2 {
			<-ended
			return settlementReply{code: "57P03"}
		}
		return settleAll(call)
	})
	service := db.service
	service.SetLogSigner(&countingLogSigner{})
	settleTestLog(t, service)
	authorization, event := settlementRequest(t, service)
	event.NodeID = testLogNode
	settled := finalizeAsync(service, authorization, event)
	waitFor(t, func() bool { return len(db.recorded()) == 2 })
	service.endLogBatch(openBatch(t, service))
	close(ended)
	if err := <-settled; err != nil {
		t.Fatal(err)
	}
	last := db.recorded()[2]
	if heads := parseHeads(t, last.heads); len(last.logs) != 1 || len(heads) != 1 || !heads[0].Lasting || heads[0].FirstLeaf != 1 || len(heads[0].Leaves) != oneLeaf {
		t.Fatalf("the call after the failed one carried %d logs and the heads %+v", len(last.logs), heads)
	}
	if diagnostics := service.logBatchDiagnostics(); len(db.recorded()) != 3 || diagnostics.EndedBatches != 0 || diagnostics.UnsentRows != 0 {
		t.Fatalf("%d calls, diagnostics %+v", len(db.recorded()), diagnostics)
	}
}

// A head is never dated before its batch opened, even when the wall clock steps back.
func TestHeadsAreDatedNoEarlierThanTheirBatchOpened(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := &countingLogSigner{}
	service.SetLogSigner(signer)
	placeTestRow(t, service)
	b := &service.logBatches
	b.mu.Lock()
	// The same reading without the monotonic clock, as after a step of the wall clock.
	opened := time.Now().Add(time.Hour).Round(0)
	b.open.openedAt = opened
	b.mu.Unlock()
	settleTestLog(t, service)
	if signed := signer.signed(); len(signed) != 1 || !signed[0].signedAt.Equal(opened) || signed[0].leaves != 2 {
		t.Fatalf("signed %+v", signed)
	}
}

// A head that fails to sign leaves its rows without a signature. The gateway then settles
// nothing more and takes no new requests.
func TestAHeadThatFailsToSignEndsSettlement(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := &countingLogSigner{fail: true}
	service.SetLogSigner(signer)
	authorizations := make([]*Authorization, 2)
	events := make([]RequestEvent, 2)
	for index := range authorizations {
		authorizations[index], events[index] = settlementRequest(t, service)
		events[index].NodeID = testLogNode
	}
	var failure *SettlementError
	if err := service.FinalizeRequest(authorizations[0], &events[0]); !errors.As(err, &failure) || failure.Reason != "unsigned" {
		t.Fatalf("a log settled with %v", err)
	}
	if diagnostics := service.logBatchDiagnostics(); !diagnostics.Failed || diagnostics.LastFailure != "sign" ||
		diagnostics.LastFailedAt == nil || diagnostics.UnsentRows != 1 {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
	if reason := service.FinalizationRefusal(); reason != "request_log_unsigned" {
		t.Fatalf("the gateway refuses requests with %q", reason)
	}
	if _, err := service.reserveFinalization(); !errors.Is(err, ErrGatewayUnavailable) {
		t.Fatalf("a new request reserved with %v", err)
	}
	// A key that signs again does not bring back the signature that the rows lacked.
	signer.mu.Lock()
	signer.fail = false
	signer.mu.Unlock()
	if err := service.FinalizeRequest(authorizations[1], &events[1]); !errors.As(err, &failure) || failure.Reason != "unsigned" {
		t.Fatalf("a log settled with %v", err)
	}
	if calls := db.recorded(); len(calls) != 0 {
		t.Fatalf("the database received %d settlement calls", len(calls))
	}
	// The request in flight takes no place, since no head can cover it, and its refusal is not
	// a log that the gateway failed to encode.
	if events[1].LogBatch != nil {
		t.Fatalf("a row took %+v after signing ended", events[1].LogBatch)
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics.UnsentRows != 1 || diagnostics.RefusedRows != 1 {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
	if reason := service.FinalizationRefusal(); reason != "request_log_unsigned" || service.finalizations.encodingFailed.Load() {
		t.Fatalf("the gateway refuses requests with %q", reason)
	}
}

// A batch that cannot be signed for good ends signing as well: its key is gone or broken.
func TestALastSignatureThatFailsEndsSettlement(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	service.SetLogSigner(&countingLogSigner{failLasting: true})
	settleTestLog(t, service)
	service.endLogBatch(openBatch(t, service))
	if diagnostics := service.logBatchDiagnostics(); !diagnostics.Failed || diagnostics.LastFailure != "sign" || diagnostics.EndedBatches != 1 {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
	if reason := service.FinalizationRefusal(); reason != "request_log_unsigned" {
		t.Fatalf("the gateway refuses requests with %q", reason)
	}
	// Nothing waits for a signature that cannot come.
	drainSettlements(t, service)
	if calls := db.recorded(); len(calls) != 1 {
		t.Fatalf("the database received %d settlement calls", len(calls))
	}
}

// After the last batch number, a row fails rather than reuse one.
func TestRowsFailAfterTheLastBatchNumber(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	service.SetLogSigner(&countingLogSigner{})
	service.logBatches.sequence = math.MaxUint32 - 1
	for index := range uint32(2) {
		if place := placeTestRow(t, service); place == nil || *place != (LogPosition{Sequence: math.MaxUint32, Index: index}) {
			t.Fatalf("row %d took %+v", index, place)
		}
	}
	service.endLogBatch(openBatch(t, service))
	event := testGatewayRequestEvent()
	event.NodeID = testLogNode
	if _, err := service.encodeSignedRow(&event); !errors.Is(err, errLogUnsigned) || event.LogBatch != nil {
		t.Fatalf("a row took %+v after the last batch: %v", event.LogBatch, err)
	}
}

// The database holds a signature over a log's leaf with the log: each settlement call carries
// a head of the batch with the leaves that the call adds, and the database stores both or
// neither. Each head alone is the batch as it stood, and the heads together are the batch that
// proves every stored log. Once the batch ends, its last signature proves them with the
// hash-based algorithm as well.
func TestEachSettlementCallCarriesASignedHeadOfItsLogs(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := newBootLogSigner(t)
	service.SetLogSigner(signer)
	for range 2 {
		settleTestLog(t, service)
	}
	calls := db.recorded()
	if len(calls) != 2 || len(calls[0].heads) != 1 || len(calls[1].heads) != 1 {
		t.Fatalf("the database ran %d settlement calls: %+v", len(calls), calls)
	}
	lines := db.storedHeads()
	if heads := parseHeads(t, lines); heads[0].FirstLeaf != 0 || len(heads[0].Leaves) != oneLeaf ||
		heads[1].FirstLeaf != 1 || len(heads[1].Leaves) != oneLeaf {
		t.Fatalf("the heads carry %+v", heads)
	}
	stored := settledRows(t, db)
	rows := make([][]byte, 0, len(stored))
	for _, row := range stored {
		rows = append(rows, row)
	}
	batch, err := batchtest.Verify(signer.public, signer.boot, headsAsBatches(t, lines...)[1], rows...)
	if err != nil {
		t.Fatal(err)
	}
	if batch.Sequence != 1 || batch.LeafCount != 2 || batch.Lasting {
		t.Fatalf("the heads make the batch %+v", batch)
	}
	// The first head alone is the batch as it stood after the first log.
	if first, err := batchtest.Verify(signer.public, signer.boot, headsAsBatches(t, lines[0])[1]); err != nil || first.LeafCount != 1 {
		t.Fatalf("the first head is %+v: %v", first, err)
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics.StoredHeads != 2 || diagnostics.Failed ||
		diagnostics.UnsentRows != 0 || diagnostics.OpenRows != 2 {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
	service.endLogBatch(openBatch(t, service))
	drainSettlements(t, service)
	lines = db.storedHeads()
	batch, err = batchtest.Verify(signer.public, signer.boot, headsAsBatches(t, lines...)[1], rows...)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 || batch.LeafCount != 2 || !batch.Lasting {
		t.Fatalf("the %d heads make the batch %+v", len(lines), batch)
	}
}

// A settlement call that fails stores neither its logs nor its head, and the call that runs
// again carries a head with the same leaves. The gateway cannot tell a call that failed from
// one whose answer was lost, and the same leaves are right for both.
func TestALogSettlesOnlyWithItsHead(t *testing.T) {
	var failures atomic.Int32
	db := newFakeSettlementDatabase(t, func(call settlementCall) settlementReply {
		switch failures.Add(-1) {
		case 1:
			return settlementReply{code: "40001"}
		case 0:
			return settlementReply{drop: true}
		}
		return settleAll(call)
	})
	service := db.service
	service.SetLogSigner(&countingLogSigner{})
	// Two calls fail after the database took their head. The third stores the head and the log.
	failures.Store(2)
	settleTestLog(t, service)
	calls := db.recorded()
	if stored := db.storedHeads(); len(stored) != 1 || len(calls) != 3 {
		t.Fatalf("the database holds %d heads after %d settlement calls", len(stored), len(calls))
	}
	for index, call := range calls {
		if heads := parseHeads(t, call.heads); len(heads) != 1 || heads[0].FirstLeaf != 0 || len(heads[0].Leaves) != oneLeaf {
			t.Fatalf("call %d carried the heads %+v", index, heads)
		}
	}
	settleTestLog(t, service)
	if heads := parseHeads(t, db.storedHeads()); len(heads) != 2 || heads[1].FirstLeaf != 1 || len(heads[1].Leaves) != oneLeaf {
		t.Fatalf("the heads carry %+v", heads)
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics.StoredHeads != 2 || diagnostics.Failed {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
}

// A database that does not answer does not end signing, however long it lasts. Rows that end
// in that time keep their places, their batches wait with their leaves, and the first calls
// that the database answers carry the heads: at most maxCallLogHeads in one call, and the
// others in calls without logs before any log that they cover.
func TestADatabaseThatDoesNotAnswerLeavesTheLogSigning(t *testing.T) {
	release := make(chan struct{})
	var answered atomic.Int32
	db := newFakeSettlementDatabase(t, func(call settlementCall) settlementReply {
		if answered.Add(1) == 1 {
			<-release
			return settlementReply{code: "57P03"}
		}
		return settleAll(call)
	})
	service := db.service
	service.SetLogSigner(&countingLogSigner{})
	const logs = maxCallLogHeads + 4
	var done []<-chan error
	for index := range logs {
		authorization, event := settlementRequest(t, service)
		event.NodeID = testLogNode
		done = append(done, finalizeAsync(service, authorization, event))
		if index == 0 {
			waitFor(t, func() bool { return len(db.recorded()) == 1 })
		}
		// Every row has a batch of its own, as rows that end more than a span apart do.
		waitFor(t, func() bool { return service.logBatchDiagnostics().OpenRows == 1 })
		service.endLogBatch(openBatch(t, service))
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics.UnsentBatches != logs || diagnostics.EndedBatches != logs {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
	if !service.FinalizationReady() {
		t.Fatal("a database that does not answer closed admission for the boot")
	}
	close(release)
	for _, result := range done {
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	}
	var shape [][2]int
	for _, call := range db.recorded() {
		shape = append(shape, [2]int{len(call.logs), len(call.heads)})
	}
	// The failed call, the heads that one call cannot carry with logs, the first log again
	// with the other heads, and the logs that waited.
	if want := [][2]int{{1, 1}, {0, maxCallLogHeads}, {1, 4}, {logs - 1, 0}}; !slices.Equal(shape, want) {
		t.Fatalf("the calls carried logs and heads %v, want %v", shape, want)
	}
	heads := parseHeads(t, db.storedHeads())
	for index, head := range heads {
		if head.Sequence != uint32(index+1) || !head.Lasting || head.FirstLeaf != 0 || len(head.Leaves) != oneLeaf {
			t.Fatalf("head %d is %+v", index, head)
		}
	}
	if diagnostics := service.logBatchDiagnostics(); len(heads) != logs || diagnostics.Failed || diagnostics.UnsentBatches != 0 ||
		diagnostics.StoredHeads != logs || !service.FinalizationReady() {
		t.Fatalf("%d heads stored, diagnostics %+v", len(heads), diagnostics)
	}
}

// A head that the database refuses ends settlement for the boot: the call's logs are not
// stored, later logs fail without a call, and the gateway takes no new requests.
func TestARefusedHeadEndsSettlement(t *testing.T) {
	for _, answer := range []string{"unknown_boot", "invalid"} {
		t.Run(answer, func(t *testing.T) {
			db := newFakeSettlementDatabase(t, settleAll)
			service := db.service
			service.SetLogSigner(&countingLogSigner{})
			var heads atomic.Int32
			db.headAnswer = func(string) string {
				heads.Add(1)
				return answer
			}
			authorizations := make([]*Authorization, 2)
			events := make([]RequestEvent, 2)
			for index := range authorizations {
				authorizations[index], events[index] = settlementRequest(t, service)
				events[index].NodeID = testLogNode
			}
			for index := range authorizations {
				var failure *SettlementError
				if err := service.FinalizeRequest(authorizations[index], &events[index]); !errors.As(err, &failure) || failure.Reason != "unsigned" {
					t.Fatalf("a log settled with %v", err)
				}
			}
			if heads.Load() != 1 || len(db.recorded()) != 0 || len(db.storedHeads()) != 0 {
				t.Fatalf("the database answered %d heads and ran %d settlement calls", heads.Load(), len(db.recorded()))
			}
			if diagnostics := service.logBatchDiagnostics(); !diagnostics.Failed || diagnostics.LastFailure != answer ||
				diagnostics.LastFailedAt == nil || service.FinalizationReady() {
				t.Fatalf("diagnostics are %+v", diagnostics)
			}
		})
	}
}

// The database can refuse a call that carries nothing but heads through an error as well, such as
// one of its limits. The heads alone can have caused it, so it ends settlement like a refusal,
// where a log that causes one fails alone.
func TestAnErrorThatOnlyTheHeadsCanCauseEndsSettlement(t *testing.T) {
	db := newFakeSettlementDatabase(t, func(call settlementCall) settlementReply {
		if len(call.logs) == 0 {
			return settlementReply{code: "54000"}
		}
		return settleAll(call)
	})
	service := db.service
	service.SetLogSigner(&countingLogSigner{})
	settleTestLog(t, service)
	service.endLogBatch(openBatch(t, service))
	waitFor(t, func() bool { return service.logBatchDiagnostics().Failed })
	if diagnostics := service.logBatchDiagnostics(); diagnostics.LastFailure != "54000" || len(db.recorded()) != 2 || len(db.keptLogs()) != 0 {
		t.Fatalf("diagnostics are %+v after %d calls", diagnostics, len(db.recorded()))
	}
}

// The boot's key signs each batch for good before it is erased, and the database receives those
// signatures although no log follows. A row after that takes no place.
func TestTheLastHeadsAreSignedBeforeTheKeyIsErased(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	signer := &countingLogSigner{holdLasting: make(chan struct{})}
	service.SetLogSigner(signer)
	settleTestLog(t, service)
	// A signature under way ends before the key is erased, and is not made again.
	go service.endLogBatch(openBatch(t, service))
	waitFor(t, func() bool { return service.logBatchDiagnostics().EndedBatches == 1 })
	// A row that waits has its leaf in the batch, which the last head covers.
	placeTestRow(t, service)
	erased := make(chan struct{})
	go func() { service.SignLastLogHeads(); close(erased) }()
	select {
	case <-erased:
		t.Fatal("the key was erased during a signature")
	case <-time.After(50 * time.Millisecond):
	}
	close(signer.holdLasting)
	<-erased
	want := []countedLogHead{{sequence: 1, leaves: 1}, {sequence: 1, leaves: 1, lasting: true}, {sequence: 2, leaves: 1, lasting: true}}
	signedHeads := func() []countedLogHead {
		signed := signer.signed()
		for index := range signed {
			signed[index].openedAt, signed[index].signedAt = time.Time{}, time.Time{}
		}
		return signed
	}
	if signed := signedHeads(); !slices.Equal(signed, want) {
		t.Fatalf("signed %+v", signed)
	}
	drainSettlements(t, service)
	if heads := parseHeads(t, db.storedHeads()); len(heads) != 3 || heads[1] != (storedHead{Sequence: 1, Lasting: true, FirstLeaf: 1}) ||
		heads[2].Sequence != 2 || !heads[2].Lasting || heads[2].FirstLeaf != 0 || len(heads[2].Leaves) != oneLeaf {
		t.Fatalf("the database stored the heads %+v", heads)
	}
	// The last heads are signed once.
	service.SignLastLogHeads()
	if signed := signedHeads(); !slices.Equal(signed, want) {
		t.Fatalf("signed %+v", signed)
	}
	event := testGatewayRequestEvent()
	event.NodeID = testLogNode
	if _, err := service.encodeSignedRow(&event); !errors.Is(err, errLogClosed) || event.LogBatch != nil {
		t.Fatalf("a row took %+v after the last heads: %v", event.LogBatch, err)
	}
	if diagnostics := service.logBatchDiagnostics(); diagnostics.Signing || diagnostics.Failed || diagnostics.UnsentRows != 0 || diagnostics.EndedBatches != 0 {
		t.Fatalf("diagnostics are %+v", diagnostics)
	}
}
