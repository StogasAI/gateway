package billing

import (
	"fmt"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
)

// What signing the request log costs with a boot's real keys: a row's place and leaf, the head that
// each settlement call carries, and the last signature of a batch. A head hashes the batch's whole
// tree again, so its cost grows with the leaves.
func BenchmarkLogBatches(b *testing.B) {
	signer := newBootLogSigner(b)
	event := testGatewayRequestEvent()
	event.NodeID, event.LogBatch = testLogNode, &LogPosition{Sequence: 1}
	row, err := encodeRequestRow(&event)
	if err != nil {
		b.Fatal(err)
	}
	b.Run(fmt.Sprintf("leaf of a row of %d bytes", len(row)), func(b *testing.B) {
		for b.Loop() {
			if _, err := verifier.LogRowLeaf([]byte(row)); err != nil {
				b.Fatal(err)
			}
		}
	})
	leaves := make([][64]byte, maxLogBatchLeaves)
	for index := range leaves {
		leaves[index][0], leaves[index][1] = byte(index), byte(index>>8)
	}
	now := time.Now()
	for _, lasting := range []bool{false, true} {
		for _, count := range []int{1, 100, 1000, maxLogBatchLeaves} {
			b.Run(fmt.Sprintf("lasting=%t/leaves=%d", lasting, count), func(b *testing.B) {
				var signed []byte
				for b.Loop() {
					if signed, err = signer.SignLogBatch(1, now, now, leaves[:count], lasting); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(signed)), "bytes")
			})
		}
	}
}
