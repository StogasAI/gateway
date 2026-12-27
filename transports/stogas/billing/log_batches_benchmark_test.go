package billing

import (
	"fmt"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
)

// What signing the request log costs with a boot's real keys: a row's leaf, and the head that each
// settlement call carries. A head hashes the batch's whole tree again, so its cost grows with the
// leaves.
func BenchmarkLogBatches(b *testing.B) {
	signer := newBootLogSigner(boottest.Shared(b))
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
	for _, count := range []int{1, 100, 1000, maxLogBatchLeaves} {
		b.Run(fmt.Sprintf("leaves=%d", count), func(b *testing.B) {
			var signed []byte
			for b.Loop() {
				if signed, err = signer.SignLogBatch(1, now, now, leaves[:count]); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(signed)), "bytes")
		})
	}
}
