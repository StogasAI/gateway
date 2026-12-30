package stogashttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient/webhooktest"
)

// Exports wait in memory for their receivers, which can take a minute. They get only what nobody else
// needs: beyond three quarters of the guest a new one takes the place of an older one, a request of the
// same organization takes theirs before it is refused, and a request that needs the last of the memory
// takes any. They end nothing themselves.
func TestExportsGiveWayToRequests(t *testing.T) {
	const export = 4 << 20 // of content, which costs twice as much
	synctest.Test(t, func(t *testing.T) {
		s := &Server{memory: &requestMemoryAdmission{budget: 128 << 20}}
		s.exports = exporter.New(context.Background(), exporter.Options{
			NewLease: s.memory.newExportLease,
			Receivers: webhookclient.Options{Local: true, Gateway: webhooktest.Gateway{
				Connect: func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() },
			}},
		})
		s.memory.reclaimExports = s.reclaimExports
		s.memory.reclaim = func(int64) bool {
			t.Error("an export ends something else")
			return false
		}
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example/"}}}
		finish := func(organization string, size int) {
			c := s.exports.Start(config, organization, "id", "", exporter.Trace{})
			c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + strings.Repeat("x", size) + `"`)}, true)
			c.Finish("id", "success", map[string]string{"request_id": "id"})
			synctest.Wait()
		}
		held := func() string {
			s.memory.share.mu.Lock()
			defer s.memory.share.mu.Unlock()
			mebibytes := func(organization string) int64 {
				if o := s.memory.share.owners[organization]; o != nil {
					return (o.held.Load() + 1<<19) >> 20
				}
				return 0
			}
			return fmt.Sprintf("busy %d, other %d", mebibytes("busy"), mebibytes("other"))
		}
		check := func(step, want string, dropped uint64) {
			t.Helper()
			// An export that ends gives its memory back at once and is counted a moment later.
			synctest.Wait()
			if got := held(); got != want || s.exports.Diagnostics().Dropped != dropped {
				t.Fatalf("%s: %s MiB with %d exports dropped, want %s with %d: %+v %d", step, got, s.exports.Diagnostics().Dropped, want, dropped, s.exports.Diagnostics(), s.memory.reserved.Load())
			}
		}
		request := func(organization string, mebibytes int64) (*requestMemoryLease, error) {
			lease := s.memory.newLeaseFor(organization, requestLifetimeMemory)
			return lease, lease.charge(mebibytes << 20)
		}

		for range 11 {
			finish("busy", export)
		}
		check("three quarters", "busy 88, other 0", 0)
		for range 3 {
			finish("busy", export)
		}
		check("beyond them", "busy 88, other 0", 3)
		finish("other", export)
		check("another organization", "busy 80, other 8", 4)

		small, err := request("other", 16)
		if err != nil {
			t.Fatal(err)
		}
		check("a request within the last quarter", "busy 80, other 24", 4)
		large, err := request("busy", 32)
		if err != nil {
			t.Fatalf("a request that the exports of its organization keep out: %v", err)
		}
		synctest.Wait()
		if d := s.exports.Diagnostics(); d.Dropped <= 4 || s.memory.reserved.Load() > s.memory.startBudgetBytes() {
			t.Fatalf("%s with %d exports dropped", held(), d.Dropped)
		}

		// A request that runs may need the last of the memory, which ends exports of any organization.
		s.memory.reclaim = s.reclaimIdleMemory
		if !large.grow(int(s.memory.budgetBytes() - large.weight - small.weight)) {
			t.Fatal("exports keep a request that runs from its memory")
		}
		check("a full guest", "busy 112, other 16", 15)
		s.memory.reclaim = nil
		finish("other", export)
		check("an export without room", "busy 112, other 16", 16)
		if s.memory.diagnostics().ExportReservedBytes != 0 {
			t.Fatalf("exports hold %d bytes", s.memory.diagnostics().ExportReservedBytes)
		}

		large.release()
		small.release()
		finish("other", export)
		check("room again", "busy 0, other 8", 16)
		s.exports.Reclaim("", 1<<30)
		synctest.Wait()
		s.exports.Close()
		if d := s.memory.diagnostics(); d.ReservedBytes != 0 || d.Share.Organizations != 0 {
			t.Fatalf("the end leaves %+v", d)
		}
	})
}
