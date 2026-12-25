package stogashttp

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

// Encrypted requests of unknown senders hold memory while they wait. A flood of them ends its own.
func TestSessionStartsHaveALimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var starts sessionStarts
		begin := func() (*sessionStart, *endableWriter) {
			writer := new(endableWriter)
			return starts.begin(t.Context(), http.NewResponseController(writer)), writer
		}
		slow, slowWriter := begin()
		if err := slow.readUntil(time.Now().Add(time.Minute)); err != nil || slowWriter.ended {
			t.Fatal("a request that waits cannot read", err)
		}
		time.Sleep(time.Second)
		flood := make([]*sessionStart, 0, 20*maxSessionStarts)
		for range cap(flood) {
			start, _ := begin()
			flood = append(flood, start)
			time.Sleep(time.Millisecond / 8)
		}
		if len(starts.waiting) != maxSessionStarts || starts.ended != uint64(len(flood)+1-maxSessionStarts) {
			t.Fatalf("%d wait and %d ended", len(starts.waiting), starts.ended)
		}
		// The oldest was sure to go, and learns why whatever it does next.
		if !slowWriter.ended || !errors.Is(slow.readUntil(time.Now().Add(time.Minute)), ingress.ErrBusy) || !errors.Is(context.Cause(slow.ctx), ingress.ErrBusy) || slow.done() {
			t.Fatal("the request that waited longest stayed")
		}
		// 16,000 new ones a second leave each a fifth of a second at least to be served.
		for _, start := range flood[len(flood)-256:] {
			if context.Cause(start.ctx) != nil {
				t.Fatal("a request ended soon after it came")
			}
		}
		for _, start := range flood {
			ended := context.Cause(start.ctx) != nil
			if start.done() == ended || start.done() {
				t.Fatal("a request that ended goes on, or one that did not ends")
			}
		}
		if len(starts.waiting) != 0 {
			t.Fatalf("%d still wait", len(starts.waiting))
		}
	})
}
