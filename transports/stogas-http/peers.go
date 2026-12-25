package stogashttp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"golang.org/x/sync/singleflight"
)

var (
	errNoSuchPeer  = errors.New("no gateway has this node ID")
	errPeersUnread = errors.New("the gateways could not be read")
)

const (
	// Anyone can ask for a gateway that does not exist, so one read each peersReadInterval answers all
	// who ask. A gateway is in the database before it opens its first session.
	peersReadInterval = time.Second
	peersReadTimeout  = 5 * time.Second
)

// peers are the gateways that may hold a client's encrypted session, by node ID.
type peers struct {
	read  func(context.Context) (map[string]billing.Peer, error)
	reads singleflight.Group

	mu    sync.Mutex
	known map[string]billing.Peer
	// readAt is when the last read ended, and failed why, if it did. What an earlier one found stays.
	readAt time.Time
	failed error
	// doubted is set once a known gateway did not answer. It may have stopped since the last read.
	doubted bool
}

// find returns the gateway with a node ID.
func (p *peers) find(ctx context.Context, nodeID string) (billing.Peer, error) {
	if !p.current(nodeID) {
		select {
		case <-p.reads.DoChan("", p.refresh):
		case <-ctx.Done():
			return billing.Peer{}, context.Cause(ctx)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if peer, known := p.known[nodeID]; known {
		return peer, nil
	}
	return billing.Peer{}, cmp.Or(p.failed, errNoSuchPeer)
}

// current is whether what the last read found is enough to answer.
func (p *peers) current(nodeID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, known := p.known[nodeID]
	return known && !p.doubted || time.Since(p.readAt) < peersReadInterval
}

// refresh reads them for all that wait, so it does not end with the request of one of them.
func (p *peers) refresh() (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), peersReadTimeout)
	defer cancel()
	known, err := p.read(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readAt, p.failed = time.Now(), nil; err != nil {
		p.failed = fmt.Errorf("%w: %w", errPeersUnread, err)
	} else {
		p.known, p.doubted = known, false
	}
	return nil, nil
}

// doubt has the next request read the gateways again.
func (p *peers) doubt() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.doubted = true
}
