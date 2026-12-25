package billing

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"

	"github.com/jackc/pgx/v5"
)

// Peer is a gateway that may hold encrypted sessions, as another one reaches it.
type Peer struct {
	Address netip.Addr
	// TLSKeySHA512 is the digest of the public TLS key that the gateway made when it started. No
	// other one has the key, not even one that has the address later.
	TLSKeySHA512 [64]byte
}

// Peers reads the gateways that may hold encrypted sessions, by node ID.
func (s *Service) Peers(ctx context.Context) (map[string]Peer, error) {
	rows, err := s.db.pool.Query(ctx, s.peersQuery)
	if err != nil {
		return nil, fmt.Errorf("read the gateways: %w", err)
	}
	peers := make(map[string]Peer)
	var nodeID, address, digest string
	if _, err := pgx.ForEachRow(rows, []any{&nodeID, &address, &digest}, func() (err error) {
		var peer Peer
		if peer.Address, err = netip.ParseAddr(address); err != nil {
			return err
		}
		if n, err := hex.Decode(peer.TLSKeySHA512[:], []byte(digest)); err != nil || n != len(peer.TLSKeySHA512) {
			return errors.New("a TLS key has no SHA-512 digest")
		}
		peers[nodeID] = peer
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read the gateways: %w", err)
	}
	return peers, nil
}
