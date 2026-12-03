package billing

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// The versions are one short row a list.
const networkListsFetchTimeout = 10 * time.Second

// NetworkListVersion names the version of a list that Control stored: the
// evidence origins hold its gzip text under its SHA-256, and the source names
// it for people.
type NetworkListVersion struct {
	Source    string
	SHA256    string
	SizeBytes int64
}

// NetworkLists names the current version of each list, by kind.
func (s *Service) NetworkLists(ctx context.Context) (map[string]NetworkListVersion, error) {
	if s == nil || s.db == nil {
		return nil, ErrGatewayUnavailable
	}
	queryCtx, cancel := context.WithTimeout(ctx, networkListsFetchTimeout)
	defer cancel()
	rows, err := s.db.pool.Query(queryCtx, s.networkListsQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGatewayUnavailable, err)
	}
	type row struct {
		kind    string
		version NetworkListVersion
	}
	collected, err := pgx.CollectRows(rows, func(scanned pgx.CollectableRow) (row, error) {
		var r row
		err := scanned.Scan(&r.kind, &r.version.Source, &r.version.SHA256, &r.version.SizeBytes)
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGatewayUnavailable, err)
	}
	versions := make(map[string]NetworkListVersion, len(collected))
	for _, r := range collected {
		versions[r.kind] = r.version
	}
	return versions, nil
}
