package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// RecordExportFailures adds to the records that the destinations of exports did not get, which the
// exporter lists in JSON. The database never takes a list that it refuses for what it holds, so that is
// no error to try again after.
func (s *Service) RecordExportFailures(ctx context.Context, failures json.RawMessage) error {
	_, err := s.db.pool.Exec(ctx, s.recordExportFailuresQuery, failures)
	if refused, ok := errors.AsType[*pgconn.PgError](err); ok && (strings.HasPrefix(refused.Code, "22") || strings.HasPrefix(refused.Code, "23")) {
		slog.Error("export failures refused", "sqlstate", refused.Code, "constraint", refused.ConstraintName)
		return nil
	}
	if err != nil {
		return fmt.Errorf("record export failures: %w", err)
	}
	return nil
}
