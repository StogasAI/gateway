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

// RecordExportFailures adds to the records that the destinations of exports did not get, which the exporter
// lists in JSON.
func (s *Service) RecordExportFailures(ctx context.Context, failures json.RawMessage) error {
	return s.recordExports(ctx, s.exportFailuresQuery, failures)
}

// RecordExportSuccesses ends the failures of the hosts that got a record after them, which the exporter lists
// in JSON.
func (s *Service) RecordExportSuccesses(ctx context.Context, successes json.RawMessage) error {
	return s.recordExports(ctx, s.exportSuccessesQuery, successes)
}

// recordExports hands a list to the database, which never takes one that it refuses for what it holds. So that is
// no error to try again after.
func (s *Service) recordExports(ctx context.Context, query string, list json.RawMessage) error {
	_, err := s.db.pool.Exec(ctx, query, list)
	if refused, ok := errors.AsType[*pgconn.PgError](err); ok && (strings.HasPrefix(refused.Code, "22") || strings.HasPrefix(refused.Code, "23")) {
		slog.Error("report of exports refused", "sqlstate", refused.Code, "constraint", refused.ConstraintName)
		return nil
	}
	if err != nil {
		slog.Warn("report of exports not recorded", "error", err)
		return fmt.Errorf("record exports: %w", err)
	}
	return nil
}
