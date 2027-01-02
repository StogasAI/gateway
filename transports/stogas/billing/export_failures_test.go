package billing

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

// A report of exports that the database refuses for what it holds would be refused each time, so it never comes
// again. After any other error it does.
func TestReportsOfExportsThatTheDatabaseRefusesNeverComeAgain(t *testing.T) {
	for code, again := range map[string]bool{
		"":      false, // recorded
		"23514": false, // a reason that the database does not know
		"22P02": false, // a value of another type
		"40P01": true,  // a deadlock
		"57014": true,  // a statement past its time
		"53300": true,  // no connection left
	} {
		service := scriptedService(t, 2, func(fakeStatement) ([]fakeRow, *pgproto3.ErrorResponse) {
			if code == "" {
				return nil, nil
			}
			return nil, &pgproto3.ErrorResponse{Severity: "ERROR", Code: code, Message: "refused"}
		})
		if err := service.RecordExportFailures(t.Context(), json.RawMessage(`[]`)); (err != nil) != again {
			t.Errorf("failures, SQLSTATE %q: %v", code, err)
		}
		if err := service.RecordExportSuccesses(t.Context(), json.RawMessage(`[]`)); (err != nil) != again {
			t.Errorf("successes, SQLSTATE %q: %v", code, err)
		}
	}
}
