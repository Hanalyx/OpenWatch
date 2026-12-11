package scanruns

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
)

// @spec system-scan-runs
// @ac AC-11
func TestProtectedScanDiagnostics(t *testing.T) {
	t.Run("system-scan-runs/AC-11", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := context.Background()
		for _, raw := range []string{`{}`, `{"version":null}`, `{"version":"1"}`, `{"version":2}`, `{"version":1,"commands":-1}`, `{"version":1,"commands":"1"}`, `{"version":1,"commands":1.5}`, `[]`} {
			var valid bool
			if err := pool.QueryRow(ctx, "SELECT openwatch_scan_diagnostic_valid($1::jsonb)", raw).Scan(&valid); err != nil {
				t.Fatal(err)
			}
			if valid {
				t.Errorf("invalid diagnostic accepted: %s", raw)
			}
		}
		for _, raw := range []string{`{"version":1}`, `{"version":1,"commands":3,"attempts":1,"password_writes":0}`} {
			var valid bool
			if err := pool.QueryRow(ctx, "SELECT openwatch_scan_diagnostic_valid($1::jsonb)", raw).Scan(&valid); err != nil || !valid {
				t.Fatalf("valid summary rejected: %s %v", raw, err)
			}
		}
		var legacy bool
		if err := pool.QueryRow(ctx, "SELECT openwatch_scan_diagnostic_valid(NULL)").Scan(&legacy); err != nil || !legacy {
			t.Fatalf("legacy null lost: %v", err)
		}
	})
}
