package remediation

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
)

// @spec system-sudo-refusal-reason
// @ac AC-04
func TestMutationOutcomeKeepsSudoRefusalReason(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-04", func(t *testing.T) {
		pool := dbtest.Pool(t)
		for _, kind := range []string{"apply", "rollback"} {
			for _, reason := range []string{"sudo_password_required", "sudo_refused"} {
				raw := []byte(`{"version":1,"kind":"` + kind + `","disposition":"not_started","reason":"` + reason + `","origin_disposition":"current","progress":"not_started","unresolved":false}`)
				got, err := parseMutationSummary(raw)
				if err != nil || got == nil || got.Reason != reason {
					t.Fatalf("%s/%s: summary=%+v err=%v", kind, reason, got, err)
				}
			}
		}
		// The database's closed reason list, which guards every mutation
		// receipt and request projection, accepts both labels.
		for _, reason := range []string{"sudo_password_required", "sudo_refused", "execution_not_established", "not_a_reason"} {
			var ok bool
			if err := pool.QueryRow(context.Background(), `SELECT openwatch_mutation_reason($1)`, reason).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok != (reason != "not_a_reason") {
				t.Fatalf("openwatch_mutation_reason(%q)=%v", reason, ok)
			}
		}
	})
}
