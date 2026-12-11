package scanterminal

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/kensa"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-sudo-refusal-reason
// @ac AC-03
// A scan whose read sudo refused records the fixed label as the scan run's
// failure_reason, with the same refusal disposition as
// execution_not_established: no host failure, results or backoff.
func TestScanFailureReasonNamesSudoRefusal(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-03", func(t *testing.T) {
		for _, tc := range []struct {
			want  string
			cause error
		}{
			{"sudo_password_required", credprotect.NewAttemptFailure(credprotect.FailureSudoPasswordRequired, errors.Join(owssh.ErrExecutionNotEstablished, owssh.ErrSudoPasswordRequired), nil)},
			{"sudo_refused", credprotect.NewAttemptFailure(credprotect.FailureSudoRefused, errors.Join(owssh.ErrExecutionNotEstablished, owssh.ErrSudoRefused), nil)},
			{"execution_not_established", credprotect.NewAttemptFailure(credprotect.FailureExecutionNotEstablished, owssh.ErrExecutionNotEstablished, nil)},
		} {
			t.Run(tc.want, func(t *testing.T) {
				s, p, j, ctx := fixture(t)
				c, old := completedFixture(t, s, j, ctx)
				var d kensa.ReadDiagnostics
				if e := json.Unmarshal(old.state.diagnostic, &d); e != nil {
					t.Fatal(e)
				}
				d.Attempts = 1
				f, e := freezeFinished(c, ScanTicket{state: old.state.ticket}, old.state.origin, d, old.state.result, errors.Join(kensa.ErrKensaInternal, tc.cause))
				if e != nil {
					t.Fatal(e)
				}
				r, e := s.Finalize(ctx, c, f)
				if e != nil || r.Receipt.Decision() != DispositionRefused {
					t.Fatal("sudo refusal became a host failure", r.Receipt.Decision(), e)
				}
				var reason string
				var n int
				if e = p.QueryRow(ctx, `SELECT failure_reason,(SELECT count(*) FROM host_backoff_state)+(SELECT count(*) FROM scan_results) FROM scan_runs WHERE id=$1`, j.ID).Scan(&reason, &n); e != nil || reason != tc.want || n != 0 {
					t.Fatalf("failure_reason=%s want=%s state rows=%d err=%v", reason, tc.want, n, e)
				}
			})
		}
	})
}
