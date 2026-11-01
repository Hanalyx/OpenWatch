package scanterminal

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-scan-runs
// @ac AC-11
func TestTerminalRecordingFailurePrecedence(t *testing.T) {
	t.Run("system-scan-runs/AC-11", func(t *testing.T) {
		for _, phase := range []string{"finished", "unstarted"} {
			for _, tc := range []struct {
				name  string
				cause error
				want  string
			}{
				{"plain-cancellation", context.Canceled, "canceled"},
				{"plain-deadline", context.DeadlineExceeded, "timeout"},
				{"typed-cancellation", credprotect.NewAttemptFailure(credprotect.FailureNotRecorded, context.Canceled, nil), "not_recorded"},
				{"typed-deadline", credprotect.NewAttemptFailure(credprotect.FailureNotRecorded, context.DeadlineExceeded, nil), "not_recorded"},
				{"adapter-cancellation", credprotect.NewAttemptFailure(credprotect.FailureNotRecorded, errors.Join(owssh.ErrNotRecorded, context.Canceled), nil), "not_recorded"},
				{"raw-cancellation", errors.Join(owssh.ErrNotRecorded, context.Canceled), "not_recorded"},
				{"raw-deadline", errors.Join(owssh.ErrNotRecorded, context.DeadlineExceeded), "not_recorded"},
			} {
				t.Run(phase+"/"+tc.name, func(t *testing.T) {
					s, p, j, ctx := fixture(t)
					c, old := completedFixture(t, s, j, ctx)
					var frozen FrozenTerminal
					var err error
					if phase == "finished" {
						var d kensa.ReadDiagnostics
						if err = json.Unmarshal(old.state.diagnostic, &d); err != nil {
							t.Fatal(err)
						}
						d.Attempts = 1
						frozen, err = freezeFinished(c, ScanTicket{state: old.state.ticket}, old.state.origin, d, nil, tc.cause)
					} else {
						budget, e := credprotect.NewReadBudget(ctx, time.Minute)
						if e != nil {
							t.Fatal(e)
						}
						defer budget.Close()
						frozen, err = FreezeUnstarted(c, ScanTicket{}, budget, tc.cause)
					}
					if err != nil {
						t.Fatal(err)
					}
					if frozen.state.request.Reason != tc.want {
						t.Errorf("frozen reason=%s want=%s", frozen.state.request.Reason, tc.want)
					}
					if _, err = s.Finalize(ctx, c, frozen); err != nil {
						t.Fatal(err)
					}
					var stored string
					if err = p.QueryRow(ctx, "SELECT failure_reason FROM scan_runs WHERE id=$1", j.ID).Scan(&stored); err != nil {
						t.Fatal(err)
					}
					summary, err := scanresult.NewReader(p).GetScan(ctx, j.ID)
					if err != nil {
						t.Fatal(err)
					}
					if stored != tc.want || summary.ProtectedRead == nil || summary.ProtectedRead.Reason != tc.want {
						t.Fatalf("stored=%s public=%+v want=%s", stored, summary.ProtectedRead, tc.want)
					}
				})
			}
		}
	})
}
