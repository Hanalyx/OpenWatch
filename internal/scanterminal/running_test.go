package scanterminal

import (
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

// @spec system-job-queue
// @ac AC-16
func TestTerminalMarkRunningLease(t *testing.T) {
	t.Run("system-job-queue/AC-16", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		v, e := s.VerifyJob(j)
		if e != nil {
			t.Fatal(e)
		}
		c, e := s.BindClaim(ctx, j, v)
		if e != nil {
			t.Fatal(e)
		}
		started, e := s.MarkRunning(ctx, c)
		if e != nil || !started {
			t.Fatal("start", started, e)
		}
		var first time.Time
		if e = p.QueryRow(ctx, `SELECT started_at FROM scan_runs WHERE id=$1`, j.ID).Scan(&first); e != nil {
			t.Fatal(e)
		}
		if _, e = s.MarkRunning(ctx, c); e != nil {
			t.Fatal(e)
		}
		var second time.Time
		if e = p.QueryRow(ctx, `SELECT started_at FROM scan_runs WHERE id=$1`, j.ID).Scan(&second); e != nil || !second.Equal(first) {
			t.Fatal("repeat changed start", e)
		}
		if _, e = p.Exec(ctx, `UPDATE job_queue SET lease_token=$2 WHERE id=$1`, j.ID, uuid.New()); e != nil {
			t.Fatal(e)
		}
		if _, e = s.MarkRunning(ctx, c); !errors.Is(e, queue.ErrLeaseLost) {
			t.Fatal("obsolete start", e)
		}
	})
}

// @spec system-scan-runs
// @ac AC-11
func TestTerminalMarkRunningDefersMissingRun(t *testing.T) {
	t.Run("system-scan-runs/AC-11", func(t *testing.T) {
		s, p, j, ctx := fixtureWithoutRun(t)
		v, e := s.VerifyJob(j)
		if e != nil {
			t.Fatal(e)
		}
		c, e := s.BindClaim(ctx, j, v)
		if e != nil {
			t.Fatal(e)
		}
		started, e := s.MarkRunning(ctx, c)
		if e != nil || started {
			t.Fatal("missing run claimed started", started, e)
		}
		var n int
		if e = p.QueryRow(ctx, `SELECT count(*) FROM scan_runs WHERE id=$1`, j.ID).Scan(&n); e != nil || n != 0 {
			t.Fatal("run inserted before terminal parent locks", n, e)
		}
	})
}
