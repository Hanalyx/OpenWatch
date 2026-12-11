package discovery

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func jobState(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) (status, lastErr string) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), `SELECT status,COALESCE(last_error,'') FROM job_queue WHERE id=$1`, id).Scan(&status, &lastErr); err != nil {
		t.Fatal(err)
	}
	return
}
func backoffCount(t *testing.T, pool *pgxpool.Pool, host uuid.UUID) int {
	t.Helper()
	var n int
	_ = pool.QueryRow(context.Background(), `SELECT consecutive_failures FROM host_discovery_backoff WHERE host_id=$1`, host).Scan(&n)
	return n
}

// @spec system-host-discovery
// @ac AC-30
func TestDiscover_RunsUnderItsLease(t *testing.T) {
	t.Run("system-host-discovery/AC-30", func(t *testing.T) {
		for _, mode := range []string{"missing", "transport", "retired", "success"} {
			t.Run(mode, func(t *testing.T) {
				emits := newAuditRecorder()
				f, svc, commands := discoveryFixture(t, emits.Emit, nil)
				ctx := testCtx(t)
				if mode == "missing" {
					if _, err := svc.Discover(ctx, f.Host, queue.Lease{}); !errors.Is(err, ErrNoLease) {
						t.Fatal(err)
					}
					if f.Authentications.Load() != 0 {
						t.Fatal("missing lease dialed")
					}
					return
				}
				lease := claimLease(t, f.Pool, f.Host)
				if mode == "transport" {
					f.CloseTransport()
				}
				if mode == "retired" {
					var once sync.Once
					commands.onCommand = func() {
						once.Do(func() {
							if _, err := f.Pool.Exec(ctx, `UPDATE job_queue SET locked_at=now()-make_interval(secs=>$2) WHERE id=$1`, lease.JobID, (StaleDeadline + time.Minute).Seconds()); err != nil {
								t.Error(err)
							}
							if n, err := RetireStaleJobs(ctx, f.Pool, time.Now()); err != nil || n != 1 {
								t.Error("retire", n, err)
							}
						})
					}
				}
				_, err := svc.Discover(ctx, f.Host, lease)
				status, msg := jobState(t, f.Pool, lease.JobID)
				switch mode {
				case "success":
					if err != nil || status != "completed" || backoffCount(t, f.Pool, f.Host) != 0 || emits.CountFor("host.discovery.completed") != 1 {
						t.Fatal("successful outcome", status, err)
					}
				case "transport":
					if err == nil || status != "failed" || msg == "" || backoffCount(t, f.Pool, f.Host) != 1 {
						t.Fatal("failed outcome", status, msg, err)
					}
				case "retired":
					if !errors.Is(err, queue.ErrLeaseLost) || status != "failed" || backoffCount(t, f.Pool, f.Host) != 1 {
						t.Fatal("retired outcome", status, err)
					}
					var n int
					if err = f.Pool.QueryRow(ctx, `SELECT count(*) FROM host_system_info WHERE host_id=$1`, f.Host).Scan(&n); err != nil || n != 0 {
						t.Fatal("lost lease wrote observations", err)
					}
					if emits.CountFor("host.discovery.completed") != 0 {
						t.Fatal("lost lease emitted success")
					}
				}
			})
		}
	})
}
