package discovery

import (
	"context"
	"testing"
	"time"
)

// @spec system-host-discovery
// @ac AC-32
func TestSudoPolicyLeasedFacts(t *testing.T) {
	t.Run("system-host-discovery/AC-32", func(t *testing.T) {
		pool, h, _ := freshDBHost(t)
		ctx := context.Background()
		svc := &Service{pool: pool}
		facts := SystemFacts{OSName: "Rocky Linux", OSVersion: "9", OSID: "rocky", OSFamily: "rhel", KernelRelease: "5", Architecture: "x86_64", CollectedAt: time.Now(), Observed: map[FactCategory]bool{CatOSRelease: true, CatUname: true}}
		epoch := func() int64 {
			var v int64
			if err := pool.QueryRow(ctx, `SELECT epoch FROM credprotect_sudo_host_policy WHERE host_id=$1`, h).Scan(&v); err != nil {
				t.Fatal(err)
			}
			return v
		}
		if err := svc.persist(ctx, h, claimLease(t, pool, h), facts, nil); err != nil {
			t.Fatal(err)
		}
		first := epoch()
		if err := svc.persist(ctx, h, claimLease(t, pool, h), facts, nil); err != nil {
			t.Fatal(err)
		}
		if epoch() != first {
			t.Fatal("no-op facts invalidated")
		}
		facts.OSVersion = "10"
		if err := svc.persist(ctx, h, claimLease(t, pool, h), facts, nil); err != nil {
			t.Fatal(err)
		}
		if epoch() <= first {
			t.Fatal("facts/mirror changed without event")
		}
		var rev int64
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM hosts WHERE id=$1`, h).Scan(&rev); err != nil || rev != 1 {
			t.Fatal("facts changed auth revision", err)
		}
	})
}

// @spec system-host-discovery
// @ac AC-33
func TestSudoPolicyLeaseRollback(t *testing.T) {
	t.Run("system-host-discovery/AC-33", func(t *testing.T) {
		pool, h, _ := freshDBHost(t)
		ctx := context.Background()
		svc := &Service{pool: pool}
		lease := claimLease(t, pool, h)
		if _, err := pool.Exec(ctx, `UPDATE job_queue SET lease_token=gen_random_uuid() WHERE id=$1`, lease.JobID); err != nil {
			t.Fatal(err)
		}
		facts := SystemFacts{OSName: "Rocky", OSID: "rocky", Observed: map[FactCategory]bool{CatOSRelease: true}, CollectedAt: time.Now()}
		if err := svc.persist(ctx, h, lease, facts, nil); err == nil {
			t.Fatal("lost lease persisted facts")
		}
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_sudo_policy_events`).Scan(&n); err != nil || n != 0 {
			t.Fatal("lost lease left policy event", err)
		}
	})
}
