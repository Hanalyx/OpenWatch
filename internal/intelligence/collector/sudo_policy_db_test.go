package collector

import (
	"context"
	"testing"
	"time"
)

// @spec system-os-intelligence
// @ac AC-21
func TestSudoPolicyActualOld(t *testing.T) {
	t.Run("system-os-intelligence/AC-21", func(t *testing.T) {
		pool, h, _ := freshDBCollector(t)
		ctx := context.Background()
		svc := &Service{pool: pool}
		snap := Snapshot{Packages: map[string]string{"sudo": "1"}, Groups: map[string][]string{"wheel": {"a", "b"}}, Observed: map[SnapCategory]bool{SnapPackages: true, SnapGroups: true, SnapUptime: true}, UptimeSeconds: 100, CollectedAt: time.Now()}
		epoch := func() int64 {
			var v int64
			if err := pool.QueryRow(ctx, `SELECT epoch FROM credprotect_sudo_host_policy WHERE host_id=$1`, h).Scan(&v); err != nil {
				t.Fatal(err)
			}
			return v
		}
		if err := svc.persist(ctx, h, snap, nil); err != nil {
			t.Fatal(err)
		}
		start := epoch()
		snap.Groups["wheel"] = []string{"b", "a", "a"}
		snap.UptimeSeconds = 110
		if err := svc.persist(ctx, h, snap, nil); err != nil {
			t.Fatal(err)
		}
		if epoch() != start {
			t.Fatal("set reorder or normal uptime invalidated")
		}
		snap.Packages["sudo"] = "2"
		if err := svc.persist(ctx, h, snap, nil); err != nil {
			t.Fatal(err)
		}
		if epoch() != start+1 {
			t.Fatal("actual source change lost")
		}
		snap.UptimeSeconds = 10
		if err := svc.persist(ctx, h, snap, nil); err != nil {
			t.Fatal(err)
		}
		if epoch() != start+2 {
			t.Fatal("reboot signal lost")
		}
		snap.Observed = map[SnapCategory]bool{}
		snap.Attempts = map[SnapCategory]string{SnapPackages: "failed"}
		if err := svc.persist(ctx, h, snap, nil); err != nil {
			t.Fatal(err)
		}
		if epoch() <= start+2 {
			t.Fatal("lost observation did not invalidate")
		}
	})
}

// @spec system-os-intelligence
// @ac AC-22
func TestSudoCollectorSeparateTransaction(t *testing.T) {
	t.Run("system-os-intelligence/AC-22", func(t *testing.T) {
		pool, h, _ := freshDBCollector(t)
		ctx := context.Background()
		svc := &Service{pool: pool}
		outer, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = outer.Rollback(ctx) }()
		if _, err = outer.Exec(ctx, `SELECT pg_try_advisory_xact_lock(hashtext($1)::int8)`, h.String()); err != nil {
			t.Fatal(err)
		}
		if err = svc.persist(ctx, h, Snapshot{Packages: map[string]string{"sudo": "1"}, Observed: map[SnapCategory]bool{SnapPackages: true}, CollectedAt: time.Now()}, nil); err != nil {
			t.Fatal(err)
		}
		_ = outer.Rollback(ctx)
		var version string
		if err = pool.QueryRow(ctx, `SELECT snapshot->'packages'->>'sudo' FROM host_intelligence_state WHERE host_id=$1`, h).Scan(&version); err != nil || version != "1" {
			t.Fatal("outer rollback erased collector", err)
		}
		if _, err = pool.Exec(ctx, `UPDATE host_intelligence_state SET snapshot='{}' WHERE host_id=$1`, h); err == nil {
			t.Fatal("unguarded source edit admitted")
		}
	})
}
