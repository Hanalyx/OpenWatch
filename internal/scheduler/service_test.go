// @spec system-scheduler
//
// AC traceability (this file):
//   AC-04  TestDispatch_SkipLocked_DisjointClaim
//          TestDispatch_FuturesNotClaimed
//   AC-05  TestDispatch_MaintenanceMode_RowSkipped
//   AC-13  TestDispatch_EmitsScheduleUpdated

package scheduler

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
)

// freshPool returns a pool against a clean schedule + queue state.
// Applies all migrations (including 0011) and truncates the tables this
// package writes to.
func freshPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := dbtest.FreshPool(t)
	ctx := context.Background()

	// Truncate everything the scheduler touches, in FK order.
	for _, stmt := range []string{
		"TRUNCATE TABLE host_backoff_state CASCADE",
		"TRUNCATE TABLE host_compliance_schedule CASCADE",
		"TRUNCATE TABLE job_queue CASCADE",
		"TRUNCATE TABLE groups CASCADE",
		"TRUNCATE TABLE audit_events CASCADE",
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			// Acceptable failure: table may not exist on some migration
			// states; the next test's migration apply re-creates them.
			t.Logf("truncate (ok if benign): %v", err)
		}
	}
	return pool
}

// seedUser inserts a minimal users row so hosts.created_by FK is
// satisfiable.
func seedUser(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	id, _ := uuid.NewV7()
	_, err := pool.Exec(context.Background(),
		`INSERT INTO users (id, username, email, password_hash)
		 VALUES ($1, $2, $3, $4)`,
		id, "scheduler-test-user", "stu@example.com", "argon2id$dummy") // pragma: allowlist secret
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return id
}

// seedHost inserts a minimal hosts row so the FK on
// host_compliance_schedule.host_id is satisfied. Returns the new id.
// Uses the full UUID in the hostname so the hostname/environment/active
// unique index can't collide across rapidly-created seeds.
func seedHost(t *testing.T, pool *pgxpool.Pool, createdBy uuid.UUID) uuid.UUID {
	t.Helper()
	id, _ := uuid.NewV7()
	_, err := pool.Exec(context.Background(),
		`INSERT INTO hosts (id, hostname, ip_address, created_by)
		 VALUES ($1, $2, $3::inet, $4)`,
		id, "host-"+id.String(), "192.0.2.10", createdBy)
	if err != nil {
		t.Fatalf("seed host: %v", err)
	}
	return id
}

// seedSchedule inserts a host_compliance_schedule row that is due now,
// not in maintenance.
func seedSchedule(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID, opts ...func(*scheduleSeed)) {
	t.Helper()
	cfg := scheduleSeed{
		state:       StateCritical, // due-now and 1h interval makes the math obvious
		next:        time.Now().Add(-1 * time.Minute),
		maintenance: false,
	}
	for _, o := range opts {
		o(&cfg)
	}
	_, err := pool.Exec(context.Background(), `
		INSERT INTO host_compliance_schedule
			(host_id, compliance_state, next_scheduled_scan, maintenance_mode)
		VALUES ($1, $2, $3, $4)`,
		hostID, string(cfg.state), cfg.next, cfg.maintenance)
	if err != nil {
		t.Fatalf("seed schedule: %v", err)
	}
}

type scheduleSeed struct {
	state       ComplianceState
	next        time.Time
	maintenance bool
}

func withNext(t time.Time) func(*scheduleSeed) { return func(c *scheduleSeed) { c.next = t } }

// setHostMaintenance flips hosts.maintenance_mode — the per-host flag the
// host-detail toggle writes and the dispatcher (via host_effective_maintenance)
// now honors.
func setHostMaintenance(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID, on bool) {
	t.Helper()
	_, err := pool.Exec(context.Background(),
		`UPDATE hosts SET maintenance_mode = $2 WHERE id = $1`, hostID, on)
	if err != nil {
		t.Fatalf("set host maintenance: %v", err)
	}
}

// seedManualMaintenanceGroup creates a manual group with maintenance=true and
// adds hostID as a member — the per-group maintenance path.
func seedManualMaintenanceGroup(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID) {
	t.Helper()
	gid, _ := uuid.NewV7()
	_, err := pool.Exec(context.Background(),
		`INSERT INTO groups (id, name, kind, membership, maintenance)
		 VALUES ($1, $2, 'site', 'manual', true)`, gid, "maint-"+gid.String())
	if err != nil {
		t.Fatalf("seed maintenance group: %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO group_members (group_id, host_id) VALUES ($1, $2)`, gid, hostID); err != nil {
		t.Fatalf("seed group member: %v", err)
	}
}

// newTestService builds a Service ready for Dispatch with a deterministic
// clock pinned to a passed-in time. Uses an in-memory audit recorder so
// the test can assert on emissions. The recorder's append is guarded
// by emitMu so concurrent-Dispatch tests stay race-clean.
func newTestService(t *testing.T, pool *pgxpool.Pool, now time.Time, calls *[]emitCall) *Service {
	t.Helper()
	ladder := LoadIntervals(validTiers()).Ladder
	load := LoadResult{Ladder: ladder, PolicyVersion: "1.0.0"}

	emit := func(ctx context.Context, code audit.Code, ev audit.Event) {
		emitMu.Lock()
		defer emitMu.Unlock()
		*calls = append(*calls, emitCall{Code: code, Event: ev})
	}

	svc := NewService(pool, load, testKey(), emit)
	svc.Now = func() time.Time { return now }
	return svc
}

// emitMu serializes appends to the *[]emitCall recorder from concurrent
// Dispatch goroutines in AC-04's SKIP-LOCKED test.
var emitMu sync.Mutex

// withCorrelation seeds a correlation_id into the context (required by
// queue.Enqueue).
func withCorrelation(ctx context.Context, id string) context.Context {
	return correlation.Set(ctx, id)
}

// @ac AC-04
// AC-04: Two concurrent Dispatch calls claim DISJOINT host sets via
// FOR UPDATE SKIP LOCKED. The union of their claims equals the full set
// of due rows; no host appears in both, no host is missed.
func TestDispatch_SkipLocked_DisjointClaim(t *testing.T) {
	t.Run("system-scheduler/AC-04", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		const N = 12
		var hostIDs []uuid.UUID
		for i := 0; i < N; i++ {
			h := seedHost(t, pool, user)
			seedSchedule(t, pool, h)
			hostIDs = append(hostIDs, h)
		}

		var calls []emitCall
		now := time.Now()
		svc := newTestService(t, pool, now, &calls)

		// Two concurrent Dispatch goroutines. Each gets its own ctx
		// (and its own correlation_id) so queue.Enqueue accepts.
		var (
			wg             sync.WaitGroup
			countA, countB int
			errA, errB     error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			ctx := withCorrelation(context.Background(), "tick-A")
			countA, errA = svc.Dispatch(ctx)
		}()
		go func() {
			defer wg.Done()
			ctx := withCorrelation(context.Background(), "tick-B")
			countB, errB = svc.Dispatch(ctx)
		}()
		wg.Wait()

		if errA != nil {
			t.Fatalf("tick A: %v", errA)
		}
		if errB != nil {
			t.Fatalf("tick B: %v", errB)
		}

		// Each ran exactly one tx; together they dispatched ALL N hosts
		// once each. No overlap.
		if countA+countB != N {
			t.Errorf("countA(%d) + countB(%d) = %d, want %d", countA, countB, countA+countB, N)
		}

		// Verify via DB: every host now has a future next_scheduled_scan
		// (advanced from the seeded past time).
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, h := range hostIDs {
			var nextScan time.Time
			err := pool.QueryRow(ctx,
				`SELECT next_scheduled_scan FROM host_compliance_schedule WHERE host_id = $1`,
				h).Scan(&nextScan)
			if err != nil {
				t.Fatalf("read schedule for %s: %v", h, err)
			}
			if !nextScan.After(now) {
				t.Errorf("host %s: next_scheduled_scan = %v, want > %v (was not advanced)", h, nextScan, now)
			}
		}

		// Verify queue: exactly N scan jobs enqueued, one per host.
		var jobCount int
		err := pool.QueryRow(ctx,
			`SELECT count(*) FROM job_queue WHERE job_type = 'scan'`).Scan(&jobCount)
		if err != nil {
			t.Fatalf("count job_queue: %v", err)
		}
		if jobCount != N {
			t.Errorf("job_queue scan count = %d, want %d (some hosts double-dispatched or missed)", jobCount, N)
		}
	})
}

// @ac AC-04
// AC-04 (negative case): rows with next_scheduled_scan in the future are
// NOT claimed by Dispatch. Confirms the time predicate works alongside
// SKIP LOCKED.
func TestDispatch_FuturesNotClaimed(t *testing.T) {
	t.Run("system-scheduler/AC-04", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		future := time.Now().Add(2 * time.Hour)

		// 3 future hosts, 0 due hosts.
		for i := 0; i < 3; i++ {
			h := seedHost(t, pool, user)
			seedSchedule(t, pool, h, withNext(future))
		}

		var calls []emitCall
		svc := newTestService(t, pool, time.Now(), &calls)

		ctx := withCorrelation(context.Background(), "tick-future")
		dispatched, err := svc.Dispatch(ctx)
		if err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if dispatched != 0 {
			t.Errorf("dispatched = %d, want 0 (all hosts have future next_scheduled_scan)", dispatched)
		}
	})
}

// @ac AC-05
// AC-05: a host in effective maintenance is skipped by Dispatch even when
// due — whether the maintenance is per-host (hosts.maintenance_mode, set by
// the host-detail toggle) or per-group (a maintenance group it belongs to).
// Enforcement resolves through the host_effective_maintenance view; the
// skipped host's schedule row is left unadvanced so it resumes on the next
// tick after maintenance clears.
func TestDispatch_MaintenanceMode_RowSkipped(t *testing.T) {
	t.Run("system-scheduler/AC-05", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		hPerHost := seedHost(t, pool, user)  // per-host maintenance
		hPerGroup := seedHost(t, pool, user) // per-group maintenance
		hNormal := seedHost(t, pool, user)   // not in maintenance

		// All three due-now; two are placed in maintenance by different scopes.
		seedSchedule(t, pool, hPerHost)
		seedSchedule(t, pool, hPerGroup)
		seedSchedule(t, pool, hNormal)
		setHostMaintenance(t, pool, hPerHost, true)
		seedManualMaintenanceGroup(t, pool, hPerGroup)

		var calls []emitCall
		svc := newTestService(t, pool, time.Now(), &calls)

		ctx := withCorrelation(context.Background(), "tick-maint")
		dispatched, err := svc.Dispatch(ctx)
		if err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if dispatched != 1 {
			t.Errorf("dispatched = %d, want 1 (only hNormal should be claimed)", dispatched)
		}

		// Neither maintenance host's schedule was advanced (still in the past).
		ctx2, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, tc := range []struct {
			name   string
			hostID uuid.UUID
		}{{"per-host", hPerHost}, {"per-group", hPerGroup}} {
			var next time.Time
			if err := pool.QueryRow(ctx2,
				`SELECT next_scheduled_scan FROM host_compliance_schedule WHERE host_id = $1`,
				tc.hostID).Scan(&next); err != nil {
				t.Fatalf("read %s schedule: %v", tc.name, err)
			}
			if !next.Before(time.Now()) {
				t.Errorf("%s host next_scheduled_scan = %v; should be unchanged (dispatcher must skip it)", tc.name, next)
			}
		}
	})
}

// TestHostSchedule_MaintenanceFromEffectiveView is a regression test for the
// host-detail schedule projection: HostSchedule must read maintenance from
// host_effective_maintenance (per-host OR per-group, migration 0049), NOT the
// never-written host_compliance_schedule.maintenance_mode column. Before the
// fix that column always read false, so the "paused for maintenance" tile on
// the host-detail Auto-scan card was permanently unreachable.
func TestHostSchedule_MaintenanceFromEffectiveView(t *testing.T) {
	pool := freshPool(t)
	user := seedUser(t, pool)
	hNormal := seedHost(t, pool, user)
	hPerHost := seedHost(t, pool, user)
	hPerGroup := seedHost(t, pool, user)
	seedSchedule(t, pool, hNormal)
	seedSchedule(t, pool, hPerHost)
	seedSchedule(t, pool, hPerGroup)
	setHostMaintenance(t, pool, hPerHost, true)
	seedManualMaintenanceGroup(t, pool, hPerGroup)

	for _, tc := range []struct {
		name   string
		hostID uuid.UUID
		want   bool
	}{
		{"normal host not in maintenance", hNormal, false},
		{"per-host maintenance", hPerHost, true},
		{"per-group maintenance", hPerGroup, true},
	} {
		info, err := HostSchedule(context.Background(), pool, tc.hostID)
		if err != nil {
			t.Fatalf("%s: HostSchedule: %v", tc.name, err)
		}
		if !info.Found {
			t.Fatalf("%s: schedule row not found", tc.name)
		}
		if info.Maintenance != tc.want {
			t.Errorf("%s: Maintenance = %v, want %v", tc.name, info.Maintenance, tc.want)
		}
	}
}

// @ac AC-13
// AC-13: every UPDATE to host_compliance_schedule emits one
// scheduler.schedule.updated audit event with the expected detail keys.
func TestDispatch_EmitsScheduleUpdated(t *testing.T) {
	t.Run("system-scheduler/AC-13", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		h := seedHost(t, pool, user)
		seedSchedule(t, pool, h)

		var calls []emitCall
		svc := newTestService(t, pool, time.Now(), &calls)

		ctx := withCorrelation(context.Background(), "tick-audit")
		if _, err := svc.Dispatch(ctx); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}

		// Dispatch now stages the schedule event in its transaction. Preserve
		// every event/detail assertion below and forbid a second async copy.
		for _, c := range calls {
			if c.Code == audit.SchedulerScheduleUpdated {
				t.Fatal("durable schedule event was also emitted asynchronously")
			}
		}
		rows, err := pool.Query(ctx, `SELECT detail FROM audit_events
			WHERE correlation_id='tick-audit' AND action=$1`, string(audit.SchedulerScheduleUpdated))
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var detail []byte
			if err := rows.Scan(&detail); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			calls = append(calls, emitCall{Code: audit.SchedulerScheduleUpdated, Event: audit.Event{Detail: detail}})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}

		// Count scheduler.schedule.updated events. Exactly one per
		// dispatched host; here that's 1.
		var schedUpdated int
		var seenTickDispatched bool
		for _, c := range calls {
			switch c.Code {
			case audit.SchedulerScheduleUpdated:
				schedUpdated++
				// Decode detail and assert expected keys.
				var detail map[string]any
				if err := decodeDetailJSON(c.Event.Detail, &detail); err != nil {
					t.Fatalf("decode detail: %v", err)
				}
				if detail["host_id"] != h.String() {
					t.Errorf("Detail.host_id = %v, want %v", detail["host_id"], h.String())
				}
				if detail["change_kind"] != "next_scan_advanced" {
					t.Errorf("Detail.change_kind = %v, want next_scan_advanced", detail["change_kind"])
				}
			case audit.SchedulerTickDispatched:
				seenTickDispatched = true
			}
		}
		if schedUpdated != 1 {
			t.Errorf("scheduler.schedule.updated emissions = %d, want 1", schedUpdated)
		}
		if !seenTickDispatched {
			t.Error("expected one scheduler.tick.dispatched per Dispatch call, got none")
		}
	})
}

// decodeDetailJSON unmarshals an audit.Event.Detail (json.RawMessage)
// into a generic map for test assertions.
func decodeDetailJSON(raw []byte, into any) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, into)
}

// seedBackoff writes one backoff row for a probe. The scan dispatcher
// must consult the 'scan' row and ignore every other probe's.
func seedBackoff(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID, probe string, suppressUntil time.Time) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO host_backoff_state
			(host_id, probe_type, consecutive_failures, suppress_until, last_failure_at, updated_at)
		VALUES ($1, $2, 3, $3, now(), now())`,
		hostID, probe, suppressUntil)
	if err != nil {
		t.Fatalf("seed %s backoff: %v", probe, err)
	}
}

func nextScan(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID) time.Time {
	t.Helper()
	var n time.Time
	if err := pool.QueryRow(context.Background(),
		`SELECT next_scheduled_scan FROM host_compliance_schedule WHERE host_id = $1`,
		hostID).Scan(&n); err != nil {
		t.Fatalf("read next_scheduled_scan: %v", err)
	}
	return n
}

// @ac AC-23
// AC-23: an active scan backoff suppresses dispatch, and nothing else does.
//
// The worker has always written this ladder. Until now no query read it on
// the scan path, so a suppressed host was re-enqueued on the very next tick
// and the 24h dead-letter ceiling did not exist in practice (CP
// bugs/OW-031). Four hosts cover the whole predicate: no row, an active scan
// row, an expired scan row, and an intelligence-only row.
func TestDispatch_ScanBackoffSuppressesOnlyItsOwnProbe(t *testing.T) {
	t.Run("system-scheduler/AC-23", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		now := time.Now()

		hNone := seedHost(t, pool, user)   // no backoff at all
		hActive := seedHost(t, pool, user) // scan backoff, still running
		hExpired := seedHost(t, pool, user)
		hIntel := seedHost(t, pool, user) // intelligence backoff only
		for _, h := range []uuid.UUID{hNone, hActive, hExpired, hIntel} {
			seedSchedule(t, pool, h, withNext(now.Add(-1*time.Minute)))
		}
		suppressUntil := now.Add(30 * time.Minute)
		seedBackoff(t, pool, hActive, "scan", suppressUntil)
		seedBackoff(t, pool, hExpired, "scan", now.Add(-5*time.Minute))
		seedBackoff(t, pool, hIntel, "intel", now.Add(6*time.Hour))

		beforeActive := nextScan(t, pool, hActive)

		var calls []emitCall
		svc := newTestService(t, pool, now, &calls)
		dispatched, err := svc.Dispatch(withCorrelation(context.Background(), "tick-backoff"))
		if err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if dispatched != 3 {
			t.Errorf("dispatched = %d, want 3 (no-backoff, expired-backoff and intel-only hosts)", dispatched)
		}

		enqueued := map[uuid.UUID]bool{}
		rows, err := pool.Query(context.Background(),
			`SELECT (payload->>'host_id')::uuid FROM job_queue`)
		if err != nil {
			t.Fatalf("read queue: %v", err)
		}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				t.Fatalf("scan queued host: %v", err)
			}
			enqueued[id] = true
		}
		rows.Close()

		if enqueued[hActive] {
			t.Error("a host inside its scan backoff window was enqueued; the ladder is recorded and not applied")
		}
		if !enqueued[hExpired] {
			t.Error("a host whose scan backoff has expired was not enqueued; suppression outlived its window")
		}
		if !enqueued[hIntel] {
			t.Error("an intelligence-only backoff suppressed a scan; the two ladders are independent")
		}
		if !enqueued[hNone] {
			t.Error("a host with no backoff row was not enqueued")
		}

		// A skipped host keeps its place in the queue of due work. Advancing
		// it would push the host a whole interval past the suppression it was
		// already serving.
		if after := nextScan(t, pool, hActive); !after.Equal(beforeActive) {
			t.Errorf("the skipped host's next_scheduled_scan moved %v -> %v; a suppressed host "+
				"must become due the moment its window passes", beforeActive, after)
		}

		// Same host, same rows, clock past the window: it dispatches.
		later := suppressUntil.Add(1 * time.Minute)
		svcLater := newTestService(t, pool, later, &calls)
		if _, err := svcLater.Dispatch(withCorrelation(context.Background(), "tick-after")); err != nil {
			t.Fatalf("Dispatch after expiry: %v", err)
		}
		var queued int
		if err := pool.QueryRow(context.Background(),
			`SELECT count(*) FROM job_queue WHERE (payload->>'host_id')::uuid = $1`, hActive).Scan(&queued); err != nil {
			t.Fatalf("count queued: %v", err)
		}
		if queued == 0 {
			t.Error("the host was still suppressed after its window passed")
		}
	})
}

// @ac AC-23
// A host carrying BOTH ladders at once is decided on the scan row alone.
// This is the arrangement migration 0064 made possible; before it the two
// rows could not coexist, so the question could not be asked.
func TestDispatch_BothLaddersPresent_DecidedByTheScanRow(t *testing.T) {
	t.Run("system-scheduler/AC-23", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		now := time.Now()

		hScanActive := seedHost(t, pool, user)
		hScanExpired := seedHost(t, pool, user)
		for _, h := range []uuid.UUID{hScanActive, hScanExpired} {
			seedSchedule(t, pool, h, withNext(now.Add(-1*time.Minute)))
			seedBackoff(t, pool, h, "intel", now.Add(6*time.Hour))
		}
		seedBackoff(t, pool, hScanActive, "scan", now.Add(30*time.Minute))
		seedBackoff(t, pool, hScanExpired, "scan", now.Add(-30*time.Minute))

		var calls []emitCall
		svc := newTestService(t, pool, now, &calls)
		if _, err := svc.Dispatch(withCorrelation(context.Background(), "tick-both")); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}

		for _, tc := range []struct {
			host uuid.UUID
			want bool
			why  string
		}{
			{hScanActive, false, "its scan backoff is active"},
			{hScanExpired, true, "its scan backoff expired, and the intel row is not the scan dispatcher's business"},
		} {
			var n int
			if err := pool.QueryRow(context.Background(),
				`SELECT count(*) FROM job_queue WHERE (payload->>'host_id')::uuid = $1`, tc.host).Scan(&n); err != nil {
				t.Fatalf("count queued: %v", err)
			}
			if (n > 0) != tc.want {
				t.Errorf("host enqueued=%v, want %v: %s", n > 0, tc.want, tc.why)
			}
		}
	})
}
