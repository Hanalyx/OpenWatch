// @spec system-discovery-scheduler
//
// AC traceability (this file):
//
//	AC-05  TestListDiscoveryTargets_FiltersHosts

package scheduler

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// testDSN returns the DSN to test against, or skips when unset.

// freshPool returns a pool against a migrated DB with hosts emptied.
func freshPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := dbtest.FreshPool(t)
	return pool
}

// seedUser inserts the FK target for hosts.created_by.
func seedUser(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	id, _ := uuid.NewV7()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO users (id, username, email, password_hash)
		VALUES ($1, $2, $3, 'argon2-stub')`,
		id, "u-"+id.String()[:8], "u-"+id.String()[:8]+"@example.com")
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	return id
}

// hostSeed describes one host row to insert.
type hostSeed struct {
	name            string
	osDiscoveredAt  *time.Time
	maintenanceMode bool
	deletedAt       *time.Time
}

// seedHost inserts a single host row and returns its id.
func seedHost(t *testing.T, pool *pgxpool.Pool, userID uuid.UUID, seed hostSeed) uuid.UUID {
	t.Helper()
	id, _ := uuid.NewV7()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO hosts (id, hostname, ip_address, port, environment, created_by,
		                   os_discovered_at, maintenance_mode, deleted_at)
		VALUES ($1, $2, $3, 22, 'prod', $4, $5, $6, $7)`,
		id, seed.name, "192.0.2.1", userID, seed.osDiscoveredAt, seed.maintenanceMode, seed.deletedAt)
	if err != nil {
		t.Fatalf("seed host %s: %v", seed.name, err)
	}
	return id
}

// @ac AC-05
// AC-05: listDiscoveryTargets returns ONLY hosts that are
// non-deleted, non-maintenance, and either os_discovered_at NULL OR
// older than now() - IntervalSec. NULL-first ordering.
func TestListDiscoveryTargets_FiltersHosts(t *testing.T) {
	t.Run("system-discovery-scheduler/AC-05", func(t *testing.T) {
		pool := freshPool(t)
		userID := seedUser(t, pool)

		now := time.Now().UTC()
		oldDiscovery := now.Add(-48 * time.Hour)  // 48h old
		freshDiscovery := now.Add(-1 * time.Hour) // 1h old
		deletedAt := now.Add(-1 * time.Minute)

		h1 := seedHost(t, pool, userID, hostSeed{name: "h1-null"})
		h2 := seedHost(t, pool, userID, hostSeed{name: "h2-old", osDiscoveredAt: &oldDiscovery})
		_ = seedHost(t, pool, userID, hostSeed{name: "h3-fresh", osDiscoveredAt: &freshDiscovery})
		_ = seedHost(t, pool, userID, hostSeed{name: "h4-maint", maintenanceMode: true})
		_ = seedHost(t, pool, userID, hostSeed{name: "h5-deleted", deletedAt: &deletedAt})

		svc := NewService(pool)
		// IntervalSec = 24h → fresh (1h old) excluded, old (48h) included.
		got, err := svc.listDiscoveryTargets(context.Background(), 86400, time.Now())
		if err != nil {
			t.Fatalf("listDiscoveryTargets: %v", err)
		}

		gotSet := map[uuid.UUID]bool{}
		for _, id := range got {
			gotSet[id] = true
		}

		if !gotSet[h1] {
			t.Errorf("h1 (NULL os_discovered_at) missing from results")
		}
		if !gotSet[h2] {
			t.Errorf("h2 (48h old os_discovered_at) missing from results")
		}
		if len(got) != 2 {
			t.Errorf("returned %d hosts, want exactly 2 (h1 + h2)", len(got))
		}
		// NULL-first ordering: h1 (NULL) before h2.
		if len(got) >= 2 && got[0] != h1 {
			t.Errorf("first result = %s, want h1 (NULL os_discovered_at sorts first)", got[0])
		}
	})
}

// @spec system-discovery-scheduler
// @ac AC-19
func TestDiscoveryCadenceWithoutFreshFacts(t *testing.T) {
	t.Run("system-discovery-scheduler/AC-19", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		host := seedHost(t, pool, user, hostSeed{name: "deferred"})
		ctx := context.Background()
		now := time.Now().UTC()
		// Persisted schedule metadata is independent of any successful OS observation.
		raw, err := json.Marshal(map[string]any{"version": 1, "fields": map[string]any{"schedule": map[string]any{"generation": 1, "evaluation": "evaluated", "value": map[string]any{"next_at": now.Add(time.Hour)}}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, `INSERT INTO host_system_info(host_id,collected_at,observation_state) VALUES($1,$2,$3)`, host, now, raw); err != nil {
			t.Fatal(err)
		}
		svc := NewService(pool)
		due, err := svc.listDiscoveryTargets(ctx, 86400, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(due) != 0 {
			t.Error("unknown OS facts bypassed recorded normal cadence", due)
		}
		due, err = svc.listDiscoveryTargets(ctx, 86400, now.Add(2*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if len(due) != 1 || due[0] != host {
			t.Error("normal due time was lost", due)
		}
	})
}
