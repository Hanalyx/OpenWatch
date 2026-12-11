package discovery

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func observationFixture(t *testing.T) (*pgxpool.Pool, *credprotect.Store, uuid.UUID, uuid.UUID) {
	t.Helper()
	pool := dbtest.FreshPool(t)
	user, host, credential := uuid.New(), uuid.New(), uuid.New()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, []any{user, "observation-" + user.String(), user.String() + "@example.com"}},
		{`INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'observation','192.0.2.10',$2)`, []any{host, user}},
		{`INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,is_active,created_by) VALUES($1,'system','metadata-only','ops','password',decode('01','hex'),true,$2)`, []any{credential, user}},
	} {
		if _, err := pool.Exec(context.Background(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	return pool, credprotect.New(pool), host, credential
}
func captureFacts(t *testing.T, store *credprotect.Store, host, credential uuid.UUID) credprotect.ObservationOrigin {
	t.Helper()
	o, err := store.CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: host, CredentialID: credential, Consumer: credprotect.ObservationDiscovery})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// @spec system-host-discovery
// @ac AC-35
func TestDiscoveryObservationOrdering(t *testing.T) {
	t.Run("system-host-discovery/AC-35", func(t *testing.T) {
		pool, store, host, credential := observationFixture(t)
		older := captureFacts(t, store, host, credential)
		other := credprotect.New(pool)
		newer := captureFacts(t, other, host, credential)
		svc := NewService(pool, nil, nil)
		latest := SystemFacts{OSName: "new", OSFamily: "rocky", CollectedAt: time.Now(), Observed: map[FactCategory]bool{CatOSRelease: true}}
		if applied, err := svc.persistObservation(context.Background(), other, newer, claimLease(t, pool, host), latest, nil); err != nil || !applied {
			t.Fatal("new result failed", err)
		}
		for _, f := range []SystemFacts{{OSName: "old", CollectedAt: time.Now().Add(-time.Minute), Observed: map[FactCategory]bool{CatOSRelease: true}}, {CollectedAt: time.Now(), Attempts: map[FactCategory]string{CatOSRelease: "blocked"}}} {
			if applied, err := svc.persistObservation(context.Background(), store, older, claimLease(t, pool, host), f, nil); err != nil || applied {
				t.Fatal("older result applied", err)
			}
		}
		var name, mirror, status string
		if err := pool.QueryRow(context.Background(), `SELECT i.os_name,h.os_family,i.category_freshness->'os_release'->>'status' FROM host_system_info i JOIN hosts h ON h.id=i.host_id WHERE h.id=$1`, host).Scan(&name, &mirror, &status); err != nil {
			t.Fatal(err)
		}
		if name != "new" || mirror != "rocky" || status != "ok" {
			t.Fatal("old result changed current projection", name, mirror, status)
		}
	})
}

// @spec system-host-discovery
// @ac AC-35
func TestDiscoveryObservationLeaseAndOrigin(t *testing.T) {
	t.Run("system-host-discovery/AC-35", func(t *testing.T) {
		for _, changed := range []bool{false, true} {
			t.Run(map[bool]string{false: "lost_lease", true: "changed_origin"}[changed], func(t *testing.T) {
				pool, store, host, credential := observationFixture(t)
				o := captureFacts(t, store, host, credential)
				lease := claimLease(t, pool, host)
				if changed {
					if _, err := pool.Exec(context.Background(), `UPDATE hosts SET username='changed' WHERE id=$1`, host); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := queue.CompleteLeased(context.Background(), pool, lease); err != nil {
						t.Fatal(err)
					}
				}
				f := SystemFacts{OSName: "stale", CollectedAt: time.Now(), Observed: map[FactCategory]bool{CatOSRelease: true}}
				applied, err := NewService(pool, nil, nil).persistObservation(context.Background(), store, o, lease, f, nil)
				if changed && (!errors.Is(err, credprotect.ErrAccountSnapshotChanged) || applied) {
					t.Fatal("changed origin applied", err)
				}
				if !changed && !errors.Is(err, queue.ErrLeaseLost) {
					t.Fatal("lost lease applied", err)
				}
				var n int
				if err = pool.QueryRow(context.Background(), `SELECT count(*) FROM host_system_info WHERE host_id=$1`, host).Scan(&n); err != nil {
					t.Fatal(err)
				}
				if n != 0 {
					t.Fatal("refused result wrote facts")
				}
			})
		}
	})
}
