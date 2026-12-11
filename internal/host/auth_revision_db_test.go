package host

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func hostRevision(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) int64 {
	t.Helper()
	var n int64
	if err := pool.QueryRow(context.Background(), `SELECT auth_revision FROM hosts WHERE id=$1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// @spec system-host-inventory
// @ac AC-13
func TestHostAuthRevisionWriters(t *testing.T) {
	t.Run("system-host-inventory/AC-13", func(t *testing.T) {
		svc, pool, user := freshService(t)
		ctx := context.Background()
		h, err := svc.CreateHost(ctx, CreateParams{Hostname: "revision.example", IPAddress: "192.0.2.10", CreatedBy: user})
		if err != nil {
			t.Fatal(err)
		}
		if hostRevision(t, pool, h.ID) != 1 {
			t.Fatal("create revision")
		}
		empty := ""
		name := "display"
		if _, err := svc.UpdateHost(ctx, h.ID, UpdateParams{Username: &empty, DisplayName: &name}); err != nil {
			t.Fatal(err)
		}
		if hostRevision(t, pool, h.ID) != 1 {
			t.Fatal("empty PATCH remains stored NULL and must not bump")
		}
		if _, err := svc.UpdateHost(ctx, h.ID, UpdateParams{Username: &empty, DisplayName: &name}); err != nil {
			t.Fatal(err)
		}
		if hostRevision(t, pool, h.ID) != 1 {
			t.Fatal("no-op bumped")
		}
		ip := "192.0.2.11"
		port := 2222
		account := "override"
		if _, err := svc.UpdateHost(ctx, h.ID, UpdateParams{IPAddress: &ip, Port: &port, Username: &account}); err != nil {
			t.Fatal(err)
		}
		if hostRevision(t, pool, h.ID) != 2 {
			t.Fatal("multi-field change must bump once")
		}
		if err := svc.SoftDelete(ctx, h.ID); err != nil {
			t.Fatal(err)
		}
		if hostRevision(t, pool, h.ID) != 3 {
			t.Fatal("soft delete did not bump")
		}
	})
}

// @spec system-host-inventory
// @ac AC-14
func TestHostAuthRevisionMetadata(t *testing.T) {
	t.Run("system-host-inventory/AC-14", func(t *testing.T) {
		svc, pool, user := freshService(t)
		ctx := context.Background()
		h, err := svc.CreateHost(ctx, CreateParams{Hostname: "metadata.example", IPAddress: "192.0.2.10", CreatedBy: user})
		if err != nil {
			t.Fatal(err)
		}
		name, env := "display", "test"
		if _, err := svc.UpdateHost(ctx, h.ID, UpdateParams{DisplayName: &name, Environment: &env}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SetTarget(ctx, h.ID, "stig"); err != nil {
			t.Fatal(err)
		}
		if _, err := dbtest.PolicyExec(ctx, pool, h.ID, `UPDATE hosts SET maintenance_mode=true,os_family='rhel',os_version='9',updated_at=clock_timestamp() WHERE id=$1`, h.ID); err != nil {
			t.Fatal(err)
		}
		if hostRevision(t, pool, h.ID) != 1 {
			t.Fatal("ordinary metadata/facts bumped auth revision")
		}
	})
}

// @spec system-host-inventory
// @ac AC-15
func TestHostAuthRevisionABAAndRollback(t *testing.T) {
	t.Run("system-host-inventory/AC-15", func(t *testing.T) {
		svc, pool, user := freshService(t)
		ctx := context.Background()
		h, err := svc.CreateHost(ctx, CreateParams{Hostname: "aba.example", IPAddress: "192.0.2.10", CreatedBy: user, Username: "A"})
		if err != nil {
			t.Fatal(err)
		}
		for _, username := range []string{"B", "A"} {
			if _, err := svc.UpdateHost(ctx, h.ID, UpdateParams{Username: &username}); err != nil {
				t.Fatal(err)
			}
		}
		if hostRevision(t, pool, h.ID) != 3 {
			t.Fatal("ABA revision")
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE hosts SET username='rollback' WHERE id=$1`, h.ID); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if hostRevision(t, pool, h.ID) != 3 {
			t.Fatal("rolled-back revision remained")
		}
	})
}
