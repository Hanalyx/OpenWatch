package scanruns

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-scan-runs
// @ac AC-11
func TestFinishSuppliedTransaction(t *testing.T) {
	t.Run("system-scan-runs/AC-11", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		id := uuid.New()
		ctx := context.Background()
		if err := Insert(ctx, pool, Run{ID: id, HostID: host, TriggerSource: TriggerScheduled}); err != nil {
			t.Fatal(err)
		}
		in := RunFinish{ID: id, HostID: host, Status: StatusCompleted, Counts: &Counts{Pass: 1}, FinishedAt: time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC), EngineVersion: "fixture-engine", ProtectedRead: []byte(`{"version":1,"commands":1}`)}
		for _, commit := range []bool{false, true} {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			bad := in
			bad.HostID = uuid.New()
			ok, err := FinishWith(ctx, tx, bad)
			if err != nil || ok {
				t.Fatalf("wrong host changed row: %v %v", ok, err)
			}
			ok, err = FinishWith(ctx, tx, in)
			if err != nil || !ok {
				t.Fatalf("finish: %v %v", ok, err)
			}
			if commit {
				err = tx.Commit(ctx)
			} else {
				err = tx.Rollback(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			run, err := Get(ctx, pool, id)
			if err != nil {
				t.Fatal(err)
			}
			want := StatusQueued
			if commit {
				want = StatusCompleted
			}
			if run.Status != want {
				t.Fatalf("status %s want %s", run.Status, want)
			}
		}
		ok, err := FinishWith(ctx, pool, in)
		if err != nil || ok {
			t.Fatalf("terminal row accepted repeat without receipt: %v %v", ok, err)
		}
		var commands int
		if err = pool.QueryRow(ctx, "SELECT (protected_read->>'commands')::int FROM scan_runs WHERE id=$1", id).Scan(&commands); err != nil || commands != 1 {
			t.Fatalf("diagnostic %d %v", commands, err)
		}
	})
}

// @spec system-scan-runs
// @ac AC-11
func TestFinishDiagnosticBoundMatchesSchema(t *testing.T) {
	t.Run("system-scan-runs/AC-11", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := context.Background()
		host := seedHost(t, pool, seedUser(t, pool))
		id := uuid.New()
		if err := Insert(ctx, pool, Run{ID: id, HostID: host, TriggerSource: TriggerScheduled}); err != nil {
			t.Fatal(err)
		}
		raw := []byte(`{"version":1,"ledger":"` + strings.Repeat("x", 70000) + `"}`)
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		ok, err := FinishWith(ctx, tx, RunFinish{ID: id, HostID: host, Status: StatusFailed, FailureReason: "unsupported", FinishedAt: time.Now(), ProtectedRead: raw})
		if err != nil || !ok {
			t.Fatalf("valid bounded diagnostic rejected: %v %v", ok, err)
		}
	})
}
