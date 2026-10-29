// @spec system-os-intelligence
//
// AC traceability (this file):
//
//	AC-09  TestRunCycle_OneSSHDialPerCall
//	AC-10  TestRunCycle_SudoFailureIsPartialSuccess
//	AC-14  TestPersist_OnConflictDoesNotDuplicate
//	AC-15  TestMigration_HasClosedEnumCheckOnEventCode

package collector

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// @ac AC-09
func TestRunCycle_OneSSHDialPerCall(t *testing.T) {
	t.Run("system-os-intelligence/AC-09", func(t *testing.T) {
		f, svc, _ := collectorFixture(t, nil, nil)
		if _, err := svc.RunCycle(testCtx(t), f.Host); err != nil {
			t.Fatal(err)
		}
		if f.Authentications.Load() != 1 || f.Execs.Load() < 10 {
			t.Fatal("batch did not share one protected SSH connection")
		}
	})
}

// @ac AC-10
func TestRunCycle_SudoFailureIsPartialSuccess(t *testing.T) {
	t.Run("system-os-intelligence/AC-10", func(t *testing.T) {
		f, svc, commands := collectorFixture(t, nil, nil)
		commands.denyShadow = true
		if _, err := svc.RunCycle(testCtx(t), f.Host); err != nil {
			t.Fatal(err)
		}
		snap, err := svc.loadPriorSnapshot(testCtx(t), f.Host)
		if err != nil {
			t.Fatal(err)
		}
		if snap.KernelRelease == "" || len(snap.Packages) == 0 {
			t.Fatal("world-readable observations lost")
		}
		if _, ok := snap.ConfigHashes["/etc/shadow"]; ok {
			t.Fatal("denied shadow hash recorded")
		}
		if f.StdinBytes.Load() != 0 {
			t.Fatal("password fallback performed")
		}
	})
}

// @ac AC-14
// AC-14: source inspection — the events INSERT MUST use ON CONFLICT
// (host_id, event_code, occurred_at) DO NOTHING so retried RunCycles
// don't double-insert.
func TestPersist_OnConflictDoesNotDuplicate(t *testing.T) {
	t.Run("system-os-intelligence/AC-14", func(t *testing.T) {
		_, file, _, _ := runtime.Caller(0)
		src, err := os.ReadFile(filepath.Join(filepath.Dir(file), "observation_store.go"))
		if err != nil {
			t.Fatalf("read collector.go: %v", err)
		}
		s := string(src)
		if !strings.Contains(s, "ON CONFLICT(host_id,event_code,occurred_at) DO NOTHING") {
			t.Errorf("persist() events INSERT must carry ON CONFLICT(host_id,event_code,occurred_at) DO NOTHING — idempotency under retry guaranteed by the constraint")
		}
	})
}

// @ac AC-15
// AC-15: migration 0018 carries a CHECK clause enumerating every
// taxonomy code. Source inspection: the file contains a CHECK on
// event_code AND every code in taxonomyCodes appears in the CHECK list.
func TestMigration_HasClosedEnumCheckOnEventCode(t *testing.T) {
	t.Run("system-os-intelligence/AC-15", func(t *testing.T) {
		_, file, _, _ := runtime.Caller(0)
		// Walk up to internal/db/migrations.
		dir := filepath.Dir(file)
		var migPath string
		for i := 0; i < 8; i++ {
			cand := filepath.Join(dir, "db", "migrations", "0018_host_intelligence.sql")
			if _, err := os.Stat(cand); err == nil {
				migPath = cand
				break
			}
			dir = filepath.Dir(dir)
		}
		if migPath == "" {
			t.Fatalf("could not locate migration 0018")
		}
		src, err := os.ReadFile(migPath)
		if err != nil {
			t.Fatalf("read migration: %v", err)
		}
		s := string(src)
		if !strings.Contains(s, "CHECK (event_code IN (") {
			t.Errorf("migration 0018 missing CHECK on event_code — closed enum invariant unenforced at DB")
		}
		for _, code := range Codes() {
			if !strings.Contains(s, "'"+string(code)+"'") {
				t.Errorf("migration 0018 CHECK is missing taxonomy code %q", code)
			}
		}
	})
}

// AC-11: sanity — exercised end-to-end by collector_db_test.go
// AC-12: sanity — exercised end-to-end by collector_db_test.go
// publishEvent + emitAuditFor exercised here without DB so the unit
// tests catch logic regressions even if the integration tests can't
// run (no OPENWATCH_TEST_DSN).
func TestPublishAndAudit_NilBusOrEmit_NoPanic(t *testing.T) {
	svc := NewService(nil, nil, nil)
	svc.publishEvent(context.Background(), uuid.New(), Event{
		Code: CodeSystemPackageUpdated, Severity: "info",
		Detail: map[string]any{"name": "openssh"},
	})
	svc.emitAuditFor(context.Background(), uuid.New(),
		Event{Code: CodeSystemPackageUpdated, Severity: "info",
			Detail: map[string]any{"name": "openssh"}}, "test-corr-id")
}
