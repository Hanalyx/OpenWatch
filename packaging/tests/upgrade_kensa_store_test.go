// @spec release-upgrade
//
// AC traceability (this file):
//
//	AC-13  TestUpgrade_KensaStoreCheckStopsBeforeMigrating

package packaging_test

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa" // also registers the "sqlite" driver Kensa's store uses
)

type noKensaTransport struct{}

func (noKensaTransport) Connect(context.Context, kensaapi.HostConfig) (kensaapi.Transport, error) {
	return nil, os.ErrInvalid
}

// kensaStoreWithOrphan makes a remediation store with the linked Kensa
// (v0.12.0, schema 3) at path and, unless clean, adds a recover_journal row
// with no transactions row, held in the -wal file by a connection the caller
// closes.
func kensaStoreWithOrphan(t *testing.T, path string, clean bool) *sql.DB {
	t.Helper()
	svc, err := pkgkensa.DefaultWithTransportFactory(context.Background(), path, noKensaTransport{})
	if err != nil {
		t.Fatalf("create the store: %v", err)
	}
	if err := svc.Close(); err != nil {
		t.Fatal(err)
	}
	if clean {
		return nil
	}
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`INSERT INTO recover_journal
		(txn_id, host_id, rule_id, transactional, session_id, phase, cursor, intent_json, created_at)
		VALUES ('0193a5c2-0000-7000-8000-000000000359', '10.0.0.7', 'audit-sudo-log', 1, NULL, 'applying', 0, '{}', ?)`,
		time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert the orphan row: %v", err)
	}
	return db
}

// @ac AC-13
// AC-13: the upgrade helper backs up Kensa's remediation store with the
// service stopped and runs the new binary's kensa-store-check before
// PostgreSQL is migrated. The real script runs against stub systemctl and a
// stub openwatch whose kensa-store-check is this tree's real binary, asked
// about the target schema in TARGET_SCHEMA. A store holding an interrupted
// transaction, checked against schema 4, stops the upgrade: exit 1, the
// service left stopped and never started, no migrate, the store's files
// byte-identical, a backup of all three, and the transaction named. The check
// runs before the database-reachability early exit, so the same store stops
// the upgrade when the database is unreachable too; a clear store with the
// database unreachable exits 0 with nothing migrated and the service left
// stopped. The same store against this binary's own schema, and an absent
// store, let the upgrade migrate and start as before.
func TestUpgrade_KensaStoreCheckStopsBeforeMigrating(t *testing.T) {
	t.Run("release-upgrade/AC-13", func(t *testing.T) {
		root := appDir(t)
		work := t.TempDir()
		real := filepath.Join(work, "openwatch-real")
		build := exec.Command("go", "build", "-o", real, "./cmd/openwatch")
		build.Dir = root
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build openwatch: %v\n%s", err, out)
		}

		stubs := filepath.Join(work, "stubs")
		if err := os.Mkdir(stubs, 0o755); err != nil {
			t.Fatal(err)
		}
		calls := filepath.Join(work, "calls")
		stub := map[string]string{
			"systemctl": "#!/bin/sh\necho \"systemctl $*\" >> " + calls + "\nexit 0\n",
			"openwatch": "#!/bin/sh\necho \"openwatch $*\" >> " + calls + "\n" +
				"if [ \"$1\" = kensa-store-check ]; then exec " + real + " \"$@\" ${TARGET_SCHEMA:+--target-schema $TARGET_SCHEMA}; fi\n" +
				"if [ \"$1 $2\" = \"migrate --status\" ]; then exit ${MIGRATE_STATUS_EXIT:-0}; fi\n" +
				"exit 0\n",
		}
		for name, body := range stub {
			if err := os.WriteFile(filepath.Join(stubs, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		script := filepath.Join(root, "packaging", "common", "openwatch-upgrade.sh")

		type outcome struct {
			code   int
			out    string
			calls  string
			backup string
		}
		run := func(t *testing.T, store, target string, dbReachable bool) outcome {
			t.Helper()
			_ = os.Remove(calls)
			backups := filepath.Join(t.TempDir(), "backups")
			conf := filepath.Join(t.TempDir(), "upgrade.conf")
			if err := os.WriteFile(conf, []byte("AUTO_BACKUP=yes\nBACKUP_DIR="+backups+"\nKENSA_STORE="+store+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script)
			cmd.Env = []string{
				"PATH=" + stubs + ":/usr/bin:/bin",
				"HOME=" + work,
				"OPENWATCH_UPGRADE_CONF=" + conf,
				"OPENWATCH_SECRETS_ENV=" + filepath.Join(work, "no-secrets.env"),
				"TARGET_SCHEMA=" + target,
			}
			if !dbReachable {
				cmd.Env = append(cmd.Env, "MIGRATE_STATUS_EXIT=1")
			}
			out, _ := cmd.CombinedOutput()
			c, _ := os.ReadFile(calls)
			matches, _ := filepath.Glob(filepath.Join(backups, "kensa-pre-upgrade-*"))
			b := ""
			if len(matches) == 1 {
				b = matches[0]
			}
			return outcome{cmd.ProcessState.ExitCode(), string(out), string(c), b}
		}
		storeFiles := func(path string) map[string][]byte {
			m := map[string][]byte{}
			for _, s := range []string{"", "-wal", "-shm"} {
				if b, err := os.ReadFile(path + s); err == nil {
					m[s] = b
				}
			}
			return m
		}

		// Interrupted transaction, new binary migrates to schema 4: stop.
		store := filepath.Join(t.TempDir(), "remediation.db")
		db := kensaStoreWithOrphan(t, store, false)
		before := storeFiles(store)
		if len(before) != 3 {
			t.Fatalf("fixture has %d of the 3 store files", len(before))
		}
		got := run(t, store, "4", true)
		if got.code != 1 {
			t.Errorf("interrupted: exit %d, want 1\n%s", got.code, got.out)
		}
		for _, want := range []string{"KENSA STORE CHECK FAILED", "0193a5c2-0000-7000-8000-000000000359", "10.0.0.7", "STOPPED"} {
			if !strings.Contains(got.out, want) {
				t.Errorf("interrupted: output lacks %q\n%s", want, got.out)
			}
		}
		if !strings.Contains(got.calls, "systemctl stop openwatch.service") {
			t.Error("interrupted: the service was not stopped before the check")
		}
		if strings.Contains(got.calls, "systemctl start") {
			t.Error("interrupted: the service was started")
		}
		if strings.Contains(got.calls, "openwatch migrate\n") || strings.Contains(got.calls, "openwatch migrate --backup-dir") {
			t.Error("interrupted: PostgreSQL was migrated")
		}
		after := storeFiles(store)
		for s, b := range before {
			if !bytes.Equal(after[s], b) {
				t.Errorf("interrupted: store file remediation.db%s changed", s)
			}
		}
		if got.backup == "" {
			t.Error("interrupted: no kensa-pre-upgrade backup was made")
		} else {
			for s, b := range before {
				if c, err := os.ReadFile(filepath.Join(got.backup, "remediation.db"+s)); err != nil || !bytes.Equal(c, b) {
					t.Errorf("interrupted: backup of remediation.db%s missing or different", s)
				}
			}
		}

		// The database is unreachable: the check still runs first, and a found
		// transaction still stops the upgrade with the service stopped.
		got = run(t, store, "4", false)
		if got.code != 1 {
			t.Errorf("unreachable, interrupted: exit %d, want 1\n%s", got.code, got.out)
		}
		for _, want := range []string{"KENSA STORE CHECK FAILED", "0193a5c2-0000-7000-8000-000000000359", "10.0.0.7", "STOPPED"} {
			if !strings.Contains(got.out, want) {
				t.Errorf("unreachable, interrupted: output lacks %q\n%s", want, got.out)
			}
		}
		if !strings.Contains(got.calls, "systemctl stop openwatch.service") || strings.Contains(got.calls, "systemctl start") {
			t.Errorf("unreachable, interrupted: want the service stopped and never started\n%s", got.calls)
		}
		if strings.Contains(got.calls, "openwatch migrate --backup-dir") || got.backup == "" {
			t.Errorf("unreachable, interrupted: want a backup and no migration (backup %q)\n%s", got.backup, got.calls)
		}
		after = storeFiles(store)
		for s, b := range before {
			if !bytes.Equal(after[s], b) {
				t.Errorf("unreachable, interrupted: store file remediation.db%s changed", s)
			}
		}

		// Unreachable, and the store is clear: the package does not fail, the
		// store was still backed up and checked, nothing is migrated, and the
		// service stays stopped rather than run the new binary against an
		// unmigrated schema.
		got = run(t, store, "", false)
		if got.code != 0 {
			t.Errorf("unreachable, clear: exit %d, want 0\n%s", got.code, got.out)
		}
		if got.backup == "" || !strings.Contains(got.calls, "openwatch kensa-store-check") {
			t.Errorf("unreachable, clear: want the store backed up and checked (backup %q)\n%s", got.backup, got.calls)
		}
		if strings.Contains(got.calls, "openwatch migrate --backup-dir") || strings.Contains(got.calls, "systemctl start") {
			t.Errorf("unreachable, clear: want no migration and the service left stopped\n%s", got.calls)
		}
		for _, want := range []string{"database not reachable", "STOPPED", "systemctl start openwatch"} {
			if !strings.Contains(got.out, want) {
				t.Errorf("unreachable, clear: output lacks %q\n%s", want, got.out)
			}
		}

		// The same store against this binary's own schema: proceed.
		got = run(t, store, "", true)
		_ = db.Close()
		if got.code != 0 {
			t.Errorf("linked schema: exit %d, want 0\n%s", got.code, got.out)
		}
		if !strings.Contains(got.calls, "openwatch migrate --backup-dir") || !strings.Contains(got.calls, "systemctl start openwatch.service") {
			t.Errorf("linked schema: did not migrate and start\n%s", got.calls)
		}
		if got.backup == "" {
			t.Error("linked schema: no kensa-pre-upgrade backup was made")
		}

		// No store at all: no backup, no check, migrate and start.
		got = run(t, filepath.Join(t.TempDir(), "absent.db"), "4", true)
		if got.code != 0 || got.backup != "" || strings.Contains(got.calls, "kensa-store-check") {
			t.Errorf("absent store: exit %d, backup %q, calls\n%s", got.code, got.backup, got.calls)
		}
		if !strings.Contains(got.calls, "systemctl start openwatch.service") {
			t.Error("absent store: the service was not started")
		}
	})
}
