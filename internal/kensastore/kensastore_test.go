// @spec release-upgrade
//
// AC traceability (this file):
//
//	AC-11  TestCheck_FindsLegacyInterruptedInAConsistentCopy
//	AC-11  TestCheck_InertUnlessTheMigrationWouldRefuse
//	AC-12  TestLinkedSchema_MatchesThePinnedKensaModule

package kensastore

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
)

const (
	orphanTxn  = "0193a5c2-0000-7000-8000-000000000359"
	orphanHost = "10.0.0.7"
)

// noTransport satisfies Kensa's TransportFactory; building the fixture store
// never connects to a host.
type noTransport struct{}

func (noTransport) Connect(context.Context, kensaapi.HostConfig) (kensaapi.Transport, error) {
	return nil, os.ErrInvalid
}

// legacyStore creates a remediation store with the Kensa module this binary
// links (v0.12.0, schema 3) and returns its path.
func legacyStore(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "remediation.db")
	svc, err := pkgkensa.DefaultWithTransportFactory(context.Background(), path, noTransport{})
	if err != nil {
		t.Fatalf("create the store with the linked Kensa: %v", err)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("close the store: %v", err)
	}
	return path
}

// holdOrphan writes a recover_journal row with no transactions row, the
// shape an interrupted transaction leaves, and keeps the connection open so
// the row sits in the -wal file, as it would after a crash. The caller closes
// the returned database.
func holdOrphan(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`INSERT INTO recover_journal
		(txn_id, host_id, rule_id, transactional, session_id, phase, cursor, intent_json, created_at)
		VALUES (?, ?, 'audit-sudo-log', 1, NULL, 'applying', 0, '{}', ?)`,
		orphanTxn, orphanHost, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert the orphan journal row: %v", err)
	}
	if _, err := os.Stat(path + "-wal"); err != nil {
		t.Fatalf("the orphan row is not in a -wal file: %v", err)
	}
	return db
}

func storeBytes(t *testing.T, path string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(path + suffix)
		if err == nil {
			out[suffix] = b
		}
	}
	return out
}

// @ac AC-11
// AC-11: the check finds a transaction an earlier release left interrupted,
// reading a consistent copy and never the store itself. The store is made by
// the linked Kensa (v0.12.0, schema 3) and holds an orphan recover_journal
// row that lives only in its -wal file, so a copy that skipped -wal would
// miss it. Asked about a migration to schema 4, the check names the
// transaction and its host; the database, -wal and -shm files are
// byte-identical afterwards, and the scratch copy is gone.
func TestCheck_FindsLegacyInterruptedInAConsistentCopy(t *testing.T) {
	t.Run("release-upgrade/AC-11", func(t *testing.T) {
		path := legacyStore(t)
		db := holdOrphan(t, path)
		defer func() { _ = db.Close() }()
		before := storeBytes(t, path)
		if len(before) != 3 {
			t.Fatalf("fixture has %d of the 3 store files", len(before))
		}
		work := t.TempDir()

		res, err := Check(context.Background(), path, work, RefusingSchema)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !res.Present || !res.Checked {
			t.Errorf("Present %v, Checked %v; want both true", res.Present, res.Checked)
		}
		want := []Interrupted{{TxnID: orphanTxn, HostID: orphanHost}}
		if len(res.Interrupted) != 1 || res.Interrupted[0] != want[0] {
			t.Errorf("Interrupted = %+v, want %+v", res.Interrupted, want)
		}
		after := storeBytes(t, path)
		for suffix, b := range before {
			if !bytes.Equal(after[suffix], b) {
				t.Errorf("store file %q changed; the check must read a copy", "remediation.db"+suffix)
			}
		}
		if left, _ := os.ReadDir(work); len(left) != 0 {
			t.Errorf("the scratch copy was left behind: %d entries in the work dir", len(left))
		}
	})
}

// @ac AC-11
// AC-11, the cases that must not stop an upgrade: no store at all; a binary
// whose Kensa does not migrate past schema 3 (the linked one today); and a
// store with no interrupted transaction.
func TestCheck_InertUnlessTheMigrationWouldRefuse(t *testing.T) {
	t.Run("release-upgrade/AC-11", func(t *testing.T) {
		ctx := context.Background()
		res, err := Check(ctx, filepath.Join(t.TempDir(), "absent.db"), t.TempDir(), RefusingSchema)
		if err != nil || res.Present || res.Checked || len(res.Interrupted) != 0 {
			t.Errorf("absent store: %+v, %v; want nothing found and no error", res, err)
		}

		path := legacyStore(t)
		db := holdOrphan(t, path)
		res, err = Check(ctx, path, t.TempDir(), LinkedSchema)
		_ = db.Close()
		if err != nil || !res.Present || res.Checked || len(res.Interrupted) != 0 {
			t.Errorf("target schema %d: %+v, %v; want present, not checked, nothing found", LinkedSchema, res, err)
		}

		clean := legacyStore(t)
		res, err = Check(ctx, clean, t.TempDir(), RefusingSchema)
		if err != nil || !res.Present || !res.Checked || len(res.Interrupted) != 0 {
			t.Errorf("clean store: %+v, %v; want checked and nothing found", res, err)
		}
	})
}

// @ac AC-12
// AC-12: LinkedSchema is the schema the pinned Kensa module creates. A go.mod
// bump to a Kensa with migration 4 fails here until LinkedSchema says 4, and
// that change is what arms the upgrade check for real.
func TestLinkedSchema_MatchesThePinnedKensaModule(t *testing.T) {
	t.Run("release-upgrade/AC-12", func(t *testing.T) {
		out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
		if err != nil {
			t.Fatalf("go list -m: %v", err)
		}
		src, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "internal", "store", "schema.go"))
		if err != nil {
			t.Fatalf("read the pinned Kensa store schema: %v", err)
		}
		m := regexp.MustCompile(`(?m)^const schemaVersion = (\d+)$`).FindSubmatch(src)
		if m == nil {
			t.Fatal("no `const schemaVersion = N` in the pinned Kensa internal/store/schema.go")
		}
		pinned, _ := strconv.Atoi(string(m[1]))
		if pinned != LinkedSchema {
			t.Errorf("pinned Kensa store schema is %d, LinkedSchema is %d; update LinkedSchema with the go.mod bump", pinned, LinkedSchema)
		}
	})
}
