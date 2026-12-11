// Package kensastore checks Kensa's remediation store before an upgrade
// starts a binary that would migrate it.
//
// Kensa's store migration 4 (KN-359, Kensa v0.14.0) refuses a store that
// holds a transaction an earlier release left interrupted: a recover_journal
// row with no transactions row. The refusal leaves the store unchanged, but
// it happens at service start, after the package is already upgraded, and
// remediation is then unavailable until an operator finishes the old
// transaction with the earlier release's `kensa recover`. Running the same
// check during the upgrade, with the service stopped, lets the upgrade stop
// before the new binary starts and say what to do.
//
// The check never opens the live store. It copies the store's files (the
// database, -wal and -shm) into a scratch directory and reads the copy, so
// the originals stay byte-identical whatever the check finds.
package kensastore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	// The "sqlite" database/sql driver comes from Kensa's own store package,
	// through pkg/kensa. The store is read with the driver, and the driver
	// version, Kensa writes it with, and no SQLite module is imported here
	// directly (depguard allowlist, system-supply-chain).
	_ "github.com/Hanalyx/kensa/pkg/kensa"
)

// LinkedSchema is the store schema the Kensa module linked into this binary
// creates and migrates to. A test ties it to the pinned module's
// internal/store schemaVersion, so a go.mod bump fails until this is updated.
const LinkedSchema = 3

// RefusingSchema is the first Kensa store schema whose migration refuses a
// store with interrupted legacy transactions (Kensa v0.14.0, KN-359).
const RefusingSchema = 4

// ScratchPrefix starts the name of every scratch directory Check makes. A
// directory with it that outlives its check, because the process was killed,
// is safe to remove once no check could still be using it.
const ScratchPrefix = "kensa-store-check-"

// Interrupted names one transaction an earlier release left unfinished.
type Interrupted struct {
	TxnID  string
	HostID string
}

// Result is what Check found.
type Result struct {
	// Present is false when there is no store at the path: nothing to check.
	Present bool
	// Checked is true when the store is older than RefusingSchema and the
	// target schema would migrate it past that, so the refusal could fire.
	Checked bool
	// Interrupted lists the transactions that would make the migration
	// refuse. Non-empty means the upgrade must stop.
	Interrupted []Interrupted
}

// Check copies the store at dbPath into a fresh directory under workDir and
// asks whether a binary that migrates it to targetSchema would refuse it.
// The scratch copy is removed before Check returns.
func Check(ctx context.Context, dbPath, workDir string, targetSchema int) (Result, error) {
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return Result{}, nil
	} else if err != nil {
		return Result{}, fmt.Errorf("kensastore: stat store: %w", err)
	}
	scratch, err := os.MkdirTemp(workDir, ScratchPrefix+"*")
	if err != nil {
		return Result{}, fmt.Errorf("kensastore: scratch directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(scratch) }()

	copyPath := filepath.Join(scratch, filepath.Base(dbPath))
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := copyFile(ctx, dbPath+suffix, copyPath+suffix); err != nil {
			return Result{}, err
		}
	}
	found, checked, err := interruptedLegacy(ctx, copyPath, targetSchema)
	if err != nil {
		return Result{}, err
	}
	return Result{Present: true, Checked: checked, Interrupted: found}, nil
}

// interruptedLegacy is the one place the check itself lives, so it can be
// swapped for Kensa's own non-migrating store pre-flight when Kensa ships it
// (KN-595, ask A3). Until then it runs the query Kensa's migration 4 runs
// (Kensa 4623e651, internal/store/sqlite.go refuseInterruptedLegacy) against
// the scratch copy at copyPath.
var interruptedLegacy = queryInterruptedLegacy

func queryInterruptedLegacy(ctx context.Context, copyPath string, targetSchema int) ([]Interrupted, bool, error) {
	db, err := sql.Open("sqlite", copyPath)
	if err != nil {
		return nil, false, fmt.Errorf("kensastore: open copy: %w", err)
	}
	defer func() { _ = db.Close() }()

	schema, err := storeSchema(ctx, db)
	if err != nil {
		return nil, false, err
	}
	if schema >= RefusingSchema || targetSchema < RefusingSchema {
		return nil, false, nil
	}
	if schema < 3 {
		// recover_journal arrives with migration 3; an older store has no
		// journal, so nothing in it can be interrupted.
		return nil, true, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT j.txn_id, j.host_id FROM recover_journal j
	    WHERE NOT EXISTS (SELECT 1 FROM transactions t WHERE t.id = j.txn_id) ORDER BY j.rowid`)
	if err != nil {
		return nil, true, fmt.Errorf("kensastore: query interrupted transactions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var found []Interrupted
	for rows.Next() {
		var f Interrupted
		if err := rows.Scan(&f.TxnID, &f.HostID); err != nil {
			return nil, true, fmt.Errorf("kensastore: read interrupted transaction: %w", err)
		}
		found = append(found, f)
	}
	if err := rows.Err(); err != nil {
		return nil, true, fmt.Errorf("kensastore: read interrupted transactions: %w", err)
	}
	return found, true, nil
}

// storeSchema reads the store's schema the way Kensa does: the migration
// history table from schema 4 on, else the legacy schema_version table, else
// 0 for a store with neither.
func storeSchema(ctx context.Context, db *sql.DB) (int, error) {
	for _, table := range []string{"schema_migration_history", "schema_version"} {
		var v int
		err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM "+table).Scan(&v)
		if err == nil {
			return v, nil
		}
		if !strings.Contains(err.Error(), "no such table") {
			return 0, fmt.Errorf("kensastore: read schema version: %w", err)
		}
	}
	return 0, nil
}

// copyChunk is how much copyFile copies between checks of its context, so a
// canceled check stops within one chunk of a large store.
const copyChunk = 1 << 20

// copyFile copies src to dst, preserving nothing but the bytes, and stops
// with the context's error when ctx is done. A missing src is not an error:
// a store need not have -wal or -shm files.
func copyFile(ctx context.Context, src, dst string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("kensastore: copy %s: %w", filepath.Base(src), err)
	}
	in, err := os.Open(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("kensastore: open %s: %w", filepath.Base(src), err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("kensastore: create copy: %w", err)
	}
	buf := make([]byte, copyChunk)
	for {
		if err := ctx.Err(); err != nil {
			_ = out.Close()
			return fmt.Errorf("kensastore: copy %s: %w", filepath.Base(src), err)
		}
		n, readErr := in.Read(buf)
		if n > 0 {
			if _, err := out.Write(buf[:n]); err != nil {
				_ = out.Close()
				return fmt.Errorf("kensastore: copy %s: %w", filepath.Base(src), err)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = out.Close()
			return fmt.Errorf("kensastore: copy %s: %w", filepath.Base(src), readErr)
		}
	}
	return out.Close()
}
