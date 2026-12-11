package migrations

import (
	"context"
	"fmt"
	"io/fs"
	"path"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
)

// versionTable is goose's default version table. The repo never changes it.
const versionTable = "goose_db_version"

// Latest returns the newest migration version embedded in this binary: the
// version the schema must be at for this binary to run.
func Latest() (int64, error) { return latestIn(fsys) }

// latestIn returns the highest migration number among the .sql files in f.
func latestIn(f fs.FS) (int64, error) {
	names, err := fs.Glob(f, "*.sql")
	if err != nil {
		return 0, fmt.Errorf("migrations: list: %w", err)
	}
	var latest int64
	for _, n := range names {
		v, err := goose.NumericComponent(path.Base(n))
		if err != nil {
			return 0, fmt.Errorf("migrations: %s: %w", n, err)
		}
		if v > latest {
			latest = v
		}
	}
	if latest == 0 {
		return 0, fmt.Errorf("migrations: no embedded migrations")
	}
	return latest, nil
}

// Current returns the database's schema version as goose computes it, and as
// `openwatch migrate --status` reports it. It only reads: unlike goose's own
// version lookup, it never creates the version table. A database with no
// version table is at version 0.
func Current(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, versionTable).Scan(&exists); err != nil {
		return 0, fmt.Errorf("migrations: look up %s: %w", versionTable, err)
	}
	if !exists {
		return 0, nil
	}
	rows, err := pool.Query(ctx, `SELECT version_id, is_applied FROM `+versionTable+` ORDER BY id DESC`)
	if err != nil {
		return 0, fmt.Errorf("migrations: read %s: %w", versionTable, err)
	}
	defer rows.Close()
	// goose's rule: the newest record for each version says whether it is
	// applied or rolled back, and the first applied version found, newest
	// record first, is the current version.
	rolledBack := map[int64]bool{}
	for rows.Next() {
		var v int64
		var applied bool
		if err := rows.Scan(&v, &applied); err != nil {
			return 0, fmt.Errorf("migrations: read %s: %w", versionTable, err)
		}
		if rolledBack[v] {
			continue
		}
		if applied {
			return v, nil
		}
		rolledBack[v] = true
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("migrations: read %s: %w", versionTable, err)
	}
	return 0, nil
}

// SchemaMismatchError reports a database schema at a different version from
// the newest migration embedded in the binary.
type SchemaMismatchError struct {
	Database int64 // the database's current version
	Binary   int64 // the newest embedded migration
}

func (e *SchemaMismatchError) Error() string {
	if e.Database < e.Binary {
		return fmt.Sprintf("database schema is at %d, this binary needs %d; run openwatch migrate", e.Database, e.Binary)
	}
	return fmt.Sprintf("database schema is at %d, newer than this binary (%d); migrations are forward-only, so install the openwatch release that migrated this database", e.Database, e.Binary)
}

// CheckSchema returns nil when the database is at exactly the newest embedded
// migration, and a *SchemaMismatchError when it is older or newer. Other
// errors mean the version could not be read. serve and the worker call it
// before they write to the database or contact any host (CP bugs/OW-OW-219).
func CheckSchema(ctx context.Context, pool *pgxpool.Pool) error {
	want, err := Latest()
	if err != nil {
		return err
	}
	got, err := Current(ctx, pool)
	if err != nil {
		return err
	}
	if got != want {
		return &SchemaMismatchError{Database: got, Binary: want}
	}
	return nil
}
