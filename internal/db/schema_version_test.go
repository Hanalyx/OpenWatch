// @spec system-schema-version-gate
//
// Schema version reads for the serve and worker boot gate (CP
// bugs/OW-OW-219). The database tests skip without OPENWATCH_TEST_DSN.

package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
)

// migrationName is the only form an embedded migration may take.
var migrationName = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)

// newestByName reads the newest embedded version from the filenames, apart
// from the code under test, and fails on a misnamed or duplicate-numbered
// file.
func newestByName(t *testing.T) int64 {
	t.Helper()
	names, err := migrations.List()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]string{}
	var newest int64
	for _, n := range names {
		m := migrationName.FindStringSubmatch(n)
		if m == nil {
			t.Fatalf("embedded migration %q is not named NNNN_<name>.sql", n)
		}
		v, _ := strconv.ParseInt(m[1], 10, 64)
		if prev, dup := seen[v]; dup {
			t.Fatalf("embedded migrations %q and %q share number %d", prev, n, v)
		}
		seen[v] = n
		if v > newest {
			newest = v
		}
	}
	if newest == 0 {
		t.Fatal("no embedded migrations")
	}
	return newest
}

// saveVersions snapshots goose_db_version and restores it after the test.
func saveVersions(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `CREATE TABLE _schema_gate_saved AS SELECT * FROM goose_db_version`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, q := range []string{
			`DELETE FROM goose_db_version`,
			`INSERT INTO goose_db_version SELECT * FROM _schema_gate_saved`,
			`DROP TABLE _schema_gate_saved`,
		} {
			if _, err := pool.Exec(ctx, q); err != nil {
				t.Errorf("restore goose_db_version (%s): %v", q, err)
				return
			}
		}
	})
}

// @ac AC-09
// The binary's version is the highest-numbered embedded migration, and every
// embedded migration is well named with a number of its own.
func TestSchemaVersion_LatestIsTheHighestNumberedMigration(t *testing.T) {
	t.Run("system-schema-version-gate/AC-09", func(t *testing.T) {
		want := newestByName(t)
		got, err := migrations.Latest()
		if err != nil || got != want {
			t.Fatalf("Latest() = %d, %v; want %d, the highest-numbered file", got, err, want)
		}
	})
}

// @ac AC-07
// @ac AC-08
func TestSchemaVersion_Current(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Pool(t)
	want := newestByName(t)

	got, err := migrations.Current(ctx, pool)
	if err != nil || got != want {
		t.Fatalf("precondition: Current() on the migrated package database = %d, %v; want %d", got, err, want)
	}
	if err := migrations.CheckSchema(ctx, pool); err != nil {
		t.Fatalf("precondition: CheckSchema() on the migrated package database = %v; want nil", err)
	}

	// A newest version recorded as rolled back is not current.
	t.Run("system-schema-version-gate/AC-07", func(t *testing.T) {
		saveVersions(t, pool)
		if _, err := pool.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, false)`, want); err != nil {
			t.Fatal(err)
		}
		got, err := migrations.Current(ctx, pool)
		if err != nil {
			t.Fatal(err)
		}
		sqlDB, err := goose.OpenDBWithDriver("pgx", pool.Config().ConnString())
		if err != nil {
			t.Fatal(err)
		}
		defer sqlDB.Close()
		if err := goose.SetDialect("postgres"); err != nil {
			t.Fatal(err)
		}
		gooseSays, err := goose.GetDBVersionContext(ctx, sqlDB)
		if err != nil {
			t.Fatal(err)
		}
		if got != gooseSays || got >= want {
			t.Fatalf("Current() = %d, goose says %d; want them equal and below %d", got, gooseSays, want)
		}
		var mismatch *migrations.SchemaMismatchError
		if err := migrations.CheckSchema(ctx, pool); !errors.As(err, &mismatch) || mismatch.Database != got || mismatch.Binary != want {
			t.Fatalf("CheckSchema() = %v; want a mismatch at %d against %d", err, got, want)
		}
	})

	// No version table reads as 0 and creates nothing.
	t.Run("system-schema-version-gate/AC-08", func(t *testing.T) {
		const schema = "schema_gate_empty"
		if _, err := pool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`) })
		u, err := url.Parse(pool.Config().ConnString())
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		empty, err := pgxpool.New(ctx, u.String())
		if err != nil {
			t.Fatal(err)
		}
		defer empty.Close()

		got, err := migrations.Current(ctx, empty)
		if err != nil || got != 0 {
			t.Fatalf("Current() on an empty schema = %d, %v; want 0, nil", got, err)
		}
		err = migrations.CheckSchema(ctx, empty)
		wantMsg := fmt.Sprintf("database schema is at 0, this binary needs %d; run openwatch migrate", want)
		if err == nil || err.Error() != wantMsg {
			t.Fatalf("CheckSchema() = %v; want %q", err, wantMsg)
		}
		var n int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM information_schema.tables WHERE table_schema = $1`, schema).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("the check created %d table(s) in an empty schema; it must only read", n)
		}
	})
}

// @ac AC-10
func TestSchemaVersion_MismatchMessages(t *testing.T) {
	t.Run("system-schema-version-gate/AC-10", testMismatchMessages)
}

func testMismatchMessages(t *testing.T) {
	cases := []struct {
		db, bin int64
		want    string
	}{
		{68, 69, "database schema is at 68, this binary needs 69; run openwatch migrate"},
		{0, 69, "database schema is at 0, this binary needs 69; run openwatch migrate"},
		{70, 69, "database schema is at 70, newer than this binary (69); migrations are forward-only, so install the openwatch release that migrated this database"},
	}
	for _, tc := range cases {
		got := (&migrations.SchemaMismatchError{Database: tc.db, Binary: tc.bin}).Error()
		if got != tc.want {
			t.Errorf("SchemaMismatchError{%d, %d} = %q; want %q", tc.db, tc.bin, got, tc.want)
		}
	}
}
