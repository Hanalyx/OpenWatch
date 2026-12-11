package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// FreshPool gives one test an owned clone, without deleting retained rows.
// Its cleanup closes the pool and drops only that unique clone.
func FreshPool(t testing.TB) *pgxpool.Pool {
	t.Helper()
	base := os.Getenv(EnvDSN)
	if base == "" {
		t.Skipf("set %s to run DB integration tests", EnvDSN)
	}
	u, err := url.Parse(base)
	if err != nil || !strings.HasSuffix(strings.Trim(u.Path, "/"), "_test") {
		t.Fatal("dbtest: a _test database URL is required")
	}
	raw := make([]byte, 8)
	if _, err = rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	name := basePrefix(base) + "_case_" + hex.EncodeToString(raw)
	dsn, err := provision(base, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		u.Path = "/postgres"
		admin, err := pgx.Connect(ctx, u.String())
		if err != nil {
			t.Error("dbtest: cleanup connection failed")
			return
		}
		defer func() { _ = admin.Close(ctx) }()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+quoteIdent(name)+" WITH (FORCE)"); err != nil {
			t.Errorf("dbtest: drop owned clone: %v", err)
		}
	})
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// PolicyExec enters the normal single-host policy guard before fixture DML.
// It cannot disable retention or bypass an event/epoch constraint.
func PolicyExec(ctx context.Context, pool *pgxpool.Pool, host any, statement string, args ...any) (pgconn.CommandTag, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, host); err != nil {
		return pgconn.CommandTag{}, err
	}
	tag, err := tx.Exec(ctx, statement, args...)
	if err != nil {
		return tag, err
	}
	return tag, tx.Commit(ctx)
}
