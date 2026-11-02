package credprotect

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// fixtureEmptyMutationMigration removes only empty 0077 authority around an
// older legacy migration fixture. Every retention guard stays enabled. The
// owning test transaction must restore 0077 or roll back before it can finish.
func fixtureEmptyMutationMigration(t *testing.T, ctx context.Context, tx pgx.Tx) func() {
	t.Helper()
	source, e := os.ReadFile("../db/migrations/0077_mutation_ownership.sql")
	if e != nil {
		t.Fatal(e)
	}
	up, down, ok := strings.Cut(string(source), "-- +goose Down")
	if !ok {
		t.Fatal("missing mutation rollback")
	}
	if _, e = tx.Exec(ctx, down); e != nil {
		t.Fatal("empty mutation schema fixture rollback", e)
	}
	return func() {
		t.Helper()
		if _, e := tx.Exec(ctx, up); e != nil {
			t.Fatal("mutation schema fixture restore", e)
		}
	}
}

// EmptyMutationMigrationForAdapter preserves the same guarded empty-only
// round trip for external real-writer tests. It exists only in the test binary.
func EmptyMutationMigrationForAdapter(t *testing.T, ctx context.Context, tx pgx.Tx) func() {
	t.Helper()
	return fixtureEmptyMutationMigration(t, ctx, tx)
}
