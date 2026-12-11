//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/jackc/pgx/v5"
)

// EmptyMutationMigrationForAdapter preserves the same guarded empty-only
// round trip for external real-writer tests. It exists only in fixture-tagged test builds.
func EmptyMutationMigrationForAdapter(t *testing.T, ctx context.Context, tx pgx.Tx) func() {
	t.Helper()
	return fixtureEmptyMutationMigration(t, ctx, tx)
}

// fixtureEmptyMutationMigration removes only empty 0078 authority around an
// older legacy migration fixture. Every retention guard stays enabled. The
// owning test transaction must restore 0078 or roll back before it can finish.
func fixtureEmptyMutationMigration(t *testing.T, ctx context.Context, tx pgx.Tx) func() {
	t.Helper()
	// Read the embedded copy: callers run from more than one package directory.
	source, e := fs.ReadFile(migrations.FS(), "0078_mutation_ownership.sql")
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
