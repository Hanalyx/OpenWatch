package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

// refuseMismatchedSchema returns 0 when the database schema is at exactly the
// newest migration embedded in this binary, and 1 otherwise. A mismatch is
// logged and also written to stderr as one plain line naming the database's
// version, the binary's, and what to do. serve and worker call it straight
// after opening the pool. migrate must not: it is how the schema catches up.
func refuseMismatchedSchema(ctx context.Context, pool *pgxpool.Pool, command string, stderr *os.File) int {
	err := migrations.CheckSchema(ctx, pool)
	if err == nil {
		return 0
	}
	var mismatch *migrations.SchemaMismatchError
	if errors.As(err, &mismatch) {
		slog.ErrorContext(ctx, "database schema does not match this binary; refusing to start",
			slog.Int64("database_version", mismatch.Database),
			slog.Int64("binary_version", mismatch.Binary),
			slog.String("error", err.Error()))
	} else {
		slog.ErrorContext(ctx, "could not read the database schema version; refusing to start",
			slog.String("error", err.Error()))
	}
	fmt.Fprintf(stderr, "openwatch %s: %v\n", command, err)
	return 1
}
