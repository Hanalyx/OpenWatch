//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fixtureMaintenanceExec uses the supported early guard for physical host edits.
func fixtureMaintenanceExec(ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) (pgconn.CommandTag, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if strings.Contains(sql, "hosts") && len(args) > 0 {
		if h, ok := args[0].(uuid.UUID); ok {
			if _, err = tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h); err != nil {
				return pgconn.CommandTag{}, err
			}
		}
	}
	tag, err := tx.Exec(ctx, sql, args...)
	if err != nil {
		return tag, err
	}
	return tag, tx.Commit(ctx)
}
