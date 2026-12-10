//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// commitFault is a TxBeginner whose transactions fail at commit. With
// afterCommit set the commit happens and only its acknowledgment is lost.
type commitFault struct {
	pool        *pgxpool.Pool
	afterCommit bool
}

func (c commitFault) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return faultTx{Tx: tx, afterCommit: c.afterCommit}, nil
}

type faultTx struct {
	pgx.Tx
	afterCommit bool
}

func (t faultTx) Commit(ctx context.Context) error {
	if t.afterCommit {
		if err := t.Tx.Commit(ctx); err != nil {
			return err
		}
		return errors.New("connection lost before the commit was acknowledged")
	}
	_ = t.Tx.Rollback(ctx)
	return errors.New("commit failed")
}
