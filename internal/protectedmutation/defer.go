package protectedmutation

import (
	"context"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

func (s *Store) DeferUnentered(ctx context.Context, c Claim, o Outcome, available time.Time) error {
	if !s.validClaim(c) || !c.state.eligible || o.state == nil || o.state.store != s.state || o.state.claim != c.state || !o.state.deferrable || !errors.Is(o.state.cause, ErrPreEntryBusy) || available.IsZero() || !available.Before(c.state.budget.Bounds().PreEntry) {
		return ErrInvalid
	}
	c.state.mu.Lock()
	closed := c.state.operationClosed
	attempted := c.state.attempted
	c.state.mu.Unlock()
	if !closed || attempted {
		return ErrInvalid
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var token *uuid.UUID
	var status string
	if e = tx.QueryRow(ctx, "SELECT status,lease_token FROM job_queue WHERE id=$1 FOR UPDATE", c.state.lease.JobID).Scan(&status, &token); e != nil {
		return e
	}
	if status != "processing" || token == nil || *token != c.state.lease.Token {
		return queue.ErrLeaseLost
	}
	var request, action uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT id FROM remediation_requests WHERE id=$1 FOR UPDATE", c.state.payload.RequestID).Scan(&request); e != nil {
		return e
	}
	if e = tx.QueryRow(ctx, "SELECT id FROM mutation_actions WHERE id=$1 FOR UPDATE", c.state.payload.ActionID).Scan(&action); e != nil {
		return e
	}
	var used bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mutation_entries WHERE action_id=$1) OR EXISTS(SELECT 1 FROM mutation_receipts WHERE action_id=$1)", action).Scan(&used); e != nil {
		return e
	}
	if used {
		return ErrInvalid
	}
	tag, e := tx.Exec(ctx, "UPDATE job_queue SET status='pending',lease_token=NULL,locked_at=NULL,available_at=$3 WHERE id=$1 AND lease_token=$2 AND status='processing'", c.state.lease.JobID, c.state.lease.Token, available)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return queue.ErrLeaseLost
	}
	return tx.Commit(ctx)
}
