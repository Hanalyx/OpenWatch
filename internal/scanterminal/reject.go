package scanterminal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MatchesComposition checks identity only; it grants no execution authority.
func (s *Store) MatchesComposition(pool *pgxpool.Pool, reads *kensa.ReadCoordinator) bool {
	return s != nil && s.state != nil && s.state.deps.Pool == pool && reads.UsesObservationStore(s.state.deps.Observations)
}

// RejectJob atomically rejects an unauthenticated payload under its live lease.
// It never uses the payload's host as publication or account authority.
func (s *Store) RejectJob(ctx context.Context, j *queue.Job) error {
	if s == nil || s.state == nil || j == nil || j.JobType != "scan" || !j.Lease().Valid() {
		return ErrInvalid
	}
	if _, err := s.VerifyJob(j); err == nil {
		return ErrInvalid
	}
	ctx = correlation.Set(ctx, j.CorrelationID)
	detail, _ := json.Marshal(map[string]string{"job_id": j.ID.String(), "failure": "hmac_rejected"})
	event, err := audit.Prepare(ctx, audit.SchedulerJobHmacRejected, audit.Event{ActorType: "system", Detail: detail})
	if err != nil {
		return err
	}
	tx, err := s.state.deps.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var raw []byte
	var corr, kind string
	err = tx.QueryRow(ctx, "SELECT payload,correlation_id,job_type FROM job_queue WHERE id=$1 AND lease_token=$2 AND status='processing' FOR UPDATE", j.ID, j.Lease().Token).Scan(&raw, &corr, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return queue.ErrLeaseLost
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, j.Payload) || corr != j.CorrelationID || kind != "scan" {
		return ErrInvalid
	}
	if err = queue.FailLeased(ctx, tx, j.Lease(), "hmac_rejected"); err != nil {
		return err
	}
	// Missing runs are not inserted from an unauthenticated host claim.
	if _, err = tx.Exec(ctx, "UPDATE scan_runs SET status='failed',finished_at=clock_timestamp(),failure_reason='hmac_rejected' WHERE id=$1 AND status IN ('queued','running')", j.ID); err != nil {
		return err
	}
	if err = audit.InsertPreparedWith(ctx, tx, []audit.PreparedEvent{event}); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return errors.Join(ErrRecordingUnknown, err)
	}
	return nil
}
