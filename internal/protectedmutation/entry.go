package protectedmutation

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
)

type entryPermit struct {
	store           *storeState
	claim           *claimState
	operationID, id uuid.UUID
	used            *atomic.Bool
}

func (p entryPermit) consume(s *operationState) error {
	if p.store == nil || p.claim != s.claim.state || p.store != s.claim.state.store || p.operationID != s.id || p.used == nil || !p.used.CompareAndSwap(false, true) {
		return ErrInvalid
	}
	if s.budget == nil {
		return ErrInvalid
	}
	if _, e := s.budget.PreEntryWindow(); e != nil {
		return e
	}
	if e := s.executionContext().Err(); e != nil {
		return e
	}
	s.mu.Lock()
	s.permitConsumed = true
	s.mu.Unlock()
	return nil
}

type entryOrigin struct {
	Version     int                               `json:"version"`
	ActionID    uuid.UUID                         `json:"action_id"`
	OperationID uuid.UUID                         `json:"operation_id"`
	Consumer    string                            `json:"consumer"`
	Kind        string                            `json:"kind"`
	RuleID      string                            `json:"rule_id"`
	TargetTxnID *uuid.UUID                        `json:"target_txn_id"`
	Origin      credprotect.ObservationProvenance `json:"origin"`
}

func (s *Store) enter(ctx context.Context, o *Operation, g *HostGuard) (entryPermit, string, error) {
	st := o.state
	c := st.claim
	if !s.validClaim(c) || g == nil || g.state == nil {
		return entryPermit{}, "not_attempted", ErrInvalid
	}
	c.state.mu.Lock()
	if !c.state.eligible || c.state.attempted {
		c.state.mu.Unlock()
		return entryPermit{}, "not_attempted", ErrInvalid
	}
	c.state.attempted = true
	c.state.mu.Unlock()
	id := uuid.New()
	metadata := entryPermit{store: s.state, claim: c.state, operationID: st.id, id: id}
	b := st.budget.Bounds()
	bounded, cancel := context.WithDeadline(ctx, b.PreEntry)
	defer cancel()
	ctx = bounded
	if e := ctx.Err(); e != nil {
		return metadata, "not_committed", e
	}
	if !time.Now().Before(b.PreEntry) {
		return metadata, "not_committed", context.DeadlineExceeded
	}
	if e := o.recheckNative(ctx); e != nil {
		return metadata, "not_committed", e
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return metadata, "not_committed", e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var token *uuid.UUID
	var status string
	if e = tx.QueryRow(ctx, "SELECT status,lease_token FROM job_queue WHERE id=$1 FOR UPDATE", c.state.lease.JobID).Scan(&status, &token); e != nil {
		return metadata, "not_committed", e
	}
	if token == nil || *token != c.state.lease.Token || status != "processing" {
		return metadata, "not_committed", queue.ErrLeaseLost
	}
	var request uuid.UUID
	var requestStatus string
	if e = tx.QueryRow(ctx, "SELECT id,status FROM remediation_requests WHERE id=$1 FOR UPDATE", c.state.payload.RequestID).Scan(&request, &requestStatus); e != nil {
		return metadata, "not_committed", e
	}
	var action uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT id FROM mutation_actions WHERE id=$1 FOR UPDATE", c.state.payload.ActionID).Scan(&action); e != nil {
		return metadata, "not_committed", e
	}
	var held *uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT active_entry_id FROM mutation_host_heads WHERE host_record_id=$1 FOR UPDATE", c.HostID()).Scan(&held); e != nil {
		return metadata, "not_committed", e
	}
	if held != nil {
		return metadata, "not_committed", ErrHostHeld
	}
	e = s.state.deps.Observations.WithObservationWriteWith(ctx, tx, st.origin, func(w credprotect.ObservationWrite) error {
		if !w.AccountValid() || !w.EndpointValid() {
			return credprotect.ErrAccountSnapshotChanged
		}
		return nil
	})
	if e != nil {
		return metadata, "not_committed", e
	}
	var classification *uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT e.event_id FROM (SELECT $1::uuid AS credential_id) wanted LEFT JOIN credprotect_classification_heads h USING(credential_id) LEFT JOIN credprotect_classification_events e ON e.event_id=h.last_event_id AND e.effective_username=lower(btrim($2))", st.origin.Provenance().CredentialID, st.origin.Provenance().Username).Scan(&classification); e != nil {
		return metadata, "not_committed", e
	}
	var target *uuid.UUID
	if c.state.payload.Kind == mutationjob.Rollback {
		v := c.state.payload.TargetTxnID
		target = &v
	}
	raw, e := json.Marshal(entryOrigin{1, c.state.payload.ActionID, st.id, string(st.origin.Consumer()), c.state.payload.Kind.String(), c.state.payload.RuleID, target, st.origin.Provenance()})
	if e != nil {
		return metadata, "not_committed", e
	}
	_, e = tx.Exec(ctx, "INSERT INTO mutation_entries(id,action_id,job_id,claim_id,lease_token,host_record_id,origin_bytes,origin_sha256,entered_at,rollback_record_sha256,classification_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,sha256($7),$8,$9,$10)", id, action, c.state.lease.JobID, c.state.id, c.state.lease.Token, c.HostID(), raw, time.Now().UTC(), nullableHash(st.rollbackHash), classification)
	if e != nil {
		return metadata, "not_committed", e
	}
	_, e = tx.Exec(ctx, "UPDATE mutation_host_heads SET active_entry_id=$2 WHERE host_record_id=$1", c.HostID(), id)
	if e != nil {
		return metadata, "not_committed", e
	}
	expected := "approved"
	next := "executing"
	if c.state.payload.Kind == mutationjob.Rollback {
		if !remediation.Status(requestStatus).RollbackEligible() {
			return metadata, "not_committed", remediation.ErrWrongState
		}
		expected = requestStatus
		next = requestStatus
	}
	tag, e := tx.Exec(ctx, "UPDATE remediation_requests SET status=$2,active_mutation_action_id=$3 WHERE id=$1 AND status=$4", request, next, action, expected)
	if e != nil || tag.RowsAffected() != 1 {
		return metadata, "not_committed", errors.Join(ErrTerminalConflict, e)
	}
	if !time.Now().Before(b.PreEntry) {
		return metadata, "not_committed", context.DeadlineExceeded
	}
	if e = g.state.commitTicket(ctx, tx, s.state, c.HostID()); e != nil {
		return metadata, "unknown", e
	}
	if !time.Now().Before(b.PreEntry) {
		return metadata, "committed", context.DeadlineExceeded
	}
	metadata.used = &atomic.Bool{}
	return metadata, "committed", nil
}

func nullableHash(h [32]byte) any {
	if h == ([32]byte{}) {
		return nil
	}
	return h[:]
}
