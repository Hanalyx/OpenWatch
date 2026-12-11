package scanterminal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanbackoff"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type receiptState struct {
	store        *storeState
	request      canonicalRequest
	raw, effects []byte
	decision     TerminalDisposition
}

// Receipt is a sealed committed decision. Its accessors grant no write authority.
type Receipt struct{ state *receiptState }

func (Receipt) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (r *Receipt) UnmarshalJSON([]byte) error { *r = Receipt{}; return ErrInvalid }
func (r Receipt) Decision() TerminalDisposition {
	if r.state == nil {
		return ""
	}
	return r.state.decision
}

// Reason is the stable code the receipt recorded with its decision, or "" for
// a completed scan or a receipt whose effects do not decode. It is read from
// the committed effects, so it is the code scan_runs.failure_reason holds,
// after any change finalization made (superseded, account_changed).
func (r Receipt) Reason() string {
	if r.state == nil {
		return ""
	}
	var effects publicationEffects
	if json.Unmarshal(r.state.effects, &effects) != nil {
		return ""
	}
	return effects.Reason
}

type FinalizeResult struct {
	Receipt  Receipt
	Replayed bool
}

func (s *Store) readReceipt(ctx context.Context, db rowReader, c ScanClaim) (Receipt, bool, error) {
	var raw, hash, effects []byte
	var token, host uuid.UUID
	var decision TerminalDisposition
	e := db.QueryRow(ctx, `SELECT lease_token,host_record_id,request_bytes,request_sha256,decision,effects FROM scan_terminal_receipts WHERE scan_id=$1`, c.state.lease.JobID).Scan(&token, &host, &raw, &hash, &decision, &effects)
	if errors.Is(e, pgx.ErrNoRows) {
		return Receipt{}, false, nil
	}
	if e != nil {
		return Receipt{}, false, e
	}
	digest := sha256.Sum256(raw)
	if token != c.state.lease.Token || host != c.state.host || !bytes.Equal(hash, digest[:]) || !bytes.HasPrefix(raw, []byte(terminalPrefix)) {
		return Receipt{}, false, ErrTerminalConflict
	}
	var r canonicalRequest
	if e = json.Unmarshal(raw[len(terminalPrefix):], &r); e != nil {
		return Receipt{}, false, ErrTerminalConflict
	}
	if r.ScanID != c.state.lease.JobID || r.HostID != host || r.LeaseToken != token || r.PayloadSHA256 != c.state.payloadHash || r.Correlation != c.state.correlation || r.Policy != c.state.policy {
		return Receipt{}, false, ErrTerminalConflict
	}
	return Receipt{state: &receiptState{store: s.state, request: r, raw: raw, effects: effects, decision: decision}}, true, nil
}
func (s *Store) validateReplay(ctx context.Context, db rowReader, c ScanClaim, r Receipt) error {
	var kind, corr, status string
	var token *uuid.UUID
	var payload []byte
	e := db.QueryRow(ctx, `SELECT job_type,correlation_id,status,lease_token,payload FROM job_queue WHERE id=$1`, c.state.lease.JobID).Scan(&kind, &corr, &status, &token, &payload)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	if token != nil {
		return queue.ErrLeaseLost
	}
	expected := "failed"
	if r.Decision() == DispositionCompleted {
		expected = "completed"
	}
	if kind != "scan" || corr != c.state.correlation || status != expected || sha256.Sum256(payload) != c.state.payloadHash {
		return ErrTerminalConflict
	}
	return nil
}

// Lookup resolves a commit acknowledgment without execution or writer calls.
func (s *Store) Lookup(ctx context.Context, c ScanClaim) (Receipt, bool, error) {
	if !s.validClaim(c) {
		return Receipt{}, false, ErrInvalid
	}
	tx, e := s.state.deps.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return Receipt{}, false, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	r, ok, e := s.readReceipt(ctx, tx, c)
	if e == nil && ok {
		e = s.validateReplay(ctx, tx, c, r)
	}
	if e != nil {
		return Receipt{}, false, e
	}
	if e = tx.Commit(ctx); e != nil {
		return Receipt{}, false, e
	}
	return r, ok, nil
}
func (s *Store) replay(ctx context.Context, db rowReader, c ScanClaim, f FrozenTerminal) (FinalizeResult, bool, error) {
	r, ok, e := s.readReceipt(ctx, db, c)
	if e != nil || !ok {
		return FinalizeResult{}, ok, e
	}
	if !bytes.Equal(r.state.raw, f.state.raw) {
		return FinalizeResult{}, true, ErrTerminalConflict
	}
	if e = s.validateReplay(ctx, db, c, r); e != nil {
		return FinalizeResult{}, true, e
	}
	return FinalizeResult{Receipt: r, Replayed: true}, true, nil
}

// Finalize owns the sole transaction and commit for a terminal bundle.
func (s *Store) Finalize(ctx context.Context, c ScanClaim, f FrozenTerminal) (FinalizeResult, error) {
	if !s.validFrozen(c, f) {
		return FinalizeResult{}, ErrInvalid
	}
	ctx = correlation.Set(ctx, c.state.correlation)
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return FinalizeResult{}, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if r, ok, e := s.replay(ctx, tx, c, f); e != nil || ok {
		return r, e
	}
	// Concurrent first finalizers serialize here. Re-read before lease validation.
	var job uuid.UUID
	e = tx.QueryRow(ctx, `SELECT id FROM job_queue WHERE id=$1 FOR UPDATE`, c.state.lease.JobID).Scan(&job)
	if errors.Is(e, pgx.ErrNoRows) {
		return FinalizeResult{}, queue.ErrLeaseLost
	}
	if e != nil {
		return FinalizeResult{}, e
	}
	if r, ok, e := s.replay(ctx, tx, c, f); e != nil || ok {
		return r, e
	}
	if e = s.checkClaim(ctx, tx, c, false); e != nil {
		return FinalizeResult{}, e
	}
	if f.state.request.RetiredLock != 0 {
		var stillStale bool
		e = tx.QueryRow(ctx, "SELECT locked_at=$2 AND locked_at<clock_timestamp()-interval '600 seconds' FROM job_queue WHERE id=$1", job, timeFromNanos(f.state.request.RetiredLock)).Scan(&stillStale)
		if e != nil {
			return FinalizeResult{}, e
		}
		if !stillStale {
			return FinalizeResult{}, queue.ErrLeaseLost
		}
	}
	var host uuid.UUID
	var status string
	e = tx.QueryRow(ctx, `SELECT host_id,status FROM scan_runs WHERE id=$1 FOR UPDATE`, job).Scan(&host, &status)
	missing := errors.Is(e, pgx.ErrNoRows)
	if e != nil && !missing {
		return FinalizeResult{}, e
	}
	if !missing && (host != c.state.host || status != "queued" && status != "running") {
		return FinalizeResult{}, ErrTerminalConflict
	}
	decision := DispositionRefused
	if f.state.request.RetiredLock != 0 {
		decision = DispositionFailed
	}
	var terminal int64
	if f.state.ticket != nil {
		var id uuid.UUID
		var seq int64
		e = tx.QueryRow(ctx, `SELECT id,sequence FROM scan_read_claims WHERE id=$1 AND scan_id=$2 AND lease_token=$3 AND host_record_id=$4 FOR SHARE`, f.state.ticket.id, job, c.state.lease.Token, c.state.host).Scan(&id, &seq)
		if e != nil {
			return FinalizeResult{}, e
		}
		if seq != f.state.ticket.sequence {
			return FinalizeResult{}, ErrTerminalConflict
		}
		if e = tx.QueryRow(ctx, `SELECT terminal_seq FROM scan_read_heads WHERE host_record_id=$1 FOR UPDATE`, c.state.host).Scan(&terminal); e != nil {
			return FinalizeResult{}, e
		}
		if seq == terminal {
			return FinalizeResult{}, ErrTerminalConflict
		}
		if seq < terminal {
			decision = DispositionSuperseded
		}
	}

	reason := f.state.request.Reason
	if decision == DispositionSuperseded {
		reason = "superseded"
	}
	if (f.state.complete || f.state.hostFailure) && decision != DispositionSuperseded {
		e = s.state.deps.Observations.WithObservationWriteWith(ctx, tx, f.state.origin, func(w credprotect.ObservationWrite) error {
			if w.AccountValid() && w.EndpointValid() {
				if f.state.complete {
					decision = DispositionCompleted
				} else {
					decision = DispositionFailed
				}
			} else {
				reason = "account_changed"
			}
			return nil
		})
		if errors.Is(e, credprotect.ErrAccountSnapshotChanged) {
			reason = "account_changed"
		} else if e != nil {
			return FinalizeResult{}, e
		}
	}
	// A refusal takes only the host parent here. Never acquire observation locks
	// after this point, including when creating a legacy missing run.
	if e = tx.QueryRow(ctx, `SELECT id FROM hosts WHERE id=$1 FOR UPDATE`, c.state.host).Scan(&host); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return FinalizeResult{}, ErrParentMissing
		}
		return FinalizeResult{}, e
	}
	if missing {
		if e = scanruns.Insert(ctx, tx, scanruns.Run{ID: job, HostID: c.state.host, TriggerSource: scanruns.TriggerScheduled, PolicyVersion: c.state.policy, CorrelationID: c.state.correlation}); e != nil {
			return FinalizeResult{}, e
		}
	}
	staged := publicationEffects{Version: 1, Reason: reason}
	var events []audit.PreparedEvent
	finish := scanruns.RunFinish{ID: job, HostID: c.state.host, Status: scanruns.StatusFailed, FinishedAt: f.state.completed, FailureReason: reason, ProtectedRead: f.state.diagnostic}
	code := audit.ScanFailed
	if decision == DispositionCompleted {
		staged, events, e = s.publish(ctx, tx, f)
		if e != nil {
			return FinalizeResult{}, e
		}
		finish.Status = scanruns.StatusCompleted
		finish.Counts = staged.Counts
		finish.EngineVersion = kensa.KensaModuleVersion
		finish.FailureReason = ""
		code = audit.ScanCompleted
		e = queue.CompleteLeased(ctx, tx, c.state.lease)
	} else {
		if decision == DispositionFailed && f.state.hostFailure {
			if e = scanbackoff.ApplyScanBackoffWith(ctx, tx, scanbackoff.BackoffInput{HostID: c.state.host, Decision: scanbackoff.BackoffHostFailure, Reason: kensa.FailureReason(reason), CompletedAt: f.state.completed}); e != nil {
				return FinalizeResult{}, e
			}
		}
		e = queue.FailLeased(ctx, tx, c.state.lease, reason)
	}
	if e != nil {
		return FinalizeResult{}, e
	}
	changed, e := scanruns.FinishWith(ctx, tx, finish)
	if e != nil {
		return FinalizeResult{}, e
	}
	if !changed {
		return FinalizeResult{}, ErrTerminalConflict
	}
	detail, e := json.Marshal(map[string]any{"host_id": host.String(), "scan_id": job.String(), "reason": reason, "policy_version": c.state.policy, "counts": staged.Counts})
	if e != nil {
		return FinalizeResult{}, e
	}
	event, e := audit.Prepare(ctx, code, audit.Event{ID: uuid.NewSHA1(job, []byte("terminal")), OccurredAt: f.state.completed, ActorType: "system", PolicyVersion: c.state.policy, Detail: detail})
	if e != nil {
		return FinalizeResult{}, e
	}
	if rd := f.state.request.Read; rd != nil && rd.EngineStart != 0 {
		detail, e := json.Marshal(map[string]string{"host_id": host.String(), "scan_id": job.String(), "policy_version": c.state.policy})
		if e != nil {
			return FinalizeResult{}, e
		}
		started, e := audit.Prepare(ctx, audit.ScanStarted, audit.Event{ID: uuid.NewSHA1(job, []byte("started")), OccurredAt: timeFromNanos(rd.EngineStart), ActorType: "system", PolicyVersion: c.state.policy, Detail: detail})
		if e != nil {
			return FinalizeResult{}, e
		}
		events = append(events, started)
	}
	events = append(events, event)
	for _, event := range events {
		v, e := event.Value()
		if e != nil {
			return FinalizeResult{}, e
		}
		staged.AuditIDs = append(staged.AuditIDs, v.ID.String())
	}
	if e = audit.InsertPreparedWith(ctx, tx, events); e != nil {
		return FinalizeResult{}, e
	}
	effects, e := json.Marshal(staged)
	if e != nil {
		return FinalizeResult{}, e
	}
	var claimID, seq any
	if f.state.ticket != nil {
		claimID = f.state.ticket.id
		seq = f.state.ticket.sequence
	}
	tag, e := tx.Exec(ctx, `INSERT INTO scan_terminal_receipts(scan_id,lease_token,host_record_id,claim_id,sequence,request_bytes,request_sha256,decision,effects) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`, job, c.state.lease.Token, c.state.host, claimID, seq, f.state.raw, f.state.digest[:], string(decision), effects)
	if e != nil {
		return FinalizeResult{}, e
	}
	if tag.RowsAffected() != 1 {
		return FinalizeResult{}, ErrTerminalConflict
	}
	if f.state.ticket != nil && decision != DispositionSuperseded {
		tag, e = tx.Exec(ctx, `UPDATE scan_read_heads SET terminal_seq=$2,last_terminal_scan_id=$3,published_seq=CASE WHEN $5 THEN $2 ELSE published_seq END,last_published_scan_id=CASE WHEN $5 THEN $3 ELSE last_published_scan_id END WHERE host_record_id=$1 AND terminal_seq=$4`, c.state.host, seq, job, terminal, decision == DispositionCompleted)
		if e != nil {
			return FinalizeResult{}, e
		}
		if tag.RowsAffected() != 1 {
			return FinalizeResult{}, ErrTerminalConflict
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return FinalizeResult{}, fmt.Errorf("%w: %w", ErrRecordingUnknown, e)
	}
	return FinalizeResult{Receipt: Receipt{state: &receiptState{store: s.state, request: f.state.request, raw: bytes.Clone(f.state.raw), effects: effects, decision: decision}}}, nil
}
