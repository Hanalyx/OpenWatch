package protectedmutation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func rejectionAudit(ctx context.Context, id, job uuid.UUID, corr, reason string, at time.Time) (audit.PreparedEvent, error) {
	detail, e := json.Marshal(map[string]any{"job_id": job, "failure": reason})
	if e != nil {
		return audit.PreparedEvent{}, e
	}
	return audit.Prepare(ctx, audit.SchedulerJobHmacRejected, audit.Event{ID: id, OccurredAt: at, ActorType: "system", Outcome: audit.OutcomeFailure, ResourceType: "job", ResourceID: job.String(), CorrelationID: corr, Detail: detail})
}

// RejectJob never obtains a host or actor from an unverified payload. A linked
// action uses immutable database intent. An existing entry retains its hold.
func (s *Store) RejectJob(ctx context.Context, j *queue.Job, cause error) error {
	return s.rejectJob(ctx, j, "payload_invalid", nil)
}

// LegacyNotStartedMessage is why a request whose job the earlier version
// queued did not start. Its note is remediation.NotStartedNote of it.
const LegacyNotStartedMessage = "it was queued before this server was upgraded, and the upgraded server does not run jobs queued by the earlier version; request the fix again to run it"

// LegacyRollbackNote is appended to the review note of a request whose
// rollback the earlier version queued, when the upgraded server holds no
// protected record it could roll the change back from. txns are the Kensa
// transaction IDs of the change, which an operator needs to undo it by hand.
// It names no command: the manual procedure is version-specific and lives in
// the upgrade notes it points to.
func LegacyRollbackNote(txns []string) string {
	ids := "none recorded"
	if len(txns) > 0 {
		ids = strings.Join(txns, ", ")
	}
	return "Rollback requested before the upgrade did not run. This change cannot be rolled back by OpenWatch. Kensa transaction: " + ids + ". See the v0.9.0 upgrade notes, \"Changes applied before the upgrade\"."
}

// LegacyJob is the request of a job the earlier version queued, as the
// caller read it from a payload whose v1 signature it verified with the
// queue key. An unverified payload never names a request here.
type LegacyJob struct {
	RequestID uuid.UUID
	HostID    uuid.UUID
	Execute   bool
}

// RejectLegacyJob fails a job the earlier version queued, which has no
// mutation action, as RejectJob does. In the same transaction, an execute
// moves its approved request through executing to failed with the fixed
// not-started note (api-remediation C-16), so an approved action is not left
// waiting for a job that will never run. A rollback leaves its request's
// status as it was; when the request is rollback-eligible and holds no
// protected rollback target, its review note gains LegacyRollbackNote once,
// after any note already there. It returns the request's status afterwards.
func (s *Store) RejectLegacyJob(ctx context.Context, j *queue.Job, legacy LegacyJob) (string, error) {
	if legacy.RequestID == uuid.Nil || legacy.HostID == uuid.Nil {
		return "", ErrInvalid
	}
	var status string
	e := s.rejectJob(ctx, j, "payload_invalid", func(tx pgx.Tx) error {
		if legacy.Execute {
			tag, e := tx.Exec(ctx, "UPDATE remediation_requests SET status='executing',updated_at=now() WHERE id=$1 AND host_id=$2 AND status='approved' AND NOT EXISTS(SELECT 1 FROM mutation_actions WHERE request_id=$1)", legacy.RequestID, legacy.HostID)
			if e != nil {
				return e
			}
			if tag.RowsAffected() == 1 {
				if _, e = tx.Exec(ctx, "UPDATE remediation_requests SET status='failed',review_note=$2,updated_at=now() WHERE id=$1 AND status='executing'", legacy.RequestID, remediation.NotStartedNote(LegacyNotStartedMessage)); e != nil {
					return e
				}
			}
		} else if e := noteLegacyRollback(ctx, tx, legacy); e != nil {
			return e
		}
		e := tx.QueryRow(ctx, "SELECT status FROM remediation_requests WHERE id=$1", legacy.RequestID).Scan(&status)
		if errors.Is(e, pgx.ErrNoRows) {
			status = "absent"
			return nil
		}
		return e
	})
	return status, e
}

// noteLegacyRollback appends LegacyRollbackNote to a rollback-eligible request
// of the job's host that holds no protected rollback target. A request that
// already carries the note is left as it is.
func noteLegacyRollback(ctx context.Context, tx pgx.Tx, legacy LegacyJob) error {
	var txns []string
	e := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(DISTINCT j.kensa_txn_id ORDER BY j.kensa_txn_id) FILTER (WHERE j.kensa_txn_id IS NOT NULL),'{}') FROM remediation_requests r LEFT JOIN remediation_transactions j ON j.request_id=r.id AND j.rule_id=r.rule_id AND j.phase_result IN ('committed','staged') WHERE r.id=$1`, legacy.RequestID).Scan(&txns)
	if e != nil {
		return e
	}
	note := LegacyRollbackNote(txns)
	_, e = tx.Exec(ctx, `UPDATE remediation_requests r SET review_note=COALESCE(NULLIF(r.review_note,'')||E'\n','')||$3,updated_at=now() WHERE r.id=$1 AND r.host_id=$2 AND `+remediation.RollbackEligibleSQL("r")+` AND NOT `+remediation.RollbackAvailableSQL("r")+` AND strpos(COALESCE(r.review_note,''),$3)=0`, legacy.RequestID, legacy.HostID, note)
	return e
}

func (s *Store) rejectJob(ctx context.Context, j *queue.Job, diagnostic string, legacy func(pgx.Tx) error) error {
	if s == nil || s.state == nil || ctx == nil || j == nil || !j.Lease().Valid() {
		return ErrInvalid
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var kind, status, corr string
	var token *uuid.UUID
	var payload []byte
	var locked *time.Time
	e = tx.QueryRow(ctx, "SELECT job_type,status,lease_token,correlation_id,payload,locked_at FROM job_queue WHERE id=$1 FOR UPDATE", j.ID).Scan(&kind, &status, &token, &corr, &payload, &locked)
	if e != nil {
		return e
	}
	if kind != "remediation" || status != "processing" || token == nil || *token != j.LeaseToken || locked == nil {
		return queue.ErrLeaseLost
	}
	if diagnostic == "recording_unknown" && time.Now().Before(locked.Add(5*time.Minute)) {
		return ErrInvalid
	}
	ctx = correlation.Set(ctx, corr)
	var action, request uuid.UUID
	e = tx.QueryRow(ctx, "SELECT id,request_id FROM mutation_actions WHERE job_id=$1", j.ID).Scan(&action, &request)
	if errors.Is(e, pgx.ErrNoRows) {
		reason := "legacy_untracked"
		ev, e := rejectionAudit(ctx, uuid.NewSHA1(j.ID, []byte("rejected:"+token.String())), j.ID, corr, reason, time.Now().UTC())
		if e != nil {
			return e
		}
		if e = audit.InsertPreparedWith(ctx, tx, []audit.PreparedEvent{ev}); e != nil {
			return e
		}
		if e = queue.FailLeased(ctx, tx, j.Lease(), reason); e != nil {
			return e
		}
		if legacy != nil {
			if e = legacy(tx); e != nil {
				return e
			}
		}
		return tx.Commit(ctx)
	}
	if e != nil {
		return e
	}
	var row uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT id FROM remediation_requests WHERE id=$1 FOR UPDATE", request).Scan(&row); e != nil {
		return e
	}
	p, in, e := readRejectedAction(ctx, tx, action)
	if e != nil {
		return e
	}
	if diagnostic == "recording_unknown" && in.Bounds.End != 0 && time.Now().UnixNano() < in.Bounds.End {
		return ErrInvalid
	}
	var entered bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mutation_entries WHERE action_id=$1)", action).Scan(&entered); e != nil {
		return e
	}
	if entered {
		id := uuid.NewSHA1(j.ID, []byte("integrity:"+token.String()))
		var recorded bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM audit_events WHERE id=$1)", id).Scan(&recorded); e != nil {
			return e
		}
		if !recorded {
			ev, e := rejectionAudit(ctx, id, j.ID, corr, "entered_payload_integrity", time.Now().UTC())
			if e != nil {
				return e
			}
			if e = audit.InsertPreparedWith(ctx, tx, []audit.PreparedEvent{ev}); e != nil {
				return e
			}
		}
		return tx.Commit(ctx)
	}
	var claimID uuid.UUID
	e = tx.QueryRow(ctx, "SELECT id FROM mutation_claims WHERE job_id=$1 AND lease_token=$2 FOR UPDATE", j.ID, *token).Scan(&claimID)
	hash := sha256.Sum256(payload)
	if errors.Is(e, pgx.ErrNoRows) {
		claimID = uuid.New()
		_, e = tx.Exec(ctx, "INSERT INTO mutation_claims(id,action_id,job_id,lease_token,correlation_id,verification,payload_sha256,claimed_at) VALUES($1,$2,$3,$4,$5,'rejected',$6,$7)", claimID, action, j.ID, *token, corr, hash[:], time.Now().UTC())
	}
	if e != nil {
		return e
	}
	c := Claim{&claimState{verifiedState: verifiedState{store: s.state, payload: p, lease: j.Lease(), hash: hash, correlation: corr}, id: claimID, host: p.HostID}}
	now := time.Now().UTC()
	in.Version = s.state.documentVersion
	in.ActionID = action
	in.RequestID = request
	in.HostID = p.HostID
	in.JobID = j.ID
	in.ClaimID = claimID
	in.LeaseToken = *token
	in.Kind = p.Kind.String()
	in.RuleID = p.RuleID
	in.Completed = now.UnixNano()
	if p.TargetTxnID != uuid.Nil {
		target := p.TargetTxnID
		in.TargetTxnID = &target
	}
	if in.Bounds.Start == 0 {
		in.Bounds = canonicalBounds{Start: locked.UnixNano(), PreEntry: locked.Add(30 * time.Second).UnixNano(), Work: locked.Add(290 * time.Second).UnixNano(), End: locked.Add(300 * time.Second).UnixNano()}
	}
	in.Execution = mutationresult.ExecutionRecord{ResultState: "not_invoked", Failure: mutationresult.ErrorFacts{OuterPresent: true, PrimaryReason: diagnostic, Codes: []string{diagnostic}}, CompletedAt: now}
	body, e := json.Marshal(in)
	if e != nil {
		return e
	}
	raw := append([]byte(inputPrefix), body...)
	frozen := FrozenTerminal{&frozenState{store: s.state, claim: c.state, input: in, raw: raw, digest: sha256.Sum256(raw), recovery: diagnostic == "recording_unknown"}}
	_, e = s.finalizeWith(ctx, tx, c, frozen)
	return e
}
func readRejectedAction(ctx context.Context, tx pgx.Tx, id uuid.UUID) (mutationjob.Payload, terminalInput, error) {
	var p mutationjob.Payload
	var in terminalInput
	var kind string
	var actorID, target *uuid.UUID
	var hash []byte
	var start, pre, work, end *int64
	e := tx.QueryRow(ctx, `SELECT id,request_id,host_record_id,rule_id,kind,target_txn_id,actor_type,actor_id,source_commit,source_pin,engine_pin,engine_version,engine_module_sum,variant_id,catalog_sha256,start_ns,preentry_ns,work_ns,end_ns FROM mutation_actions WHERE id=$1 FOR UPDATE`, id).Scan(&p.ActionID, &p.RequestID, &p.HostID, &p.RuleID, &kind, &target, &p.Actor.Type, &actorID, &in.Source.SourceCommit, &in.Source.SourcePin, &in.Source.EnginePin, &in.Source.EngineVersion, &in.Source.EngineModuleSum, &in.Source.Variant, &hash, &start, &pre, &work, &end)
	if e != nil {
		return p, in, e
	}
	if len(hash) != 32 {
		return p, in, ErrTerminalConflict
	}
	copy(in.Source.SHA256[:], hash)
	p.Kind = mutationjob.Apply
	if kind == "rollback" {
		p.Kind = mutationjob.Rollback
	}
	if target != nil {
		p.TargetTxnID = *target
	}
	if actorID != nil {
		p.Actor.ID = actorID.String()
	}
	if start != nil {
		in.Bounds = canonicalBounds{*start, *pre, *work, *end}
	}
	return p, in, nil
}
