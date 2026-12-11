package protectedmutation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type receiptState struct {
	store         *storeState
	input         terminalInput
	inputRaw, raw []byte
	digest        [32]byte
	decision      remediation.MutationDecision
}
type Receipt struct{ state *receiptState }
type FinalizeResult struct {
	Receipt  Receipt
	Replayed bool
}

func (Receipt) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (r *Receipt) UnmarshalJSON([]byte) error { *r = Receipt{}; return ErrInvalid }
func (r Receipt) Decision() string {
	if r.state == nil {
		return ""
	}
	return r.state.decision.Disposition
}
func (r Receipt) Summary() (remediation.MutationDecision, error) {
	if r.state == nil {
		return remediation.MutationDecision{}, ErrInvalid
	}
	return ownedCopy(r.state.decision)
}

// documentVersion is the version of the terminal input and decision documents
// this recorder writes. Version 2 adds the refusal (input
// execution.failure.refusal, decision code); version 1 documents decode
// unchanged and mean the same.
const documentVersion = 2

func knownDocumentVersion(v int) bool { return v == 1 || v == documentVersion }

type decisionDocument struct {
	Version     int    `json:"version"`
	InputSHA256 string `json:"input_sha256"`
	remediation.MutationDecision
}
type rowReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *Store) validFrozen(c Claim, f FrozenTerminal) bool {
	return s.validClaim(c) && f.state != nil && f.state.store == s.state && f.state.claim == c.state && sha256.Sum256(f.state.raw) == f.state.digest
}

// decodeTerminal decodes a stored terminal input and decision of either
// document version. Both must carry the same version.
func decodeTerminal(inputRaw, decisionRaw []byte) (terminalInput, decisionDocument, error) {
	var in terminalInput
	var doc decisionDocument
	if !bytes.HasPrefix(inputRaw, []byte(inputPrefix)) || !bytes.HasPrefix(decisionRaw, []byte(decisionPrefix)) {
		return in, doc, ErrTerminalConflict
	}
	if json.Unmarshal(inputRaw[len(inputPrefix):], &in) != nil || json.Unmarshal(decisionRaw[len(decisionPrefix):], &doc) != nil {
		return in, doc, ErrTerminalConflict
	}
	if !knownDocumentVersion(in.Version) || doc.Version != in.Version {
		return in, doc, ErrTerminalConflict
	}
	return in, doc, nil
}
func (s *Store) readReceipt(ctx context.Context, db rowReader, c Claim) (Receipt, bool, error) {
	var inputRaw, raw, inputHash, hash []byte
	var typedDecision, queueStatus string
	var token *uuid.UUID
	e := db.QueryRow(ctx, `SELECT r.input_bytes,r.input_sha256,r.decision_bytes,r.decision_sha256,r.decision,q.status,q.lease_token FROM mutation_receipts r JOIN job_queue q ON q.id=r.job_id WHERE r.action_id=$1`, c.state.payload.ActionID).Scan(&inputRaw, &inputHash, &raw, &hash, &typedDecision, &queueStatus, &token)
	if errors.Is(e, pgx.ErrNoRows) {
		return Receipt{}, false, nil
	}
	if e != nil {
		return Receipt{}, false, e
	}
	ih, dh := sha256.Sum256(inputRaw), sha256.Sum256(raw)
	if !bytes.Equal(ih[:], inputHash) || !bytes.Equal(dh[:], hash) {
		return Receipt{}, false, ErrTerminalConflict
	}
	in, doc, e := decodeTerminal(inputRaw, raw)
	if e != nil {
		return Receipt{}, false, e
	}
	if in.ActionID != c.state.payload.ActionID || in.ClaimID != c.state.id || in.LeaseToken != c.state.lease.Token || in.JobID != c.state.lease.JobID || doc.InputSHA256 != hex.EncodeToString(ih[:]) || doc.Disposition != typedDecision || doc.QueueStatus != queueStatus || token != nil {
		return Receipt{}, false, ErrTerminalConflict
	}
	doc.InputSHA256 = ""
	doc.MutationDecision.InputSHA256 = ih
	return Receipt{&receiptState{s.state, in, inputRaw, raw, dh, doc.MutationDecision}}, true, nil
}
func (s *Store) Lookup(ctx context.Context, c Claim) (Receipt, bool, error) {
	if !s.validClaim(c) {
		return Receipt{}, false, ErrInvalid
	}
	return s.readReceipt(ctx, s.state.deps.Pool, c)
}
func (s *Store) replay(ctx context.Context, db rowReader, c Claim, f FrozenTerminal) (FinalizeResult, bool, error) {
	r, ok, e := s.readReceipt(ctx, db, c)
	if e != nil || !ok {
		return FinalizeResult{}, ok, e
	}
	if !bytes.Equal(r.state.inputRaw, f.state.raw) {
		return FinalizeResult{}, true, ErrTerminalConflict
	}
	return FinalizeResult{r, true}, true, nil
}

// The fixed reason lines of a protected failure notification. Every
// remediation:execute holder reads that notification, so it never carries
// Kensa's text, a refusal's message or the closed reason; those stay on the
// request (api-remediation AC-27). The protected path writes no job error, so
// a rollback's line sends the operator to the request.
const (
	executeFailedNotice  = "Remediation did not complete. Open the request for the reason."
	executePartialNotice = "Remediation did not complete, and the host may have been changed. " +
		"Inspect this host and open the request for the reason."
	rollbackFailedNotice  = "rollback did not restore the host. The request stays executed; open the request for the reason."
	rollbackPartialNotice = "rollback restored the host only in part. Inspect this host. " +
		"The request stays executed; open the request for the reason."
)

// failureNotice chooses the reason line for a failed operation from the
// fixed texts above and the refusal code's fixed notice.
func failureNotice(rollback bool, d remediation.MutationDecision, result *mutationresult.RollbackResult) string {
	switch {
	case rollback && d.Code != "":
		return "rollback did not start: " + mutationresult.RefusalNotice(d.Code)
	case rollback && result != nil && result.Status == "partially_restored":
		return rollbackPartialNotice
	case rollback:
		return rollbackFailedNotice
	case d.Code != "":
		return remediation.NotStartedNote(mutationresult.RefusalNotice(d.Code))
	case d.RequestAfter == remediation.StatusPartiallyApplied:
		return executePartialNotice
	}
	return executeFailedNotice
}

func chooseDecision(ctx context.Context, f FrozenTerminal, before remediation.Status, origin string) remediation.MutationDecision {
	in := f.state.input
	d := remediation.MutationDecision{InputSHA256: f.state.digest, Disposition: "not_started", Reason: in.Execution.Failure.PrimaryReason, OriginDisposition: origin, RequestBefore: before, RequestAfter: before, QueueStatus: "failed"}
	if in.Kind == "apply" {
		d.RequestAfter = remediation.StatusFailed
		if remediation.MutationOutcome(ctx, in.Execution) == remediation.StatusPartiallyApplied {
			d.RequestAfter = remediation.StatusPartiallyApplied
		}
	}
	if in.EntryID == nil {
		if d.Reason == "" {
			d.Reason = "not_started"
		}
		if r := in.Execution.Failure.Refusal; r != nil && r.Valid() && d.Reason == "unavailable" {
			// A refusal before host contact carries its stable code. Like any
			// operation that did not start, its job fails and is not retried:
			// a refused apply fails the request (C-05), a refused rollback
			// leaves it as it was (C-06). The receipt keeps its invariant that
			// only a completed or restored decision completes the job.
			d.Code = r.Code
		}
		return d
	}
	d.Disposition = "progress_unknown"
	if in.Execution.Failure.NotRecorded {
		d.Disposition = "not_recorded"
	} else if in.Report.RemoteComplete && in.Execution.ResultState == "captured_present" {
		d.Disposition = "failed"
		if in.Kind == "rollback" {
			d.Disposition = "rollback_failed"
		}
	}
	if d.Reason == "" {
		d.Reason = "progress_unknown"
	}
	if origin == "account_changed" || origin == "endpoint_changed" {
		d.Disposition = "stale_origin"
		if in.Execution.Failure.PrimaryReason == "" {
			d.Reason = origin
		}
		return d
	}
	facts := in.Execution.Failure
	clean := facts.EngineCaptured && !facts.EnginePresent && !facts.OuterPresent && !facts.ProtocolFailure && !facts.NotRecorded && !facts.Canceled && !facts.TimedOut && facts.PrimaryReason == "" && in.Execution.ResultState == "captured_present" && in.Report.RemoteComplete && in.Report.RecordingComplete && len(in.Report.Commands) > 0 && len(in.Report.Settlements) > 0
	if clean && in.Kind == "apply" && in.Execution.Apply != nil {
		final := remediation.MutationOutcome(ctx, in.Execution)
		switch final {
		case remediation.StatusExecuted, remediation.StatusStaged, remediation.StatusNotApplied, remediation.StatusReverted:
			d.Disposition = "completed"
			d.Reason = ""
			d.QueueStatus = "completed"
			d.RequestAfter = final
			d.ProjectCurrent = final == remediation.StatusExecuted
		}
	}
	if clean && in.Kind == "rollback" && in.Execution.Rollback != nil && in.Execution.Rollback.Status == "rolled_back" && in.Execution.Rollback.Err == "" {
		d.Disposition = "restored"
		d.Reason = ""
		d.QueueStatus = "completed"
		d.RequestAfter = remediation.StatusRolledBack
	}
	d.ClearHold = in.Execution.ResultState == "captured_present" && in.Report.RemoteComplete && in.Report.RecordingComplete && d.Disposition != "progress_unknown" && d.Disposition != "not_recorded" && origin == "current"
	return d
}

// Finalize commits a complete terminal bundle or leaves every component untouched.
func (s *Store) Finalize(ctx context.Context, c Claim, f FrozenTerminal) (FinalizeResult, error) {
	if !s.validFrozen(c, f) {
		return FinalizeResult{}, ErrInvalid
	}
	ctx = correlation.Set(ctx, c.state.correlation)
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return FinalizeResult{}, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return s.finalizeWith(ctx, tx, c, f)
}

// finalizeWith stages and commits on the terminal owner's existing transaction.
// Rejection uses it under the same queue prefix so no entry can race its claim.
func (s *Store) finalizeWith(ctx context.Context, tx pgx.Tx, c Claim, f FrozenTerminal) (FinalizeResult, error) {
	var e error
	if r, ok, e := s.replay(ctx, tx, c, f); e != nil || ok {
		if e == nil {
			e = tx.Commit(ctx)
		}
		return r, e
	}
	if !f.state.recovery {
		end := time.Unix(0, f.state.input.Bounds.End)
		if !time.Now().Before(end) {
			return FinalizeResult{}, ErrRecordingUnknown
		}
		bounded, cancel := context.WithDeadline(ctx, end)
		defer cancel()
		ctx = bounded
	}
	var token *uuid.UUID
	var queueStatus string
	if e = tx.QueryRow(ctx, "SELECT status,lease_token FROM job_queue WHERE id=$1 FOR UPDATE", c.state.lease.JobID).Scan(&queueStatus, &token); e != nil {
		return FinalizeResult{}, e
	}
	if r, ok, e := s.replay(ctx, tx, c, f); e != nil || ok {
		if e == nil {
			e = tx.Commit(ctx)
		}
		return r, e
	}
	if queueStatus != "processing" || token == nil || *token != c.state.lease.Token {
		return FinalizeResult{}, queue.ErrLeaseLost
	}
	in := f.state.input
	var before remediation.Status
	var active *uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT status,active_mutation_action_id FROM remediation_requests WHERE id=$1 FOR UPDATE", in.RequestID).Scan(&before, &active); e != nil {
		return FinalizeResult{}, e
	}
	var action uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT id FROM mutation_actions WHERE id=$1 FOR UPDATE", in.ActionID).Scan(&action); e != nil {
		return FinalizeResult{}, e
	}
	var claim uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT id FROM mutation_claims WHERE id=$1 FOR UPDATE", c.state.id).Scan(&claim); e != nil {
		return FinalizeResult{}, e
	}
	var held *uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT active_entry_id FROM mutation_host_heads WHERE host_record_id=$1 FOR UPDATE", in.HostID).Scan(&held); e != nil {
		return FinalizeResult{}, e
	}
	if in.EntryID != nil && (active == nil || *active != action || held == nil || *held != *in.EntryID) {
		return FinalizeResult{}, ErrTerminalConflict
	}
	if in.EntryID == nil && active != nil {
		return FinalizeResult{}, ErrTerminalConflict
	}
	refs := make([]credprotect.MutationReference, len(in.Report.Settlements))
	for i, r := range in.Report.Settlements {
		refs[i] = credprotect.MutationReference{Ordinal: r.Ordinal, SubmissionID: r.SubmissionID, ProfileID: r.ProfileID, EvidenceID: r.EvidenceID}
	}
	if len(refs) > 0 {
		if e = s.state.deps.Observations.LockMutationReferencesWith(ctx, tx, f.state.origin, refs); e != nil {
			return FinalizeResult{}, e
		}
	}
	var d remediation.MutationDecision
	if in.EntryID == nil || f.state.recovery {
		if f.state.recovery {
			var expired bool
			if e = tx.QueryRow(ctx, "SELECT (a.end_ns IS NOT NULL AND a.end_ns<=(extract(epoch FROM clock_timestamp())*1000000000)::bigint) OR (a.end_ns IS NULL AND q.locked_at<=clock_timestamp()-interval '5 minutes') FROM mutation_actions a JOIN job_queue q ON q.id=a.job_id WHERE a.id=$1", action).Scan(&expired); e != nil {
				return FinalizeResult{}, e
			}
			if !expired {
				return FinalizeResult{}, ErrInvalid
			}
		}
		d = chooseDecision(ctx, f, before, "not_applicable")
	} else {
		e = s.state.deps.Observations.WithObservationWriteWith(ctx, tx, f.state.origin, func(w credprotect.ObservationWrite) error {
			origin := "current"
			if !w.EndpointValid() {
				origin = "endpoint_changed"
			} else if !w.AccountValid() {
				origin = "account_changed"
			}
			d = chooseDecision(ctx, f, before, origin)
			return nil
		})
		if e != nil {
			return FinalizeResult{}, e
		}
	}
	entryID, targetID := uuid.Nil, uuid.Nil
	if in.EntryID != nil {
		entryID = *in.EntryID
	}
	if in.TargetTxnID != nil {
		targetID = *in.TargetTxnID
	}
	kind := mutationjob.Apply
	if in.Kind == "rollback" {
		kind = mutationjob.Rollback
	}
	effects, e := s.state.deps.Journal.RecordMutationWith(ctx, tx, remediation.MutationRecord{ActionID: action, RequestID: in.RequestID, HostID: in.HostID, EntryID: entryID, TargetTxnID: targetID, Kind: kind, RuleID: in.RuleID, InputSHA256: f.state.digest, Execution: in.Execution, Decision: d, EngineVersion: in.Source.EngineVersion})
	if e != nil {
		return FinalizeResult{}, e
	}
	if d.ProjectCurrent {
		evidence, _ := json.Marshal(map[string]any{"source": "remediation", "request_id": in.RequestID, "action_id": in.ActionID})
		w, e := s.state.deps.Current.ApplyWith(ctx, tx, transactionlog.ApplyBatch{ScanID: action, HostID: in.HostID, Origin: transactionlog.OriginRemediation, Results: []transactionlog.Result{{RuleID: in.RuleID, Status: transactionlog.StatusPass, Evidence: evidence}}}, in.Execution.CompletedAt)
		if e != nil {
			return FinalizeResult{}, e
		}
		if e = audit.InsertPreparedWith(ctx, tx, w.Audit); e != nil {
			return FinalizeResult{}, e
		}
		for _, ev := range w.Audit {
			v, e := ev.Value()
			if e != nil {
				return FinalizeResult{}, e
			}
			effects.AuditIDs = append(effects.AuditIDs, v.ID)
		}
		rows, e := tx.Query(ctx, "SELECT id FROM transactions WHERE scan_id=$1 ORDER BY id", action)
		if e != nil {
			return FinalizeResult{}, e
		}
		for rows.Next() {
			var id uuid.UUID
			if e = rows.Scan(&id); e != nil {
				rows.Close()
				return FinalizeResult{}, e
			}
			effects.CurrentTxnIDs = append(effects.CurrentTxnIDs, id)
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return FinalizeResult{}, e
		}
	}
	if d.QueueStatus == "failed" {
		feed, e := s.state.deps.Feed.RemediationFailedWith(ctx, tx, notifyfeed.MutationFailure{ActionID: action, RequestID: in.RequestID, HostID: in.HostID, RuleID: in.RuleID, Disposition: d.Disposition, Reason: d.Reason, OriginDisposition: d.OriginDisposition, Notice: failureNotice(in.Kind == "rollback", d, in.Execution.Rollback), CompletedAt: in.Execution.CompletedAt})
		if e != nil {
			return FinalizeResult{}, e
		}
		effects.FeedIDs = feed.FeedIDs
		effects.RecipientIDs = feed.RecipientIDs
	}
	if in.EntryID == nil && in.Execution.Failure.PrimaryReason == "payload_invalid" {
		id := uuid.NewSHA1(action, []byte("rejected-audit"))
		ev, e := rejectionAudit(ctx, id, in.JobID, c.state.correlation, "payload_invalid", in.Execution.CompletedAt)
		if e != nil {
			return FinalizeResult{}, e
		}
		if e = audit.InsertPreparedWith(ctx, tx, []audit.PreparedEvent{ev}); e != nil {
			return FinalizeResult{}, e
		}
		effects.AuditIDs = append(effects.AuditIDs, id)
	}
	auditID := uuid.NewSHA1(action, []byte("terminal-audit"))
	auditDetail := map[string]any{"request_id": in.RequestID, "host_id": in.HostID, "rule_id": in.RuleID, "outcome": d.Disposition, "status": d.RequestAfter, "reason": d.Reason, "origin_disposition": d.OriginDisposition}
	if d.Code != "" {
		auditDetail["reason_code"] = d.Code
	}
	detail, _ := json.Marshal(auditDetail)
	code := audit.Code("remediation.executed")
	if kind == mutationjob.Rollback {
		code = "remediation.rolled_back"
	}
	auditOutcome := audit.OutcomeFailure
	if d.QueueStatus == "completed" {
		auditOutcome = audit.OutcomeSuccess
	}
	prepared, e := audit.Prepare(ctx, code, audit.Event{Outcome: auditOutcome, ResourceType: "remediation_request", ResourceID: in.RequestID.String(), ID: auditID, OccurredAt: in.Execution.CompletedAt, ActorType: c.state.payload.Actor.Type, ActorID: c.state.payload.Actor.ID, Detail: detail})
	if e != nil {
		return FinalizeResult{}, e
	}
	if e = audit.InsertPreparedWith(ctx, tx, []audit.PreparedEvent{prepared}); e != nil {
		return FinalizeResult{}, e
	}
	effects.AuditIDs = append(effects.AuditIDs, auditID)
	status := string(d.RequestAfter)
	if d.QueueStatus == "failed" {
		status = "failed"
	}
	actionName := "execute"
	if kind == mutationjob.Rollback {
		actionName = "rollback"
	}
	effects.SignalKind = "remediation.completed"
	effects.SignalPayload, _ = json.Marshal(map[string]any{"request_id": in.RequestID, "host_id": in.HostID, "rule_id": in.RuleID, "final_status": status, "rule_flipped": d.ProjectCurrent, "action": actionName, "completed_at": in.Execution.CompletedAt})
	d.Effects = effects
	doc, e := json.Marshal(decisionDocument{f.state.input.Version, hex.EncodeToString(f.state.digest[:]), d})
	if e != nil {
		return FinalizeResult{}, e
	}
	raw := append([]byte(decisionPrefix), doc...)
	hash := sha256.Sum256(raw)
	effectsJSON, e := json.Marshal(effects)
	if e != nil {
		return FinalizeResult{}, e
	}
	_, e = tx.Exec(ctx, `INSERT INTO mutation_receipts(action_id,claim_id,job_id,lease_token,entry_id,input_bytes,input_sha256,decision_bytes,decision_sha256,decision,reason,origin_disposition,request_status_before,request_status_after,queue_status,project_current,result_present,remote_complete,recording_complete,can_clear_hold,effects,completed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21::jsonb,$22)`, action, c.state.id, in.JobID, in.LeaseToken, in.EntryID, f.state.raw, f.state.digest[:], raw, hash[:], d.Disposition, d.Reason, d.OriginDisposition, string(d.RequestBefore), string(d.RequestAfter), d.QueueStatus, d.ProjectCurrent, in.Execution.ResultState == "captured_present", in.Report.RemoteComplete, in.Report.RecordingComplete, d.ClearHold, effectsJSON, in.Execution.CompletedAt)
	if e != nil {
		return FinalizeResult{}, e
	}
	for _, r := range refs {
		id := uuid.NewSHA1(action, []byte("submission:"+strconv.Itoa(r.Ordinal)))
		_, e = tx.Exec(ctx, "INSERT INTO mutation_submission_links(id,action_id,ordinal,submission_id,profile_id,evidence_id) VALUES($1,$2,$3,$4,$5,$6)", id, action, r.Ordinal, r.SubmissionID, r.ProfileID, r.EvidenceID)
		if e != nil {
			return FinalizeResult{}, e
		}
	}
	if in.EntryID != nil {
		_, e = tx.Exec(ctx, `UPDATE mutation_host_heads SET last_terminal_action_id=$2,active_entry_id=CASE WHEN $3 THEN NULL ELSE active_entry_id END WHERE host_record_id=$1 AND active_entry_id=$4`, in.HostID, action, d.ClearHold, *in.EntryID)
		if e != nil {
			return FinalizeResult{}, e
		}
	}
	if d.QueueStatus == "completed" {
		e = queue.CompleteLeased(ctx, tx, c.state.lease)
	} else {
		lastError := d.Reason
		if r := in.Execution.Failure.Refusal; d.Code != "" && r != nil && kind == mutationjob.Rollback {
			lastError = "rollback did not start: " + r.Message
		}
		e = queue.FailLeased(ctx, tx, c.state.lease, lastError)
	}
	if e != nil {
		return FinalizeResult{}, e
	}
	if !f.state.recovery && !time.Now().Before(time.Unix(0, in.Bounds.End)) {
		return FinalizeResult{}, ErrRecordingUnknown
	}
	if in.EntryID != nil {
		c.state.mu.Lock()
		g := c.state.guard
		c.state.mu.Unlock()
		if g == nil || g.state == nil {
			return FinalizeResult{}, ErrGuardLost
		}
		e = g.state.commitTicket(ctx, tx, s.state, in.HostID)
	} else {
		e = tx.Commit(ctx)
	}
	if e != nil {
		return FinalizeResult{}, errors.Join(ErrRecordingUnknown, e)
	}
	return FinalizeResult{Receipt{&receiptState{s.state, in, bytesCopy(f.state.raw), raw, hash, d}}, false}, nil
}
