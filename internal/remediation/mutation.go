package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DBTX provides only the transaction supplied by the terminal owner.
type DBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}
type MutationRecord struct {
	ActionID, RequestID, HostID, EntryID, TargetTxnID uuid.UUID
	Kind                                              mutationjob.Kind
	RuleID                                            string
	InputSHA256                                       [32]byte
	Execution                                         mutationresult.ExecutionRecord
	Decision                                          MutationDecision
	EngineVersion                                     string
}
type MutationDecision struct {
	InputSHA256 [32]byte `json:"-"`
	Disposition string   `json:"disposition"`
	Reason      string   `json:"reason"`
	// Code is the stable refusal code beside the closed reason "unavailable"
	// when the operation refused before host contact (decision version 2).
	Code              string          `json:"code,omitempty"`
	OriginDisposition string          `json:"origin_disposition"`
	RequestBefore     Status          `json:"request_before"`
	RequestAfter      Status          `json:"request_after"`
	QueueStatus       string          `json:"queue_status"`
	ProjectCurrent    bool            `json:"project_current"`
	ClearHold         bool            `json:"clear_hold"`
	Effects           MutationEffects `json:"effects"`
}
type MutationEffects struct {
	JournalIDs    []uuid.UUID     `json:"journal_ids"`
	CurrentTxnIDs []uuid.UUID     `json:"current_txn_ids"`
	AuditIDs      []uuid.UUID     `json:"audit_ids"`
	FeedIDs       []uuid.UUID     `json:"feed_ids"`
	RecipientIDs  []uuid.UUID     `json:"recipient_ids"`
	SignalKind    string          `json:"signal_kind"`
	SignalPayload json.RawMessage `json:"signal_payload"`
}

// MutationOutcome reduces semantic engine outcomes without granting success.
func MutationOutcome(ctx context.Context, execution mutationresult.ExecutionRecord) Status {
	if execution.Apply == nil {
		return StatusFailed
	}
	txns := make([]ExecTxn, len(execution.Apply.Transactions))
	for i, t := range execution.Apply.Transactions {
		txns[i] = ExecTxn{TxnID: t.TxnID, Status: t.Status, AlreadyCompliant: t.AlreadyCompliant, HostUnchanged: t.HostUnchanged}
	}
	final, _ := rollUpOutcome(ctx, txns)
	return final
}

// unconfirmedApplyNote is the review note of an apply whose engine reported
// an errored transaction without proving the host unchanged: the instruction
// to inspect the host, then Kensa's text, as rollUpOutcome gives it
// (api-remediation AC-25). ok is false for any other result.
func unconfirmedApplyNote(ctx context.Context, execution mutationresult.ExecutionRecord) (string, bool) {
	if execution.Apply == nil {
		return "", false
	}
	unconfirmed := false
	txns := make([]ExecTxn, len(execution.Apply.Transactions))
	for i, t := range execution.Apply.Transactions {
		txns[i] = ExecTxn{TxnID: t.TxnID, Status: t.Status, AlreadyCompliant: t.AlreadyCompliant, HostUnchanged: t.HostUnchanged, Err: t.Err}
		if t.Status == kensaErrored && !t.HostUnchanged {
			unconfirmed = true
		}
	}
	if !unconfirmed {
		return "", false
	}
	final, reason := rollUpOutcome(ctx, txns)
	return reason, final == StatusPartiallyApplied
}

// NotStartedNote is the review note of an apply that refused before any host
// contact: message is the stable message of the refusal code
// (system-kensa-evidence-key C-05).
func NotStartedNote(message string) string {
	return "Remediation did not start: " + message + ". No host change was made."
}

// RecordMutationWith retains historical evidence and updates only the guarded request.
// It neither opens a transaction nor determines current-observation eligibility.
func (s *Service) RecordMutationWith(ctx context.Context, db DBTX, in MutationRecord) (MutationEffects, error) {
	d := in.Decision
	if db == nil || in.ActionID == uuid.Nil || in.RequestID == uuid.Nil || in.HostID == uuid.Nil || in.RuleID == "" || in.InputSHA256 == ([32]byte{}) || d.InputSHA256 != in.InputSHA256 || in.Execution.CompletedAt.IsZero() {
		return MutationEffects{}, errors.New("remediation: invalid mutation record")
	}
	var action, request, host uuid.UUID
	var rule, kind string
	if e := db.QueryRow(ctx, "SELECT id,request_id,host_record_id,rule_id,kind FROM mutation_actions WHERE id=$1", in.ActionID).Scan(&action, &request, &host, &rule, &kind); e != nil {
		return MutationEffects{}, e
	}
	if action != in.ActionID || request != in.RequestID || host != in.HostID || rule != in.RuleID || kind != in.Kind.String() {
		return MutationEffects{}, errors.New("remediation: mutation binding changed")
	}
	effects := MutationEffects{}
	if in.Kind == mutationjob.Apply && in.Execution.Apply != nil {
		a := in.Execution.Apply
		if a.HostID != in.HostID || a.RuleID != in.RuleID {
			return effects, errors.New("remediation: engine result target differs")
		}
		// Envelope bytes must belong to the transaction they are journaled
		// under; check every one before writing anything
		// (system-remediation-evidence C-06).
		for _, t := range a.Transactions {
			if err := envelopeBelongsTo(t.EnvelopeRaw, t.TxnID); err != nil {
				return effects, err
			}
		}
		for i, t := range a.Transactions {
			if t.TxnID == uuid.Nil {
				return effects, errors.New("remediation: engine transaction missing identity")
			}
			// With envelope bytes, both stored forms come from them: the bytes
			// go in unchanged and the projection is their JSONB parse, in this
			// same INSERT (system-remediation-evidence C-01).
			evidence := t.Evidence
			if len(t.EnvelopeRaw) > 0 {
				evidence = json.RawMessage(t.EnvelopeRaw)
			}
			if len(evidence) == 0 {
				evidence = json.RawMessage(`{}`)
			}
			steps, e := json.Marshal(t.Steps)
			if e != nil {
				return effects, e
			}
			pre, e := json.Marshal(t.PreStates)
			if e != nil {
				return effects, e
			}
			if len(t.Steps) == 0 {
				steps = []byte(`[]`)
			}
			if len(t.PreStates) == 0 {
				pre = []byte(`[]`)
			}
			id := uuid.NewSHA1(in.ActionID, []byte("journal:"+strconv.Itoa(i)))
			mechanism := ""
			if len(t.Steps) > 0 {
				mechanism = t.Steps[0].Mechanism
			}
			tag, e := db.Exec(ctx, `INSERT INTO remediation_transactions (id,request_id,ordinal,rule_id,kensa_txn_id,mechanism,phase_result,evidence,steps,pre_state,kensa_version,dry_run,applied_at,mutation_action_id,evidence_envelope_raw) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11,false,$12,$13,$14::bytea)`, id, in.RequestID, i, in.RuleID, t.TxnID.String(), nullIfEmpty(mechanism), phaseResult(ExecTxn{TxnID: t.TxnID, Status: t.Status, AlreadyCompliant: t.AlreadyCompliant, HostUnchanged: t.HostUnchanged}), evidence, steps, pre, in.EngineVersion, in.Execution.CompletedAt, in.ActionID, t.EnvelopeRaw)
			if e != nil {
				return effects, e
			}
			if tag.RowsAffected() != 1 {
				return effects, errors.New("remediation: mutation journal row missing")
			}
			effects.JournalIDs = append(effects.JournalIDs, id)
		}
	}
	progress := "not_started"
	if in.EntryID != uuid.Nil {
		progress = "unknown"
		if in.Execution.ResultState == "captured_present" {
			progress = "reported"
		}
	}
	summary, e := json.Marshal(map[string]any{"version": 1, "kind": in.Kind.String(), "disposition": d.Disposition, "reason": d.Reason, "origin_disposition": d.OriginDisposition, "progress": progress, "unresolved": in.EntryID != uuid.Nil && !d.ClearHold})
	if e != nil {
		return effects, e
	}
	note := ""
	refusal := in.Execution.Failure.Refusal
	switch {
	case refusal != nil && d.Code != "" && in.EntryID == uuid.Nil && in.Kind == mutationjob.Rollback:
		// A refused rollback leaves the applied request's note as it was
		// (system-kensa-evidence-key C-06).
	case refusal != nil && d.Code != "" && in.EntryID == uuid.Nil:
		note = NotStartedNote(refusal.Message)
	case d.QueueStatus != "completed":
		note = "Remediation did not complete. Inspect the host. Host changes may have occurred."
		if in.Kind == mutationjob.Apply {
			if unconfirmed, ok := unconfirmedApplyNote(ctx, in.Execution); ok {
				note = unconfirmed
			}
		}
	}
	tag, e := db.Exec(ctx, `UPDATE remediation_requests SET status=$2,active_mutation_action_id=NULL,last_mutation_action_id=$3,protected_mutation=$4::jsonb,updated_at=$5,review_note=CASE WHEN $6<>'' THEN $6 ELSE review_note END WHERE id=$1 AND status=$7 AND (active_mutation_action_id=$3 OR ($8 AND active_mutation_action_id IS NULL))`, in.RequestID, string(d.RequestAfter), in.ActionID, summary, in.Execution.CompletedAt, note, string(d.RequestBefore), in.EntryID == uuid.Nil)
	if e != nil {
		return effects, e
	}
	if tag.RowsAffected() != 1 {
		return effects, fmt.Errorf("remediation: mutation request changed")
	}
	return effects, nil
}
