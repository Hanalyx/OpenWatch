package transactionlog

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DBTX is the caller-owned transaction surface; it cannot commit or emit.
type DBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// WriteEffects contains prepared data for the owning terminal transaction.
type WriteEffects struct{ Audit []audit.PreparedEvent }

// ApplyWith stages changes without a pool, replay gate, commit or event emitter.
// Its caller must hold the origin and publication locks and check the receipt.
func (w *Writer) ApplyWith(ctx context.Context, tx DBTX, batch ApplyBatch, now time.Time) (WriteEffects, error) {
	if !batch.Origin.Valid() {
		return WriteEffects{}, ErrMissingOrigin
	}
	if now.IsZero() {
		return WriteEffects{}, errors.New("transactionlog: missing frozen time")
	}
	seen := make(map[string]bool, len(batch.Results))
	for _, r := range batch.Results {
		if r.RuleID == "" || seen[r.RuleID] {
			return WriteEffects{}, errors.New("transactionlog: invalid or duplicate rule")
		}
		seen[r.RuleID] = true
		if err := validateResult(r); err != nil {
			return WriteEffects{}, err
		}
	}
	type pendingEmit struct {
		ruleID         string
		scanID, hostID uuid.UUID
		changeKind     ChangeKind
		status         Status
		priorStatus    string
	}
	var pending []pendingEmit
	var err error
	for _, r := range batch.Results {
		var (
			priorStatus   *string
			priorSeverity *string
			checkCount    int
		)
		err = tx.QueryRow(ctx, `
			SELECT current_status, severity, check_count
			  FROM host_rule_state
			 WHERE host_id = $1 AND rule_id = $2`,
			batch.HostID, r.RuleID,
		).Scan(&priorStatus, &priorSeverity, &checkCount)
		hasPrior := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return WriteEffects{}, fmt.Errorf("transactionlog: read prior state rule=%s: %w", r.RuleID, err)
		}

		var changeKind ChangeKind
		switch {
		case !hasPrior:
			changeKind = ChangeFirstSeen
		case *priorStatus != string(r.Status):
			changeKind = ChangeStateChanged
		case batch.Origin.Synthetic():
			changeKind = "" // observed status only, and status did not change
		case stringValue(priorSeverity) != r.Severity:
			changeKind = ChangeSeverityChanged
		default:
			changeKind = "" // no change; skip transactions INSERT
		}

		if changeKind != "" {
			txnID := uuid.NewSHA1(batch.ScanID, []byte("transaction:"+r.RuleID))
			frameworkRefsJSON := marshalRefs(r.FrameworkRefs)
			tag, err := tx.Exec(ctx, `
				INSERT INTO transactions
					(id, host_id, rule_id, scan_id, status, severity,
					 change_kind, evidence, framework_refs, skip_reason,
					 occurred_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11)`,
				txnID, batch.HostID, r.RuleID, batch.ScanID,
				string(r.Status), nullableString(r.Severity),
				string(changeKind), r.Evidence, frameworkRefsJSON,
				nullableString(r.SkipReason), now,
			)
			if err != nil {
				return WriteEffects{}, fmt.Errorf("transactionlog: insert transaction rule=%s: %w", r.RuleID, err)
			}
			if tag.RowsAffected() != 1 {
				return WriteEffects{}, errors.New("transactionlog: change insert affected no row")
			}
			prior := "none"
			if hasPrior && priorStatus != nil {
				prior = *priorStatus
			}
			pending = append(pending, pendingEmit{
				ruleID: r.RuleID, scanID: batch.ScanID, hostID: batch.HostID,
				changeKind: changeKind, status: r.Status, priorStatus: prior,
			})
		}

		frameworkRefsJSON := marshalRefs(r.FrameworkRefs)
		lastChangedAt := now
		tag, err := tx.Exec(ctx, `
			INSERT INTO host_rule_state
				(host_id, rule_id, current_status, severity,
				 last_checked_at, check_count, last_scan_id,
				 evidence, framework_refs, skip_reason,
				 first_seen_at, last_changed_at)
			VALUES ($1,$2,$3,$4,$5,1,$6,$7::jsonb,$8::jsonb,$9,$5,$10)
			ON CONFLICT (host_id, rule_id) DO UPDATE SET
				current_status   = EXCLUDED.current_status,
				severity         = CASE WHEN $11::boolean
					THEN host_rule_state.severity
					ELSE EXCLUDED.severity
				END,
				last_checked_at  = EXCLUDED.last_checked_at,
				check_count      = host_rule_state.check_count + 1,
				last_scan_id     = CASE WHEN $11::boolean
					THEN host_rule_state.last_scan_id
					ELSE EXCLUDED.last_scan_id
				END,
				evidence         = EXCLUDED.evidence,
				framework_refs   = CASE WHEN $11::boolean
					THEN host_rule_state.framework_refs
					ELSE EXCLUDED.framework_refs
				END,
				skip_reason      = EXCLUDED.skip_reason,
				last_changed_at  = CASE
					WHEN host_rule_state.current_status <> EXCLUDED.current_status
					  OR COALESCE(host_rule_state.severity,'') <> COALESCE(EXCLUDED.severity,'')
					THEN EXCLUDED.last_changed_at
					ELSE host_rule_state.last_changed_at
				END`,
			batch.HostID, r.RuleID, string(r.Status),
			nullableString(r.Severity), now, batch.ScanID,
			r.Evidence, frameworkRefsJSON, nullableString(r.SkipReason),
			lastChangedAt, batch.Origin.Synthetic(),
		)
		if err != nil {
			return WriteEffects{}, fmt.Errorf("transactionlog: upsert host_rule_state rule=%s: %w", r.RuleID, err)
		}
		if tag.RowsAffected() != 1 {
			return WriteEffects{}, errors.New("transactionlog: current insert affected no row")
		}
	}
	effects := WriteEffects{}
	for _, p := range pending {
		event, err := audit.Prepare(ctx, audit.FindingPersisted, audit.Event{ID: uuid.NewSHA1(batch.ScanID, []byte("finding:"+p.ruleID)), OccurredAt: now, ActorType: "system", Detail: mustJSON(map[string]string{"host_id": p.hostID.String(), "rule_id": p.ruleID, "scan_id": p.scanID.String(), "change_kind": string(p.changeKind), "status": string(p.status), "prior_status": p.priorStatus})})
		if err != nil {
			return WriteEffects{}, err
		}
		effects.Audit = append(effects.Audit, event)
	}
	return effects, nil
}
