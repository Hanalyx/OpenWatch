package scanresult

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// DBTX stages evidence and history using its caller's transaction.
type DBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// PersistWith stages a complete batch without committing or accepting replay.
// The terminal receipt controls replay, including empty-result scans.
func (w *Writer) PersistWith(ctx context.Context, tx DBTX, batch PersistBatch, now time.Time) error {
	if now.IsZero() {
		return errors.New("scanresult: missing frozen time")
	}
	seen := make(map[string]bool, len(batch.Results))
	for _, r := range batch.Results {
		if r.RuleID == "" || seen[r.RuleID] {
			return errors.New("scanresult: invalid or duplicate rule")
		}
		seen[r.RuleID] = true
		if err := validateResult(r); err != nil {
			return err
		}
	}
	var err error
	for _, r := range batch.Results {
		var hash []byte
		if len(r.Evidence) > 0 {
			sum := sha256.Sum256(r.Evidence)
			hash = sum[:]
			if _, err = tx.Exec(ctx, `
				INSERT INTO scan_evidence (evidence_hash, evidence, byte_size)
				VALUES ($1, $2::jsonb, $3)
				ON CONFLICT (evidence_hash) DO NOTHING`,
				hash, r.Evidence, len(r.Evidence),
			); err != nil {
				return fmt.Errorf("scanresult: insert evidence rule=%s: %w", r.RuleID, err)
			}
		}

		tag, err := tx.Exec(ctx, `
			INSERT INTO scan_results
				(scan_id, host_id, rule_id, status, severity,
				 evidence_hash, framework_refs, skip_reason, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)`,
			batch.ScanID, batch.HostID, r.RuleID, string(r.Status),
			nullableString(r.Severity), nullableBytes(hash),
			frameworkRefsJSON(r.FrameworkRefs), nullableString(r.SkipReason), now,
		)
		if err != nil {
			return fmt.Errorf("scanresult: insert result rule=%s: %w", r.RuleID, err)
		}
		if tag.RowsAffected() != 1 {
			return errors.New("scanresult: history insert affected no row")
		}
	}
	return nil
}
