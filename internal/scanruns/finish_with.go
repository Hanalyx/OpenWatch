package scanruns

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// RunFinish carries frozen terminal values. Lease and receipt ownership belong
// to the caller, which must treat a false affected-row result as a conflict.
type RunFinish struct {
	ID, HostID                   uuid.UUID
	Status                       Status
	Counts                       *Counts
	FinishedAt                   time.Time
	FailureReason, EngineVersion string
	ProtectedRead                json.RawMessage
}

// FinishWith stages one matching nonterminal run, without committing it.
func FinishWith(ctx context.Context, db Execer, in RunFinish) (bool, error) {
	if db == nil || in.ID == uuid.Nil || in.HostID == uuid.Nil || in.FinishedAt.IsZero() || len(in.ProtectedRead) == 0 || len(in.ProtectedRead) > 1<<20 || !json.Valid(in.ProtectedRead) {
		return false, fmt.Errorf("scanruns: invalid terminal input")
	}
	var pass, fail, skipped, failed any
	switch in.Status {
	case StatusCompleted:
		if in.Counts == nil || in.EngineVersion == "" || in.FailureReason != "" {
			return false, fmt.Errorf("scanruns: incomplete success input")
		}
		c := in.Counts
		if c.Pass < 0 || c.Fail < 0 || c.Skipped < 0 || c.Error < 0 {
			return false, fmt.Errorf("scanruns: negative counts")
		}
		pass, fail, skipped, failed = c.Pass, c.Fail, c.Skipped, c.Error
	case StatusFailed:
		if in.FailureReason == "" || in.Counts != nil {
			return false, fmt.Errorf("scanruns: invalid failure input")
		}
	default:
		return false, fmt.Errorf("scanruns: not a terminal status")
	}
	tag, err := db.Exec(ctx, `UPDATE scan_runs SET
  status=$3,finished_at=$4,failure_reason=NULLIF($5,''),engine_version=NULLIF($6,''),
  rules_pass=$7,rules_fail=$8,rules_skipped=$9,rules_error=$10,protected_read=$11::jsonb,
  corpus_identity_status=CASE WHEN $3='completed' THEN 'unavailable' ELSE corpus_identity_status END
  WHERE id=$1 AND host_id=$2 AND status IN ('queued','running')`,
		in.ID, in.HostID, string(in.Status), in.FinishedAt, in.FailureReason, in.EngineVersion, pass, fail, skipped, failed, []byte(in.ProtectedRead))
	if err != nil {
		return false, fmt.Errorf("scanruns: terminal update: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}
