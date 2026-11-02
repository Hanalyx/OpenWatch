package notifyfeed

import (
	"context"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/google/uuid"
)

type MutationFailure struct {
	ActionID, RequestID, HostID                    uuid.UUID
	RuleID, Disposition, Reason, OriginDisposition string
	CompletedAt                                    time.Time
}
type MutationFeedEffects struct{ FeedIDs, RecipientIDs []uuid.UUID }

// RemediationFailedWith records only safe failure copy, using the supplied transaction.
func (g *GovernanceProjector) RemediationFailedWith(ctx context.Context, db FeedDBTX, in MutationFailure) (MutationFeedEffects, error) {
	out := MutationFeedEffects{}
	if db == nil || in.ActionID == uuid.Nil || in.HostID == uuid.Nil || in.RequestID == uuid.Nil || in.RuleID == "" || in.CompletedAt.IsZero() || in.Disposition == "" || in.Disposition == "completed" || in.Disposition == "restored" {
		return out, errors.New("notifyfeed: invalid mutation failure")
	}
	rows, e := db.Query(ctx, "SELECT u.id FROM users u WHERE u.deleted_at IS NULL AND EXISTS(SELECT 1 FROM user_roles ur WHERE ur.user_id=u.id AND ur.role_id=ANY($1::text[])) ORDER BY u.id", roleStrings(auth.RolesWithPermission(auth.RemediationExecute)))
	if e != nil {
		return out, e
	}
	var recipients []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return out, e
		}
		recipients = append(recipients, id)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	for _, user := range recipients {
		id := uuid.NewSHA1(in.ActionID, []byte("feed:"+user.String()))
		tag, writeErr := db.Exec(ctx, `INSERT INTO notifications(id,user_id,kind,severity,title,body,host_id,link,group_key,occurred_at,created_at) VALUES($1,$2,'remediation_failed','high','Remediation needs inspection','The operation did not complete successfully. Evidence is retained. Inspect the host.',$3,$4,$5,$6,$6)`, id, user, in.HostID, "/hosts/"+in.HostID.String(), "mutation:"+in.ActionID.String(), in.CompletedAt)
		if writeErr != nil {
			return out, writeErr
		}
		if tag.RowsAffected() != 1 {
			return out, errors.New("notifyfeed: mutation notification row missing")
		}
		out.FeedIDs = append(out.FeedIDs, id)
		out.RecipientIDs = append(out.RecipientIDs, user)
	}
	return out, nil
}
