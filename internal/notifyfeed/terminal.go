package notifyfeed

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// FeedDBTX has no transaction lifecycle or pool methods.
type FeedDBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ScanInput fixes the identity and time used by a terminal feed projection.
type ScanInput struct {
	ScanID, HostID uuid.UUID
	CompletedAt    time.Time
}

// FeedEffects counts the durable projection, not a publication callback.
type FeedEffects struct{ Recipients, Regressions int }

// ProjectScanWith stages grouped notifications in the supplied transaction.
// Any storage error aborts the enclosing terminal decision.
func (p *Projector) ProjectScanWith(ctx context.Context, db FeedDBTX, in ScanInput) (FeedEffects, error) {
	if db == nil || in.ScanID == uuid.Nil || in.HostID == uuid.Nil || in.CompletedAt.IsZero() {
		return FeedEffects{}, fmt.Errorf("notifyfeed: invalid terminal input")
	}
	scanID, hostID := in.ScanID, in.HostID
	rows, err := db.Query(ctx, `
		SELECT rule_id, COALESCE(severity, ''), change_kind
		  FROM transactions
		 WHERE scan_id = $1 AND host_id = $2 AND status = 'fail'
		   AND change_kind IN ('state_changed', 'first_seen')`,
		scanID, hostID)
	if err != nil {
		return FeedEffects{}, fmt.Errorf("notifyfeed: project read changes: %w", err)
	}
	var candidates []regressionRow
	for rows.Next() {
		var r regressionRow
		if err := rows.Scan(&r.ruleID, &r.severity, &r.changeKind); err != nil {
			rows.Close()
			return FeedEffects{}, fmt.Errorf("notifyfeed: project scan row: %w", err)
		}
		candidates = append(candidates, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return FeedEffects{}, fmt.Errorf("notifyfeed: project read changes: %w", err)
	}
	if len(candidates) == 0 {
		return FeedEffects{}, nil
	}

	// first_seen rows only count as "new critical finding" when this is not
	// the host's first scan (otherwise the whole baseline is first_seen).
	hasPriorHistory := false
	if hasFirstSeen(candidates) {
		if err := db.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM transactions WHERE host_id = $1 AND scan_id <> $2)`,
			hostID, scanID).Scan(&hasPriorHistory); err != nil {
			return FeedEffects{}, fmt.Errorf("notifyfeed: project prior-history check: %w", err)
		}
	}

	regressed := make([]regressionRow, 0, len(candidates))
	for _, r := range candidates {
		switch r.changeKind {
		case "state_changed":
			regressed = append(regressed, r)
		case "first_seen":
			// New finding: only a critical one, and only on a host with
			// prior scan history, is bell-worthy.
			if hasPriorHistory && r.severity == "critical" {
				regressed = append(regressed, r)
			}
		}
	}
	if len(regressed) == 0 {
		return FeedEffects{}, nil
	}

	total := len(regressed)
	criticalCount := 0
	topSeverity := ""
	for _, r := range regressed {
		if r.severity == "critical" {
			criticalCount++
		}
		if severityRank(r.severity) > severityRank(topSeverity) {
			topSeverity = r.severity
		}
	}
	if topSeverity == "" {
		topSeverity = "low" // a fail with no severity still warrants a low-rank ping
	}

	var name string
	if err = db.QueryRow(ctx, "SELECT COALESCE(NULLIF(display_name,''),hostname) FROM hosts WHERE id=$1", hostID).Scan(&name); err != nil {
		return FeedEffects{}, fmt.Errorf("notifyfeed: host: %w", err)
	}
	if name == "" {
		name = hostID.String()
	}
	rows, err = db.Query(ctx, "SELECT id FROM users WHERE deleted_at IS NULL ORDER BY id")
	if err != nil {
		return FeedEffects{}, err
	}
	var users []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return FeedEffects{}, err
		}
		users = append(users, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return FeedEffects{}, err
	}
	for _, user := range users {
		id := uuid.NewSHA1(scanID, []byte("feed:"+user.String()))
		tag, e := db.Exec(ctx, `INSERT INTO notifications
   (id,user_id,kind,severity,title,body,host_id,link,group_key,occurred_at,created_at)
   VALUES ($1,$2,'rule_regression',$3,$4,$5,$6,$7,$8,$9,$9)
   ON CONFLICT (user_id,group_key) DO UPDATE SET
    kind=EXCLUDED.kind,severity=EXCLUDED.severity,title=EXCLUDED.title,body=EXCLUDED.body,
    host_id=EXCLUDED.host_id,link=EXCLUDED.link,occurred_at=EXCLUDED.occurred_at,read_at=NULL`,
			id, user, topSeverity, regressionTitle(name, total, criticalCount), regressionBody(total, criticalCount),
			hostID, "/hosts/"+hostID.String(), "rule_regression:"+hostID.String(), in.CompletedAt)
		if e != nil {
			return FeedEffects{}, fmt.Errorf("notifyfeed: terminal record: %w", e)
		}
		if tag.RowsAffected() != 1 {
			return FeedEffects{}, fmt.Errorf("notifyfeed: terminal row missing")
		}
	}
	return FeedEffects{Recipients: len(users), Regressions: total}, nil
}
