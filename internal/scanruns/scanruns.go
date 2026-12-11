// Package scanruns owns the scan_runs table — the operational record
// ("logbook") of compliance-scan attempts.
//
// One row per scan attempt, keyed by the job_queue job id, which is
// also the value the worker passes to transactionlog as ScanID — so
// scan_runs.id correlates 1:1 with transactions.scan_id and with the
// scan.* audit events' scan_id detail.
//
// Lifecycle writes:
//
//	Insert        — at enqueue (on-demand endpoint or scheduler):
//	                status 'queued', trigger_source + requested_by set.
//	MarkRunning   — by the worker after HMAC verification, before the
//	                executor runs. UPSERTs so a job enqueued without a
//	                row (legacy/hand-enqueued) still gets a record,
//	                attributed to 'scheduled'.
//	MarkCompleted — by the worker after transactionlog.Writer.Apply
//	                succeeds; records per-outcome counts.
//	MarkFailed    — by the worker on any failure path; records the
//	                typed failure reason.
//
// MarkCompleted / MarkFailed never overwrite a terminal status, so a
// late duplicate write cannot flip a finished run.
//
// Spec: system-scan-runs v1.0.0.
package scanruns

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/version"
)

// TriggerSource records who initiated a scan run.
type TriggerSource string

const (
	TriggerOnDemand  TriggerSource = "on_demand"
	TriggerScheduled TriggerSource = "scheduled"
)

// Status is the run lifecycle state.
type Status string

const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
)

// ErrNotFound is returned by Get when no run exists for the id.
var ErrNotFound = errors.New("scanruns: run not found")

// Run is one scan_runs row.
type Run struct {
	ID            uuid.UUID
	HostID        uuid.UUID
	TriggerSource TriggerSource
	RequestedBy   *uuid.UUID // nil for scheduled runs
	Status        Status
	QueuedAt      time.Time
	StartedAt     *time.Time
	FinishedAt    *time.Time
	PolicyVersion string
	Counts        *Counts // nil until completed
	FailureReason string
	CorrelationID string

	// EngineVersion is the scan engine of the worker that produced this run's
	// outcomes, stamped at completion. Empty on rows written before migration
	// 0063, which means not recorded and must not be filled in from any
	// running process. Spec C-06.
	EngineVersion string
}

// Counts are the per-outcome rule totals recorded on completion.
type Counts struct {
	Pass    int
	Fail    int
	Skipped int
	Error   int
}

// Execer is the write surface Insert needs: a *pgxpool.Pool, or a pgx.Tx
// when the run must commit together with its queue job. bugs/OW-097.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Insert records a freshly-enqueued run (status 'queued'). The id MUST
// be the queue job id so the run correlates with transactions.scan_id.
func Insert(ctx context.Context, pool Execer, r Run) error {
	if r.TriggerSource == "" {
		return errors.New("scanruns: TriggerSource is required")
	}
	_, err := pool.Exec(ctx, `
		INSERT INTO scan_runs
			(id, host_id, trigger_source, requested_by, status,
			 policy_version, correlation_id)
		VALUES ($1, $2, $3, $4, 'queued', NULLIF($5, ''), NULLIF($6, ''))`,
		r.ID, r.HostID, string(r.TriggerSource), r.RequestedBy,
		r.PolicyVersion, r.CorrelationID)
	if err != nil {
		return fmt.Errorf("scanruns: insert: %w", err)
	}
	return nil
}

// MarkRunning flips the run to 'running' with started_at = now().
// UPSERT: a job that was enqueued without an Insert (legacy or
// hand-enqueued) gets a row attributed to the scheduler.
func MarkRunning(ctx context.Context, pool *pgxpool.Pool, id, hostID uuid.UUID, policyVersion string) error {
	_, err := pool.Exec(ctx, `
		INSERT INTO scan_runs (id, host_id, trigger_source, status, started_at, policy_version)
		VALUES ($1, $2, 'scheduled', 'running', now(), NULLIF($3, ''))
		ON CONFLICT (id) DO UPDATE
		SET status = 'running', started_at = now()
		WHERE scan_runs.status IN ('queued', 'running')`,
		id, hostID, policyVersion)
	if err != nil {
		return fmt.Errorf("scanruns: mark running: %w", err)
	}
	return nil
}

// MarkCompleted records a successful run with its outcome counts.
// Terminal statuses are never overwritten.
func MarkCompleted(ctx context.Context, pool *pgxpool.Pool, id uuid.UUID, c Counts) error {
	_, err := pool.Exec(ctx, `
		UPDATE scan_runs
		SET status = 'completed', finished_at = now(),
		    rules_pass = $2, rules_fail = $3, rules_skipped = $4, rules_error = $5,
		    -- The corpus identity is recorded as unreadable, not left NULL.
		    -- NULL means the row predates migration 0062. A scan completing
		    -- today HAS an identity; Kensa cannot report it until
		    -- features/KN-KN-030 ships DescribeCorpus. Those are different
		    -- facts, and the installed corpus is never used to guess.
		    corpus_identity_status = 'unavailable',
		    -- The engine that PRODUCED these outcomes, which is this process.
		    -- Every reader copies it from here rather than reporting its own
		    -- linked version: in a rolling or split deployment the API and the
		    -- workers run different builds, so a reader describing itself names
		    -- an engine that never touched the host. Spec system-scan-runs C-06.
		    engine_version = $6
		WHERE id = $1 AND status NOT IN ('completed', 'failed')`,
		id, c.Pass, c.Fail, c.Skipped, c.Error, version.Kensa())
	if err != nil {
		return fmt.Errorf("scanruns: mark completed: %w", err)
	}
	return nil
}

// MarkFailed records a failed run with its typed reason. Terminal
// statuses are never overwritten.
func MarkFailed(ctx context.Context, pool *pgxpool.Pool, id uuid.UUID, reason string) error {
	_, err := pool.Exec(ctx, `
		UPDATE scan_runs
		SET status = 'failed', finished_at = now(), failure_reason = NULLIF($2, '')
		WHERE id = $1 AND status NOT IN ('completed', 'failed')`,
		id, reason)
	if err != nil {
		return fmt.Errorf("scanruns: mark failed: %w", err)
	}
	return nil
}

// Get returns one run by id. Returns ErrNotFound when absent.
func Get(ctx context.Context, pool *pgxpool.Pool, id uuid.UUID) (*Run, error) {
	row := pool.QueryRow(ctx, `
		SELECT id, host_id, trigger_source, requested_by, status,
		       queued_at, started_at, finished_at,
		       COALESCE(policy_version, ''),
		       rules_pass, rules_fail, rules_skipped, rules_error,
		       COALESCE(failure_reason, ''), COALESCE(correlation_id, ''),
		       COALESCE(engine_version, '')
		FROM scan_runs WHERE id = $1`, id)
	return scanRun(row)
}

// LatestForHost returns the most recent run for a host (by queued_at),
// or ErrNotFound when the host has never been scanned.
func LatestForHost(ctx context.Context, pool *pgxpool.Pool, hostID uuid.UUID) (*Run, error) {
	row := pool.QueryRow(ctx, `
		SELECT id, host_id, trigger_source, requested_by, status,
		       queued_at, started_at, finished_at,
		       COALESCE(policy_version, ''),
		       rules_pass, rules_fail, rules_skipped, rules_error,
		       COALESCE(failure_reason, ''), COALESCE(correlation_id, ''),
		       COALESCE(engine_version, '')
		FROM scan_runs WHERE host_id = $1
		ORDER BY queued_at DESC LIMIT 1`, hostID)
	return scanRun(row)
}

// LatestCompletedForHost returns the host's most recent completed run
// (by finished_at), or ErrNotFound when the host has no completed
// runs. Backs the compliance lens scan_context: queued, running, and
// failed runs never qualify, even when newer.
// Spec api-host-compliance AC-10.
//
// The ORDER BY is shared with corpus.CurrentSQL, which decides which
// host_rule_state rows the score is computed over. This function names
// the scan an operator is told that score describes. The two must pick
// the SAME run or the score and its label are about different scans.
// The id tiebreaker exists so two runs with an identical finished_at
// cannot be resolved differently by the two query plans.
// ErrPublicationIntegrity reports a retained pointer that does not name a valid publication.
var ErrPublicationIntegrity = errors.New("scanruns: invalid publication pointer")

// Queryer is the supplied read snapshot used by current-publication readers.
type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func LatestCompletedForHost(ctx context.Context, pool *pgxpool.Pool, hostID uuid.UUID) (*Run, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	result, err := LatestCompletedForHostWith(ctx, tx, hostID)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// LatestCompletedForHostWith reads the selected publication in the caller's snapshot.
func LatestCompletedForHostWith(ctx context.Context, db Queryer, hostID uuid.UUID) (*Run, error) {
	var id *uuid.UUID
	var selection string
	if err := db.QueryRow(ctx, `SELECT scan_id,selection_state FROM corpus_current_scan($1)`, hostID).Scan(&id, &selection); err != nil {
		return nil, err
	}
	if selection == "integrity_error" {
		return nil, ErrPublicationIntegrity
	}
	if id == nil {
		return nil, ErrNotFound
	}
	row := db.QueryRow(ctx, `SELECT id,host_id,trigger_source,requested_by,status,
 queued_at,started_at,finished_at,COALESCE(policy_version,''),
 rules_pass,rules_fail,rules_skipped,rules_error,
 COALESCE(failure_reason,''),COALESCE(correlation_id,''),COALESCE(engine_version,'')
 FROM scan_runs WHERE id=$1 AND host_id=$2 AND status='completed'`, *id, hostID)
	return scanRun(row)
}

// ActiveForHost returns the host's queued-or-running run, or
// ErrNotFound when none is active. Backs the on-demand endpoint's 409.
func ActiveForHost(ctx context.Context, pool Queryer, hostID uuid.UUID) (*Run, error) {
	row := pool.QueryRow(ctx, `
		SELECT id, host_id, trigger_source, requested_by, status,
		       queued_at, started_at, finished_at,
		       COALESCE(policy_version, ''),
		       rules_pass, rules_fail, rules_skipped, rules_error,
		       COALESCE(failure_reason, ''), COALESCE(correlation_id, ''),
		       COALESCE(engine_version, '')
		FROM scan_runs
		WHERE host_id = $1 AND status IN ('queued', 'running')
		ORDER BY queued_at DESC LIMIT 1`, hostID)
	return scanRun(row)
}

// ActiveByHostIDs returns the active (queued-or-running) scan status per
// host, keyed by host id, for the given host ids — ONE grouped query for
// the whole page (no per-host N+1), served by the scan_runs_active
// partial index. Hosts with no active run don't appear in the map (the
// list/lens handlers render that as scan_state: null). When a host has
// both a queued and a running row, 'running' wins (the more informative
// state to surface). Backs the per-host "Running"/"Queued" indicator on
// the hosts list + scans coverage surfaces. Spec system-scan-runs AC-08.
func ActiveByHostIDs(ctx context.Context, pool *pgxpool.Pool, ids []uuid.UUID) (map[uuid.UUID]Status, error) {
	out := map[uuid.UUID]Status{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := pool.Query(ctx, `
		SELECT DISTINCT ON (host_id) host_id, status
		  FROM scan_runs
		 WHERE host_id = ANY($1) AND status IN ('queued', 'running')
		 ORDER BY host_id, (status = 'running') DESC, queued_at DESC`, ids)
	if err != nil {
		return nil, fmt.Errorf("scanruns: active by host ids: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var hid uuid.UUID
		var status string
		if err := rows.Scan(&hid, &status); err != nil {
			return nil, fmt.Errorf("scanruns: active by host ids scan: %w", err)
		}
		out[hid] = Status(status)
	}
	return out, rows.Err()
}

// ActiveCount returns the number of queued + running runs (the "scan
// queue" depth on the fleet page and settings readout).
func ActiveCount(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	var n int
	err := pool.QueryRow(ctx,
		`SELECT count(*) FROM scan_runs WHERE status IN ('queued', 'running')`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("scanruns: active count: %w", err)
	}
	return n, nil
}

// ActiveBreakdown returns the queued and running run counts separately
// (the /fleet/scan-queue KPI). Terminal rows never count.
// Spec api-host-compliance AC-07.
func ActiveBreakdown(ctx context.Context, pool *pgxpool.Pool) (queued, running int, err error) {
	err = pool.QueryRow(ctx, `
		SELECT COUNT(*) FILTER (WHERE status = 'queued'),
		       COUNT(*) FILTER (WHERE status = 'running')
		FROM scan_runs
		WHERE status IN ('queued', 'running')`).Scan(&queued, &running)
	if err != nil {
		return 0, 0, fmt.Errorf("scanruns: active breakdown: %w", err)
	}
	return queued, running, nil
}

func scanRun(row pgx.Row) (*Run, error) {
	var (
		r       Run
		trigger string
		status  string
		pass    *int
		fail    *int
		skipped *int
		errCnt  *int
	)
	err := row.Scan(&r.ID, &r.HostID, &trigger, &r.RequestedBy, &status,
		&r.QueuedAt, &r.StartedAt, &r.FinishedAt, &r.PolicyVersion,
		&pass, &fail, &skipped, &errCnt, &r.FailureReason, &r.CorrelationID,
		&r.EngineVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scanruns: scan row: %w", err)
	}
	r.TriggerSource = TriggerSource(trigger)
	r.Status = Status(status)
	if pass != nil {
		r.Counts = &Counts{Pass: *pass, Fail: *fail, Skipped: *skipped, Error: *errCnt}
	}
	return &r, nil
}
