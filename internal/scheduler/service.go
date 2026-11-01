package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/jackc/pgx/v5"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanruns"
)

// Service is the live scheduler. Constructed once at boot via NewService,
// held for the process lifetime. Owns the cron tick (driven externally
// via internal/cron) and the dispatcher pass.
type Service struct {
	pool          *pgxpool.Pool
	ladder        TierLadder
	policyVersion string
	hmacKey       []byte
	emit          EmitFunc
	metrics       *Metrics

	// rateLimit caps hosts dispatched per tick; paused suspends
	// dispatch entirely (config disabled or global maintenance).
	// Both are rewritten by Reload under ladderMu; zero rateLimit
	// means "never reloaded" and falls back to dispatchBatchSize.
	rateLimit int
	paused    bool

	// Now is the wall-clock function used by Dispatch. Defaults to
	// time.Now; tests override with a deterministic clock.
	Now func() time.Time
}

// NewService wires the scheduler. The pool is the shared application
// pgxpool; load carries the clamped ladder + snapshotted policy_version;
// hmacKey is the DeriveQueueKey-derived HMAC key; emit is audit.Emit in
// production (or a fake in tests).
//
// v2.0.0 breaking change: the defaultFramework parameter is removed.
// Per the framework-at-query-time architecture, the scheduler does
// not carry a framework — the executor scans the full applicable
// rule corpus and framework slicing is a query-time projection.
func NewService(pool *pgxpool.Pool, load LoadResult, hmacKey []byte, emit EmitFunc) *Service {
	return &Service{
		pool:          pool,
		ladder:        load.Ladder,
		policyVersion: load.PolicyVersion,
		hmacKey:       hmacKey,
		emit:          emit,
		metrics:       NewMetrics(),
		Now:           time.Now,
	}
}

// Metrics returns the runtime metrics handle (read-only via Snapshot).
func (s *Service) Metrics() *Metrics { return s.metrics }

// dispatchBatchSize caps the number of hosts a single Dispatch pass will
// claim. 100 is large enough that small fleets drain in one tick and
// small enough that concurrent ticks can each find something to do.
const dispatchBatchSize = 100

// Dispatch claims one host at a time, before its schedule row. Each job,
// run, schedule advance and audit row commits in the same transaction.
// A later failure returns the number of hosts already committed.
func (s *Service) Dispatch(ctx context.Context) (int, error) {
	now := s.Now()
	s.metrics.SetLastTick(now)
	ladder, version, limit, paused := s.snapshot()
	if paused {
		return 0, nil
	}
	// Candidate selection owns no locks. Close rows before claiming a host.
	rows, err := s.pool.Query(ctx, `SELECT s.host_id FROM host_compliance_schedule s
 JOIN hosts h ON h.id=s.host_id
 JOIN host_effective_maintenance hem ON hem.host_id=s.host_id
 LEFT JOIN host_backoff_state b ON b.host_id=s.host_id AND b.probe_type='scan'
 WHERE s.next_scheduled_scan <= $1 AND h.deleted_at IS NULL AND NOT hem.in_maintenance
 AND (b.suppress_until IS NULL OR b.suppress_until <= $1)
 ORDER BY s.next_scheduled_scan,s.host_id LIMIT $2`, now, limit)
	if err != nil {
		return 0, fmt.Errorf("scheduler: candidates: %w", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	s.metrics.DueCount.Add(int64(len(ids)))
	dispatched := 0
	defer func() {
		s.metrics.DispatchedCount.Add(int64(dispatched))
		s.emit(ctx, audit.SchedulerTickDispatched, audit.Event{ActorType: "system", Detail: mustJSON(map[string]any{"due_count": len(ids), "dispatched_count": dispatched})})
	}()
	for _, id := range ids {
		committed, err := s.claimAndDispatch(ctx, id, now, ladder, version)
		if err != nil {
			return dispatched, err
		}
		if committed {
			dispatched++
		}
	}
	return dispatched, nil
}

func (s *Service) claimAndDispatch(ctx context.Context, id uuid.UUID, now time.Time, ladder TierLadder, version string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var locked uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM hosts WHERE id=$1 AND deleted_at IS NULL FOR UPDATE SKIP LOCKED`, id).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	err = tx.QueryRow(ctx, `SELECT host_id FROM host_compliance_schedule WHERE host_id=$1 FOR UPDATE SKIP LOCKED`, id).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var state ComplianceState
	var prior time.Time
	err = tx.QueryRow(ctx, `SELECT s.compliance_state,s.next_scheduled_scan FROM host_compliance_schedule s
 JOIN host_effective_maintenance hem ON hem.host_id=s.host_id
 LEFT JOIN host_backoff_state b ON b.host_id=s.host_id AND b.probe_type='scan'
 WHERE s.host_id=$1 AND s.next_scheduled_scan <= $2 AND NOT hem.in_maintenance
 AND (b.suppress_until IS NULL OR b.suppress_until <= $2)`, id, now).Scan(&state, &prior)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	payload := JobPayload{HostID: id, PolicyVersion: version, EnqueuedAt: now}
	tag := Sign(s.hmacKey, payload)
	body := map[string]any{"host_id": id.String(), "policy_version": version, "enqueued_at": now.UTC().Format(time.RFC3339Nano), "hmac": fmt.Sprintf("%x", tag[:])}
	jobID, err := queue.Enqueue(ctx, tx, "scan", body)
	if err != nil {
		return false, err
	}
	corr, _ := correlation.From(ctx)
	if err = scanruns.Insert(ctx, tx, scanruns.Run{ID: jobID, HostID: id, TriggerSource: scanruns.TriggerScheduled, PolicyVersion: version, CorrelationID: corr}); err != nil {
		return false, err
	}
	next := now.Add(ladderInterval(ladder, state))
	changed, err := tx.Exec(ctx, `UPDATE host_compliance_schedule SET next_scheduled_scan=$1,updated_at=now() WHERE host_id=$2`, next, id)
	if err != nil {
		return false, err
	}
	if changed.RowsAffected() != 1 {
		return false, errors.New("scheduler: lost schedule row")
	}
	event, err := audit.Prepare(ctx, audit.SchedulerScheduleUpdated, audit.Event{ActorType: "system", OccurredAt: now, Detail: mustJSON(map[string]any{"host_id": id.String(), "change_kind": "next_scan_advanced", "prior": map[string]any{"next_scheduled_scan": prior.UTC().Format(time.RFC3339Nano)}, "new": map[string]any{"next_scheduled_scan": next.UTC().Format(time.RFC3339Nano)}})})
	if err != nil {
		return false, err
	}
	if err = audit.InsertPreparedWith(ctx, tx, []audit.PreparedEvent{event}); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("scheduler: dispatch commit unknown: %w", err)
	}
	return true, nil
}

// emitScheduleUpdated produces a scheduler.schedule.updated audit event
// for a single row mutation. Detail.prior / Detail.new are kept minimal
// (next_scheduled_scan only) for now; the change_kind enum tells consumers
// which mutation occurred.
func (s *Service) emitScheduleUpdated(ctx context.Context, hostID uuid.UUID, kind string, priorNext, newNext time.Time) {
	s.emit(ctx, audit.SchedulerScheduleUpdated, audit.Event{
		ActorType: "system",
		Detail: mustJSON(map[string]any{
			"host_id":     hostID.String(),
			"change_kind": kind,
			"prior":       map[string]any{"next_scheduled_scan": priorNext.UTC().Format(time.RFC3339Nano)},
			"new":         map[string]any{"next_scheduled_scan": newNext.UTC().Format(time.RFC3339Nano)},
		}),
	})
}

// mustJSON marshals v to JSON. Marshal of map[string]any never returns
// an error for scalar values; defensively swallow any future failure.
func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
