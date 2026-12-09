package scanruns

import (
	"context"
	"fmt"
	"hash/fnv"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// enqueueLockNamespace is the first key of the two-int advisory lock that
// serializes on-demand enqueues per host ("OW01"). The two-int form is a
// keyspace of its own in PostgreSQL: no single-bigint advisory lock, the
// worker's per-host execution lock included, can collide with it.
const enqueueLockNamespace int32 = 0x4F573031

// enqueueLockKey is the second key: an FNV-1a hash of the host id. Two
// hosts that share a key only serialize against each other, which costs
// a little waiting and never correctness.
func enqueueLockKey(hostID uuid.UUID) int32 {
	h := fnv.New32a()
	_, _ = h.Write(hostID[:])
	return int32(h.Sum32()) //nolint:gosec // a lock key; wrap-around is intended
}

// LockHostsForEnqueue takes the per-host enqueue lock for every id, held
// until tx ends. Keys are deduplicated and taken in ascending order, so
// two transactions locking overlapping sets cannot deadlock. A caller
// must read the hosts' active runs after this returns, inside tx: under
// READ COMMITTED that read then sees any run a previous holder committed.
// Spec api-host-scan C-07; bugs/OW-OW-176.
func LockHostsForEnqueue(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) error {
	keys := make([]int32, 0, len(ids))
	for _, id := range ids {
		keys = append(keys, enqueueLockKey(id))
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	for _, k := range keys {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1::int4, $2::int4)`,
			enqueueLockNamespace, k); err != nil {
			return fmt.Errorf("scanruns: enqueue lock: %w", err)
		}
	}
	return nil
}

// ActiveRun identifies a queued or running run.
type ActiveRun struct {
	ID       uuid.UUID
	Status   Status
	QueuedAt time.Time
}

// ActiveRunsForHosts returns, per host, the run that makes it busy: a
// running run when there is one, even beside a newer queued run, else the
// queued run with the latest queued_at. postHostScan's 409 detail and
// postHostsScan's already_active entry both name this run, so the order
// below is a contract (api-host-scan C-02, api-host-selection-scan C-05).
// Hosts with no queued or running run are absent. Run it inside the
// enqueue transaction, after LockHostsForEnqueue.
func ActiveRunsForHosts(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]ActiveRun, error) {
	out := map[uuid.UUID]ActiveRun{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT ON (host_id) host_id, id, status, queued_at
		  FROM scan_runs
		 WHERE host_id = ANY($1) AND status IN ('queued', 'running')
		 ORDER BY host_id, (status = 'running') DESC, queued_at DESC`, ids)
	if err != nil {
		return nil, fmt.Errorf("scanruns: active runs: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			hostID uuid.UUID
			r      ActiveRun
			status string
		)
		if err := rows.Scan(&hostID, &r.ID, &status, &r.QueuedAt); err != nil {
			return nil, fmt.Errorf("scanruns: active runs: %w", err)
		}
		r.Status = Status(status)
		out[hostID] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scanruns: active runs: %w", err)
	}
	return out, nil
}
