// The one on-demand enqueue path, shared by postHostScan and postHostsScan.
//
// Specs: api-host-scan C-06 and C-07; api-host-selection-scan C-05, C-06
// and C-08. bugs/OW-OW-176.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/host"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/scheduler"
)

// enqueueOutcome is what the enqueue path did for one requested host.
type enqueueOutcome int

const (
	enqueueQueued        enqueueOutcome = iota // this request created the run
	enqueueAlreadyActive                       // a queued or running run already existed
	enqueueNotFound                            // no live hosts row
)

// enqueueResult is the outcome for one requested host. ScanID, Status and
// QueuedAt are zero for enqueueNotFound.
type enqueueResult struct {
	HostID   uuid.UUID
	Outcome  enqueueOutcome
	ScanID   uuid.UUID
	Status   scanruns.Status
	QueuedAt time.Time
}

// enqueueStage names where the path failed, so each caller can keep the
// error text it has always answered with.
type enqueueStage string

const (
	stageBegin  enqueueStage = "begin"
	stageLookup enqueueStage = "lookup"
	stageQueue  enqueueStage = "enqueue"
	stageRecord enqueueStage = "record"
	stageCommit enqueueStage = "commit"
)

type enqueueError struct {
	stage enqueueStage
	err   error
}

func (e *enqueueError) Error() string { return fmt.Sprintf("enqueue %s: %v", e.stage, e.err) }
func (e *enqueueError) Unwrap() error { return e.err }

// enqueueOnDemandScans queues one on-demand scan for every live, idle host
// in hostIDs, which must hold no duplicate. In one transaction it takes
// the per-host enqueue lock for every id, then reads which hosts are live
// and which are busy, then inserts the job and its scan_runs row for each
// host that is live and idle. Either every insert commits or none does.
// After commit it emits one scan.queued event per queued host, with the
// calling principal as actor. The results follow hostIDs' order.
func (h *handlers) enqueueOnDemandScans(ctx context.Context, hostIDs []uuid.UUID, requester uuid.UUID) ([]enqueueResult, error) {
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return nil, &enqueueError{stageBegin, err}
	}
	// A no-op once committed. WithoutCancel so a client disconnect cannot
	// skip the rollback of a half-built set.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	if err := scanruns.LockHostsForEnqueue(ctx, tx, hostIDs); err != nil {
		return nil, &enqueueError{stageLookup, err}
	}
	live, err := host.LiveIDs(ctx, tx, hostIDs)
	if err != nil {
		return nil, &enqueueError{stageLookup, err}
	}
	active, err := scanruns.ActiveRunsForHosts(ctx, tx, hostIDs)
	if err != nil {
		return nil, &enqueueError{stageLookup, err}
	}

	corrID, _ := correlation.From(ctx)
	now := time.Now().UTC()
	results := make([]enqueueResult, len(hostIDs))
	for i, hostID := range hostIDs {
		res := enqueueResult{HostID: hostID}
		switch run, busy := active[hostID]; {
		case !live[hostID]:
			res.Outcome = enqueueNotFound
		case busy:
			res.Outcome = enqueueAlreadyActive
			res.ScanID, res.Status, res.QueuedAt = run.ID, run.Status, run.QueuedAt
		default:
			jobID, err := queue.Enqueue(ctx, tx, "scan", h.signedScanJob(hostID, now))
			if err != nil {
				return nil, &enqueueError{stageQueue, err}
			}
			// Logbook row: scan_runs.id == job id (system-scan-runs C-01).
			if err := scanruns.Insert(ctx, tx, scanruns.Run{
				ID:            jobID,
				HostID:        hostID,
				TriggerSource: scanruns.TriggerOnDemand,
				RequestedBy:   &requester,
				CorrelationID: corrID,
			}); err != nil {
				return nil, &enqueueError{stageRecord, err}
			}
			res.Outcome = enqueueQueued
			res.ScanID, res.Status, res.QueuedAt = jobID, scanruns.StatusQueued, now
		}
		results[i] = res
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, &enqueueError{stageCommit, err}
	}

	// Audit after commit: who asked for each scan. scan.started, completed
	// and failed follow from the executor with the same scan id. The actor
	// is the principal as itself (a token's own id on a token), never the
	// owner recorded in requested_by. bugs/OW-100.
	ident := auth.FromContext(ctx)
	for _, res := range results {
		if res.Outcome != enqueueQueued {
			continue
		}
		detail, _ := json.Marshal(map[string]string{
			"scan_id":      res.ScanID.String(),
			"host_id":      res.HostID.String(),
			"trigger":      string(scanruns.TriggerOnDemand),
			"requested_by": requester.String(),
		})
		queued := audit.Event{Detail: detail}
		ident.AuditActor().Set(&queued)
		audit.Emit(ctx, audit.ScanQueued, queued)
	}
	return results, nil
}

// signedScanJob is the HMAC-signed job body the worker verifies
// (scheduler.Verify), in the encoding scheduler.Dispatch uses. On-demand
// runs carry no policy version (no schedules policy snapshot).
func (h *handlers) signedScanJob(hostID uuid.UUID, now time.Time) map[string]any {
	payload := scheduler.JobPayload{HostID: hostID, PolicyVersion: "", EnqueuedAt: now}
	tag := scheduler.Sign(h.scanQueueKey, payload)
	return map[string]any{
		"host_id":        payload.HostID.String(),
		"policy_version": payload.PolicyVersion,
		"enqueued_at":    payload.EnqueuedAt.Format(time.RFC3339Nano),
		"hmac":           fmt.Sprintf("%x", tag[:]),
	}
}
