// Package worker is the Stage-0 in-process job consumer. It polls the
// job_queue table on a short interval, drains diagnostics.test_job rows
// by emitting a diagnostics.test_job_completed audit event, and marks
// each job completed.
//
// Stage 2 replaces this with a per-job-type dispatcher; the in-process
// loop here exists only to demonstrate the queue + correlation contract
// end-to-end (DoD step 16).
//
// Spec: specs/release/stage-0-signoff.spec.yaml AC-10, C-02.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PollInterval is how often the loop checks for pending jobs when the
// queue is empty. Short enough that DoD step 16 sees a result within 2s.
const PollInterval = 200 * time.Millisecond

// HostDiscoveryRunner is the seam the worker uses to invoke the OS
// Discovery flow when it drains a host.discovery job. The real
// implementation is internal/intelligence/discovery.Service.RunDiscovery
// (the error-only adapter over Discover). Interface lives here so the
// worker doesn't import intelligence (which would otherwise create a
// cycle via internal/credential's transitive imports).
//
// The runner receives the claim's lease and records the job's outcome under
// it (bugs/OW-120): results, completion, failure and the host's backoff are
// written only while the lease is current.
type HostDiscoveryRunner interface {
	RunDiscovery(ctx context.Context, hostID uuid.UUID, lease queue.Lease) error
}

// Worker drains pending jobs from job_queue. One Worker per process is
// enough for Stage 0; multi-worker setups are Stage 2.
//
// The worker can run several claim/process loops concurrently
// (WithConcurrency) so a fleet of queued scans does not drain one host at a
// time; the queue's SKIP LOCKED claim and the scan path's per-host advisory
// lock keep concurrent draining safe (system-job-queue C-07).
// ReportRenderer renders a report's faces for a claimed "report.render"
// job and publishes the ready event. Implemented by
// report.RenderProcessor; defined as an interface here so the worker
// package does not import the report package (which would cycle through
// the queue/eventbus packages they share).
type ReportRenderer interface {
	ProcessJob(ctx context.Context, j *queue.Job)
}

type Worker struct {
	readSupervisor *ReadSupervisor
	stopOnce       sync.Once
	pool           *pgxpool.Pool
	stop           chan struct{}
	wg             sync.WaitGroup
	discovery      HostDiscoveryRunner
	scanProc       *ScanWorker
	remProc        *RemediationWorker
	reportProc     ReportRenderer
	concurrency    int
}

// New constructs a Worker bound to the given pool. Call Start to begin
// the drain loop and Stop to exit cleanly. Defaults to one (serial) loop;
// call WithConcurrency to fan out.
func New(pool *pgxpool.Pool) *Worker {
	return &Worker{
		pool:        pool,
		stop:        make(chan struct{}),
		concurrency: 1,
	}
}

// WithConcurrency sets how many claim/process loops run at once. A value < 1
// clamps to 1 (strictly serial). Each loop independently claims jobs via
// SKIP LOCKED, so N loops process up to N distinct hosts in parallel while the
// per-host advisory lock still serializes same-host work. Spec
// system-job-queue C-07.
func (w *Worker) WithConcurrency(n int) *Worker {
	if n < 1 {
		n = 1
	}
	w.concurrency = n
	return w
}

// WithDiscovery registers the OS Discovery runner. When set, the
// worker processes host.discovery jobs by calling Discover; nil keeps
// the legacy behavior (host.discovery fails as unsupported).
// Spec system-host-discovery C-05.
func (w *Worker) WithDiscovery(d HostDiscoveryRunner) *Worker {
	w.discovery = d
	return w
}

// WithScanProcessor registers a ScanWorker whose ProcessJob handles
// "scan" jobs claimed by THIS worker's loop. queue.Dequeue is not
// type-filtered, so the in-process worker must route scan jobs rather
// than fail them as unsupported — otherwise a serve-process claim of
// an on-demand scan would dead-end the job. The single-binary
// deployment processes scans in-process; a dedicated `openwatch
// worker` process can run alongside (both are capable; first claim
// wins). Spec api-host-scan / system-scan-runs.
func (w *Worker) WithScanProcessor(sw *ScanWorker) *Worker {
	w.scanProc = sw
	return w
}

// HasScanProcessor reports whether a scan processor is registered on this
// worker, so a caller can verify the wiring rather than read the source
// and hope. system-worker-subcommand AC-19 uses it to prove the serve
// process really runs scans: a source-inspection check passes on a
// registration guarded by an impossible condition, and this does not.
//
// Read-only. It changes nothing about how jobs are claimed or run.
func (w *Worker) HasScanProcessor() bool {
	return w != nil && w.scanProc != nil
}

// WithRemediationProcessor registers a RemediationWorker whose ProcessJob
// handles "remediation" jobs claimed by THIS worker's loop. Like scan jobs,
// queue.Dequeue is not type-filtered, so the in-process worker must route
// remediation jobs rather than fail them as unsupported. Spec api-remediation.
func (w *Worker) WithRemediationProcessor(rw *RemediationWorker) *Worker {
	w.remProc = rw
	return w
}

// WithReportProcessor registers a report RenderProcessor whose ProcessJob
// handles "report.render" jobs claimed by THIS worker's loop. Like scan
// and remediation jobs, queue.Dequeue is not type-filtered, so the
// in-process worker must route report renders rather than fail them as
// unsupported. Spec api-reports.
func (w *Worker) WithReportProcessor(rp ReportRenderer) *Worker {
	w.reportProc = rp
	return w
}

// Start kicks off w.concurrency drain loops on background goroutines. Returns
// immediately. Safe to call once per Worker. Each loop claims jobs
// independently (SKIP LOCKED), so up to w.concurrency jobs run at once.
func (w *Worker) Start(ctx context.Context) {
	if (w.scanProc != nil && w.scanProc.reads != nil) || w.remProc.UsesProtectedMutation() {
		var err error
		w.readSupervisor, err = NewReadSupervisor(ctx, 30*time.Second)
		if err != nil {
			slog.ErrorContext(ctx, "worker read supervisor unavailable", "error", err)
			return
		}
		ctx = w.readSupervisor.DequeueContext()
	}
	n := w.concurrency
	if n < 1 {
		n = 1
	}
	w.wg.Add(n)
	for i := 0; i < n; i++ {
		go w.loop(ctx)
	}
}

// Stop signals the loop to exit and waits for the in-flight drain (if
// any) to complete.
func (w *Worker) Stop() {
	w.stopOnce.Do(func() {
		if w.readSupervisor != nil {
			w.readSupervisor.StopClaims()
		}
		close(w.stop)
	})
	w.wg.Wait()
	if w.readSupervisor != nil {
		w.readSupervisor.Join()
	}
}

func (w *Worker) loop(parentCtx context.Context) {
	defer w.wg.Done()
	t := time.NewTicker(PollInterval)
	defer t.Stop()
	for {
		select {
		case <-parentCtx.Done():
			return
		case <-w.stop:
			return
		case <-t.C:
			w.drainOnce(parentCtx)
		}
	}
}

// drainOnce claims and processes pending jobs until the queue is empty
// or an unrecoverable error occurs. Each job's correlation_id rides
// onto a fresh worker context; the caller-loop ctx is not used as
// parent (per system-job-queue AC-04 / C-02).
func (w *Worker) drainOnce(parentCtx context.Context) {
	if ((w.scanProc != nil && w.scanProc.reads != nil) || w.remProc.UsesProtectedMutation()) && w.readSupervisor == nil {
		return
	}
	for {
		select {
		case <-w.stop:
			return
		default:
		}
		if w.readSupervisor != nil && w.scanProc != nil && w.scanProc.terminal != nil {
			if _, err := w.scanProc.terminal.RetireOne(parentCtx); err != nil && parentCtx.Err() == nil {
				slog.WarnContext(parentCtx, "abandoned scan retirement incomplete", "error", err)
			}
		}
		if w.remProc.UsesProtectedMutation() {
			if _, err := w.remProc.mutationStore.ReconcileUnknown(parentCtx, 10); err != nil && parentCtx.Err() == nil {
				slog.WarnContext(parentCtx, "abandoned mutation recording incomplete")
			}
		}
		// parentCtx is used only for cancellation propagation on the
		// Dequeue call itself, NOT as the parent of the worker ctx.
		job, workerCtx, err := queue.Dequeue(parentCtx, w.pool)
		if err != nil {
			if errors.Is(err, queue.ErrNoJob) {
				return // empty queue; let the ticker fire again
			}
			slog.WarnContext(parentCtx, "worker dequeue failed",
				slog.String("err", err.Error()))
			return
		}
		if job.JobType == ScanJobType && w.readSupervisor != nil {
			scope, e := w.readSupervisor.Claim(workerCtx, job, w.scanProc.ProtectedScanCeiling())
			if e != nil {
				slog.ErrorContext(parentCtx, "scan scope registration failed", "error", e)
				return
			}
			w.scanProc.ProcessScan(scope, job)
		} else if job.JobType == RemediationJobType && w.readSupervisor != nil && w.remProc.UsesProtectedMutation() {
			scope, e := w.readSupervisor.ClaimMutation(workerCtx, job, w.remProc.ProtectedMutationCeiling())
			if e != nil {
				slog.ErrorContext(parentCtx, "mutation scope registration failed")
				return
			}
			w.remProc.ProcessMutation(scope, job)
		} else {
			w.process(workerCtx, job)
		}
	}
}

// process handles one job. Stage 0 supports diagnostics.test_job;
// PR 1.1 added host.discovery routing through the registered runner.
// Any other job type is failed with an unsupported error.
func (w *Worker) process(ctx context.Context, j *queue.Job) {
	switch j.JobType {
	case "diagnostics.test_job":
		w.processTestJob(ctx, j)
	case "host.discovery":
		w.processHostDiscovery(ctx, j)
	case ScanJobType:
		if w.scanProc == nil {
			_ = queue.Fail(ctx, w.pool, j.ID, "scan processor not registered on this worker")
			// Logbook integrity: a misconfigured worker must not strand
			// the scan_runs row in queued/running. Spec system-scan-runs
			// AC-04 (every scan-job failure pairs with MarkFailed).
			if err := scanruns.MarkFailed(ctx, w.pool, j.ID, "scan_processor_not_registered"); err != nil {
				slog.WarnContext(ctx, "scan_runs mark failed errored",
					slog.String("scan_id", j.ID.String()),
					slog.String("error", err.Error()))
			}
			return
		}
		w.scanProc.ProcessJob(ctx, j)
	case RemediationJobType:
		if w.remProc == nil {
			_ = queue.Fail(ctx, w.pool, j.ID, "remediation processor not registered on this worker")
			return
		}
		w.remProc.ProcessJob(ctx, j)
	case "report.render":
		if w.reportProc == nil {
			_ = queue.Fail(ctx, w.pool, j.ID, "report processor not registered on this worker")
			return
		}
		w.reportProc.ProcessJob(ctx, j)
	default:
		_ = queue.Fail(ctx, w.pool, j.ID, "unsupported job_type for Stage 0 worker: "+j.JobType)
	}
}

// processHostDiscovery dispatches a host.discovery job to the
// registered Discovery runner under the claim's lease. The runner emits
// its own audit / eventbus events and records the job's outcome; the
// worker finishes the job under the same lease only as a backstop, so a
// lease the runner already settled, or one retired as stale, changes
// nothing. Spec system-host-discovery C-05, C-15.
func (w *Worker) processHostDiscovery(ctx context.Context, j *queue.Job) {
	lease := j.Lease()
	if w.discovery == nil {
		_ = queue.FailLeased(ctx, w.pool, lease,
			"host.discovery runner not registered on this worker")
		return
	}
	// Decode payload — same shape the API handler enqueues.
	var payload struct {
		HostID uuid.UUID `json:"host_id"`
	}
	if err := json.Unmarshal(j.Payload, &payload); err != nil {
		_ = queue.FailLeased(ctx, w.pool, lease,
			fmt.Sprintf("host.discovery: payload decode: %v", err))
		return
	}
	if payload.HostID == uuid.Nil {
		_ = queue.FailLeased(ctx, w.pool, lease, "host.discovery: payload host_id missing")
		return
	}
	if err := w.discovery.RunDiscovery(ctx, payload.HostID, lease); err != nil {
		if ferr := queue.FailLeased(ctx, w.pool, lease,
			fmt.Sprintf("host.discovery: %v", err)); ferr != nil && !errors.Is(ferr, queue.ErrLeaseLost) {
			slog.WarnContext(ctx, "worker fail failed",
				slog.String("job_id", j.ID.String()),
				slog.String("err", ferr.Error()))
		}
		return
	}
	if err := queue.CompleteLeased(ctx, w.pool, lease); err != nil && !errors.Is(err, queue.ErrLeaseLost) {
		slog.WarnContext(ctx, "worker complete failed",
			slog.String("job_id", j.ID.String()),
			slog.String("err", err.Error()))
	}
}

func (w *Worker) processTestJob(ctx context.Context, j *queue.Job) {
	detail, _ := json.Marshal(map[string]any{
		"job_id":   j.ID.String(),
		"job_type": j.JobType,
	})
	audit.Emit(ctx, audit.DiagnosticsTestJobCompleted, audit.Event{
		ActorType: "system",
		Detail:    detail,
	})
	if err := queue.Complete(ctx, w.pool, j.ID); err != nil {
		slog.WarnContext(ctx, "worker complete failed",
			slog.String("job_id", j.ID.String()),
			slog.String("err", err.Error()))
	}
}
