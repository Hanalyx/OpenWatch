package worker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
)

// NewProtectedRemediationWorker binds concrete owners. No legacy execution
// function or resolver is selected when this composition is unavailable.
func NewProtectedRemediationWorker(cfg RemediationConfig, c *protectedmutation.Coordinator, s *protectedmutation.Store) (*RemediationWorker, error) {
	if c == nil || s == nil || cfg.Pool == nil || cfg.Service == nil || cfg.Writer == nil || len(cfg.QueueKey) != 32 || !s.UsesPool(cfg.Pool) || !c.UsesStore(s) || cfg.Executor == nil || !cfg.Executor.UsesMutationCoordinator(c) {
		return nil, protectedmutation.ErrInvalid
	}
	w := NewRemediationWorker(cfg)
	w.mutationStore = s
	w.mutationCoordinator = c
	return w, nil
}
func (w *RemediationWorker) UsesProtectedMutation() bool {
	return w != nil && w.mutationStore != nil && w.mutationCoordinator != nil
}
func (w *RemediationWorker) ProtectedMutationCeiling() time.Duration {
	if !w.UsesProtectedMutation() {
		return 0
	}
	return w.mutationCoordinator.Ceiling()
}

// ProcessMutation accepts only the runner's already registered original scope.
// Retry callbacks below contain database work only, never execution or Connect.
func (w *RemediationWorker) ProcessMutation(scope *JobReadScope, j *queue.Job) {
	if !w.UsesProtectedMutation() || scope == nil || scope.MutationBudget() == nil || scope.ctx == nil || j == nil || j.JobType != RemediationJobType || scope.lease != j.Lease() {
		return
	}
	defer scope.Done()
	budget := scope.MutationBudget()
	work := scope.ctx
	verified, e := w.mutationStore.VerifyJob(j)
	if e != nil {
		w.rejectMutation(budget, j)
		return
	}
	begun, e := w.mutationStore.BindClaim(work, j, verified, budget)
	if e != nil {
		budget.FinishWork()
		w.mutationRecordingUnknown(work, j, e)
		return
	}
	work = budget.WorkContext()
	if begun.RecordOnly {
		budget.FinishWork()
		return
	}
	op, prepareErr := w.mutationCoordinator.Prepare(work, begun.Claim, budget)
	if op == nil {
		w.rejectMutation(budget, j)
		return
	}
	defer func() { _ = op.Close() }()
	defer func() {
		if recover() != nil {
			slog.ErrorContext(work, "mutation worker stopped before recording", "job_id", j.ID)
		}
	}()
	executionErr := prepareErr
	if executionErr == nil {
		switch begun.Claim.Kind() {
		case mutationjob.Apply:
			_, executionErr = w.executor.ApplyProtected(work, op)
		case mutationjob.Rollback:
			_, executionErr = w.executor.RollbackProtected(work, op)
		default:
			executionErr = protectedmutation.ErrInvalid
		}
	}
	additional := executionErr
	busy := errors.Is(executionErr, kensa.ErrHostBusy) || errors.Is(executionErr, protectedmutation.ErrPreEntryBusy)
	if busy {
		additional = errors.Join(protectedmutation.ErrPreEntryBusy, executionErr)
	}
	outcome, finishErr := op.Finish(additional)
	if busy {
		_ = op.Close()
		e = budget.Record(func(record context.Context) error {
			return w.mutationStore.DeferUnentered(record, begun.Claim, outcome, w.clock().Add(remediationBusyBackoff))
		})
		if e == nil {
			return
		}
	}
	if errors.Is(finishErr, protectedmutation.ErrEntryCommitUnknown) {
		e = budget.Record(func(record context.Context) error {
			var resolve error
			outcome, resolve = w.mutationStore.ResolveEntry(record, begun.Claim, outcome)
			return resolve
		})
		if e != nil {
			w.mutationRecordingUnknown(work, j, e)
			return
		}
	}
	frozen, e := w.mutationStore.FreezeTerminal(begun.Claim, outcome)
	if e != nil {
		w.mutationRecordingUnknown(work, j, e)
		return
	}
	var result protectedmutation.FinalizeResult
	e = budget.Record(func(record context.Context) error {
		var write error
		result, write = w.mutationStore.RecordFrozen(record, begun.Claim, frozen)
		return write
	})
	if e != nil {
		w.mutationRecordingUnknown(work, j, e)
		return
	}
	if w.bus == nil {
		return
	}
	var signal protectedmutation.SignalPermit
	var claimed bool
	e = budget.Record(func(record context.Context) error {
		var claim error
		signal, claimed, claim = w.mutationStore.ClaimSignals(record, result.Receipt)
		return claim
	})
	if e != nil || !claimed {
		return
	}
	signal.Consume(func(s protectedmutation.Signal) {
		var payload struct {
			RequestID   uuid.UUID `json:"request_id"`
			HostID      uuid.UUID `json:"host_id"`
			RuleID      string    `json:"rule_id"`
			Action      string    `json:"action"`
			FinalStatus string    `json:"final_status"`
			RuleFlipped bool      `json:"rule_flipped"`
			CompletedAt time.Time `json:"completed_at"`
		}
		if json.Unmarshal(s.Payload, &payload) != nil {
			return
		}
		w.publishCompleted(work, eventbus.RemediationCompleted{RequestID: payload.RequestID, HostID: payload.HostID, RuleID: payload.RuleID, Action: payload.Action, FinalStatus: payload.FinalStatus, RuleFlipped: payload.RuleFlipped, CompletedAt: payload.CompletedAt})
	})
}
func (w *RemediationWorker) rejectMutation(b *credprotect.MutationBudget, j *queue.Job) {
	b.FinishWork()
	if e := b.Record(func(ctx context.Context) error {
		return w.mutationStore.RejectJob(ctx, j, protectedmutation.ErrInvalid)
	}); e != nil {
		w.mutationRecordingUnknown(b.WorkContext(), j, e)
	}
}

// mutationRecordingUnknown logs a terminal whose recording outcome is unknown.
// It names a known cause by a fixed reason and never logs the error text.
func (w *RemediationWorker) mutationRecordingUnknown(ctx context.Context, j *queue.Job, cause error) {
	if errors.Is(cause, remediation.ErrEvidenceMismatch) {
		slog.WarnContext(ctx, "mutation recording remains unknown", "job_id", j.ID, "reason", "evidence_mismatch")
		return
	}
	slog.WarnContext(ctx, "mutation recording remains unknown", "job_id", j.ID)
}
