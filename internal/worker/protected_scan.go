package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
	"github.com/google/uuid"
)

// NewProtectedScanWorker requires matching observation and database owners.
// The legacy constructor remains for existing nonprotected test adapters.
func NewProtectedScanWorker(cfg Config, reads *kensa.ReadCoordinator, terminal *scanterminal.Store) (*ScanWorker, error) {
	if cfg.Executor == nil || !cfg.Executor.HasReadFunc() || !terminal.MatchesComposition(cfg.Pool, reads) {
		return nil, credprotect.ErrInvalid
	}
	w := NewScanWorker(cfg)
	w.reads = reads
	w.terminal = terminal
	if w.bus != nil {
		w.signal = w.publishScanSignal
	}
	return w, nil
}

// ProcessScan consumes the runner's original scope. All returns join owned
// transport work and recording before releasing the advisory guard and scope.
func (w *ScanWorker) ProcessScan(scope *JobReadScope, j *queue.Job) {
	if scope == nil {
		return
	}
	defer scope.Done()
	b := scope.Budget()
	if w == nil || w.reads == nil || w.terminal == nil || j == nil || scope.lease != j.Lease() {
		return
	}
	ctx := b.WorkContext()
	var claim scanterminal.ScanClaim
	var ticket scanterminal.ScanTicket
	var guard *scanterminal.ScanGuard
	var operation *kensa.ReadOperation
	var result *kensa.Result
	var receipt scanterminal.Receipt
	var replay bool
	var recordedNew bool
	var cause error
	var diagnostics kensa.ReadDiagnostics
	var stopGuard context.CancelFunc
	var guardJoined chan struct{}
	defer func() {
		if p := recover(); p != nil {
			// Panic contents can contain remote data. Keep only a fixed local category.
			cause = kensa.ErrKensaInternal
			slog.ErrorContext(ctx, "protected scan execution panicked", "scan_id", j.ID)
		}
		if operation != nil {
			diagnostics, _ = operation.Finish()
		}
		if stopGuard != nil {
			stopGuard()
			<-guardJoined
		}
		if guard != nil {
			defer guard.Close()
		}
		if operation != nil {
			defer operation.Close()
		}
		if claim.HostID() == uuid.Nil {
			return
		}
		if !replay {
			var frozen scanterminal.FrozenTerminal
			var err error
			if operation != nil {
				frozen, err = scanterminal.FreezeTerminal(claim, ticket, operation, result, cause)
			} else {
				frozen, err = scanterminal.FreezeUnstarted(claim, ticket, b, cause)
			}
			if err == nil {
				err = b.Record(func(record context.Context) error {
					out, e := w.terminal.RecordFrozen(record, claim, frozen)
					if e == nil {
						receipt = out.Receipt
						recordedNew = !out.Replayed
					}
					return e
				})
			}
			if err != nil {
				slog.WarnContext(ctx, "protected scan terminal recording incomplete", "scan_id", j.ID, "error", err)
				return
			}
		}
		if recordedNew {
			w.completedCount.Add(1)
			var ruleID string
			if operation != nil {
				ruleID = operation.Request().RuleID
			}
			warnScanRefused(ctx, j.ID, claim.HostID(), ruleID, receipt, diagnostics)
			warnScanLedgerTruncated(ctx, j.ID, claim.HostID(), diagnostics)
		}
		// Claim before any in-process effect. The signal contains committed values;
		// consumers invalidate their views instead of applying a stale current state.
		if w.signal != nil {
			err := b.Record(func(record context.Context) error {
				permit, ok, e := w.terminal.ClaimSignals(record, receipt)
				if e == nil && ok {
					permit.Consume(func(signal scanterminal.Signal) { w.signal(record, signal) })
				}
				return e
			})
			if err != nil {
				slog.WarnContext(ctx, "protected scan signal unavailable", "scan_id", j.ID, "error", err)
			}
		}
	}()
	verified, err := w.terminal.VerifyJob(j)
	if err != nil {
		b.FinishWork()
		if e := b.Record(func(record context.Context) error { return w.terminal.RejectJob(record, j) }); e != nil {
			slog.WarnContext(ctx, "scan rejection recording incomplete", "scan_id", j.ID, "error", e)
		}
		return
	}
	claim, err = w.terminal.BindClaim(ctx, j, verified)
	if err != nil {
		cause = err
		// Cancellation closes admission, but the original recording allowance can
		// still bind and settle this job's own claim. No execution follows this path.
		if ctx.Err() != nil {
			cause = ctx.Err()
			err = b.Record(func(record context.Context) error {
				var e error
				claim, e = w.terminal.BindClaim(record, j, verified)
				return e
			})
		}
		if err != nil {
			slog.WarnContext(ctx, "protected scan claim unavailable", "scan_id", j.ID, "error", err)
		}
		return
	}
	receipt, replay, err = w.terminal.Lookup(ctx, claim)
	if err != nil {
		cause = err
		return
	}
	if replay {
		b.FinishWork()
		return
	}
	guard, err = w.terminal.AcquireGuard(ctx, claim)
	if err != nil {
		cause = err
		return
	}
	work, cancel := context.WithCancel(ctx)
	stopGuard = cancel
	guardJoined = make(chan struct{})
	go func() {
		defer close(guardJoined)
		select {
		case <-guard.Done():
			cancel()
		case <-work.Done():
		}
	}()
	ticket, err = w.terminal.IssueTicket(work, guard, claim)
	if err != nil {
		cause = err
		return
	}
	running, err := w.terminal.MarkRunning(work, claim)
	if err != nil {
		cause = err
		return
	}
	if running && w.bus != nil {
		w.bus.Publish(work, eventbus.ScanStarted{ScanID: j.ID, HostID: claim.HostID(), StartedAt: w.clock().UTC()})
	}
	operation, err = w.reads.BeginWithBudget(work, kensa.ReadRequest{ID: j.ID, HostID: claim.HostID(), Kind: kensa.ScanRead, Lease: j.Lease(), PolicyVersion: claim.PolicyVersion()}, b)
	if err != nil {
		cause = err
		return
	}
	result, cause = w.executor.RunRead(work, operation)
}

// ProtectedScanCeiling reports the trusted coordinator ceiling to the runner.
func (w *ScanWorker) ProtectedScanCeiling() time.Duration {
	if w == nil || w.reads == nil {
		return 0
	}
	return w.reads.Ceiling(kensa.ScanRead)
}
