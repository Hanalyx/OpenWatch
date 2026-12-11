package kensa

import (
	"context"
	"errors"
	"reflect"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// ScanFunc accepts only an owned frozen read, never plaintext credentials.
type ScanFunc func(context.Context, *ReadOperation) (*Result, FailureReason, error)

// PlanFunc accepts only an owned capture-only preview operation.
type PlanFunc func(context.Context, *ReadOperation) (*RemediationPlan, FailureReason, error)

// NewProductionReadFuncs creates separate scan and preview closures. Neither
// exposes a raw transport, mutable factory or apply-capable service.
func NewProductionReadFuncs(d ReadDependencies) (ScanFunc, PlanFunc, error) {
	coordinator, e := NewReadCoordinator(d)
	if e != nil {
		return nil, nil, e
	}
	d = coordinator.state.deps
	scan := func(ctx context.Context, o *ReadOperation) (*Result, FailureReason, error) {
		var result *Result
		e := runOwnedRead(ctx, o, d, ScanRead, func(work context.Context, f *readFactory) error {
			service, e := kensaapi.New(kensaapi.Config{Scanner: pkgkensa.NewScanner(), TransportFactory: f})
			if e != nil {
				return e
			}
			started := time.Now().UTC()
			raw, e := service.Scan(work, o.hostConfig(), o.state.rules)
			if raw != nil && e == nil {
				// A capped command errors every rule that ran it. One that no
				// rule names shaped detection or a skip, so the scan fails.
				if unattributed := o.state.applyOutputCaps(raw); len(unattributed) != 0 {
					return ErrScanOutputCap
				}
			}
			if raw != nil {
				result = &Result{HostID: o.state.request.HostID, PolicyVersion: o.state.request.PolicyVersion, StartedAt: started, CompletedAt: time.Now().UTC(), Outcomes: mapOutcomes(raw.Outcomes)}
			}
			if e == nil && raw == nil {
				return ErrKensaInternal
			}
			return e
		})
		if e != nil {
			return result, classifyScanError(e), e
		}
		return result, "", nil
	}
	preview := func(ctx context.Context, o *ReadOperation) (*RemediationPlan, FailureReason, error) {
		var result *RemediationPlan
		e := runOwnedRead(ctx, o, d, PreviewRead, func(work context.Context, f *readFactory) error {
			// Kensa v0.10.0 exposes Plan through its engine assembly. This private,
			// per-operation service has an in-memory log and a capture-only transport.
			// It is never shared with the apply/rollback service or returned to callers.
			// It composes with KENSA_SIGNING_KEY empty: planning signs nothing,
			// and an operator's unusable key must not take the preview down.
			var service *pkgkensa.Service
			e := ComposeWithoutSigningKey(func() error {
				var e error
				service, e = pkgkensa.DefaultWithTransportFactory(work, ":memory:", f)
				return e
			})
			if e != nil {
				return e
			}
			raw, planErr := service.Plan(work, o.hostConfig(), findRule(o.state.rules, o.state.request.RuleID))
			closeErr := service.Close()
			if raw != nil {
				result = mapPlan(raw, o.state.request.RuleID)
			}
			if raw == nil && planErr == nil {
				planErr = ErrKensaInternal
			}
			return errors.Join(planErr, closeErr)
		})
		if e != nil {
			return result, classifyScanError(e), e
		}
		return result, "", nil
	}
	return scan, preview, nil
}
func runOwnedRead(ctx context.Context, o *ReadOperation, d ReadDependencies, kind ReadKind, fn func(context.Context, *readFactory) error) error {
	if ctx == nil || o == nil || o.state == nil || o.state.owner == nil || o.state.request.Kind != kind || !sameReadComposition(o.state.owner.deps, d) {
		return credprotect.ErrInvalid
	}
	s := o.state
	s.mu.Lock()
	if s.engineStarted || s.finishing || s.closed || s.cause != nil {
		s.mu.Unlock()
		return credprotect.ErrInvalid
	}
	s.engineStarted = true
	s.tasks.Add(1)
	s.mu.Unlock()
	runErr := func() (resultErr error) {
		// Publish the engine failure before releasing Finish's join.
		defer func() { s.latch(resultErr); s.tasks.Done() }()
		f, e := newReadFactory(o)
		if e != nil {
			return e
		}
		work, cancel, stop := readContext(s.work, ctx)
		defer func() { stop(); cancel() }()
		if e := ctx.Err(); e != nil {
			return e
		}
		entered := time.Now().UTC()
		s.mu.Lock()
		s.diagnostic.EngineStartedAt = &entered
		s.mu.Unlock()
		return fn(work, f)
	}()
	if runErr != nil {
		s.latch(runErr)
	}
	_, finishErr := o.Finish()
	return finishErr
}

// WithScanFunc binds the protected read seam without changing legacy test hooks.
func (e *Executor) WithScanFunc(fn ScanFunc) *Executor {
	return &Executor{credential: e.credential, emit: e.emit, clock: e.clock, scanFunc: e.scanFunc, readScanFunc: fn, remediateFunc: e.remediateFunc, rollbackFunc: e.rollbackFunc, mutationCoordinator: e.mutationCoordinator}
}

// RunRead never resolves credentials or emits terminal effects. The transaction
// owner records the frozen result. A partial engine result remains nonnil.
func (e *Executor) RunRead(ctx context.Context, o *ReadOperation) (*Result, error) {
	if e == nil || e.readScanFunc == nil || o == nil || o.state == nil || o.state.request.Kind != ScanRead {
		return nil, credprotect.ErrInvalid
	}
	if _, loaded := e.inFlight.LoadOrStore(o.state.request.HostID, struct{}{}); loaded {
		return nil, ErrHostBusy
	}
	defer e.inFlight.Delete(o.state.request.HostID)
	result, _, err := e.readScanFunc(ctx, o)
	if err != nil {
		o.state.latch(err)
	} else if result == nil {
		err = ErrKensaInternal
		o.state.latch(err)
	}
	_, finishErr := o.Finish()
	if finishErr != nil {
		return result, finishErr
	}
	return result, err
}

func sameReadComposition(a, b ReadDependencies) bool {
	same := func(x, y any) bool {
		return reflect.TypeOf(x) == reflect.TypeOf(y) && reflect.TypeOf(x) != nil && reflect.TypeOf(x).Comparable() && x == y
	}
	return a.Process == b.Process && a.Store == b.Store && a.HostKeyMode == b.HostKeyMode && a.RulesDir == b.RulesDir && a.ScanCeiling == b.ScanCeiling && a.PreviewCeiling == b.PreviewCeiling && same(a.Policy, b.Policy) && same(a.KnownHosts, b.KnownHosts)
}

// HasReadFunc reports constructor readiness, not account admission.
func (e *Executor) HasReadFunc() bool { return e != nil && e.readScanFunc != nil }
