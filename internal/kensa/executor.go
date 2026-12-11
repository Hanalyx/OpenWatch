package kensa

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
)

// Executor is the live Kensa-scan wrapper. Constructed once at boot
// via NewExecutor; held for the process lifetime. One Executor binds
// to one Kensa client and one set of cross-cutting helpers (credential
// resolver, audit emitter, host-key policy).
//
// Concurrency model:
//
//   - Different hostIDs run in parallel (no global lock). Spec AC-08
//     verifies 100 parallel runs against 100 distinct hosts are race-clean.
//   - The same hostID can have at most one in-flight Run; the second
//     caller gets ErrHostBusy without opening an SSH session.
//     Spec AC-03 verifies via two concurrent Run calls.
type Executor struct {
	inFlight sync.Map // map[uuid.UUID]struct{} of host IDs currently being scanned

	// Hooks below are wired by NewExecutor. Tests can substitute
	// fakes; production wires the real internal/credential resolver
	// and audit.Emit.
	credential CredentialBridge
	emit       EmitFunc
	clock      func() time.Time

	// scanFunc is the per-Run scan-invocation closure. Production
	// wires this to a function that constructs a fresh Kensa client
	// with our in-memory TransportFactory and calls Kensa.Scan. Tests
	// substitute a function that respects ctx and returns a typed
	// outcome — letting cancellation, success, and failure paths be
	// exercised without standing up a real Kensa Default service.
	//
	// NOT a public field and NOT exported as a method receiver type;
	// just a function-typed value. Function types are not interfaces,
	// so this does not violate AC-12's "no engine abstraction" rule.
	scanFunc     LegacyScanFunc
	readScanFunc ScanFunc

	// remediateFunc / rollbackFunc are the remediation seams (Phase 7,
	// Tier A free-core), bound via WithRemediateFunc. Nil until wired;
	// Remediate/Rollback then return a not-wired error. They resolve
	// credentials through the apply-enabled TransportFactory themselves,
	// so the executor's CredentialBridge is not consulted on these paths.
	remediateFunc       RemediateFunc
	rollbackFunc        RollbackFunc
	mutationCoordinator *protectedmutation.Coordinator

	// unavailable is why the remediation seams are not wired, set with
	// WithRemediationUnavailable when startup could not compose remediation
	// (for example an unusable evidence signing key, OW-106). Remediate and
	// Rollback return it in a *RemediationUnavailableError so the operator
	// sees the reason on the request, not only in the startup log.
	unavailableCode, unavailable string
}

// RemediationUnavailableError is returned by Remediate and Rollback when the
// remediation seams are not wired. It is returned before any host is
// contacted. Code and Message are the stable refusal recorded at startup
// (system-kensa-evidence-key C-04); both are empty when nothing was recorded.
type RemediationUnavailableError struct {
	Path    string // "remediate" or "rollback"
	Code    string
	Message string
}

func (e *RemediationUnavailableError) Error() string {
	if e.Code == "" {
		return "kensa: " + e.Path + " path not wired"
	}
	return "kensa: " + e.Path + " path not wired: " + e.Code + ": " + e.Message
}

// LegacyScanFunc is the per-Run scan-invocation closure. Production wires
// this to a Kensa.Scan call; tests inject a controllable function.
//
// MUST honor ctx (return ctx.Err() when ctx is canceled before the
// scan completes). MUST NOT touch the credential plaintext for any
// purpose other than passing through to the SSH session via the
// in-memory ssh.Signer constructed from it.
//
// Returns either a populated *Result on success, or a typed
// FailureReason classifying the failure (the caller emits the
// scan.failed audit and maps the reason to a sentinel error).
// LegacyScanFunc is the per-Run scan-invocation seam. Production binds it
// to a closure that constructs a Kensa via pkg/kensa.Default and calls
// Kensa.Scan over the full rule corpus applicable to the host.
//
// v2.0.0 breaking change: the framework parameter is removed.
// Per system-kensa-executor v2 C-12, scans are framework-agnostic.
type LegacyScanFunc func(ctx context.Context, hostID uuid.UUID, policyVersion string, plain []byte) (*Result, FailureReason, error)

// CredentialBridge is the contract for resolving a host's SSH
// credential into in-memory plaintext bytes ready to be parsed by
// crypto/ssh.ParsePrivateKey. The real implementation wraps
// internal/credential.Resolver; tests pass a fake.
type CredentialBridge interface {
	// Resolve returns the host's decrypted SSH key bytes plus a
	// Wipe function the caller MUST defer-call before returning, even
	// on error paths. Plain bytes are zeroed by Wipe.
	//
	// Returns ErrNoCredential when the host has no credential
	// registered. Returns ErrCredentialDecryption on any decryption
	// failure (corrupt ciphertext, wrong DEK).
	Resolve(ctx context.Context, hostID uuid.UUID) (plain []byte, wipe func(), err error)
}

// EmitFunc is the audit-emission shape the executor depends on. Matches
// audit.Emit's signature so production wires audit.Emit directly; tests
// pass a fake recorder. Same pattern as internal/scheduler.EmitFunc.
type EmitFunc func(ctx context.Context, code audit.Code, ev audit.Event)

// NewExecutor wires the executor. Pass the real CredentialBridge and
// audit.Emit from cmd/openwatch/main.go.
//
// scanFunc defaults to the placeholder unwiredScanFunc until the live
// Kensa integration lands; tests using WithLegacyScanFunc inject their own.
func NewExecutor(creds CredentialBridge, emit EmitFunc) *Executor {
	return &Executor{
		credential: creds,
		emit:       emit,
		clock:      time.Now,
		scanFunc:   unwiredScanFunc,
	}
}

// WithLegacyScanFunc returns a new Executor that mirrors the receiver's
// hooks but uses the given LegacyScanFunc. Tests use this to inject
// controllable scan behavior; production passes the live Kensa
// wrapper. The receiver is not mutated; the returned Executor has its
// own inFlight set (no shared sync.Map between original and copy).
func (e *Executor) WithLegacyScanFunc(fn LegacyScanFunc) *Executor {
	return &Executor{
		credential:          e.credential,
		emit:                e.emit,
		clock:               e.clock,
		scanFunc:            fn,
		readScanFunc:        e.readScanFunc,
		remediateFunc:       e.remediateFunc,
		rollbackFunc:        e.rollbackFunc,
		mutationCoordinator: e.mutationCoordinator,
		unavailable:         e.unavailable,
		unavailableCode:     e.unavailableCode,
	}
}

// WithRemediateFunc returns a new Executor that mirrors the receiver's hooks
// (including its LegacyScanFunc, so a host's scan + remediate share one inFlight
// guard) but binds the remediation seams. Production chains this after
// WithLegacyScanFunc; tests inject controllable behavior.
func (e *Executor) WithRemediateFunc(rf RemediateFunc, rbf RollbackFunc) *Executor {
	return &Executor{
		credential:    e.credential,
		emit:          e.emit,
		clock:         e.clock,
		scanFunc:      e.scanFunc,
		readScanFunc:  e.readScanFunc,
		remediateFunc: rf,
		rollbackFunc:  rbf, mutationCoordinator: e.mutationCoordinator,
		unavailable: e.unavailable, unavailableCode: e.unavailableCode,
	}
}

// WithRemediationUnavailable returns a new Executor that mirrors the
// receiver's scan hooks, binds no remediation seams, and records why, so
// Remediate and Rollback fail with that reason before contacting a host.
func (e *Executor) WithRemediationUnavailable(code, message string) *Executor {
	return &Executor{
		credential:          e.credential,
		emit:                e.emit,
		clock:               e.clock,
		scanFunc:            e.scanFunc,
		readScanFunc:        e.readScanFunc,
		mutationCoordinator: e.mutationCoordinator,
		unavailableCode:     code,
		unavailable:         message,
	}
}

// Remediate applies a single approved rule on hostID. It shares the per-host
// inFlight guard with Run, so a host is never scanned and remediated at the
// same instant (ErrHostBusy otherwise). Credentials are resolved inside the
// remediateFunc via the apply-enabled transport. Audit of the request
// lifecycle (remediation.executed) is emitted by the worker, not here.
func (e *Executor) Remediate(ctx context.Context, hostID uuid.UUID, ruleID string) (*RemediationRunResult, error) {
	if _, loaded := e.inFlight.LoadOrStore(hostID, struct{}{}); loaded {
		return nil, ErrHostBusy
	}
	defer e.inFlight.Delete(hostID)
	if e.remediateFunc == nil {
		return nil, &RemediationUnavailableError{Path: "remediate", Code: e.unavailableCode, Message: e.unavailable}
	}
	res, reason, err := e.remediateFunc(ctx, hostID, ruleID)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return res, err
		}
		return res, errors.Join(mapReasonToErr(reason, err), err)
	}
	return res, nil
}

// Rollback reverts a prior remediation transaction on hostID. Same per-host
// guard as Remediate/Run.
func (e *Executor) Rollback(ctx context.Context, hostID uuid.UUID, txnID uuid.UUID) (*RollbackRunResult, error) {
	if _, loaded := e.inFlight.LoadOrStore(hostID, struct{}{}); loaded {
		return nil, ErrHostBusy
	}
	defer e.inFlight.Delete(hostID)
	if e.rollbackFunc == nil {
		return nil, &RemediationUnavailableError{Path: "rollback", Code: e.unavailableCode, Message: e.unavailable}
	}
	res, reason, err := e.rollbackFunc(ctx, hostID, txnID)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return res, err
		}
		return res, errors.Join(mapReasonToErr(reason, err), err)
	}
	return res, nil
}

// unwiredScanFunc is the test-only fallback scanFunc bound by
// NewExecutor when production wiring isn't set up (e.g., during the
// transition period before cmd/openwatch/main.go calls
// WithLegacyScanFunc(pkg/kensa.Default-backed closure)). Tests typically
// inject their own via WithLegacyScanFunc; this exists so an executor
// constructed in isolation still has a sane non-nil scanFunc.
//
// system-kensa-executor v2 AC-18 will be fully satisfied once
// cmd/openwatch/main.go's worker wiring binds the live LegacyScanFunc.
//
//nolint:unused // test-only fallback per AC-18; live binding added in worker subcommand.
func unwiredScanFunc(ctx context.Context, hostID uuid.UUID, policyVersion string, plain []byte) (*Result, FailureReason, error) {
	return nil, ReasonKensaError, errors.New("kensa: scan path not yet wired (production wiring pending — see system-kensa-executor v2 AC-18)")
}

// Run executes a Kensa scan against hostID using the FULL rule corpus
// applicable to the host's detected OS capabilities. Framework
// identity is per-rule metadata, not a scan input.
//
// v2.0.0 signature change: framework parameter removed.
//
// Spec ACs satisfied here (this chunk):
//
//   - AC-03 (C-03): per-host concurrency guard prevents a second
//     concurrent call for the same hostID. The second caller gets
//     ErrHostBusy without invoking the credential resolver, without
//     opening an SSH session, and without consuming a Kensa slot.
//   - AC-09 (C-05, partial): when the credential bridge returns
//     ErrNoCredential, Run returns immediately without emitting
//     scan.started and without consuming a concurrency-guard slot.
//
// ACs landing in later chunks of this PR family:
//
//   - AC-01: live Kensa.Scan invocation returning a populated Result
//     covering every rule applicable to the host
//   - AC-02: in-memory SSH key (TransportFactory hook)
//   - AC-04: context cancellation propagation
//   - AC-05/06: scan.started / scan.completed / scan.failed audit
//   - AC-07: credential buffer zeroed on every return path
//   - AC-08: parallel safety verified under -race
//   - AC-13/14/15: host-key, evidence cap, decryption-failure audits
//   - AC-16: backoff state writes to host_backoff_state
//   - AC-17 (this PR): source-inspection confirms Run signature
//   - AC-18: production scanFunc binds pkg/kensa.Default
func (e *Executor) Run(ctx context.Context, hostID uuid.UUID, policyVersion string) (*Result, error) {
	// Concurrency guard (AC-03). LoadOrStore returns loaded=true if
	// the key was already present; another goroutine owns this hostID.
	if _, loaded := e.inFlight.LoadOrStore(hostID, struct{}{}); loaded {
		return nil, ErrHostBusy
	}
	defer e.inFlight.Delete(hostID)

	// Resolve credential. Two failure modes:
	//   - ErrNoCredential: AC-09. Return WITHOUT emitting scan.started
	//     (the scan never started; there's nothing to fail).
	//   - any other err: AC-15. Treat as decryption failure; emit
	//     scan.failed with reason=credential_decryption_failed. Still
	//     no scan.started (consistent with the spec wording).
	plain, wipe, err := e.credential.Resolve(ctx, hostID)
	if err != nil {
		if errors.Is(err, ErrNoCredential) {
			return nil, ErrNoCredential
		}
		e.emitFailure(ctx, hostID, policyVersion, ReasonCredentialDecryptionFailed, "")
		return nil, ErrCredentialDecryption
	}
	defer wipe() // AC-07

	// Successful credential resolve → scan.started (AC-05 first half).
	e.emitStarted(ctx, hostID, policyVersion)

	// Invoke the per-Run scan function. Production wires this to a
	// Kensa.Scan call constructed with pkg/kensa.Default; tests inject
	// controllable behavior via WithLegacyScanFunc.
	//
	// Spec AC-04: ctx cancellation must propagate. The scanFunc is
	// contracted to honor ctx.Done(); Run trusts the contract here
	// and returns ctx.Err() unchanged if the scan returns it.
	result, reason, scanErr := e.scanFunc(ctx, hostID, policyVersion, plain)
	if scanErr != nil {
		// Cancellation passes through without scan.failed (the scan
		// didn't fail — it was canceled before completion).
		if errors.Is(scanErr, context.Canceled) || errors.Is(scanErr, context.DeadlineExceeded) {
			return nil, scanErr
		}
		// Any other failure: emit scan.failed with the classified reason.
		// reason MUST be one of the FailureReason values (closed enum
		// per AC-06).
		e.emitFailure(ctx, hostID, policyVersion, reason, "")
		// Map reason → sentinel error for the caller.
		return nil, mapReasonToErr(reason, scanErr)
	}

	// Successful scan → scan.completed with summary (AC-05 second half).
	e.emitCompleted(ctx, hostID, policyVersion, summaryFromResult(result))
	return result, nil
}

// summaryFromResult extracts severity counts from a Result for
// emission in scan.completed audit detail. Empty result → empty summary.
func summaryFromResult(r *Result) map[string]any {
	if r == nil {
		return map[string]any{}
	}
	var passed, failed, skipped, errored int
	for _, o := range r.Outcomes {
		switch o.Status {
		case StatusPass:
			passed++
		case StatusFail:
			failed++
		case StatusSkipped:
			skipped++
		case StatusError:
			errored++
		}
	}
	return map[string]any{
		"passed":  passed,
		"failed":  failed,
		"skipped": skipped,
		"errored": errored,
	}
}

// mapReasonToErr classifies a non-cancellation scan failure into the
// matching sentinel error. The fallback is ErrKensaInternal so the
// caller always gets a typed value.
func mapReasonToErr(reason FailureReason, scanErr error) error {
	switch reason {
	case ReasonHostKeyUnknown:
		return ErrHostKeyUnknown
	case ReasonCredentialDecryptionFailed:
		return ErrCredentialDecryption
	case ReasonEvidenceOversize:
		return ErrEvidenceOversize
	default:
		return ErrKensaInternal
	}
}

// emitStarted produces a scan.started audit event. Called exactly once
// per Run that successfully resolves a credential. Spec AC-05.
// v2.0.0: no framework_id in detail.
func (e *Executor) emitStarted(ctx context.Context, hostID uuid.UUID, policyVersion string) {
	e.emit(ctx, audit.ScanStarted, audit.Event{
		ActorType: "system",
		Detail: mustJSON(map[string]string{
			"host_id":        hostID.String(),
			"policy_version": policyVersion,
		}),
	})
}

// emitCompleted produces a scan.completed audit event. Called exactly
// once per Run that finished a Kensa scan successfully. Spec AC-05.
// v2.0.0: no framework_id in detail; the summary carries per-status
// counts aggregated across all rules in the scan result.
func (e *Executor) emitCompleted(ctx context.Context, hostID uuid.UUID, policyVersion string, summary map[string]any) {
	detail := map[string]any{
		"host_id":        hostID.String(),
		"policy_version": policyVersion,
	}
	for k, v := range summary {
		detail[k] = v
	}
	e.emit(ctx, audit.ScanCompleted, audit.Event{
		ActorType: "system",
		Detail:    mustJSON(detail),
	})
}

// emitFailure produces a scan.failed audit event with detail.reason set
// to one of the closed-enum FailureReason values. v2.0.0: no
// framework_id in detail. Called by:
//
//   - AC-13: SSH host key unknown (reason=host_key_unknown). No
//     credential decrypted before this fires.
//   - AC-14: per-rule evidence > 10 MB (reason=evidence_oversize).
//     detail.rule_id is also set.
//   - AC-15: credential decryption failed
//     (reason=credential_decryption_failed). No scan.started before this.
//   - AC-06: Kensa-side failure (reason=kensa_error).
func (e *Executor) emitFailure(ctx context.Context, hostID uuid.UUID, policyVersion string, reason FailureReason, ruleID string) {
	detail := map[string]string{
		"host_id":        hostID.String(),
		"policy_version": policyVersion,
		"reason":         string(reason),
	}
	if ruleID != "" {
		detail["rule_id"] = ruleID
	}
	e.emit(ctx, audit.ScanFailed, audit.Event{
		ActorType: "system",
		Detail:    mustJSON(detail),
	})
}

// reportHostKeyUnknown is the entry point the future SSH dial code
// calls when known_hosts verification fails before authentication.
// Centralizes the AC-13 audit emission so the SSH path can stay focused.
// Returns ErrHostKeyUnknown so callers can wrap and bubble up.
// v2.0.0: no framework parameter.
func (e *Executor) reportHostKeyUnknown(ctx context.Context, hostID uuid.UUID, policyVersion string) error {
	e.emitFailure(ctx, hostID, policyVersion, ReasonHostKeyUnknown, "")
	return ErrHostKeyUnknown
}

// reportEvidenceOversize is the entry point the result-handling code
// calls when a rule's evidence exceeds MaxEvidenceBytes. Returns
// ErrEvidenceOversize. Spec AC-14. v2.0.0: no framework parameter.
func (e *Executor) reportEvidenceOversize(ctx context.Context, hostID uuid.UUID, policyVersion, ruleID string) error {
	e.emitFailure(ctx, hostID, policyVersion, ReasonEvidenceOversize, ruleID)
	return ErrEvidenceOversize
}

// reportKensaError is the entry point the Kensa-invocation code calls
// when Kensa.Scan (or any execution method) returns a non-classified
// error: SSH refused, transport error, planner error, etc.
// Emits scan.failed with reason=kensa_error and returns ErrKensaInternal.
// Spec AC-06. v2.0.0: no framework parameter.
func (e *Executor) reportKensaError(ctx context.Context, hostID uuid.UUID, policyVersion string) error {
	e.emitFailure(ctx, hostID, policyVersion, ReasonKensaError, "")
	return ErrKensaInternal
}

// mustJSON marshals v; map[string]X with simple values never errors.
func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// inFlightCount returns the number of hostIDs currently being scanned.
// Test-only helper; production callers should use Metrics (added in a
// later chunk).
func (e *Executor) inFlightCount() int {
	count := 0
	e.inFlight.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}
