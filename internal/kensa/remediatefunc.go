// Remediation execution wiring (Phase 7, Tier A free-core). Mirrors
// scanfunc.go: where the scan path composes the scan-only Kensa
// (api.New{Scanner, TransportFactory}), the remediation path composes the
// FULL Kensa via pkg/kensa.DefaultWithTransportFactory, which adds the engine,
// the SQLite transaction store (rollback pre-state), the signer, and the log -
// while still driving execution over OUR credential-resolved, apply-enabled
// TransportFactory (api.Kensa.Remediate/Rollback both Connect via
// config.TransportFactory).
//
// This file is pure wiring + mapping; it never decides compliance. Kensa
// applies each rule as a Capture -> Apply -> Validate -> Commit transaction and
// auto-restores pre-state on validation failure.
//
// Spec: system-kensa-executor (remediation), api-remediation.
package kensa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// RemediateFunc applies a single rule on a host and returns the per-rule
// transaction outcomes. Bound onto the Executor via WithRemediateFunc and
// driven by the remediation worker.
type RemediateFunc func(ctx context.Context, hostID uuid.UUID, ruleID string) (*RemediationRunResult, FailureReason, error)

// RollbackFunc reverts a previously-committed transaction by its Kensa
// transaction id, using pre-state from the SQLite transaction log.
type RollbackFunc func(ctx context.Context, hostID uuid.UUID, txnID uuid.UUID) (*RollbackRunResult, FailureReason, error)

// Pure evidence types retain the legacy names for existing callers.
type RemediationRunResult = mutationresult.ApplyResult
type RemediationTxn = mutationresult.Transaction
type RemediationStep = mutationresult.Step
type RemediationPreState = mutationresult.PreState
type RollbackRunResult = mutationresult.RollbackResult

// remediateService is the slice of kensa's surface the remediation closures
// consume; the embedded *api.Kensa on pkg/kensa.Service satisfies it.
type remediateService interface {
	Remediate(ctx context.Context, host kensaapi.HostConfig, rules []*kensaapi.Rule, opts ...kensaapi.RunOption) (*kensaapi.RemediationResult, error)
	Rollback(ctx context.Context, host kensaapi.HostConfig, txnID uuid.UUID) (*kensaapi.RollbackResult, error)
}

// RemediateFuncDeps mirror ScanFuncDeps and add StorePath (the SQLite
// transaction log location - must be durable so rollback pre-state survives a
// restart).
type RemediateFuncDeps struct {
	Pool        *pgxpool.Pool
	Credentials *credential.Service
	RulesDir    string
	HostKeyMode owssh.Mode
	KnownHosts  owssh.KnownHostsStore
	Variables   func(ctx context.Context) (map[string]string, error)
	Profiles    ConnProfile
	Policy      SudoPasswordPolicy
	// StorePath is the kensa SQLite transaction-log path. Empty defaults to
	// kensa's ".kensa/results.db" in the working dir (dev-only); production
	// MUST set a durable path so rollback pre-state survives restarts.
	StorePath string
}

// NewProductionRemediateFunc loads the rule corpus and composes the full Kensa
// service over our credential-resolved, APPLY-enabled TransportFactory,
// returning the remediate + rollback closures the worker binds and the plan
// closure the API serves.
//
// The plan closure shares this composition rather than getting its own. It is
// read-only, so it does not need the apply-enabled transport, but capture reads
// root-owned state and therefore needs the same credential resolution and sudo
// policy. One composition with three closures beats two services that must be
// kept in agreement about how to reach a host.
func NewProductionRemediateFunc(ctx context.Context, deps RemediateFuncDeps) (RemediateFunc, RollbackFunc, LegacyPlanFunc, error) {
	rules, err := pkgkensa.LoadRules(deps.RulesDir, nil, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("kensa: load rule corpus: %w", err)
	}
	corpus := &corpusCache{rules: rules, dir: deps.RulesDir}
	factory := &TransportFactory{
		Resolve:  deps.Credentials.Resolve,
		Mode:     deps.HostKeyMode,
		Store:    deps.KnownHosts,
		Profiles: deps.Profiles,
		Policy:   deps.Policy,
		// Remediation mutates the host; the transport must permit
		// control-channel-sensitive (apply) operations.
		Apply: true,
	}
	svc, err := pkgkensa.DefaultWithTransportFactory(ctx, deps.StorePath, factory)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("kensa: compose remediation service: %w", err)
	}
	return makeRemediate(deps, corpus, svc), makeRollback(deps, svc),
		makePlan(deps, corpus, svc), nil
}

func makeRemediate(deps RemediateFuncDeps, corpus *corpusCache, svc remediateService) RemediateFunc {
	return func(ctx context.Context, hostID uuid.UUID, ruleID string) (*RemediationRunResult, FailureReason, error) {
		target, err := loadScanHost(ctx, deps.Pool, hostID)
		if err != nil {
			return nil, ReasonKensaError, err
		}
		rule := findRule(corpus.current(ctx, deps.Variables), ruleID)
		if rule == nil {
			return nil, ReasonKensaError, fmt.Errorf("kensa: rule %q not in corpus", ruleID)
		}
		started := time.Now().UTC()
		res, err := svc.Remediate(ctx, target.hostConfig(hostID), []*kensaapi.Rule{rule})
		var out *RemediationRunResult
		if res != nil {
			out = NewRemediationRunResult(hostID, ruleID, started, time.Now().UTC(), res)
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return out, "", err
			}
			return out, classifyScanError(err), err
		}
		if out == nil {
			return nil, ReasonKensaError, ErrKensaInternal
		}
		return out, "", nil
	}
}

// NewRemediationRunResult converts one Kensa remediation result into the
// OpenWatch run shape, through the same mapTxns the production closure uses.
// It is exported so a caller outside this package, the worker's tests above
// all, can drive a real kensaapi result down the production path instead of
// hand-building the already-mapped shape and skipping the mapping under test.
func NewRemediationRunResult(hostID uuid.UUID, ruleID string, started, completed time.Time,
	res *kensaapi.RemediationResult) *RemediationRunResult {
	return &RemediationRunResult{
		HostID:       hostID,
		RuleID:       ruleID,
		Transactions: mapTxns(res.Transactions),
		StartedAt:    started,
		CompletedAt:  completed,
	}
}

func makeRollback(deps RemediateFuncDeps, svc remediateService) RollbackFunc {
	return func(ctx context.Context, hostID uuid.UUID, txnID uuid.UUID) (*RollbackRunResult, FailureReason, error) {
		target, err := loadScanHost(ctx, deps.Pool, hostID)
		if err != nil {
			return nil, ReasonKensaError, err
		}
		res, err := svc.Rollback(ctx, target.hostConfig(hostID), txnID)
		var out *RollbackRunResult
		if res != nil {
			status := mutationresult.RollbackDisposition(res.Success, res.PartialRestore)
			evidence, marshalErr := json.Marshal(res)
			err = errors.Join(err, marshalErr)
			out = &RollbackRunResult{Status: status, Evidence: evidence}
			if !res.Success {
				out.Err = res.Detail
			}
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return out, "", err
			}
			return out, classifyScanError(err), err
		}
		if out == nil {
			return nil, ReasonKensaError, ErrKensaInternal
		}
		return out, "", nil
	}
}

// findRule returns the *Rule whose id matches, or nil.
func findRule(rules []*kensaapi.Rule, ruleID string) *kensaapi.Rule {
	for _, r := range rules {
		if r.ID == ruleID {
			return r
		}
	}
	return nil
}

// mapTxns copies kensa TransactionResults into the OpenWatch journal shape.
//
// Status is passed through verbatim. Interpreting it is remediation.OutcomeOf's
// job, deliberately in one place, so a new Kensa terminal status is handled (or
// loudly rejected) at a single site rather than absorbed by whichever switch
// happens to see it first.
//
// That includes a refusal. From v0.14.0 Kensa reports "declined at the first
// step without touching the host" (e.g. its duplicate-audit-action guard) as
// the explicit TransactionStatus `refused` (KN-OW-014), with the reason in
// Steps[0].Detail, and OutcomeOf maps it to not_applied. Nothing here inspects step text to
// detect one: on a path that mutates hosts as root, a wording change upstream
// would silently reclassify real failures. A refusal at a later step is not
// `refused`; Kensa reports it as rollback_failed, which maps to
// partially_applied.
func mapTxns(in []kensaapi.TransactionResult) []RemediationTxn {
	out := make([]RemediationTxn, 0, len(in))
	for _, t := range in {
		evidence, envelope := txnEvidence(t)
		txn := RemediationTxn{
			TxnID:            t.TransactionID,
			Status:           string(t.Status),
			Evidence:         evidence,
			EnvelopeRaw:      envelope,
			HostUnchanged:    t.HostUnchanged,
			AlreadyCompliant: t.AlreadyCompliant,
			Steps:            mapSteps(t.Steps),
			PreStates:        mapPreStates(t.PreStates),
			StartedAt:        t.StartedAt,
			FinishedAt:       t.FinishedAt,
		}
		if t.CommittedAt != nil {
			txn.CommittedAt = *t.CommittedAt
		}
		if t.Error != nil {
			txn.Err = friendlyTxnErr(t.Error.Error())
		}
		out = append(out, txn)
	}
	return out
}

// friendlyTxnErr translates kensa's internal preflight error
// (`mechanism "X" is not registered`) into an operator-facing message. kensa
// v0.5.1+ registers the apply handlers via pkg/kensa.Default*, so this path is
// not expected to fire; it is kept as defense-in-depth against a future
// packaging regression (the original gap was kensa #94 / v0.5.0). A live "not
// registered" still means no host change was attempted (the engine fails at
// preflight, before any apply).
func friendlyTxnErr(raw string) string {
	if strings.Contains(raw, "not registered") {
		return "Remediation engine unavailable in this build: the bundled Kensa version does not register host-mutation handlers. No host change was attempted."
	}
	return raw
}

// txnEvidence returns the journal's evidence projection and the envelope
// bytes. A typed envelope is serialized once and the same bytes are both
// values, so the journal keeps exactly what the projection was made from
// (system-remediation-evidence C-04). Without an envelope, or if it cannot be
// serialized, the projection is a transaction summary and there are no
// envelope bytes.
func txnEvidence(t kensaapi.TransactionResult) (evidence, envelope json.RawMessage) {
	if t.Envelope != nil {
		if b, err := json.Marshal(t.Envelope); err == nil {
			return b, b
		}
	}
	b, _ := json.Marshal(map[string]any{
		"transaction_id": t.TransactionID.String(),
		"status":         string(t.Status),
		"steps":          len(t.Steps),
	})
	return b, nil
}

// mapSteps carries Kensa's per-phase journal across the package boundary.
func mapSteps(in []kensaapi.StepResult) []RemediationStep {
	if len(in) == 0 {
		return nil
	}
	out := make([]RemediationStep, 0, len(in))
	for _, s := range in {
		out = append(out, RemediationStep{
			Index:      s.StepIndex,
			Mechanism:  s.Mechanism,
			Detail:     s.Detail,
			Success:    s.Success,
			Capturable: s.Capturable,
			Staged:     s.Staged,
			Stranded:   s.Stranded,
		})
	}
	return out
}

// mapPreStates carries the capture across. Data is copied verbatim: its shape
// is the handler's, not ours, and guessing at it here would break whenever a
// handler changed its layout.
func mapPreStates(in []kensaapi.PreState) []RemediationPreState {
	if len(in) == 0 {
		return nil
	}
	out := make([]RemediationPreState, 0, len(in))
	for _, p := range in {
		out = append(out, RemediationPreState{
			Index:      p.StepIndex,
			Mechanism:  p.Mechanism,
			Capturable: p.Capturable,
			Data:       p.Data,
			// Derived here, at ingest, because the handler registry lives in
			// this binary and the browser that renders it does not. A
			// non-capturable step gets a fixed marker rather than an empty
			// string, so the UI can tell "cannot capture" from "no summary".
			Summary: pkgkensa.DescribePreState(p),
		})
	}
	return out
}
