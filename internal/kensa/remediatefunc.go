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
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// RemediateFunc applies a single rule on a host and returns the per-rule
// transaction outcomes. Bound onto the Executor via WithRemediateFunc and
// driven by the remediation worker.
type RemediateFunc func(ctx context.Context, hostID uuid.UUID, ruleID string) (*RemediationRunResult, FailureReason, error)

// RollbackFunc reverts a previously-committed transaction by its Kensa
// transaction id, using pre-state from the SQLite transaction log.
type RollbackFunc func(ctx context.Context, hostID uuid.UUID, txnID uuid.UUID) (*RollbackRunResult, FailureReason, error)

// RemediationRunResult is the OpenWatch-side view of a kensa
// RemediationResult: one entry per transaction the engine ran for the rule.
type RemediationRunResult struct {
	HostID       uuid.UUID
	RuleID       string
	Transactions []RemediationTxn
	StartedAt    time.Time
	CompletedAt  time.Time
}

// RemediationTxn is one Kensa transaction outcome (committed / staged /
// rolled_back / partially_applied / errored / recovered), with its signed
// evidence captured for the remediation_transactions journal. Status is the raw
// Kensa value; remediation.OutcomeOf maps it.
type RemediationTxn struct {
	TxnID    uuid.UUID
	Status   string
	Evidence json.RawMessage
	// EnvelopeRaw is the serialized signed evidence envelope, nil when the
	// transaction has none. The journal stores it unchanged beside the JSONB
	// projection (spec system-remediation-evidence).
	EnvelopeRaw json.RawMessage
	Err         string
	// HostUnchanged mirrors api.TransactionResult.HostUnchanged: true if and
	// only if Kensa can prove the host is in its pre-transaction state.
	HostUnchanged bool
	// AlreadyCompliant mirrors api.TransactionResult.AlreadyCompliant: the
	// rule's check passed BEFORE any apply, so nothing was changed. Kensa
	// still reports Status=committed, which on its own is indistinguishable
	// from a real remediation.
	//
	// SCOPE, from the field's godoc: this is meaningful on the REMEDIATION
	// path only. Kensa leaves it false on the check-only entries in
	// ScanResult.Transactions rather than extending that legacy overload, so
	// "committed and not AlreadyCompliant" must NEVER be read as "the host was
	// changed" against a scan result: every passing rule of a read-only check
	// would satisfy it. mapTxns is called from the remediation path only.
	AlreadyCompliant bool
	// Steps is the per-phase journal Kensa returns. Until this existed the
	// engine's own account of what it did was reduced to a step COUNT, so a
	// failed remediation could report only "reverted, host unchanged" while
	// the reason sat unread in StepResult.Detail.
	Steps []RemediationStep
	// PreStates is the captured pre-change state, one entry per step. This is
	// the "what was captured" half of the transaction; the remediation_
	// transactions.pre_state column has existed since migration 0037 and has
	// never been written.
	PreStates []RemediationPreState
	// StartedAt and FinishedAt bound the transaction; CommittedAt is non-zero
	// only for a committed one.
	StartedAt   time.Time
	FinishedAt  time.Time
	CommittedAt time.Time
}

// RemediationStep is one phase of a Kensa transaction, as OpenWatch stores it.
// Field-for-field from api.StepResult, whose Detail is documented as "suitable
// for logs and UI" and is the answer to "why did this fail".
type RemediationStep struct {
	Index     int    `json:"index"`
	Mechanism string `json:"mechanism"`
	Detail    string `json:"detail,omitempty"`
	Success   bool   `json:"success"`
	// Capturable is false when this step's mechanism cannot record pre-state,
	// which is what makes a rule non-rollbackable.
	Capturable bool `json:"capturable"`
	// Staged marks a reboot-deferred write: the persist layer changed but the
	// running host has not, so a re-scan still reports the rule failing.
	Staged bool `json:"staged"`
	// Stranded marks a non-capturable step that succeeded before a later
	// failure. Rollback does NOT reverse it, so an operator has to know.
	Stranded bool `json:"stranded"`
}

// RemediationPreState is one step's captured pre-change state.
//
// Data is mechanism-specific and opaque to OpenWatch: each capturable handler
// defines its own layout, and Kensa exposes no schema or display projection
// for it. It is stored verbatim so the evidence is not lost, but rendering it
// as "the prior config line" means either decoding per mechanism here, which
// couples this repo to Kensa handler internals, or Kensa growing a
// display-ready form.
type RemediationPreState struct {
	Index      int            `json:"index"`
	Mechanism  string         `json:"mechanism"`
	Capturable bool           `json:"capturable"`
	Data       map[string]any `json:"data,omitempty"`
	// Summary is Kensa's one-line rendering of Data, from the handler that
	// captured it. Persisted rather than derived on read because the capture
	// is rendered in the browser, which cannot call into Kensa.
	//
	// Not evidence and not stable: Kensa states plainly that describer output
	// is not semver-frozen, not parseable, and may change in any release
	// including a patch. Data stays the authoritative capture. That is why
	// remediation_transactions.kensa_version exists, so a corrected describer
	// can be re-run over exactly the rows it affects.
	//
	// Elided by construction, not scrubbed: no file body reaches it at any
	// length, and a credential named inside a config line is redacted. It is
	// not a secret scanner, so treat it as operator-visible text.
	Summary string `json:"summary,omitempty"`
}

// RollbackRunResult is the OpenWatch-side view of a kensa RollbackResult.
type RollbackRunResult struct {
	Status   string // rolled_back | partially_restored | failed
	Evidence json.RawMessage
	Err      string
}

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

// RemediationWiring is what serve and the standalone worker get from
// NewProductionRemediation (system-kensa-evidence-key C-03, C-04).
type RemediationWiring struct {
	// Remediate and Rollback are nil when UnavailableCode is set.
	Remediate RemediateFunc
	Rollback  RollbackFunc
	// Plan is the read-only preview; nil when PlanUnavailableCode is set.
	Plan PlanFunc
	// Key is the evidence signing key Kensa signs with, when wired.
	Key EvidenceKey

	// UnavailableCode and UnavailableMessage are the stable refusal for
	// apply and rollback; UnavailableDetail is the underlying error, for
	// logs only.
	UnavailableCode, UnavailableMessage, UnavailableDetail string
	// PlanUnavailableCode is kensa.RuleCorpusUnavailable or
	// kensa.EngineUnavailable when Plan is nil.
	PlanUnavailableCode string
}

// ServiceUnavailableCode is UnavailableCode when Kensa's remediation service
// itself did not start (its store would not open, or its engine could not
// start), and "" otherwise. serve reports degraded readiness for it
// (api-health AC-07); a missing rule corpus or an unusable evidence key
// keeps its own refusal without it.
func (w RemediationWiring) ServiceUnavailableCode() string {
	switch w.UnavailableCode {
	case KensaStoreUnavailable, EngineUnavailable:
		return w.UnavailableCode
	}
	return ""
}

// NewProductionRemediation composes the apply-enabled Kensa service for
// remediation, rollback and plan preview.
//
// Apply and rollback are composed only with a usable evidence signing key
// (ComposeWithEvidenceKey), so Kensa never signs evidence with a key pair it
// generates. When only the key fails, the plan preview is composed on its
// own, without KENSA_SIGNING_KEY: planning never signs, and an operator can
// still preview a fix while apply and rollback are refused with the key's
// stable code. A missing rule corpus or an engine that cannot start refuses
// all three with their own codes.
func NewProductionRemediation(ctx context.Context, deps RemediateFuncDeps, keyFile, publicKeyDir string) RemediationWiring {
	rules, err := pkgkensa.LoadRules(deps.RulesDir, nil, nil)
	if err != nil {
		return RemediationWiring{
			UnavailableCode: RuleCorpusUnavailable, UnavailableMessage: RuleCorpusUnavailableMessage,
			UnavailableDetail: "load rule corpus: " + err.Error(), PlanUnavailableCode: RuleCorpusUnavailable,
		}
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

	var svc *pkgkensa.Service
	var composeErr error
	key, err := ComposeWithEvidenceKey(keyFile, publicKeyDir, func() error {
		s, err := pkgkensa.DefaultWithTransportFactory(ctx, deps.StorePath, factory)
		if err != nil {
			composeErr = err
			return err
		}
		svc = s
		return nil
	})
	if err == nil {
		return RemediationWiring{
			Remediate: makeRemediate(deps, corpus, svc),
			Rollback:  makeRollback(deps, svc),
			Plan:      makePlan(deps, corpus, svc),
			Key:       key,
		}
	}
	if composeErr != nil {
		return composeFailure(composeErr, deps.StorePath)
	}
	var kerr *EvidenceKeyError
	if !errors.As(err, &kerr) {
		return composeFailure(err, deps.StorePath)
	}
	out := RemediationWiring{UnavailableCode: kerr.Code, UnavailableMessage: kerr.Message(), UnavailableDetail: kerr.Detail}
	// Preview only: a read-only composition for the plan closure. With
	// KENSA_SIGNING_KEY empty, Kensa v0.12.0 still creates a signer inside
	// it (a generated key pair), but OpenWatch keeps only the plan closure,
	// and planning never signs evidence. The operator's KENSA_SIGNING_KEY is
	// put back afterwards.
	restore := setEnvFor(KensaSigningKeyEnv, "")
	preview, err := pkgkensa.DefaultWithTransportFactory(ctx, deps.StorePath, factory)
	restore()
	if err != nil {
		out.PlanUnavailableCode = EngineUnavailable
		out.UnavailableDetail += "; plan preview: " + err.Error()
		return out
	}
	out.Plan = makePlan(deps, corpus, preview)
	return out
}

// kensaStoreOpenPrefix is how Kensa's pkg/kensa wraps every failure to
// open its remediation store: github.com/Hanalyx/kensa v0.12.0
// pkg/kensa/kensa.go:257, in defaultService,
// `return nil, fmt.Errorf("kensa: open store: %w", err)`, the same text
// from v0.1.1 through v0.13.0. Kensa's store package is internal and
// returns no typed error, so this wrap is the only signal OpenWatch can
// read. A Kensa that rewords it fails
// TestNewProductionRemediation_StoreThatWillNotOpen; at run time such a
// failure falls back to engine_unavailable, still a stable code. Switch to
// errors.Is once Kensa exports a typed store-open error (features/KN-OW-209).
const kensaStoreOpenPrefix = "kensa: open store: "

// composeFailure is the wiring for a Kensa service that could not be
// composed. It is the only place a store failure is classified, on err
// exactly as pkg/kensa returned it: OpenWatch adds no wrapping before this
// call, and an error OpenWatch wrapped does not match the prefix, so it
// stays the engine's. A store that will not open gets
// kensa_store_unavailable, whose fixed message names the runbook; anything
// else is an engine that could not start. Either way Kensa's text goes only
// to UnavailableDetail, which the boot log reads (api-remediation AC-28,
// system-kensa-evidence-key C-04). Planning composes the same service, so
// the preview reports the engine in both cases.
func composeFailure(err error, storePath string) RemediationWiring {
	if strings.HasPrefix(err.Error(), kensaStoreOpenPrefix) {
		return RemediationWiring{
			UnavailableCode: KensaStoreUnavailable, UnavailableMessage: KensaStoreUnavailableMessage,
			UnavailableDetail:   "open Kensa remediation store " + storePath + ": " + err.Error(),
			PlanUnavailableCode: EngineUnavailable,
		}
	}
	return RemediationWiring{
		UnavailableCode: EngineUnavailable, UnavailableMessage: EngineUnavailableMessage,
		UnavailableDetail: "compose remediation service: " + err.Error(), PlanUnavailableCode: EngineUnavailable,
	}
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
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, "", err
			}
			return nil, classifyScanError(err), err
		}
		return NewRemediationRunResult(hostID, ruleID, started, time.Now().UTC(), res), "", nil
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
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, "", err
			}
			return nil, classifyScanError(err), err
		}
		status := "rolled_back"
		if !res.Success {
			status = "failed"
		} else if res.PartialRestore {
			status = "partially_restored"
		}
		ev, _ := json.Marshal(res)
		out := &RollbackRunResult{Status: status, Evidence: ev}
		if !res.Success {
			out.Err = res.Detail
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
