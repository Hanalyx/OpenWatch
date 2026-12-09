// Package mutationresult holds copied mutation evidence without execution authority.
package mutationresult

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// ApplyResult is the OpenWatch-side view of a kensa
// RemediationResult: one entry per transaction the engine ran for the rule.
type ApplyResult struct {
	HostID       uuid.UUID
	RuleID       string
	Transactions []Transaction
	StartedAt    time.Time
	CompletedAt  time.Time
}

// Transaction is one Kensa transaction outcome (committed / staged /
// rolled_back / partially_applied / errored / recovered), with its signed
// evidence captured for the remediation_transactions journal. Status is the raw
// Kensa value; remediation.OutcomeOf maps it.
type Transaction struct {
	TxnID    uuid.UUID
	Status   string
	Evidence json.RawMessage
	// EnvelopeRaw is the serialized signed evidence envelope, nil when the
	// transaction has none. The journal stores it unchanged beside the JSONB
	// projection (spec system-remediation-evidence). It is a byte string, so
	// JSON carries it base64-encoded: a JSONB parse of a document holding it
	// cannot respell its numbers.
	EnvelopeRaw []byte `json:"envelope_raw,omitempty"`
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
	Steps []Step
	// PreStates is the captured pre-change state, one entry per step. This is
	// the "what was captured" half of the transaction; the remediation_
	// transactions.pre_state column has existed since migration 0037 and has
	// never been written.
	PreStates []PreState
	// StartedAt and FinishedAt bound the transaction; CommittedAt is non-zero
	// only for a committed one.
	StartedAt   time.Time
	FinishedAt  time.Time
	CommittedAt time.Time
}

// Step is one phase of a Kensa transaction, as OpenWatch stores it.
// Field-for-field from api.StepResult, whose Detail is documented as "suitable
// for logs and UI" and is the answer to "why did this fail".
type Step struct {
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

// PreState is one step's captured pre-change state.
//
// Data is mechanism-specific and opaque to OpenWatch: each capturable handler
// defines its own layout, and Kensa exposes no schema or display projection
// for it. It is stored verbatim so the evidence is not lost, but rendering it
// as "the prior config line" means either decoding per mechanism here, which
// couples this repo to Kensa handler internals, or Kensa growing a
// display-ready form.
type PreState struct {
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

// RollbackResult is the OpenWatch-side view of a kensa RollbackResult.
type RollbackResult struct {
	Status   string // rolled_back | partially_restored | failed
	Evidence json.RawMessage
	Err      string
}
