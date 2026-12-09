// @spec api-remediation
//
// Outcome-vocabulary coverage. These are pure mapping tests (no DB), so unlike
// service_test.go they are not DSN-gated.
//
//	AC-09  TestOutcome_StagedIsDistinctAndReversible
//	AC-10  TestOutcome_RemainingKensaStatusesMapOneToOne
//	AC-11  TestOutcome_UnknownStatusFailsClosed
//	AC-19  TestOutcome_KensaRefusedIsNotApplied
//	AC-20  TestOutcome_RefusedWithHostChangedEscalates
//	AC-21  TestOutcome_HeldHostErroredStaysFailed
//	AC-22  TestOutcome_ErroredHostNotProvenUnchangedEscalates
//	AC-23  TestOutcome_SuccessWithNoticeKeepsSuccessCopy
package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// @ac AC-09
// AC-09: staged is its own terminal outcome, it counts as a host mutation, and
// it stays rollback-eligible. The bug this pins: Kensa v0.8.0 introduced
// `staged` (persist layer written, runtime not converged, HOST CHANGED) and
// OpenWatch mapped it through a default branch to "failed", told the operator
// "No host change was committed", journalled it as 'skipped', and then refused
// rollback because rollback required 'executed'.
func TestOutcome_StagedIsDistinctAndReversible(t *testing.T) {
	t.Run("api-remediation/AC-09", func(t *testing.T) {
		staged := ExecTxn{TxnID: uuid.New(), Status: "staged"}

		got, known := OutcomeOf(staged)
		if !known {
			t.Fatal("staged must be a recognised Kensa status")
		}
		if got != StatusStaged {
			t.Fatalf("staged mapped to %q, want %q", got, StatusStaged)
		}
		if got == StatusFailed {
			t.Error("staged must never map to failed: the host WAS changed")
		}

		// The host was mutated, so the operator has something to consider.
		if !got.HostMutated() {
			t.Error("staged must report HostMutated: the persist layer was written")
		}

		// Rollback must stay reachable; Kensa captured pre-state and reverses
		// a staged drop-in byte-perfect.
		if !got.RollbackEligible() {
			t.Error("staged must be rollback-eligible or the change is stranded on the host")
		}

		// The journal must record the real outcome, not the old 'skipped'
		// catch-all, or the evidence trail disagrees with the request.
		if p := phaseResult(staged); p != "staged" {
			t.Errorf("phase_result for staged = %q, want %q", p, "staged")
		}

		// The operator-facing sentence must not claim nothing happened.
		reason := outcomeReason(StatusStaged)
		if reason == outcomeReason(StatusFailed) {
			t.Error("staged must not reuse the failure message")
		}
		for _, forbidden := range []string{"No host change was committed"} {
			if strings.Contains(reason, forbidden) {
				t.Errorf("staged message must not claim no change was made: %q", reason)
			}
		}
	})
}

// @ac AC-10
// AC-10: the remaining Kensa statuses each map to their own request status and
// journal value, so "failed" stops meaning five different things. In particular
// rolled_back (Kensa auto-restored pre-state, host untouched) is NOT a failure
// of the same kind as errored, and it must not be reported as one.
func TestOutcome_RemainingKensaStatusesMapOneToOne(t *testing.T) {
	t.Run("api-remediation/AC-10", func(t *testing.T) {
		cases := []struct {
			kensa     string
			unchanged bool
			want      Status
			wantPhase string
			mutated   bool
		}{
			{"committed", false, StatusExecuted, "committed", true},
			{"rolled_back", true, StatusReverted, "reverted", false},
			{"recovered", true, StatusReverted, "reverted", false},
			{"partially_applied", false, StatusPartiallyApplied, "partially_applied", true},

			// errored that Kensa proved left the host unchanged is a plain
			// failure. v1.10.0 - errored with HostUnchanged=false is no longer
			// failed; it escalates, and AC-22 owns that case.
			{"errored", true, StatusFailed, "skipped", false},

			// rollback_failed: applied, then the reversal could not be
			// machine-verified. Kensa calls this "an unconfirmed state", which
			// is the most severe thing it reports. It must never read as a
			// plain failure, which an operator reasonably skims as "nothing
			// happened". This is the status that sat unmapped until
			// kensa-agent pointed it out.
			{"rollback_failed", false, StatusPartiallyApplied, "partially_applied", true},
		}
		for _, c := range cases {
			txn := ExecTxn{TxnID: uuid.New(), Status: c.kensa, HostUnchanged: c.unchanged}
			got, known := OutcomeOf(txn)
			if !known {
				t.Errorf("%s: must be a recognised Kensa status", c.kensa)
			}
			label := c.kensa
			if c.kensa == "errored" {
				label = fmt.Sprintf("errored(HostUnchanged=%v)", c.unchanged)
			}
			if got != c.want {
				t.Errorf("%s mapped to %q, want %q", label, got, c.want)
			}
			if got.HostMutated() != c.mutated {
				t.Errorf("%s HostMutated = %v, want %v", label, got.HostMutated(), c.mutated)
			}
			if p := phaseResult(txn); p != c.wantPhase {
				t.Errorf("%s phase_result = %q, want %q", label, p, c.wantPhase)
			}
		}

		// The distinction that matters most for the operator: an auto-revert
		// (safety net worked, host untouched) must not collapse into the same
		// status as an errored run.
		reverted, _ := OutcomeOf(ExecTxn{Status: "rolled_back"})
		errored, _ := OutcomeOf(ExecTxn{Status: "errored", HostUnchanged: true})
		if reverted == errored {
			t.Error("rolled_back and errored must not share a status: one left the host clean, the other did not")
		}
	})
}

// @ac AC-11
// AC-11 (NEGATIVE PATH): an unrecognised Kensa status must not be silently
// absorbed. This is the guard whose absence caused the staged defect: a
// `default:` branch quietly swallowed a brand-new terminal state. The mapper
// must report the status as unknown so the caller logs it, and must fail
// CLOSED, never to a success-shaped outcome.
func TestOutcome_UnknownStatusFailsClosed(t *testing.T) {
	t.Run("api-remediation/AC-11", func(t *testing.T) {
		// Stand-in for whatever Kensa adds next.
		future := ExecTxn{TxnID: uuid.New(), Status: "quarantined_pending_attestation"}

		got, known := OutcomeOf(future)
		if known {
			t.Fatal("an unrecognised Kensa status must be reported as unknown, not silently mapped")
		}
		if got != StatusFailed {
			t.Errorf("unknown status must fail closed to %q, got %q", StatusFailed, got)
		}

		// Fail-closed means: never a success-shaped outcome, and never one that
		// claims the host is fine when we do not know that.
		for _, forbidden := range []Status{StatusExecuted, StatusStaged, StatusReverted, StatusNotApplied} {
			if got == forbidden {
				t.Errorf("unknown status must not map to %q", forbidden)
			}
		}
		if got.HostMutated() {
			t.Error("an unknown outcome must not assert the host was mutated; we do not know")
		}

		// The caller's half: the roll-up that drives the request logs one WARN
		// naming the offending status and lands on failed.
		var logBuf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
		final, _ := rollUpOutcome(context.Background(), []ExecTxn{future})
		slog.SetDefault(prev)
		if final != StatusFailed {
			t.Errorf("roll-up of an unknown status = %q, want %q", final, StatusFailed)
		}
		var warns int
		for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue
			}
			if rec["level"] == "WARN" && rec["kensa_status"] == future.Status {
				warns++
			}
		}
		if warns != 1 {
			t.Errorf("WARN records naming the unknown status = %d, want 1", warns)
		}

		// Every status the CURRENT Kensa api package can produce must be
		// recognized. Read them out of the MODULE SOURCE, not from our own
		// constants.
		//
		// The first version of this loop iterated the kensa* constants
		// declared in this package, which made it vacuous: it asserted that
		// the statuses we already knew about were the statuses we already knew
		// about. It passed while `rollback_failed` sat unmapped, and
		// kensa-agent had to point that out. A self-referential completeness
		// check is worse than none, because it reports coverage it does not
		// have.
		for _, st := range kensaStatusesFromModule(t) {
			if _, ok := OutcomeOf(ExecTxn{Status: st}); !ok {
				t.Errorf("Kensa declares TransactionStatus %q and OutcomeOf does not map it; "+
					"add it explicitly rather than letting the default branch absorb it", st)
			}
		}
	})
}

// kensaStatusesFromModule parses every TransactionStatus constant out of the
// Kensa module source currently pinned in go.mod. Reading the real enum is the
// whole point: anything derived from our own constants cannot detect a status
// we failed to notice.
func kensaStatusesFromModule(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
	if err != nil {
		t.Skipf("cannot locate the kensa module: %v", err)
	}
	path := filepath.Join(strings.TrimSpace(string(out)), "api", "transaction.go")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("cannot read %s: %v", path, err)
	}
	re := regexp.MustCompile(`Status[A-Za-z]+\s+TransactionStatus\s*=\s*"([a-z_]+)"`)
	var got []string
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		got = append(got, m[1])
	}
	if len(got) == 0 {
		t.Fatalf("parsed no TransactionStatus constants from %s; the parser or the upstream shape changed", path)
	}
	return got
}

// k3Refused builds a transaction shaped as Kensa's `refused` contract
// promises (KN-OW-014, conditions K1, K3 and K4, Kensa main 90abe2b8): one
// step, Success false, the reason in its Detail, a pre-state per declared step
// including the steps that never ran, no error, AlreadyCompliant false, and
// HostUnchanged true. hostUnchanged is a parameter only so AC-20 can build the
// contradiction K1 rules out.
func k3Refused(t *testing.T, hostUnchanged bool) ExecTxn {
	t.Helper()
	steps, err := json.Marshal([]map[string]any{{
		"index": 0, "mechanism": "audit_rule_set", "success": false,
		"detail":     "refused: an audit rule for this action already exists in another drop-in",
		"capturable": true, "staged": false, "stranded": false,
	}})
	if err != nil {
		t.Fatalf("marshal steps: %v", err)
	}
	pre, err := json.Marshal([]map[string]any{
		{"index": 0, "mechanism": "audit_rule_set", "capturable": true, "data": map[string]any{"existed": false}},
		{"index": 1, "mechanism": "command_exec", "capturable": false},
	})
	if err != nil {
		t.Fatalf("marshal pre-states: %v", err)
	}
	return ExecTxn{
		TxnID:            uuid.Must(uuid.NewV7()),
		Status:           "refused",
		AlreadyCompliant: false,
		Steps:            steps,
		PreState:         pre,
		Mechanism:        "audit_rule_set",
		HostUnchanged:    hostUnchanged,
	}
}

// @ac AC-19
// AC-19: Kensa's `refused` (declined at its first step, host provably
// unchanged) is not_applied. It is recognized, it does not count as a host
// mutation, it is journalled as not_applied rather than the old 'skipped'
// catch-all, and it offers no rollback even though Kensa captured pre-states:
// there is no change to undo. Before this mapping the same transactions arrived
// as rollback_failed and told the operator to inspect the host.
func TestOutcome_KensaRefusedIsNotApplied(t *testing.T) {
	t.Run("api-remediation/AC-19", func(t *testing.T) {
		cases := []struct {
			name string
			txn  ExecTxn
		}{
			{"bare_status", ExecTxn{TxnID: uuid.New(), Status: "refused", HostUnchanged: true}},
			{"k3_shaped", k3Refused(t, true)},
		}
		for _, c := range cases {
			got, known := OutcomeOf(c.txn)
			if !known {
				t.Errorf("%s: refused must be a recognized Kensa status", c.name)
			}
			if got != StatusNotApplied {
				t.Errorf("%s: refused mapped to %q, want %q", c.name, got, StatusNotApplied)
			}
			if got.HostMutated() {
				t.Errorf("%s: refused must not report the host as mutated", c.name)
			}
			if got.RollbackEligible() {
				t.Errorf("%s: refused must not be rollback-eligible: pre-states are present but nothing changed", c.name)
			}
			if p := phaseResult(c.txn); p != "not_applied" {
				t.Errorf("%s: phase_result = %q, want %q", c.name, p, "not_applied")
			}

			// The roll-up reads as a refusal, not as already-compliant and not
			// as a failure: K3 promises AlreadyCompliant false and no error.
			final, reason := rollUpOutcome(context.Background(), []ExecTxn{c.txn})
			if final != StatusNotApplied {
				t.Errorf("%s: roll-up = %q, want %q", c.name, final, StatusNotApplied)
			}
			if reason != outcomeReason(StatusNotApplied) {
				t.Errorf("%s: roll-up reason is not the refusal sentence", c.name)
			}
		}
	})
}

// @ac AC-20
// AC-20: a `refused` transaction that does NOT assert HostUnchanged escalates
// to partially_applied. Elsewhere HostUnchanged=false is ambiguous, because
// OpenWatch synthesizes errored transactions with the field unset, so it never
// drives severity. `refused` is the one exception and the exception is sound:
// OpenWatch never synthesizes `refused`, and Kensa's contract (K1) says it
// always carries HostUnchanged=true. False here is therefore a contradiction
// from the engine, and a contradiction about whether a root-run transaction
// touched the host sends the operator to look.
func TestOutcome_RefusedWithHostChangedEscalates(t *testing.T) {
	t.Run("api-remediation/AC-20", func(t *testing.T) {
		cases := []struct {
			name string
			txn  ExecTxn
		}{
			{"bare_status", ExecTxn{TxnID: uuid.New(), Status: "refused", HostUnchanged: false}},
			{"k3_shaped", k3Refused(t, false)},
		}
		for _, c := range cases {
			got, known := OutcomeOf(c.txn)
			if !known {
				t.Errorf("%s: refused must be a recognized Kensa status", c.name)
			}
			if got != StatusPartiallyApplied {
				t.Errorf("%s: refused without HostUnchanged mapped to %q, want %q", c.name, got, StatusPartiallyApplied)
			}
			if got.RollbackEligible() {
				t.Errorf("%s: an escalated refusal must not offer a rollback", c.name)
			}
			if p := phaseResult(c.txn); p != "partially_applied" {
				t.Errorf("%s: phase_result = %q, want %q", c.name, p, "partially_applied")
			}
		}
	})
}

// heldHostRoute is a fixture for the text Kensa puts in Error when it refuses
// new work because another transaction on the host is unfinished (KN-359,
// Kensa 4623e651). Only its passage into the reason is asserted, never its
// wording.
const heldHostRoute = "host web-07 holds unfinished transaction 0193a5c2-0000-7000-8000-000000000359: " +
	"run `kensa recover --host web-07` to finish it before new work"

// heldHostTxn is the held-host refusal as Kensa reports it: errored,
// HostUnchanged true, the route in Error, no steps, no pre-states, and an
// unsigned errored envelope.
func heldHostTxn() ExecTxn {
	id := uuid.Must(uuid.Parse("0193a5c2-0000-7000-8000-000000000421"))
	env := []byte(`{"transaction_id":"` + id.String() + `","decision":"errored"}`)
	return ExecTxn{
		TxnID:         id,
		Status:        "errored",
		HostUnchanged: true,
		Err:           heldHostRoute,
		Evidence:      env,
		EnvelopeRaw:   env,
	}
}

// @ac AC-21
// AC-21: a held host is a failure, not a refusal. Kensa refuses new work on a
// host that holds an unfinished transaction, and reports it as errored with
// HostUnchanged=true. That is the same HostUnchanged value as `refused`, and
// the operator has real work to do (finish the other transaction), so it must
// stay failed, raise the failure notification, and carry Kensa's route as the
// reason. If the refused mapping ever widened to "HostUnchanged means
// not_applied", a held host would read as a neutral Not applied and the
// unfinished transaction would sit unnoticed.
func TestOutcome_HeldHostErroredStaysFailed(t *testing.T) {
	t.Run("api-remediation/AC-21", func(t *testing.T) {
		held := heldHostTxn()

		got, known := OutcomeOf(held)
		if !known {
			t.Error("errored must be a recognized Kensa status")
		}
		if got != StatusFailed {
			t.Errorf("held-host errored mapped to %q, want %q", got, StatusFailed)
		}
		if got == StatusNotApplied {
			t.Error("a held host must not read as not_applied: the operator has a transaction to finish")
		}
		if got.HostMutated() {
			t.Error("a held host was not touched; it must not report a mutation")
		}
		if got.RollbackEligible() {
			t.Error("a held-host refusal must not offer a rollback")
		}
		if p := phaseResult(held); p != "skipped" {
			t.Errorf("phase_result = %q, want %q", p, "skipped")
		}

		final, reason := rollUpOutcome(context.Background(), []ExecTxn{held})
		if final != StatusFailed {
			t.Errorf("roll-up = %q, want %q", final, StatusFailed)
		}
		if reason != heldHostRoute {
			t.Error("roll-up reason is not Kensa's route text; the operator loses the command that unblocks the host")
		}
	})
}

// unconfirmedHostCopy is the sentence the roll-up leads with when Kensa could
// not prove an errored transaction left the host unchanged.
const unconfirmedHostCopy = "Remediation did not complete, and Kensa could not confirm the host was left unchanged. Inspect this host."

// @ac AC-22
// AC-22: errored with HostUnchanged=false is partially_applied. Kensa sets
// HostUnchanged=true on every errored path it can prove left the host alone
// (Kensa 4623e651), and defines false as "not provably unchanged"
// (api/transaction.go). OpenWatch never synthesizes an errored transaction, so
// false is Kensa's own claim and it decides severity: the operator is sent to
// inspect the host, offered no rollback, and still given Kensa's reason.
func TestOutcome_ErroredHostNotProvenUnchangedEscalates(t *testing.T) {
	t.Run("api-remediation/AC-22", func(t *testing.T) {
		const kensaText = "audit-sudo-log: signer: key unavailable"
		cases := []struct {
			name       string
			txn        ExecTxn
			wantReason string
		}{
			{"no_steps_with_error",
				ExecTxn{TxnID: uuid.New(), Status: "errored", HostUnchanged: false, Err: kensaText},
				unconfirmedHostCopy + " Kensa reported: " + kensaText},
			{"steps_with_error",
				ExecTxn{TxnID: uuid.New(), Status: "errored", HostUnchanged: false, Err: kensaText,
					Mechanism: "file_content",
					Steps:     []byte(`[{"index":0,"mechanism":"file_content","success":true}]`)},
				unconfirmedHostCopy + " Kensa reported: " + kensaText},
			{"no_error_text",
				ExecTxn{TxnID: uuid.New(), Status: "errored", HostUnchanged: false},
				unconfirmedHostCopy},
		}
		for _, c := range cases {
			got, known := OutcomeOf(c.txn)
			if !known {
				t.Errorf("%s: errored must be a recognized Kensa status", c.name)
			}
			if got != StatusPartiallyApplied {
				t.Errorf("%s: mapped to %q, want %q", c.name, got, StatusPartiallyApplied)
			}
			if !got.HostMutated() {
				t.Errorf("%s: a host Kensa cannot prove unchanged must count as possibly mutated", c.name)
			}
			if got.RollbackEligible() {
				t.Errorf("%s: must not offer a rollback; nothing reversible was committed", c.name)
			}
			if p := phaseResult(c.txn); p != "partially_applied" {
				t.Errorf("%s: phase_result = %q, want %q", c.name, p, "partially_applied")
			}
			final, reason := rollUpOutcome(context.Background(), []ExecTxn{c.txn})
			if final != StatusPartiallyApplied {
				t.Errorf("%s: roll-up = %q, want %q", c.name, final, StatusPartiallyApplied)
			}
			if reason != c.wantReason {
				t.Errorf("%s: roll-up reason = %q, want %q", c.name, reason, c.wantReason)
			}
		}
	})
}

// @ac AC-23
// AC-23: a success that carries an Error keeps the success copy and appends
// Kensa's text. Kensa can commit or stage a change and still report an issue
// beside it (for example a safety record it could not clear). Before this the
// roll-up took the first Error as the whole reason, so an executed request
// read as a bare error message and the operator could not tell it had worked.
func TestOutcome_SuccessWithNoticeKeepsSuccessCopy(t *testing.T) {
	t.Run("api-remediation/AC-23", func(t *testing.T) {
		const notice = "deadman: the timer record could not be cleared"
		cases := []struct {
			name   string
			txn    ExecTxn
			status Status
		}{
			{"committed", ExecTxn{TxnID: uuid.New(), Status: "committed", Err: notice}, StatusExecuted},
			{"staged", ExecTxn{TxnID: uuid.New(), Status: "staged", Err: notice}, StatusStaged},
		}
		for _, c := range cases {
			final, reason := rollUpOutcome(context.Background(), []ExecTxn{c.txn})
			if final != c.status {
				t.Errorf("%s: roll-up = %q, want %q", c.name, final, c.status)
			}
			want := outcomeReason(c.status) + " Kensa reported: " + notice
			if reason != want {
				t.Errorf("%s: roll-up reason = %q, want %q", c.name, reason, want)
			}
		}
		// Without an Error the success copy stands alone, unchanged.
		if _, reason := rollUpOutcome(context.Background(),
			[]ExecTxn{{TxnID: uuid.New(), Status: "committed"}}); reason != outcomeReason(StatusExecuted) {
			t.Errorf("committed without an Error: reason = %q, want the success copy alone", reason)
		}
	})
}
