package kensa

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-118
// A rules directory that is not the reviewed corpus refuses the read before
// any command, as a policy refusal that records policy_refused. Before this
// the raw ssh error fell through to protection_unavailable, and the scan's
// WARN named a credential protection outage.
func TestKensaReadUnreviewedCorpusIsPolicyRefusal(t *testing.T) {
	t.Run("system-credential-protection/AC-118", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		d := f.coordinator.state.deps
		original := d.RulesDir
		d.RulesDir = t.TempDir()
		if e := os.CopyFS(d.RulesDir, os.DirFS(original)); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(d.RulesDir, "extra.yml"), []byte("id: extra-rule\ntitle: Extra\nseverity: low\ncheck:\n  method: command\n  run: true\n"), 0600); e != nil {
			t.Fatal(e)
		}
		c, e := NewReadCoordinator(d)
		if e != nil {
			t.Fatal(e)
		}
		b, e := credprotect.NewReadBudget(context.Background(), time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		id := uuid.New()
		op, e := c.BeginWithBudget(context.Background(), ReadRequest{ID: id, HostID: f.host, Kind: PreviewRead, RuleID: "extra-rule"}, b)
		if op != nil {
			defer op.Close()
		}
		var failure *credprotect.AttemptFailure
		if !errors.As(e, &failure) || failure.Reason != credprotect.FailurePolicyRefused || !errors.Is(e, owssh.ErrUnsupportedInvocation) {
			t.Fatalf("unreviewed corpus refused with %v, want an AttemptFailure policy_refused wrapping ErrUnsupportedInvocation", e)
		}
		if got := protectedread.Reason(e); got != string(credprotect.FailurePolicyRefused) {
			t.Fatalf("recorded reason %s, want policy_refused", got)
		}
		if op == nil {
			t.Fatal("refusal lost recording")
		}
		d2, _ := op.Finish()
		if d2.RefusedInput != "corpus" {
			t.Fatalf("refused input %q, want corpus", d2.RefusedInput)
		}
		if d2.Commands != 0 || d2.Unsupported != 0 {
			t.Fatalf("a corpus refusal counted commands %d, unsupported %d; no command was refused", d2.Commands, d2.Unsupported)
		}
		if f.auth.Load() != 0 {
			t.Fatal("setup authenticated")
		}
	})
}

// @spec system-credential-protection
// @ac AC-118
// A variable snapshot other than the default is the other reviewed input a
// read can be refused for before any command.
func TestKensaReadUnreviewedVariablesNamesInput(t *testing.T) {
	t.Run("system-credential-protection/AC-118", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		d := f.coordinator.state.deps
		d.Variables = func(context.Context) (map[string]string, error) {
			return map[string]string{"login_defs_pass_max_days": "17"}, nil
		}
		c, e := NewReadCoordinator(d)
		if e != nil {
			t.Fatal(e)
		}
		b, e := credprotect.NewReadBudget(context.Background(), time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		op, e := c.BeginWithBudget(context.Background(), ReadRequest{ID: uuid.New(), HostID: f.host, Kind: PreviewRead, RuleID: "extra-rule"}, b)
		if op != nil {
			defer op.Close()
		}
		if got := protectedread.Reason(e); got != string(credprotect.FailurePolicyRefused) {
			t.Fatalf("recorded reason %s (%v), want policy_refused", got, e)
		}
		if op == nil {
			t.Fatal("refusal lost recording")
		}
		d2, _ := op.Finish()
		if d2.RefusedInput != "variables" || d2.Commands != 0 || d2.Unsupported != 0 {
			t.Fatalf("refused input %q, commands %d, unsupported %d; want variables, 0, 0", d2.RefusedInput, d2.Commands, d2.Unsupported)
		}
	})
}
