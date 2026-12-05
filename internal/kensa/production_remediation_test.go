// @spec system-kensa-evidence-key

package kensa

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// @ac AC-08
// The production composition keeps the read-only plan preview when only the
// signing key fails, and refuses apply and rollback with the key's code. A
// missing rule corpus takes all three down with its own code.
func TestNewProductionRemediation_KeyRefusalKeepsPlan(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-08", func(t *testing.T) {
		rules := filepath.Join("testdata", "evidencekey")
		setup := func(t *testing.T) (dir, pubDir string, k testKey) {
			t.Setenv(KensaSigningKeyEnv, "")
			dir = t.TempDir()
			pubDir = filepath.Join(dir, "public")
			k = newTestKey(t, dir, "active.key")
			k.keep(t, pubDir)
			return dir, pubDir, k
		}
		deps := func(dir, rulesDir string) RemediateFuncDeps {
			return RemediateFuncDeps{RulesDir: rulesDir, StorePath: filepath.Join(dir, "store.db")}
		}

		t.Run("usable_key", func(t *testing.T) {
			dir, pubDir, k := setup(t)
			w := NewProductionRemediation(context.Background(), deps(dir, rules), k.path, pubDir)
			if w.Remediate == nil || w.Rollback == nil || w.Plan == nil {
				t.Fatalf("want all three seams wired, got remediate %v rollback %v plan %v", w.Remediate != nil, w.Rollback != nil, w.Plan != nil)
			}
			if w.Key.KeyID != k.id || w.UnavailableCode != "" || w.PlanUnavailableCode != "" {
				t.Errorf("key %s unavailable %q plan %q, want key %s and no refusal", w.Key.KeyID, w.UnavailableCode, w.PlanUnavailableCode, k.id)
			}
			if got, had := os.LookupEnv(KensaSigningKeyEnv); had && got != "" {
				t.Errorf("KENSA_SIGNING_KEY = %q after composition, want it unset as before", got)
			}
		})
		t.Run("key_missing", func(t *testing.T) {
			dir, pubDir, _ := setup(t)
			absent := filepath.Join(dir, "absent.key")
			w := NewProductionRemediation(context.Background(), deps(dir, rules), absent, pubDir)
			if w.Remediate != nil || w.Rollback != nil {
				t.Error("apply and rollback must not be wired without a usable key")
			}
			if w.Plan == nil || w.PlanUnavailableCode != "" {
				t.Errorf("plan = %v (%q), want the live plan preview", w.Plan != nil, w.PlanUnavailableCode)
			}
			if w.UnavailableCode != EvidenceKeyMissing ||
				w.UnavailableMessage != "the Kensa evidence signing key "+absent+" does not exist" {
				t.Errorf("refusal = %q %q", w.UnavailableCode, w.UnavailableMessage)
			}
		})
		t.Run("operator_key_missing_keeps_its_setting", func(t *testing.T) {
			dir, pubDir, k := setup(t)
			gone := filepath.Join(dir, "operator-gone.key")
			t.Setenv(KensaSigningKeyEnv, gone)
			w := NewProductionRemediation(context.Background(), deps(dir, rules), k.path, pubDir)
			if w.Remediate != nil || w.Plan == nil || w.UnavailableCode != EvidenceKeyMissing {
				t.Errorf("got remediate %v plan %v code %q, want only the plan and %s",
					w.Remediate != nil, w.Plan != nil, w.UnavailableCode, EvidenceKeyMissing)
			}
			if got := os.Getenv(KensaSigningKeyEnv); got != gone {
				t.Errorf("KENSA_SIGNING_KEY = %q after preview setup, want the operator's %q", got, gone)
			}
		})
		t.Run("public_key_not_kept", func(t *testing.T) {
			dir, _, k := setup(t)
			w := NewProductionRemediation(context.Background(), deps(dir, rules), k.path, filepath.Join(dir, "empty-public"))
			if w.Remediate != nil || w.Rollback != nil || w.Plan == nil || w.UnavailableCode != EvidencePublicKeyMissing {
				t.Errorf("got remediate %v rollback %v plan %v code %q, want only the plan and %s",
					w.Remediate != nil, w.Rollback != nil, w.Plan != nil, w.UnavailableCode, EvidencePublicKeyMissing)
			}
		})
		t.Run("rule_corpus_missing", func(t *testing.T) {
			dir, pubDir, k := setup(t)
			w := NewProductionRemediation(context.Background(), deps(dir, filepath.Join(dir, "no-rules")), k.path, pubDir)
			if w.Remediate != nil || w.Rollback != nil || w.Plan != nil {
				t.Error("nothing can be wired without the rule corpus")
			}
			if w.UnavailableCode != RuleCorpusUnavailable || w.UnavailableMessage != RuleCorpusUnavailableMessage ||
				w.PlanUnavailableCode != RuleCorpusUnavailable {
				t.Errorf("codes = %q %q %q", w.UnavailableCode, w.UnavailableMessage, w.PlanUnavailableCode)
			}
		})
	})
}
