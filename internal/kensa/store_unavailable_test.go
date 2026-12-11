// @spec api-remediation
//
// AC traceability (this file):
//
//	AC-28  TestNewProductionRemediation_StoreThatWillNotOpen
//	AC-28  TestComposeFailure_OnlyKensaStoreWrapIsTheStore

package kensa

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// @ac AC-28
// AC-28, at boot: when the rule corpus loads and the evidence key is usable
// but Kensa's remediation store will not open, the production composition
// refuses apply, rollback and the plan preview with kensa_store_unavailable
// and its fixed message, which names the runbook and carries none of
// Kensa's text. Kensa's text goes to UnavailableDetail, which only the boot
// log reads. The store is left byte-identical, with nothing new beside it.
// A fresh store path is the positive control.
func TestNewProductionRemediation_StoreThatWillNotOpen(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		ctx := context.Background()
		rules := filepath.Join("testdata", "evidencekey")
		t.Setenv(KensaSigningKeyEnv, "")
		dir := t.TempDir()
		pubDir := filepath.Join(dir, "public")
		k := newTestKey(t, dir, "active.key")
		k.keep(t, pubDir)
		deps := func(store string) RemediateFuncDeps {
			return RemediateFuncDeps{RulesDir: rules, StorePath: store}
		}

		t.Run("fresh_store_control", func(t *testing.T) {
			w := NewProductionRemediation(ctx, deps(filepath.Join(t.TempDir(), "remediation.db")), k.path, pubDir)
			if w.UnavailableCode != "" || w.Remediate == nil || w.Rollback == nil || w.Plan == nil {
				t.Fatalf("fresh store: code %q, remediate %v rollback %v plan %v; want all wired",
					w.UnavailableCode, w.Remediate != nil, w.Rollback != nil, w.Plan != nil)
			}
		})

		t.Run("store_will_not_open", func(t *testing.T) {
			store := filepath.Join(t.TempDir(), "remediation.db")
			corrupt := bytes.Repeat([]byte("not a sqlite store "), 64)
			if err := os.WriteFile(store, corrupt, 0o600); err != nil {
				t.Fatal(err)
			}
			w := NewProductionRemediation(ctx, deps(store), k.path, pubDir)
			if w.Remediate != nil || w.Rollback != nil || w.Plan != nil {
				t.Errorf("remediate %v rollback %v plan %v; nothing can run without the store",
					w.Remediate != nil, w.Rollback != nil, w.Plan != nil)
			}
			if w.UnavailableCode != KensaStoreUnavailable {
				t.Errorf("code = %q, want %q", w.UnavailableCode, KensaStoreUnavailable)
			}
			const wantMsg = "the Kensa remediation store could not be opened on this server; " +
				"see docs/runbooks/KENSA_REMEDIATION_STORE.md"
			if w.UnavailableMessage != wantMsg {
				t.Errorf("message = %q, want %q", w.UnavailableMessage, wantMsg)
			}
			// Planning composes the same service over the same store, so the
			// preview reports the engine, as for any engine that cannot start.
			if w.PlanUnavailableCode != EngineUnavailable {
				t.Errorf("plan code = %q, want %q", w.PlanUnavailableCode, EngineUnavailable)
			}
			// Kensa's own text, and the store path, stay in the detail.
			if !strings.Contains(w.UnavailableDetail, "kensa: open store:") || !strings.Contains(w.UnavailableDetail, store) {
				t.Errorf("detail = %q, want Kensa's open-store error and the store path", w.UnavailableDetail)
			}
			for _, raw := range []string{"kensa:", "open store", store, "database"} {
				if strings.Contains(w.UnavailableMessage, raw) {
					t.Errorf("message %q carries raw text %q", w.UnavailableMessage, raw)
				}
			}

			// The failed open leaves the store as it was: the same bytes and
			// mode, and nothing new beside it (no -wal, -shm or lock file),
			// so the operator's copy and the runbook's recovery start from
			// what the upgrade left.
			after, err := os.ReadFile(store)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, corrupt) {
				t.Errorf("store changed: %d bytes, want the original %d", len(after), len(corrupt))
			}
			if info, err := os.Stat(store); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("store mode = %v (%v), want 0600", info.Mode().Perm(), err)
			}
			entries, err := os.ReadDir(filepath.Dir(store))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != filepath.Base(store) {
				names := make([]string, 0, len(entries))
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Errorf("store directory holds %v, want only %s", names, filepath.Base(store))
			}
		})
	})
}

// @ac AC-28
// AC-28, classification: only an error that starts with Kensa's own store
// wrap, exactly as pkg/kensa returns it, is the store's. An unrelated
// engine error, Kensa's signing-key error, and the store wrap behind
// another prefix all stay engine_unavailable. Every case keeps Kensa's text
// in the detail and gives the plan preview engine_unavailable.
func TestComposeFailure_OnlyKensaStoreWrapIsTheStore(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		cases := []struct {
			err  error
			want string
		}{
			{errors.New("kensa: open store: store: migrate: file is not a database"), KensaStoreUnavailable},
			{errors.New("kensa: open store: store: ensure parent dir /x: permission denied"), KensaStoreUnavailable},
			{errors.New("kensa: new: engine option rejected"), EngineUnavailable},
			{errors.New("kensa: KENSA_SIGNING_KEY=/k: bad key"), EngineUnavailable},
			{errors.New("wrapped: kensa: open store: x"), EngineUnavailable},
			{errors.New("kensa: open store"), EngineUnavailable},
		}
		for _, c := range cases {
			w := composeFailure(c.err, "/var/lib/openwatch/kensa/remediation.db")
			if w.UnavailableCode != c.want || w.PlanUnavailableCode != EngineUnavailable {
				t.Errorf("%q: code %q plan %q, want %q and %q",
					c.err, w.UnavailableCode, w.PlanUnavailableCode, c.want, EngineUnavailable)
			}
			if !strings.Contains(w.UnavailableDetail, c.err.Error()) {
				t.Errorf("%q: detail %q lost Kensa's text", c.err, w.UnavailableDetail)
			}
		}
	})
}
