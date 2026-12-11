package kensa

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
)

// @spec system-kensa-executor
// @ac AC-26
// @ac AC-43
// Preview keeps the pinned corpus and refuses a variable override. A scan
// accepts any corpus Kensa's LoadRules accepts, applies the override, and
// records the corpus hash and whether it is the pinned one.
func TestKensaReadCorpusBinding(t *testing.T) {
	for _, tc := range []struct {
		ac   string
		kind ReadKind
	}{{"system-kensa-executor/AC-26", PreviewRead}, {"system-kensa-executor/AC-43", ScanRead}} {
		t.Run(tc.ac, func(t *testing.T) { kensaReadCorpusBinding(t, tc.kind) })
	}
}

func kensaReadCorpusBinding(t *testing.T, kind ReadKind) {
	{
		f := newOwnedReadFixture(t)
		original := f.coordinator.state.deps.RulesDir
		for _, mode := range []string{"control", "changed-comment", "extra-rule", "changed-variable"} {
			t.Run(mode, func(t *testing.T) {
				d := f.coordinator.state.deps
				d.RulesDir = t.TempDir()
				if e := os.CopyFS(d.RulesDir, os.DirFS(original)); e != nil {
					t.Fatal(e)
				}
				if mode == "changed-comment" {
					var first string
					e := filepath.WalkDir(d.RulesDir, func(p string, entry os.DirEntry, e error) error {
						if e == nil && !entry.IsDir() && strings.HasSuffix(p, ".yml") && first == "" {
							first = p
						}
						return e
					})
					if e != nil {
						t.Fatal(e)
					}
					raw, e := os.ReadFile(first)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(first, append(raw, []byte("\n# changed provenance\n")...), 0600); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "extra-rule" {
					if e := os.WriteFile(filepath.Join(d.RulesDir, "extra.yml"), []byte("id: extra-rule\ntitle: Extra\nseverity: low\ncheck:\n  method: command\n  run: true\n"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "changed-variable" {
					d.Variables = func(context.Context) (map[string]string, error) {
						return map[string]string{"login_defs_pass_max_days": "17"}, nil
					}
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
				r := ReadRequest{ID: id, HostID: f.host, Kind: kind}
				if kind == ScanRead {
					r.Lease = queue.Lease{JobID: id, Token: uuid.New()}
				} else {
					r.RuleID = "sysctl-net-ipv4-ip-forward"
				}
				op, e := c.BeginWithBudget(context.Background(), r, b)
				if op != nil {
					defer op.Close()
				}
				if kind == ScanRead {
					if e != nil {
						t.Fatal("scan refused a corpus LoadRules accepts", e)
					}
					diagnostic, e := op.Finish()
					// A comment changes no normalized rule, so the hash stays the pinned one.
					pinned := mode == "control" || mode == "changed-comment"
					if e != nil || !strings.HasPrefix(diagnostic.CorpusVariant, "kensa-corpus/v1:") || diagnostic.CorpusPinned != pinned {
						t.Fatal("scan corpus provenance", diagnostic.CorpusVariant, diagnostic.CorpusPinned, e)
					}
				} else if mode == "control" {
					if e != nil {
						t.Fatal(e)
					}
					diagnostic, e := op.Finish()
					if e != nil || !strings.HasPrefix(diagnostic.CorpusVariant, "kensa-read/v1:") {
						t.Fatal("control lost bound variant", diagnostic.CorpusVariant, e)
					}
				} else {
					if e == nil {
						t.Fatal("changed corpus or variables retained read authority")
					}
					if op == nil {
						t.Fatal("refusal lost recording")
					}
					if _, e = op.Finish(); e == nil {
						t.Fatal("refusal not latched")
					}
					if e = op.Record(func(ctx context.Context) error { return ctx.Err() }); e != nil {
						t.Fatal("refusal lost original recording budget", e)
					}
				}
				if f.auth.Load() != 0 {
					t.Fatal("setup authenticated")
				}
			})
		}
	}
}

// @spec system-kensa-executor
// @ac AC-26
func TestKensaReadUnreviewedVariableSnapshot(t *testing.T) {
	t.Run("system-kensa-executor/AC-26", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		d := f.coordinator.state.deps
		// This key changes no normalized rule. The raw input snapshot is still new.
		d.Variables = func(context.Context) (map[string]string, error) {
			return map[string]string{"not_a_reviewed_variable": "value"}, nil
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
		// Preview keeps the refusal; scans apply overrides (AC-43).
		op, e := c.BeginWithBudget(context.Background(), ReadRequest{ID: uuid.New(), HostID: f.host, Kind: PreviewRead, RuleID: "sysctl-net-ipv4-ip-forward"}, b)
		if op != nil {
			defer op.Close()
		}
		if e == nil {
			t.Fatal("unreviewed variable snapshot admitted through unchanged normalized rules")
		}
		if f.auth.Load() != 0 {
			t.Fatal("variable refusal authenticated")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-31
func TestKensaReadCoverageDenominators(t *testing.T) {
	t.Run("system-kensa-executor/AC-31", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, ScanRead)
		d, e := op.Finish()
		if e != nil {
			t.Fatal(e)
		}
		raw, e := json.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		var document map[string]any
		if e = json.Unmarshal(raw, &document); e != nil {
			t.Fatal(e)
		}
		catalog, ok := document["catalog"].(map[string]any)
		if !ok {
			t.Fatal("missing explicit catalog coverage denominator")
		}
		if catalog["rules"] != float64(779) || catalog["declared_sites"] != float64(1887) || catalog["admitted_sites"] != float64(118) || catalog["unmapped_sites"] != float64(1769) || catalog["runtime_variants_complete"] != false {
			t.Fatal("static coverage overstated runtime support", catalog)
		}
		if d.Commands != 0 || d.Supported != 0 || d.Unsupported != 0 {
			t.Fatal("static sites became executed commands")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-26
func TestKensaNormalizedVariantRefusesChangedInput(t *testing.T) {
	t.Run("system-kensa-executor/AC-26", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, ScanRead)
		raw, e := json.Marshal(op.state.rules)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = owssh.KensaReadVariant(context.Background(), f.coordinator.state.deps.RulesDir, raw); e != nil {
			t.Fatal(e)
		}
		if _, e = owssh.KensaReadVariant(context.Background(), f.coordinator.state.deps.RulesDir, append(raw, ' ')); e == nil {
			t.Fatal("changed normalized input retained read authority")
		}
		if f.auth.Load() != 0 {
			t.Fatal("variant validation transmitted")
		}
	})
}
