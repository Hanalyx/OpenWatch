package protectedmutation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// @spec system-kensa-evidence-key
// @ac AC-06
// Terminal documents the version 1 recorder stored still decode, and the
// version 2 recorder derives the same decision from their input. The golden
// files were captured from the version 1 recorder (testdata/terminal-v1).
func TestTerminalV1DocumentsDecodeAndRecover(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		for _, name := range []string{"completed-apply", "not-started-apply"} {
			t.Run(name, func(t *testing.T) {
				inputRaw, e := os.ReadFile(filepath.Join("testdata", "terminal-v1", name+".input"))
				if e != nil {
					t.Fatal(e)
				}
				decisionRaw, e := os.ReadFile(filepath.Join("testdata", "terminal-v1", name+".decision"))
				if e != nil {
					t.Fatal(e)
				}
				in, doc, e := decodeTerminal(inputRaw, decisionRaw)
				if e != nil {
					t.Fatal("version 1 terminal documents no longer decode:", e)
				}
				if in.Version != 1 || doc.Version != 1 {
					t.Fatalf("golden versions %d/%d, want 1", in.Version, doc.Version)
				}
				digest := sha256.Sum256(inputRaw)
				if doc.InputSHA256 != hex.EncodeToString(digest[:]) {
					t.Fatal("stored decision does not bind the stored input")
				}
				if in.Execution.Failure.Refusal != nil || doc.Code != "" {
					t.Fatal("a version 1 document decoded with a refusal")
				}
				frozen := FrozenTerminal{&frozenState{input: in, raw: inputRaw, digest: digest}}
				got := chooseDecision(context.Background(), frozen, doc.RequestBefore, doc.OriginDisposition)
				want := doc.MutationDecision
				got.Effects = want.Effects // effects are written after the decision is chosen
				gotJSON, _ := json.Marshal(got)
				wantJSON, _ := json.Marshal(want)
				if got.InputSHA256 != digest || !bytes.Equal(gotJSON, wantJSON) {
					t.Fatalf("recovered decision differs from the stored one:\n got %s\nwant %s", gotJSON, wantJSON)
				}
			})
		}
		// A version 1 input beside a version 2 decision is not one terminal.
		inputRaw, _ := os.ReadFile(filepath.Join("testdata", "terminal-v1", "completed-apply.input"))
		decisionRaw, _ := os.ReadFile(filepath.Join("testdata", "terminal-v1", "completed-apply.decision"))
		mixed := bytes.Replace(decisionRaw, []byte(`"version":1`), []byte(`"version":2`), 1)
		if bytes.Equal(mixed, decisionRaw) {
			t.Fatal("golden decision has no version field to vary")
		}
		if _, _, e := decodeTerminal(inputRaw, mixed); e == nil {
			t.Fatal("mixed document versions decoded")
		}
	})
}
