//go:build openwatch_adapter_fixture

package worker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/queue"
)

// terminalV1Dir holds terminal documents written by the version 1 recorder.
// The version 2 reader must still decode them and derive the same decision
// from their input (system-kensa-evidence-key C-05 port, lead condition).
const terminalV1Dir = "../protectedmutation/testdata/terminal-v1"

// runOwnedFixtureOnce claims the fixture's one job and runs it through the
// real protected worker.
func runOwnedFixtureOnce(t *testing.T, f *mutationOwnedFixture) {
	t.Helper()
	job, jobCtx, e := queue.Dequeue(f.ctx, f.network.Pool)
	if e != nil {
		t.Fatal(e)
	}
	supervisor, e := NewReadSupervisor(f.ctx, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	scope, e := supervisor.ClaimMutation(jobCtx, job, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	f.processor.ProcessMutation(scope, job)
	supervisor.Join()
}

// TestCaptureTerminalV1 writes the stored input and decision documents of two
// real terminals, a completed apply and a not-started refusal, as the recorder
// of this commit produces them. It runs only when OW_CAPTURE_TERMINAL_V1=1, so
// the committed files keep the bytes of the commit that captured them.
func TestCaptureTerminalV1(t *testing.T) {
	if os.Getenv("OW_CAPTURE_TERMINAL_V1") != "1" {
		t.Skip("set OW_CAPTURE_TERMINAL_V1=1 to recapture the version 1 terminal documents")
	}
	cases := []struct {
		name      string
		configure []func(*protectedmutation.MutationDependencies)
	}{
		{"completed-apply", nil},
		{"not-started-apply", []func(*protectedmutation.MutationDependencies){func(d *protectedmutation.MutationDependencies) {
			d.Variables = func(context.Context) (map[string]string, error) {
				return map[string]string{"unreviewed": "variable"}, nil
			}
		}}},
	}
	if e := os.MkdirAll(terminalV1Dir, 0o755); e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		f := newMutationOwnedFixture(t, protectedmutation.AdapterFixtureMutationComplete, c.configure...)
		runOwnedFixtureOnce(t, f)
		var input, decision []byte
		var disposition string
		if e := f.network.Pool.QueryRow(f.ctx, "SELECT input_bytes,decision_bytes,decision FROM mutation_receipts WHERE action_id=$1", f.enqueued.ActionID).Scan(&input, &decision, &disposition); e != nil {
			t.Fatalf("%s: read receipt: %v", c.name, e)
		}
		t.Logf("%s: disposition %s", c.name, disposition)
		if e := os.WriteFile(filepath.Join(terminalV1Dir, c.name+".input"), input, 0o644); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(terminalV1Dir, c.name+".decision"), decision, 0o644); e != nil {
			t.Fatal(e)
		}
	}
}
