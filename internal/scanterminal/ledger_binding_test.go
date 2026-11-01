package scanterminal

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Hanalyx/openwatch/internal/kensa"
)

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalReceiptBindsCommandEvidence(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, _, job, ctx := fixture(t)
		c, f := completedFixture(t, s, job, ctx)
		var d kensa.ReadDiagnostics
		if e := json.Unmarshal(f.state.diagnostic, &d); e != nil {
			t.Fatal(e)
		}
		d.Ledger = []kensa.ReadCommandEvidence{{Entry: "first", InputSHA256: "a"}}
		a, e := freezeFinished(c, ScanTicket{state: f.state.ticket}, f.state.origin, d, nil, context.Canceled)
		if e != nil {
			t.Fatal(e)
		}
		d.Ledger[0].Entry = "changed"
		b, e := freezeFinished(c, ScanTicket{state: f.state.ticket}, f.state.origin, d, nil, context.Canceled)
		if e != nil {
			t.Fatal(e)
		}
		if a.state.digest == b.state.digest {
			t.Fatal("different command evidence shared a receipt digest")
		}
	})
}
