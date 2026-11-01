package kensa

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	gossh "github.com/gliderlabs/ssh"
)

// @spec system-kensa-executor
// @ac AC-31
func TestKensaReadLedgerOwnsEvidence(t *testing.T) {
	t.Run("system-kensa-executor/AC-31", func(t *testing.T) {
		f := newOwnedReadHandlerFixture(t, func(s gossh.Session) { _, _ = io.WriteString(s, "0\n"); _ = s.Exit(0) })
		op := f.begin(t, ScanRead)
		factory, e := newReadFactory(op)
		if e != nil {
			t.Fatal(e)
		}
		client, e := factory.Connect(context.Background(), op.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e != nil {
			t.Fatal(e)
		}
		d, e := op.Finish()
		if e != nil {
			t.Fatal(e)
		}
		if len(d.Ledger) != 2 || len(d.Login) != 1 {
			t.Fatal("missing login/UID/command evidence", d)
		}
		if d.Ledger[1].Entry == "" || d.Ledger[1].SourcePin == "" || d.Ledger[1].StdoutLength != 2 || d.Ledger[1].StdoutSHA256 == "" || d.Ledger[1].ExitStatus == nil || *d.Ledger[1].ExitStatus != 0 {
			t.Fatal("incomplete command evidence", d.Ledger[1])
		}
		raw, e := json.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(raw), "fixture-kensa-password") || strings.Contains(string(raw), "sysctl -n") {
			t.Fatal("diagnostics exposed command or credential")
		}
		d.Ledger[1].Entry = "changed"
		*d.Ledger[1].ExitStatus = 99
		d.Login[0].Method = "changed"
		again, e := op.Finish()
		if e != nil || again.Ledger[1].Entry == "changed" || *again.Ledger[1].ExitStatus != 0 || again.Login[0].Method == "changed" {
			t.Fatal("caller changed owned diagnostic evidence", e)
		}
	})
}
