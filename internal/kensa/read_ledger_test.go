package kensa

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	gossh "github.com/gliderlabs/ssh"
)

// @spec system-kensa-executor
// @ac AC-31
// Preview keeps a full entry per command; the diagnostic is a copy the caller
// cannot change, and it carries no command text or credential. A scan keeps
// the identity probe as its one full entry here and chains both commands.
func TestKensaReadLedgerOwnsEvidence(t *testing.T) {
	t.Run("system-kensa-executor/AC-31", func(t *testing.T) {
		f := newOwnedReadHandlerFixture(t, func(s gossh.Session) { _, _ = io.WriteString(s, "0\n"); _ = s.Exit(0) })
		op := f.begin(t, PreviewRead)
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
		scan := f.begin(t, ScanRead)
		factory, e = newReadFactory(scan)
		if e != nil {
			t.Fatal(e)
		}
		client, e = factory.Connect(context.Background(), scan.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e != nil {
			t.Fatal(e)
		}
		sd, e := scan.Finish()
		if e != nil {
			t.Fatal(e)
		}
		if len(sd.Ledger) != 1 || sd.Ledger[0].Mode != "identity" || sd.TotalCommands != 2 || VerifyScanLedger(sd) != nil {
			t.Fatal("scan ledger evidence", len(sd.Ledger), sd.TotalCommands)
		}
		raw, e = json.Marshal(sd)
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(raw), "fixture-kensa-password") || strings.Contains(string(raw), "sysctl -n") {
			t.Fatal("scan diagnostics exposed command or credential")
		}
		sd.LedgerRecords = ""
		if again, e := scan.Finish(); e != nil || again.LedgerRecords == "" {
			t.Fatal("caller changed owned scan ledger", e)
		}
	})
}

func ledgerTestRecord(i int) scanLedgerRecord {
	id := strconv.Itoa(i)
	// Distinct nonzero field values, so the layout check below would see two
	// fields swapped.
	r := scanLedgerRecord{Input: sha256.Sum256([]byte(id)), Output: sha256.Sum256([]byte(id + "/out")), StdoutLength: 0x0A0B0C0D, Exit: 0x0E0F, Mode: 1, Execution: 2}
	if i%2 == 1 {
		r.Exit = 1
	}
	return r
}

// ledgerTestChain recomputes the documented chain independently of the
// production code: h0 = SHA-256(label), h_i = SHA-256(h_{i-1} || record_i).
func ledgerTestChain(t *testing.T, records []byte) string {
	t.Helper()
	if len(records)%scanLedgerRecordSize != 0 {
		t.Fatal("records are not whole", len(records))
	}
	h := sha256.Sum256([]byte("openwatch/kensa-scan-ledger/v1"))
	for i := 0; i < len(records); i += scanLedgerRecordSize {
		h = sha256.Sum256(append(h[:], records[i:i+scanLedgerRecordSize]...))
	}
	return hex.EncodeToString(h[:])
}

// @spec system-kensa-executor
// @ac AC-44
// The stored records reproduce the stored head, the packing is the documented
// one, and one altered byte, record or head is detected.
func TestScanLedgerRecomputes(t *testing.T) {
	t.Run("system-kensa-executor/AC-44", func(t *testing.T) {
		var l scanLedger
		for i := 0; i < 5; i++ {
			l.add(ledgerTestRecord(i))
		}
		var d ReadDiagnostics
		l.fill(&d)
		raw, e := base64.StdEncoding.DecodeString(d.LedgerRecords)
		if e != nil || len(raw) != 5*scanLedgerRecordSize {
			t.Fatal("stored records", len(raw), e)
		}
		first := ledgerTestRecord(0)
		if string(raw[:32]) != string(first.Input[:]) || string(raw[32:64]) != string(first.Output[:]) || binary.BigEndian.Uint32(raw[64:68]) != 0x0A0B0C0D || binary.BigEndian.Uint16(raw[68:70]) != 0x0E0F || raw[70] != 1 || raw[71] != 2 {
			t.Fatal("record packing differs from the documented layout")
		}
		head := ledgerTestChain(t, raw)
		if d.LedgerPrefixSHA256 != head || d.LedgerSHA256 != head || d.TotalCommands != 5 || d.TruncatedAt != 0 || d.LedgerRecomputable != "all" {
			t.Fatal("untruncated ledger heads", d.LedgerPrefixSHA256, d.LedgerSHA256, head, d.TotalCommands, d.TruncatedAt, d.LedgerRecomputable)
		}
		if e = VerifyScanLedger(d); e != nil {
			t.Fatal("stored ledger does not verify", e)
		}
		for name, alter := range map[string]func(*ReadDiagnostics){
			"one byte": func(d *ReadDiagnostics) {
				b := append([]byte(nil), raw...)
				b[3*scanLedgerRecordSize+40] ^= 1
				d.LedgerRecords = base64.StdEncoding.EncodeToString(b)
			},
			"dropped record": func(d *ReadDiagnostics) {
				d.LedgerRecords = base64.StdEncoding.EncodeToString(raw[:4*scanLedgerRecordSize])
			},
			"head":  func(d *ReadDiagnostics) { d.LedgerPrefixSHA256 = strings.Repeat("0", 64) },
			"count": func(d *ReadDiagnostics) { d.TotalCommands = 6 },
		} {
			altered := d
			alter(&altered)
			if e := VerifyScanLedger(altered); !errors.Is(e, ErrScanLedgerMismatch) {
				t.Fatalf("%s: altered ledger verified: %v", name, e)
			}
		}
	})
}

// @spec system-kensa-executor
// @ac AC-44
// At capacity every record is stored. One more is chained but not stored:
// truncated_at is the capacity, the prefix still recomputes, and the full head
// commits to every command.
func TestScanLedgerBoundary(t *testing.T) {
	t.Run("system-kensa-executor/AC-44", func(t *testing.T) {
		previous := scanLedgerCapacity
		scanLedgerCapacity = 3
		t.Cleanup(func() { scanLedgerCapacity = previous })
		for _, n := range []int{3, 4} {
			var l scanLedger
			for i := 0; i < n; i++ {
				l.add(ledgerTestRecord(i))
			}
			var d ReadDiagnostics
			l.fill(&d)
			raw, e := base64.StdEncoding.DecodeString(d.LedgerRecords)
			if e != nil || len(raw) != 3*scanLedgerRecordSize || d.TotalCommands != int64(n) {
				t.Fatal(n, "stored records", len(raw), d.TotalCommands, e)
			}
			if d.LedgerPrefixSHA256 != ledgerTestChain(t, raw) {
				t.Fatal(n, "prefix does not recompute")
			}
			var all []byte
			for i := 0; i < n; i++ {
				r := ledgerTestRecord(i)
				var b [scanLedgerRecordSize]byte
				copy(b[:32], r.Input[:])
				copy(b[32:64], r.Output[:])
				binary.BigEndian.PutUint32(b[64:68], r.StdoutLength)
				binary.BigEndian.PutUint16(b[68:70], r.Exit)
				b[70], b[71] = r.Mode, r.Execution
				all = append(all, b[:]...)
			}
			if d.LedgerSHA256 != ledgerTestChain(t, all) {
				t.Fatal(n, "full head does not commit to every command")
			}
			if n == 3 && (d.TruncatedAt != 0 || d.LedgerRecomputable != "all") || n == 4 && (d.TruncatedAt != 3 || d.LedgerRecomputable != "prefix") {
				t.Fatal(n, "truncation markers", d.TruncatedAt, d.LedgerRecomputable)
			}
			if e = VerifyScanLedger(d); e != nil {
				t.Fatal(n, "ledger at the boundary does not verify", e)
			}
		}
	})
}

// @spec system-kensa-executor
// @ac AC-44
// A real scan past the ledger capacity completes with truncated_at set, and
// full entries beyond their cap are counted as dropped.
func TestScanLedgerTruncationCompletesScan(t *testing.T) {
	t.Run("system-kensa-executor/AC-44", func(t *testing.T) {
		records, entries, stdoutCap := scanLedgerCapacity, scanFullEntryCap, scanReadStdoutCap
		scanLedgerCapacity, scanFullEntryCap, scanReadStdoutCap = 2, 2, 16
		t.Cleanup(func() { scanLedgerCapacity, scanFullEntryCap, scanReadStdoutCap = records, entries, stdoutCap })
		h := newScanHostFixture(t, "0", func(s gossh.Session) {
			if strings.HasPrefix(s.RawCommand(), "find") {
				_, _ = io.WriteString(s, strings.Repeat("x", 64))
			}
			_ = s.Exit(0)
		})
		op, client := h.connect(t, ScanRead)
		// The identity probe, two capped commands and one ordinary one.
		for _, input := range []string{"find / -name a", "find / -name b", "true"} {
			_, _ = client.Run(context.Background(), input)
		}
		d, e := op.Finish()
		if e != nil {
			t.Fatal("ledger capacity failed the scan", e)
		}
		if d.TotalCommands != 4 || d.TruncatedAt != 2 || d.LedgerRecomputable != "prefix" || d.LedgerDropped != 1 || len(d.Ledger) != 2 {
			t.Fatal("truncation evidence", d.TotalCommands, d.TruncatedAt, d.LedgerRecomputable, d.LedgerDropped, len(d.Ledger))
		}
		if e = VerifyScanLedger(d); e != nil {
			t.Fatal(e)
		}
	})
}
