package kensa

import "errors"

// ErrScanLedgerMismatch is a stored scan ledger whose records do not
// reproduce its stored prefix head.
var ErrScanLedgerMismatch = errors.New("kensa: scan ledger does not recompute")

// scanLedgerRecordSize is one packed per-command record.
const scanLedgerRecordSize = 72

// scanLedgerCapacity is how many records a scan stores. Later commands are
// still chained but not stored. A variable so tests can reach the boundary.
var scanLedgerCapacity = 8000

// scanFullEntryCap bounds the full entries a scan keeps for the identity probe
// and for failed or unestablished commands. Later ones are counted as dropped.
var scanFullEntryCap = 256

// scanLedgerRecord is one scan command's chained evidence.
type scanLedgerRecord struct {
	Input, Output [32]byte
	StdoutLength  uint32
	Exit          uint16 // 0xFFFF when no status was received
	Mode          uint8
	Execution     uint8
}

// scanLedger chains every scan command and stores the first capacity records.
type scanLedger struct{}

func (l *scanLedger) add(scanLedgerRecord) {}

// fill copies the ledger into the diagnostic. Not implemented yet.
func (l *scanLedger) fill(*ReadDiagnostics) {}

// VerifyScanLedger recomputes the stored prefix head from the stored records.
// Not implemented yet.
func VerifyScanLedger(ReadDiagnostics) error { return nil }
