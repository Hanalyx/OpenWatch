package kensa

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"

	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// ErrScanLedgerMismatch is a stored scan ledger whose records do not
// reproduce its stored prefix head.
var ErrScanLedgerMismatch = errors.New("kensa: scan ledger does not recompute")

// scanLedgerRecordSize is one packed per-command record.
const scanLedgerRecordSize = 72

// scanLedgerLabel seeds the chain: h0 = SHA-256(label).
const scanLedgerLabel = "openwatch/kensa-scan-ledger/v1"

// scanLedgerCapacity is how many records a scan stores. Later commands are
// still chained but not stored. A variable so tests can reach the boundary.
var scanLedgerCapacity = 8000

// scanFullEntryCap bounds the full entries a scan keeps for the identity probe
// and for failed or unestablished commands. Later ones are counted as dropped.
var scanFullEntryCap = 256

// scanFullEntryBytes bounds the encoded size of those full entries, so the
// stored records and the entries together stay under the 1 MiB diagnostic.
const scanFullEntryBytes = 160 << 10

// Record codes. Mode: how the command ran. Execution: what is known of it.
const (
	scanModeIdentity uint8 = 1
	scanModeRoot     uint8 = 2
	scanModeCached   uint8 = 3

	scanExecutionNotStarted     uint8 = 1
	scanExecutionNotEstablished uint8 = 2
	scanExecutionEstablished    uint8 = 3

	scanExitNone uint16 = 0xFFFF
)

// scanLedgerRecord is one scan command's chained evidence.
type scanLedgerRecord struct {
	Input, Output [32]byte
	StdoutLength  uint32
	Exit          uint16 // 0xFFFF when no status was received
	Mode          uint8
	Execution     uint8
}

func (r scanLedgerRecord) pack() [scanLedgerRecordSize]byte {
	var b [scanLedgerRecordSize]byte
	copy(b[:32], r.Input[:])
	copy(b[32:64], r.Output[:])
	binary.BigEndian.PutUint32(b[64:68], r.StdoutLength)
	binary.BigEndian.PutUint16(b[68:70], r.Exit)
	b[70], b[71] = r.Mode, r.Execution
	return b
}

// scanOutputDigest is SHA-256 over (u64 len || stdout || u64 len || stderr).
func scanOutputDigest(stdout, stderr []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(stdout))))
	_, _ = h.Write(stdout)
	_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(stderr))))
	_, _ = h.Write(stderr)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func scanExecutionCode(e owssh.ExecutionEvidence) uint8 {
	switch e {
	case owssh.ExecutionEstablished:
		return scanExecutionEstablished
	case owssh.ExecutionNotEstablished:
		return scanExecutionNotEstablished
	}
	return scanExecutionNotStarted
}

// newScanLedgerRecord describes one command from its input and report.
func newScanLedgerRecord(mode uint8, input []byte, r owssh.CommandReport) scanLedgerRecord {
	rec := scanLedgerRecord{Input: sha256.Sum256(input), Output: scanOutputDigest(r.Stdout, r.Stderr), Exit: scanExitNone, Mode: mode, Execution: scanExecutionCode(r.Execution)}
	n := len(r.Stdout)
	if n > math.MaxUint32 {
		n = math.MaxUint32
	}
	rec.StdoutLength = uint32(n) // #nosec G115 -- n is clamped to MaxUint32 above.
	if r.ExitStatus != nil && *r.ExitStatus >= 0 && *r.ExitStatus < int(scanExitNone) {
		rec.Exit = uint16(*r.ExitStatus)
	}
	return rec
}

func scanChainStep(h [32]byte, record []byte) [32]byte {
	return sha256.Sum256(append(h[:], record...))
}

// scanLedger chains every scan command and stores the first capacity records.
type scanLedger struct {
	stored  []byte
	prefix  [32]byte
	head    [32]byte
	total   int64
	started bool
	dropped int64
	bytes   int
}

func (l *scanLedger) add(r scanLedgerRecord) {
	if !l.started {
		l.head = sha256.Sum256([]byte(scanLedgerLabel))
		l.prefix = l.head
		l.started = true
	}
	b := r.pack()
	l.head = scanChainStep(l.head, b[:])
	l.total++
	if l.total <= int64(scanLedgerCapacity) {
		l.stored = append(l.stored, b[:]...)
		l.prefix = l.head
	}
}

// keep reports whether one more full entry of size n fits; otherwise it is
// counted as dropped.
func (l *scanLedger) keep(entries, n int) bool {
	if entries >= scanFullEntryCap || l.bytes+n > scanFullEntryBytes {
		l.dropped++
		return false
	}
	l.bytes += n
	return true
}

// fill copies the ledger into the diagnostic.
func (l *scanLedger) fill(d *ReadDiagnostics) {
	if !l.started {
		l.head = sha256.Sum256([]byte(scanLedgerLabel))
		l.prefix = l.head
		l.started = true
	}
	d.LedgerRecords = base64.StdEncoding.EncodeToString(l.stored)
	d.LedgerPrefixSHA256 = hex.EncodeToString(l.prefix[:])
	d.LedgerSHA256 = hex.EncodeToString(l.head[:])
	d.TotalCommands = l.total
	d.TruncatedAt = 0
	d.LedgerRecomputable = "all"
	if l.total > int64(scanLedgerCapacity) {
		d.TruncatedAt = int64(scanLedgerCapacity)
		d.LedgerRecomputable = "prefix"
	}
	d.LedgerDropped = l.dropped
}

// VerifyScanLedger recomputes the stored prefix head from the stored records,
// and checks the counts and markers agree with them. With every record stored
// the full head must equal the prefix head; past capacity the full head is a
// commitment that the stored records cannot reproduce.
func VerifyScanLedger(d ReadDiagnostics) error {
	raw, e := base64.StdEncoding.DecodeString(d.LedgerRecords)
	if e != nil || len(raw)%scanLedgerRecordSize != 0 {
		return ErrScanLedgerMismatch
	}
	stored := int64(len(raw) / scanLedgerRecordSize)
	h := sha256.Sum256([]byte(scanLedgerLabel))
	for i := 0; i < len(raw); i += scanLedgerRecordSize {
		h = scanChainStep(h, raw[i:i+scanLedgerRecordSize])
	}
	if hex.EncodeToString(h[:]) != d.LedgerPrefixSHA256 {
		return ErrScanLedgerMismatch
	}
	switch d.LedgerRecomputable {
	case "all":
		if d.TruncatedAt != 0 || d.TotalCommands != stored || d.LedgerSHA256 != d.LedgerPrefixSHA256 {
			return ErrScanLedgerMismatch
		}
	case "prefix":
		if d.TruncatedAt != stored || d.TotalCommands <= stored || len(d.LedgerSHA256) != 64 {
			return ErrScanLedgerMismatch
		}
	default:
		return ErrScanLedgerMismatch
	}
	return nil
}
