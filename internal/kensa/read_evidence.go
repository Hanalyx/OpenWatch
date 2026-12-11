package kensa

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
)

var ErrReadLedgerFull = errors.New("kensa: protected read evidence limit reached")

const readLedgerLimit = 4096
const readLedgerBytes = (1 << 20) - (32 << 10)
const readEntryReserve = 16 << 10

// ReadAttempt preserves settlement and method metadata without credential data.
type ReadAttempt struct {
	Submission uuid.UUID             `json:"submission"`
	Kind       credprotect.Kind      `json:"kind"`
	Method     string                `json:"method"`
	Outcome    credprotect.Outcome   `json:"outcome"`
	Reserved   bool                  `json:"reserved"`
	Settlement credprotect.Result    `json:"settlement"`
	Methods    []owssh.MethodAttempt `json:"methods,omitempty"`
	Reason     string                `json:"reason,omitempty"`
}

// ReadCommandEvidence contains hashes and typed outcomes, never raw output/text.
type ReadCommandEvidence struct {
	Sequence     int                     `json:"sequence"`
	Entry        string                  `json:"entry,omitempty"`
	SourcePin    string                  `json:"source_pin,omitempty"`
	InputSHA256  string                  `json:"input_sha256"`
	Mode         string                  `json:"mode"`
	WaitNanos    int64                   `json:"wait_ns"`
	Execution    owssh.ExecutionEvidence `json:"execution"`
	ExitStatus   *int                    `json:"exit_status,omitempty"`
	Complete     bool                    `json:"complete"`
	StdoutLength int                     `json:"stdout_length"`
	StderrLength int                     `json:"stderr_length"`
	StdoutSHA256 string                  `json:"stdout_sha256"`
	StderrSHA256 string                  `json:"stderr_sha256"`
	Attempt      *ReadAttempt            `json:"attempt,omitempty"`
	Verification *ReadAttempt            `json:"verification,omitempty"`
	Reason       string                  `json:"reason,omitempty"`
	// Overrides are the verdicts a capped scan command changed to error.
	Overrides []OutputCapOverride `json:"overrides,omitempty"`
	// OverridesDropped counts overrides not stored for lack of room.
	OverridesDropped int `json:"overrides_dropped,omitempty"`
}

func readHash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func readAttempt(r owssh.ProtectedResult, err error) ReadAttempt {
	return ReadAttempt{Submission: r.Submission, Kind: r.Kind, Method: r.Method, Outcome: r.Outcome, Reserved: r.Reserved, Settlement: r.Settled, Methods: append([]owssh.MethodAttempt(nil), r.Report.Attempts...), Reason: readReason(err)}
}
func readReason(e error) string {
	if e == nil {
		return ""
	}
	if errors.Is(e, ErrReadLedgerFull) {
		return "evidence_limit"
	}
	if errors.Is(e, ErrScanOutputCap) {
		return "output_cap"
	}
	reason := protectedread.Reason(e)
	if reason == string(credprotect.FailureCanceled) && errors.Is(e, context.DeadlineExceeded) && !errors.Is(e, context.Canceled) {
		return "timeout"
	}
	return reason
}
func (s *readOperationState) ledgerRoom() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.request.Kind == ScanRead {
		// A scan's ledger never fills: past capacity it chains without
		// storing, and full entries past their cap are counted as dropped.
		return nil
	}
	if len(s.diagnostic.Ledger) >= readLedgerLimit-1 || s.ledgerBytes+readEntryReserve > readLedgerBytes {
		return ErrReadLedgerFull
	}
	return nil
}
func (s *readOperationState) appendEvidence(v ReadCommandEvidence) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.request.Kind == ScanRead {
		return s.appendScanEvidenceLocked(v, nil)
	}
	v.Sequence = len(s.diagnostic.Ledger) + 1
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(raw) > readEntryReserve || len(s.diagnostic.Ledger) >= readLedgerLimit-1 || s.ledgerBytes+len(raw) > readLedgerBytes {
		return ErrReadLedgerFull
	}
	s.diagnostic.Ledger = append(s.diagnostic.Ledger, v)
	s.ledgerBytes += len(raw)
	return nil
}
func evidenceResult(v *ReadCommandEvidence, r owssh.CommandReport, e error) {
	v.Execution = r.Execution
	v.Complete = r.Complete
	v.ExitStatus = r.ExitStatus
	v.StdoutLength = len(r.Stdout)
	v.StderrLength = len(r.Stderr)
	v.StdoutSHA256 = readHash(r.Stdout)
	v.StderrSHA256 = readHash(r.Stderr)
	v.Reason = readReason(e)
}
func copyReadDiagnostics(d ReadDiagnostics) ReadDiagnostics {
	// The value contains only bounded serializable metadata, with no capabilities.
	raw, e := json.Marshal(d)
	if e != nil {
		panic("invalid owned read diagnostics")
	}
	var out ReadDiagnostics
	if e = json.Unmarshal(raw, &out); e != nil {
		panic("invalid owned read diagnostics")
	}
	return out
}

// appendScanEvidence chains a scan command's record, when it ran, and keeps a
// full entry for the identity probe and for any command that failed, was not
// established or was capped. Sequence is the record's 1-based position in the
// chain, or 0 for an event with no record.
func (s *readOperationState) appendScanEvidence(v ReadCommandEvidence, rec *scanLedgerRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendScanEvidenceLocked(v, rec)
}

func (s *readOperationState) appendScanEvidenceLocked(v ReadCommandEvidence, rec *scanLedgerRecord) error {
	v.Sequence = 0
	if rec != nil {
		s.scanLedger.add(*rec)
		v.Sequence = int(s.scanLedger.total)
	}
	full := v.Mode == "identity" || v.Reason != "" || v.Execution != owssh.ExecutionEstablished || !v.Complete || v.ExitStatus == nil
	if !full {
		return nil
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(raw) > readEntryReserve {
		return ErrReadLedgerFull
	}
	if s.scanLedger.keep(len(s.diagnostic.Ledger), len(raw)) {
		s.diagnostic.Ledger = append(s.diagnostic.Ledger, v)
	}
	return nil
}
