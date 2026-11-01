package scanterminal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
)

// TerminalDisposition is the durable verdict, not a permission to execute work.
type TerminalDisposition string

const (
	DispositionCompleted  TerminalDisposition = "completed"
	DispositionRefused    TerminalDisposition = "refused"
	DispositionFailed     TerminalDisposition = "failed"
	DispositionSuperseded TerminalDisposition = "superseded"
)

var (
	ErrParentMissing    = errors.New("scanterminal: terminal_parent_missing")
	ErrRecordingUnknown = errors.New("scanterminal: recording_unknown")
)

const terminalPrefix = "OW-SCAN-TERMINAL/v1\x00"

// canonicalRequest uses a fixed JSON field order, length-delimited strings,
// integer nanoseconds and raw byte hashes. It contains no formatted error text.
type canonicalRequest struct {
	ScanID, HostID, LeaseToken, ClaimID    uuid.UUID
	Sequence                               int64
	RetiredLock                            int64
	PayloadSHA256                          [32]byte
	Correlation, Policy                    string
	Start, Admission, Work, End, Completed int64
	Reason                                 string
	FrozenPolicy                           canonicalPolicy
	Read                                   *canonicalRead
	HostFailure                            bool
}
type terminalState struct {
	claim       *claimState
	ticket      *ticketState
	request     canonicalRequest
	raw         []byte
	digest      [32]byte
	diagnostic  []byte
	completed   time.Time
	origin      credprotect.ObservationOrigin
	complete    bool
	result      *kensa.Result
	hostFailure bool
}
type FrozenTerminal struct{ state *terminalState }

func (FrozenTerminal) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (f *FrozenTerminal) UnmarshalJSON([]byte) error { *f = FrozenTerminal{}; return ErrInvalid }

// FreezeUnstarted records only a refusal before an operation exists. It retains
// the original budget and grants neither a new window nor host failure evidence.
func FreezeUnstarted(c ScanClaim, t ScanTicket, b *credprotect.ReadBudget, cause error) (FrozenTerminal, error) {
	if c.state == nil || b == nil || cause == nil || t.state != nil && t.state.claim != c.state {
		return FrozenTerminal{}, ErrInvalid
	}
	b.FinishWork()
	bounds := b.Bounds()
	if bounds.Start.IsZero() || !bounds.Start.Before(bounds.End) {
		return FrozenTerminal{}, ErrInvalid
	}
	completed := time.Now().UTC()
	reason := protectedread.Reason(cause)
	if recordingFailed(cause) {
		reason = string(credprotect.FailureNotRecorded)
	} else if errors.Is(cause, context.Canceled) {
		reason = "canceled"
	} else if errors.Is(cause, context.DeadlineExceeded) {
		reason = "timeout"
	}
	r := canonicalRequest{ScanID: c.state.lease.JobID, HostID: c.state.host, LeaseToken: c.state.lease.Token, PayloadSHA256: c.state.payloadHash, Correlation: c.state.correlation, Policy: c.state.policy, Start: bounds.Start.UnixNano(), Admission: bounds.Admission.UnixNano(), Work: bounds.Work.UnixNano(), End: bounds.End.UnixNano(), Completed: completed.UnixNano(), Reason: reason}
	if t.state != nil {
		r.ClaimID = t.state.id
		r.Sequence = t.state.sequence
	}
	d, e := json.Marshal(kensa.ReadDiagnostics{Version: 1, RequestID: r.ScanID, HostID: r.HostID, Bounds: bounds, CompletedAt: completed})
	if e != nil {
		return FrozenTerminal{}, e
	}
	return freezeBytes(&terminalState{claim: c.state, ticket: t.state, request: r, diagnostic: d, completed: completed})
}
func (s *Store) validFrozen(c ScanClaim, f FrozenTerminal) bool {
	return s.validClaim(c) && f.state != nil && f.state.claim == c.state && bytes.HasPrefix(f.state.raw, []byte(terminalPrefix)) && sha256.Sum256(f.state.raw) == f.state.digest
}

// recordingFailed keeps an unknown settlement visible while retaining its cause.
func recordingFailed(cause error) bool {
	var failure *credprotect.AttemptFailure
	return errors.Is(cause, owssh.ErrNotRecorded) || errors.As(cause, &failure) && failure.Reason == credprotect.FailureNotRecorded
}
