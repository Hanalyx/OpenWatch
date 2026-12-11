package protectedmutation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// Signal grants query invalidation only, after a committed receipt claim.
type Signal struct {
	ActionID, RequestID, HostID uuid.UUID
	Kind                        string
	Payload                     json.RawMessage
}
type signalState struct {
	used   atomic.Bool
	signal Signal
}
type SignalPermit struct{ state *signalState }

func (SignalPermit) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (p *SignalPermit) UnmarshalJSON([]byte) error { *p = SignalPermit{}; return ErrInvalid }
func (p SignalPermit) Consume(fn func(Signal)) bool {
	if p.state == nil || fn == nil || !p.state.used.CompareAndSwap(false, true) {
		return false
	}
	s := p.state.signal
	s.Payload = bytesCopy(s.Payload)
	fn(s)
	return true
}
func (s *Store) ClaimSignals(ctx context.Context, r Receipt) (SignalPermit, bool, error) {
	if s == nil || s.state == nil || r.state == nil || r.state.store != s.state {
		return SignalPermit{}, false, ErrInvalid
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return SignalPermit{}, false, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var claimed *time.Time
	var raw, input []byte
	if e = tx.QueryRow(ctx, "SELECT signal_claimed_at,decision_bytes,input_bytes FROM mutation_receipts WHERE action_id=$1 FOR UPDATE", r.state.input.ActionID).Scan(&claimed, &raw, &input); e != nil {
		return SignalPermit{}, false, e
	}
	if !bytes.Equal(raw, r.state.raw) || !bytes.Equal(input, r.state.inputRaw) {
		return SignalPermit{}, false, ErrTerminalConflict
	}
	if claimed != nil {
		return SignalPermit{}, false, nil
	}
	tag, e := tx.Exec(ctx, "UPDATE mutation_receipts SET signal_claimed_at=clock_timestamp() WHERE action_id=$1 AND signal_claimed_at IS NULL", r.state.input.ActionID)
	if e != nil {
		return SignalPermit{}, false, e
	}
	if tag.RowsAffected() != 1 {
		return SignalPermit{}, false, ErrTerminalConflict
	}
	if e = tx.Commit(ctx); e != nil {
		return SignalPermit{}, false, errors.Join(ErrRecordingUnknown, e)
	}
	return SignalPermit{&signalState{signal: Signal{ActionID: r.state.input.ActionID, RequestID: r.state.input.RequestID, HostID: r.state.input.HostID, Kind: r.state.decision.Effects.SignalKind, Payload: bytesCopy(r.state.decision.Effects.SignalPayload)}}}, true, nil
}
