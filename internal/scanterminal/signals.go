package scanterminal

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Signal contains committed values only. Consumers invalidate current queries.
type Signal struct {
	ScanID, HostID uuid.UUID
	Sequence       int64
	CompletedAt    time.Time
	Decision       TerminalDisposition
	Effects        json.RawMessage
}
type signalState struct {
	used   atomic.Bool
	signal Signal
}
type SignalPermit struct{ state *signalState }

// Consume permits one attempted in-process dispatch, even when the callback
// fails or panics. A lost notification cannot reapply durable terminal writes.
func (p SignalPermit) Consume(fn func(Signal)) bool {
	if p.state == nil || fn == nil || !p.state.used.CompareAndSwap(false, true) {
		return false
	}
	v := p.state.signal
	v.Effects = append(json.RawMessage(nil), v.Effects...)
	fn(v)
	return true
}

// ClaimSignals commits the monotonic claim before returning a local permit.
func (s *Store) ClaimSignals(ctx context.Context, r Receipt) (SignalPermit, bool, error) {
	if s == nil || s.state == nil || r.state == nil || r.state.store != s.state {
		return SignalPermit{}, false, ErrInvalid
	}
	v := r.state.request
	if v.Sequence == 0 {
		return SignalPermit{}, false, nil
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return SignalPermit{}, false, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var scan *uuid.UUID
	var seq int64
	if e = tx.QueryRow(ctx, `SELECT last_terminal_scan_id,terminal_seq FROM scan_read_heads WHERE host_record_id=$1 FOR UPDATE`, v.HostID).Scan(&scan, &seq); e != nil {
		return SignalPermit{}, false, e
	}
	if scan == nil || *scan != v.ScanID || seq != v.Sequence {
		return SignalPermit{}, false, nil
	}
	var claimed *time.Time
	var raw []byte
	if e = tx.QueryRow(ctx, `SELECT signal_claimed_at,request_bytes FROM scan_terminal_receipts WHERE scan_id=$1 FOR UPDATE`, v.ScanID).Scan(&claimed, &raw); e != nil {
		return SignalPermit{}, false, e
	}
	if string(raw) != string(r.state.raw) {
		return SignalPermit{}, false, ErrTerminalConflict
	}
	if claimed != nil {
		return SignalPermit{}, false, nil
	}
	tag, e := tx.Exec(ctx, `UPDATE scan_terminal_receipts SET signal_claimed_at=clock_timestamp() WHERE scan_id=$1 AND signal_claimed_at IS NULL`, v.ScanID)
	if e != nil {
		return SignalPermit{}, false, e
	}
	if tag.RowsAffected() != 1 {
		return SignalPermit{}, false, ErrTerminalConflict
	}
	if e = tx.Commit(ctx); e != nil {
		if errors.Is(e, pgx.ErrTxClosed) {
			return SignalPermit{}, false, e
		}
		return SignalPermit{}, false, errors.Join(ErrRecordingUnknown, e)
	}
	return SignalPermit{state: &signalState{signal: Signal{ScanID: v.ScanID, HostID: v.HostID, Sequence: v.Sequence, CompletedAt: timeFromNanos(v.Completed), Decision: r.state.decision, Effects: append(json.RawMessage(nil), r.state.effects...)}}}, true, nil
}
