package scanterminal

import (
	"context"
	"fmt"
	"hash/fnv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type guardState struct {
	mu                 sync.Mutex
	store              *storeState
	host               uuid.UUID
	tx                 pgx.Tx
	stop, done, joined chan struct{}
	doneOnce           sync.Once
	closed             bool
	lost, errorOnClose error
}

// ScanGuard holds the same FNV advisory namespace as legacy scan/mutation work.
type ScanGuard struct{ state *guardState }

func (ScanGuard) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

func (s *Store) AcquireGuard(ctx context.Context, c ScanClaim) (*ScanGuard, error) {
	return s.acquireGuard(ctx, c, false)
}
func (s *Store) acquireGuard(ctx context.Context, c ScanClaim, try bool) (*ScanGuard, error) {
	if !s.validClaim(c) {
		return nil, ErrInvalid
	}
	tx, err := s.state.deps.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	hash := fnv.New64a()
	_, _ = hash.Write(c.state.host[:])
	// #nosec G115 -- preserve the existing signed bigint advisory key bit pattern.
	key := int64(hash.Sum64())
	if try {
		var acquired bool
		err = tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", key).Scan(&acquired)
		if err != nil || !acquired {
			_ = tx.Rollback(ctx)
			return nil, err
		}
	} else if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", key); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	st := &guardState{store: s.state, host: c.state.host, tx: tx, stop: make(chan struct{}), done: make(chan struct{}), joined: make(chan struct{})}
	go st.watch()
	return &ScanGuard{state: st}, nil
}
func (s *guardState) markLost(err error) { s.lost = err; s.doneOnce.Do(func() { close(s.done) }) }
func (s *guardState) watch() {
	defer close(s.joined)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			s.mu.Lock()
			if s.closed || s.lost != nil {
				s.mu.Unlock()
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, err := s.tx.Exec(ctx, "SELECT 1")
			cancel()
			if err != nil {
				s.markLost(err)
				s.mu.Unlock()
				return
			}
			s.mu.Unlock()
		}
	}
}

// Done reports known guard loss or explicit close. It grants no reconnection.
func (g *ScanGuard) Done() <-chan struct{} {
	if g == nil || g.state == nil {
		done := make(chan struct{})
		close(done)
		return done
	}
	return g.state.done
}

// Close joins guard monitoring and releases the held database connection.
func (g *ScanGuard) Close() error {
	if g == nil || g.state == nil {
		return nil
	}
	s := g.state
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.stop)
		s.doneOnce.Do(func() { close(s.done) })
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		s.errorOnClose = s.tx.Rollback(ctx)
		cancel()
	}
	err := s.errorOnClose
	s.mu.Unlock()
	<-s.joined
	if err != nil {
		return fmt.Errorf("scanterminal: close guard: %w", err)
	}
	return nil
}

// check is called under mu. The ticket transaction may have waited on locks
// since its initial check, so commit rechecks the separately held connection.
func (s *guardState) check(ctx context.Context, store *storeState, host uuid.UUID) error {
	if s.store != store || s.host != host || s.closed || s.lost != nil || s.tx.Conn().IsClosed() {
		return ErrGuardLost
	}
	if _, err := s.tx.Exec(ctx, "SELECT 1"); err != nil {
		s.markLost(err)
		return fmt.Errorf("%w: %w", ErrGuardLost, err)
	}
	return nil
}
func (s *guardState) commitTicket(ctx context.Context, tx pgx.Tx, store *storeState, host uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(ctx, store, host); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
