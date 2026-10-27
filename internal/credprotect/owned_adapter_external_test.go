//go:build openwatch_adapter_fixture

package credprotect_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	cryptossh "golang.org/x/crypto/ssh"
)

type ownedRing struct{ ring fingerprint.Keyring }

func (r ownedRing) Current(context.Context) (fingerprint.Keyring, error) { return r.ring, nil }

type ownedRetry struct {
	mu       sync.Mutex
	ids      []uuid.UUID
	outcomes []cp.Outcome
	err      error
}

func (q *ownedRetry) Enqueue(_ context.Context, id uuid.UUID, o cp.Outcome) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ids = append(q.ids, id)
	q.outcomes = append(q.outcomes, o)
	return q.err
}
func ownedAdapter(t *testing.T, mode string, use owssh.ConnectionUse, q owssh.SettlementEnqueuer) (*adapterBoundary, *owssh.ProtectedClient, owssh.ManifestSelection, cp.SudoDescriptor, cp.SudoDescriptor) {
	t.Helper()
	a := newAdapterBoundary(t, mode)
	deps := owssh.ProtectedDependencies{Store: a.f.Store, Keyrings: ownedRing{a.f.Keyring}, Owner: a.f.Owner, KnownHosts: owssh.NewMemoryStore(), HostKeyMode: owssh.ModeTOFU, Retry: q}
	client, sel, command, verify, e := owssh.NewAdapterFixtureOwnedClient(t, adapterCtx(t), a.client, a.f.Account, deps, use, adapterLimits())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = client.Close() })
	return a, client, sel, command, verify
}

// @spec system-ssh-connectivity
// @ac AC-61
func TestOwnedDurableSudoHandoff(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-61", func(t *testing.T) {
		for _, mode := range []string{"normal", "no-command-profile", "nopass", "liveness"} {
			t.Run(mode, func(t *testing.T) {
				use := owssh.General
				if mode == "liveness" {
					use = owssh.Liveness
				}
				a, client, selection, command, verify := ownedAdapter(t, mode, use, &ownedRetry{})
				if mode != "no-command-profile" {
					a.f.Issue(command)
				}
				a.f.Issue(verify)
				w, _ := cp.NewReadWindow(context.Background())
				r, e := client.RunSudo(adapterCtx(t), selection, owssh.CommandPassword, adapterLimits(), w)
				switch mode {
				case "normal":
					if e != nil || r.Verification == nil || !r.Verification.PasswordSent || r.Verification.Attempt.Kind != cp.KindVerification || r.Verification.Attempt.Settled.Overridden || !r.Command.PasswordSent || r.Command.Attempt.Kind != cp.KindOrdinary {
						t.Fatalf("verification/command phases missing: %+v %v", r, e)
					}
					if a.peer.sessions.Load() != 2 || a.peer.lines.Load() != 2 {
						t.Fatal("phase count or password bound changed")
					}
					adapterWantRecorded(t, a, r.Verification.Attempt.Submission, cp.KindVerification, cp.SudoVerify, cp.OutcomeVerified)
					adapterWantRecorded(t, a, r.Command.Attempt.Submission, cp.KindOrdinary, cp.SudoCommand, cp.OutcomeVerified)
				case "nopass":
					if e == nil || r.Verification == nil || r.Verification.PasswordSent || r.Command.Attempt.Reserved || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 0 {
						t.Fatalf("NOPASSWD verified stored password or launched command: %+v %v", r, e)
					}
				default:
					if e == nil || r.Verification != nil || r.Command.Attempt.Reserved || a.peer.sessions.Load() != 0 || a.peer.lines.Load() != 0 {
						t.Fatalf("refusal launched verification: %+v %v", r, e)
					}
				}
				adapterWantPeer(t, a)
			})
		}
	})
}

type ownedCommitDB struct {
	cp.TxBeginner
	after bool
	fail  *atomic.Bool
}

func (d ownedCommitDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, e := d.TxBeginner.Begin(ctx)
	if e != nil {
		return nil, e
	}
	return ownedCommitTx{Tx: tx, after: d.after, fail: d.fail}, nil
}

type ownedCommitTx struct {
	pgx.Tx
	after bool
	fail  *atomic.Bool
}

func (t ownedCommitTx) Commit(ctx context.Context) error {
	if t.fail == nil || !t.fail.Load() {
		return t.Tx.Commit(ctx)
	}
	if !t.after {
		_ = t.Tx.Rollback(ctx)
		return errors.New("owned before commit failure")
	}
	if e := t.Tx.Commit(ctx); e != nil {
		return e
	}
	return errors.New("owned uncertain commit response")
}

// @spec system-ssh-connectivity
// @ac AC-65
func TestOwnedRecordingOnlyRetry(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-65", func(t *testing.T) {
		for _, after := range []bool{false, true} {
			for _, enqueueError := range []error{nil, cp.ErrRetryQueueFull, cp.ErrRetryQueueStopped, cp.ErrOutcomeConflict} {
				t.Run("record-and-enqueue", func(t *testing.T) {
					q := &ownedRetry{err: enqueueError}
					a, client, selection, command, verify := ownedAdapter(t, "normal", owssh.General, q)
					a.f.Issue(command)
					a.f.Issue(verify)
					flag := &atomic.Bool{}
					a.f.UseDatabase(ownedCommitDB{TxBeginner: a.f.Pool, after: after, fail: flag})
					hook := func() { flag.Store(true) }
					a.peer.afterPassword.Store(&hook)
					w, _ := cp.NewReadWindow(context.Background())
					r, e := client.RunSudo(adapterCtx(t), selection, owssh.CommandPassword, adapterLimits(), w)
					if !errors.Is(e, owssh.ErrNotRecorded) || r.Verification == nil || !r.Verification.PasswordSent || r.Verification.Attempt.Submission == uuid.Nil || r.Command.Attempt.Reserved {
						t.Fatalf("record failure hid phase/identity: %+v %v", r, e)
					}
					if len(q.ids) != 1 || q.ids[0] != r.Verification.Attempt.Submission || q.outcomes[0] != cp.OutcomeVerified {
						t.Fatal("queue did not receive exactly the observed ID/outcome")
					}
					flag.Store(false)
					a.peer.afterPassword.Store(nil)
					if _, e = a.f.Store.Settle(adapterCtx(t), q.ids[0], q.outcomes[0]); e != nil {
						t.Fatal(e)
					}
					if _, e = client.RunSudo(adapterCtx(t), selection, owssh.CommandPassword, adapterLimits(), w); e == nil {
						t.Fatal("record retry revived closed connection")
					}
					if a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 {
						t.Fatal("settlement replayed SSH or sudo")
					}
					adapterWantClosed(t, a)
				})
			}
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-65
func TestOwnedLiveSettlementQueue(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-65", func(t *testing.T) {
		a := newAdapterBoundary(t, "normal")
		flag := &atomic.Bool{}
		a.f.UseDatabase(ownedCommitDB{TxBeginner: a.f.Pool, fail: flag})
		q, e := cp.NewSettlementQueue(a.f.Store, cp.RetryQueueConfig{Capacity: 2, AttemptTimeout: time.Second, ShutdownTimeout: time.Second})
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- q.Run(ctx) }()
		defer func() { cancel(); <-done }()
		deps := owssh.ProtectedDependencies{Store: a.f.Store, Keyrings: ownedRing{a.f.Keyring}, Owner: a.f.Owner, KnownHosts: owssh.NewMemoryStore(), HostKeyMode: owssh.ModeTOFU, Retry: q}
		client, selection, command, verify, e := owssh.NewAdapterFixtureOwnedClient(t, adapterCtx(t), a.client, a.f.Account, deps, owssh.General, adapterLimits())
		if e != nil {
			t.Fatal(e)
		}
		defer client.Close()
		a.f.Issue(command)
		a.f.Issue(verify)
		hook := func() { flag.Store(true) }
		a.peer.afterPassword.Store(&hook)
		w, _ := cp.NewReadWindow(context.Background())
		_, e = client.RunSudo(adapterCtx(t), selection, owssh.CommandPassword, adapterLimits(), w)
		if !errors.Is(e, owssh.ErrNotRecorded) || q.Status().Pending != 1 {
			t.Fatalf("failed outcome was not queued: %v %+v", e, q.Status())
		}
		flag.Store(false)
		a.peer.afterPassword.Store(nil)
		deadline := time.Now().Add(3 * time.Second)
		for q.Status().Pending != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if q.Status().Pending != 0 || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 {
			t.Fatal("live queue failed to settle without replay")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-61
func TestOwnedOlderVerificationCannotLaunch(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-61", func(t *testing.T) {
		for _, overridden := range []bool{false, true} {
			t.Run("older-versus-current", func(t *testing.T) {
				a, client, selection, command, verify := ownedAdapter(t, "normal", owssh.General, &ownedRetry{})
				a.f.Issue(command)
				a.f.Issue(verify)
				ctx := adapterCtx(t)
				reserve := func(kind cp.Kind) cp.Submission {
					s, e := a.f.Store.Reserve(ctx, cp.Request{Authentication: a.f.Authentication, Kind: kind, Stage: "operator-setup", Owner: a.f.Owner, TTL: time.Minute})
					if e != nil {
						t.Fatal(e)
					}
					return s
				}
				seed := reserve(cp.KindVerification)
				if _, e := a.f.Store.Settle(ctx, seed.ID, cp.OutcomeVerified); e != nil {
					t.Fatal(e)
				}
				failed := reserve(cp.KindOrdinary)
				if _, e := a.f.Store.Settle(ctx, failed.ID, cp.OutcomeUnsuccessful); e != nil {
					t.Fatal(e)
				}
				var actor uuid.UUID
				if e := a.f.Pool.QueryRow(ctx, `SELECT created_by FROM hosts WHERE id=$1`, a.f.Account.HostID()).Scan(&actor); e != nil {
					t.Fatal(e)
				}
				if _, e := a.f.Store.RequestVerification(ctx, a.f.Authentication, actor); e != nil {
					t.Fatal(e)
				}
				hookDone := make(chan error, 1)
				if overridden {
					hook := func() {
						a.peer.afterPassword.Store(nil)
						run := func() error {
							var id uuid.UUID
							if e := a.f.Pool.QueryRow(ctx, `SELECT id FROM credprotect_submissions WHERE slot_held AND stage='sudo' AND kind='verification'`).Scan(&id); e != nil {
								return e
							}
							if e := a.f.Store.Override(ctx, id, actor, "old verifier explicit risk", true); e != nil {
								return e
							}
							raw, e := cryptossh.Dial("tcp", a.client.RemoteAddr().String(), &cryptossh.ClientConfig{User: a.f.Account.Username(), Auth: []cryptossh.AuthMethod{cryptossh.Password("transport-only-fixture")}, HostKeyCallback: cryptossh.FixedHostKey(a.peer.hostKey), Timeout: time.Second})
							if e != nil {
								return e
							}
							defer raw.Close()
							deps := owssh.ProtectedDependencies{Store: a.f.Store, Keyrings: ownedRing{a.f.Keyring}, Owner: a.f.Owner, KnownHosts: owssh.NewMemoryStore(), HostKeyMode: owssh.ModeTOFU, Retry: &ownedRetry{}}
							next, _, _, _, e := owssh.NewAdapterFixtureOwnedClient(t, ctx, raw, a.f.Account, deps, owssh.General, adapterLimits())
							if e != nil {
								return e
							}
							defer next.Close()
							w, _ := cp.NewReadWindow(context.Background())
							r, e := next.VerifySudoPassword(ctx, adapterLimits(), w)
							if e != nil {
								return e
							}
							if r.Attempt.Settled.Overridden || r.Attempt.Outcome != cp.OutcomeVerified {
								return errors.New("new verifier did not establish normal ACTIVE")
							}
							return nil
						}
						hookDone <- run()
					}
					a.peer.afterPassword.Store(&hook)
				}
				w, _ := cp.NewReadWindow(context.Background())
				r, e := client.RunSudo(ctx, selection, owssh.CommandPassword, adapterLimits(), w)
				if overridden {
					if hookErr := <-hookDone; hookErr != nil {
						t.Fatal(hookErr)
					}
				}
				if overridden {
					if e == nil || r.Verification == nil || !r.Verification.Attempt.Settled.Overridden || r.Verification.Attempt.Settled.Late || !r.Verification.Attempt.Settled.Released || r.Command.Attempt.Reserved {
						t.Fatalf("older verifier granted command: %+v %v", r, e)
					}
					a.peer.mu.Lock()
					commands := append([]string(nil), a.peer.commands...)
					a.peer.mu.Unlock()
					for _, line := range commands {
						if containsAdapterCommand(line) {
							t.Fatal("overridden verifier launched arbitrary command")
						}
					}
				} else if e != nil || r.Verification == nil || r.Verification.Attempt.Settled.Overridden || !r.Command.Attempt.Reserved {
					t.Fatalf("normal operator verification refused: %+v %v", r, e)
				}
				st, se := a.f.Store.Status(ctx, a.f.Authentication)
				if se != nil || st.Mode != cp.ModeActive || st.O != 0 {
					t.Fatalf("independent ACTIVE was lost: %+v %v", st, se)
				}
				if a.peer.execs.Load() != 2 || a.peer.lines.Load() != 2 {
					t.Fatal("older verification trace replayed or lost a phase")
				}
			})
		}
	})
}

type ownedBudgetDB struct {
	cp.TxBeginner
	when  string
	after func()
	busy  chan struct{}
	once  sync.Once
}

func (d *ownedBudgetDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, e := d.TxBeginner.Begin(ctx)
	if e != nil {
		return nil, e
	}
	return &ownedBudgetTx{Tx: tx, d: d}, nil
}

type ownedBudgetTx struct {
	pgx.Tx
	d                *ownedBudgetDB
	reserved, passed bool
}

func (t *ownedBudgetTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, e := t.Tx.Exec(ctx, sql, args...)
	if e == nil {
		if strings.Contains(sql, "INSERT INTO credprotect_submissions") {
			t.reserved = true
		}
		if strings.Contains(sql, "SET fence_tracking = 'passed'") {
			t.passed = true
		}
	}
	return tag, e
}
func (t *ownedBudgetTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	row := t.Tx.QueryRow(ctx, sql, args...)
	if t.d.busy != nil && strings.Contains(sql, "WHERE s.username = $1 AND s.slot_held") {
		return ownedBusyRow{Row: row, d: t.d}
	}
	return row
}

type ownedBusyRow struct {
	pgx.Row
	d *ownedBudgetDB
}

func (r ownedBusyRow) Scan(dst ...any) error {
	e := r.Row.Scan(dst...)
	if e == nil && len(dst) > 0 {
		if busy, ok := dst[0].(*bool); ok && *busy {
			r.d.once.Do(func() { close(r.d.busy) })
		}
	}
	return e
}
func (t *ownedBudgetTx) Commit(ctx context.Context) error {
	if e := t.Tx.Commit(ctx); e != nil {
		return e
	}
	if t.d.after != nil && (t.d.when == "reserve" && t.reserved || t.d.when == "fence" && t.passed) {
		t.d.once.Do(t.d.after)
	}
	return nil
}

// @spec system-ssh-connectivity
// @ac AC-62
func TestOwnedSudoAdmissionStart(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-62", func(t *testing.T) {
		for _, phase := range []string{"reserve", "fence"} {
			t.Run(phase, func(t *testing.T) {
				a, client, selection, command, _ := ownedAdapter(t, "normal", owssh.General, &ownedRetry{})
				s, e := a.f.Store.Reserve(adapterCtx(t), cp.Request{Authentication: a.f.Authentication, Kind: cp.KindVerification, Stage: "bootstrap", Owner: a.f.Owner, TTL: time.Minute})
				if e != nil {
					t.Fatal(e)
				}
				if _, e = a.f.Store.Settle(adapterCtx(t), s.ID, cp.OutcomeVerified); e != nil {
					t.Fatal(e)
				}
				a.f.Issue(command)
				w, expire := cp.NewAdapterFixtureWindow(t, context.Background())
				a.f.UseDatabase(&ownedBudgetDB{TxBeginner: a.f.Pool, when: phase, after: expire})
				r, e := client.RunSudo(adapterCtx(t), selection, owssh.CommandPassword, adapterLimits(), w)
				if !errors.Is(e, cp.ErrAdmissionWindowExpired) || r.Verification != nil || !r.Command.Attempt.Reserved || r.Command.Attempt.Kind != cp.KindOrdinary || r.Command.Attempt.Outcome != cp.OutcomeNotSubmitted || !r.Command.Attempt.Settled.Released || a.peer.sessions.Load() != 0 || a.peer.lines.Load() != 0 {
					t.Fatalf("sudo post-reserve start: %+v %v", r, e)
				}
				var tracking, ended, outcome string
				if e = a.f.Pool.QueryRow(adapterCtx(t), `SELECT fence_tracking,ended_reason,outcome FROM credprotect_submissions WHERE id=$1`, r.Command.Attempt.Submission).Scan(&tracking, &ended, &outcome); e != nil {
					t.Fatal(e)
				}
				want := "unpassed"
				if phase == "fence" {
					want = "passed"
				}
				if tracking != want || ended != "owner" || outcome != "not_submitted" {
					t.Fatalf("lost retained passage/owner report: %s %s %s", tracking, ended, outcome)
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-62
func TestOwnedSudoWaitThenExecutionTimeout(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-62", func(t *testing.T) {
		for _, shortCaller := range []bool{false, true} {
			t.Run("queue-versus-execution", func(t *testing.T) {
				a := newAdapterBoundary(t, "normal")
				ctx := adapterCtx(t)
				deps := owssh.ProtectedDependencies{Store: a.f.Store, Keyrings: ownedRing{a.f.Keyring}, Owner: a.f.Owner, KnownHosts: owssh.NewMemoryStore(), HostKeyMode: owssh.ModeTOFU, Retry: &ownedRetry{}}
				limits := adapterLimits()
				limits.TimeoutMillis = 250
				client, selection, command, _, e := owssh.NewAdapterFixtureOwnedClient(t, ctx, a.client, a.f.Account, deps, owssh.General, limits)
				if e != nil {
					t.Fatal(e)
				}
				defer client.Close()
				initial, e := a.f.Store.Reserve(ctx, cp.Request{Authentication: a.f.Authentication, Kind: cp.KindVerification, Stage: "bootstrap", Owner: a.f.Owner, TTL: time.Minute})
				if e != nil {
					t.Fatal(e)
				}
				if _, e = a.f.Store.Settle(ctx, initial.ID, cp.OutcomeVerified); e != nil {
					t.Fatal(e)
				}
				a.f.Issue(command)
				held, e := a.f.Store.Reserve(ctx, cp.Request{Authentication: a.f.Authentication, Kind: cp.KindOrdinary, Stage: "contender", Owner: a.f.Owner, TTL: time.Minute})
				if e != nil {
					t.Fatal(e)
				}
				seen := make(chan struct{})
				a.f.UseDatabase(&ownedBudgetDB{TxBeginner: a.f.Pool, busy: seen})
				released := make(chan error, 1)
				go func() {
					select {
					case <-seen:
						time.Sleep(500 * time.Millisecond)
						_, e := a.f.Store.Settle(ctx, held.ID, cp.OutcomeNotSubmitted)
						released <- e
					case <-ctx.Done():
						released <- ctx.Err()
					}
				}()
				work := context.Background()
				cancel := func() {}
				if shortCaller {
					work, cancel = context.WithTimeout(work, 100*time.Millisecond)
				}
				defer cancel()
				w, _ := cp.NewReadWindow(context.Background())
				start := time.Now()
				r, e := client.RunSudo(work, selection, owssh.CommandPassword, limits, w)
				elapsed := time.Since(start)
				if releaseErr := <-released; releaseErr != nil {
					t.Fatal(releaseErr)
				}
				if shortCaller {
					if e == nil || !errors.Is(e, context.DeadlineExceeded) || r.Command.Attempt.Reserved || a.peer.execs.Load() != 0 || elapsed >= 400*time.Millisecond {
						t.Fatalf("short caller extended: elapsed=%v result=%+v err=%v", elapsed, r, e)
					}
				} else {
					if e != nil || !r.Command.PasswordSent || !r.Command.Complete || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 || elapsed < 500*time.Millisecond {
						t.Fatalf("wait consumed execution timer: elapsed=%v result=%+v err=%v", elapsed, r, e)
					}
				}
			})
		}
	})
}

type ownedStatusDB struct {
	cp.TxBeginner
	after   func() error
	once    sync.Once
	hookErr error
}

func (d *ownedStatusDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, e := d.TxBeginner.Begin(ctx)
	if e != nil {
		return nil, e
	}
	return &ownedStatusTx{Tx: tx, d: d}, nil
}

type ownedStatusTx struct {
	pgx.Tx
	d      *ownedStatusDB
	status bool
}

func (t *ownedStatusTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "LEFT JOIN credprotect_owner_registrations o") {
		t.status = true
	}
	return t.Tx.Query(ctx, sql, args...)
}
func (t *ownedStatusTx) Commit(ctx context.Context) error {
	if e := t.Tx.Commit(ctx); e != nil {
		return e
	}
	if t.status {
		t.d.once.Do(func() { t.d.hookErr = t.d.after() })
	}
	return t.d.hookErr
}

// @spec system-ssh-connectivity
// @ac AC-61
func TestOwnedResolvedPauseCannotReportEmptySuccess(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-61", func(t *testing.T) {
		for _, explicit := range []bool{false, true} {
			t.Run("unpause-race", func(t *testing.T) {
				a, client, selection, command, verify := ownedAdapter(t, "normal", owssh.General, &ownedRetry{})
				a.f.Issue(command)
				a.f.Issue(verify)
				ctx := adapterCtx(t)
				initial, e := a.f.Store.Reserve(ctx, cp.Request{Authentication: a.f.Authentication, Kind: cp.KindVerification, Stage: "bootstrap", Owner: a.f.Owner, TTL: time.Minute})
				if e != nil {
					t.Fatal(e)
				}
				if _, e = a.f.Store.Settle(ctx, initial.ID, cp.OutcomeVerified); e != nil {
					t.Fatal(e)
				}
				scope, e := a.f.Store.Resolve(ctx, a.f.Account)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = a.f.Store.Pause(ctx, scope, "test pause"); e != nil {
					t.Fatal(e)
				}
				hook := &ownedStatusDB{TxBeginner: a.f.Pool, after: func() error { _, e := a.f.Store.EndPause(ctx, scope); return e }}
				a.f.UseDatabase(hook)
				w, _ := cp.NewReadWindow(context.Background())
				if explicit {
					r, err := client.VerifySudoPassword(ctx, adapterLimits(), w)
					e = err
					if r.Attempt.Reserved {
						t.Fatal("paused Verify reserved")
					}
				} else {
					r, err := client.RunSudo(ctx, selection, owssh.CommandPassword, adapterLimits(), w)
					e = err
					if r.Command.Attempt.Reserved {
						t.Fatal("paused command reserved")
					}
				}
				if !errors.Is(e, cp.ErrPaused) || a.peer.execs.Load() != 0 || a.peer.lines.Load() != 0 {
					t.Fatalf("resolved pause became empty success: err=%v execs=%d", e, a.peer.execs.Load())
				}
				st, se := a.f.Store.Status(ctx, a.f.Authentication)
				if se != nil || st.Mode != cp.ModeActive {
					t.Fatalf("test did not resolve pause: %+v %v", st, se)
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-61
func TestOwnedLivenessNeverStartsVerification(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-61", func(t *testing.T) {
		a, client, _, _, verify := ownedAdapter(t, "normal", owssh.Liveness, &ownedRetry{})
		a.f.Issue(verify)
		st, e := a.f.Store.Status(adapterCtx(t), a.f.Authentication)
		if e != nil || st.Mode != cp.ModeVerifying {
			t.Fatal("fixture was not first-use VERIFYING", e)
		}
		w, _ := cp.NewReadWindow(context.Background())
		r, e := client.VerifySudoPassword(adapterCtx(t), adapterLimits(), w)
		if e == nil || r.Attempt.Reserved || a.peer.sessions.Load() != 0 || a.peer.lines.Load() != 0 {
			t.Fatalf("liveness spent verification: %+v %v", r, e)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-61
func TestOwnedObsoleteVerificationRace(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-61", func(t *testing.T) {
		a, client, selection, command, verify := ownedAdapter(t, "normal", owssh.General, &ownedRetry{})
		a.f.Issue(command)
		a.f.Issue(verify)
		ctx := adapterCtx(t)
		var winner uuid.UUID
		hook := &ownedStatusDB{TxBeginner: a.f.Pool, after: func() error {
			sub, e := a.f.Store.Reserve(ctx, cp.Request{Authentication: a.f.Authentication, Kind: cp.KindVerification, Stage: "bootstrap", Owner: a.f.Owner, TTL: time.Minute})
			if e != nil {
				return e
			}
			winner = sub.ID
			_, e = a.f.Store.Settle(ctx, sub.ID, cp.OutcomeVerified)
			return e
		}}
		a.f.UseDatabase(hook)
		w, _ := cp.NewReadWindow(context.Background())
		r, e := client.RunSudo(ctx, selection, owssh.CommandPassword, adapterLimits(), w)
		if e != nil || winner == uuid.Nil || r.Verification == nil || r.Verification.Attempt.Reserved || r.Verification.PasswordSent || !r.Command.PasswordSent || r.Command.Attempt.Kind != cp.KindOrdinary || a.peer.sessions.Load() != 1 || a.peer.lines.Load() != 1 {
			t.Fatalf("obsolete Verify did not re-observe ACTIVE before ordinary command: %+v %v", r, e)
		}
		adapterWantRecorded(t, a, r.Command.Attempt.Submission, cp.KindOrdinary, cp.SudoCommand, cp.OutcomeVerified)
		adapterWantPeer(t, a)
	})
}

// @spec system-ssh-connectivity
// @ac AC-63
func TestOwnedMixedCommandLease(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-63", func(t *testing.T) {
		a, client, selection, command, _ := ownedAdapter(t, "mixed", owssh.General, &ownedRetry{})
		a.f.Issue(command)
		ctx := adapterCtx(t)
		sub, e := a.f.Store.Reserve(ctx, cp.Request{Authentication: a.f.Authentication, Kind: cp.KindVerification, Stage: "bootstrap", Owner: a.f.Owner, TTL: time.Minute})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = a.f.Store.Settle(ctx, sub.ID, cp.OutcomeVerified); e != nil {
			t.Fatal(e)
		}
		started, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		defer once.Do(func() { close(release) })
		hook := func() { close(started); <-release }
		a.peer.afterPassword.Store(&hook)
		w, _ := cp.NewReadWindow(context.Background())
		done := make(chan error, 3)
		go func() { _, e := client.RunSudo(ctx, selection, owssh.CommandPassword, adapterLimits(), w); done <- e }()
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("password command did not start")
		}
		go func() { _, e := client.RunPlain(ctx, selection, adapterLimits(), w); done <- e }()
		go func() { _, e := client.RunSudo(ctx, selection, owssh.CommandCached, adapterLimits(), w); done <- e }()
		time.Sleep(100 * time.Millisecond)
		if a.peer.sessions.Load() != 1 || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 {
			t.Fatal("mixed command types overlapped password command")
		}
		once.Do(func() { close(release) })
		for range 3 {
			if e := <-done; e != nil {
				t.Fatal(e)
			}
		}
		if a.peer.sessions.Load() != 3 || a.peer.execs.Load() != 3 || a.peer.lines.Load() != 1 {
			t.Fatal("queued plain/cached commands added secret submissions")
		}
		adapterWantPeer(t, a)
	})
}
