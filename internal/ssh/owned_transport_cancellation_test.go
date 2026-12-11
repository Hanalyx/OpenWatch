package ssh

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A real TCP peer accepts the connection but supplies no SSH identification.
func cancellationPeer(t *testing.T) (string, int) {
	t.Helper()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	accepted := make(chan net.Conn, 1)
	go func() { conn, _ := listener.Accept(); accepted <- conn }()
	t.Cleanup(func() {
		_ = listener.Close()
		if conn := <-accepted; conn != nil {
			_ = conn.Close()
		}
	})
	host, portText, e := net.SplitHostPort(listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	port, e := strconv.Atoi(portText)
	if e != nil {
		t.Fatal(e)
	}
	return host, port
}

type cancellationConn struct {
	net.Conn
	once    sync.Once
	entered func()
}

func (c *cancellationConn) Write(p []byte) (int, error) { c.once.Do(c.entered); return c.Conn.Write(p) }

type cancellationDB struct {
	credprotect.TxBeginner
	fault        string
	duringSettle func()
	settles      atomic.Int32
}

func (d *cancellationDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, e := d.TxBeginner.Begin(ctx)
	if e != nil {
		return nil, e
	}
	return &cancellationTx{Tx: tx, db: d}, nil
}

type cancellationTx struct {
	pgx.Tx
	db         *cancellationDB
	settlement bool
}

func (t *cancellationTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, e := t.Tx.Exec(ctx, sql, args...)
	if e == nil && strings.Contains(sql, "outcome_by = 'owner'") {
		t.settlement = true
	}
	return tag, e
}
func (t *cancellationTx) Commit(ctx context.Context) error {
	if !t.settlement {
		return t.Tx.Commit(ctx)
	}
	t.db.settles.Add(1)
	if t.db.duringSettle != nil {
		t.db.duringSettle()
	}
	if t.db.fault == "before" {
		_ = t.Tx.Rollback(ctx)
		return errors.New("fixture settlement commit refused")
	}
	if e := t.Tx.Commit(ctx); e != nil {
		return e
	}
	if t.db.fault == "uncertain" {
		return errors.New("fixture settlement commit response lost")
	}
	return nil
}

// @spec system-credential-protection
// @ac AC-103
func TestOwnedTransportCancellation(t *testing.T) {
	t.Run("system-credential-protection/AC-103", func(t *testing.T) {
		for _, phase := range []string{"tcp", "handshake"} {
			for _, cause := range []string{"caller-cancel", "parent-cancel", "caller-deadline", "work-deadline", "transport-timeout", "transport-error", "settlement-only-cancel"} {
				t.Run(phase+"/"+cause, func(t *testing.T) { cancellationCase(t, phase, cause, "") })
			}
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-65
func TestOwnedTransportCancellationRecording(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-65", func(t *testing.T) {
		for _, phase := range []string{"tcp", "handshake"} {
			for _, fault := range []string{"before", "uncertain"} {
				for _, cause := range []string{"caller-cancel", "settlement-only-cancel"} {
					t.Run(phase+"/"+fault+"/"+cause, func(t *testing.T) { cancellationCase(t, phase, cause, fault) })
				}
			}
		}
	})
}

func cancellationCase(t *testing.T, phase, cause, fault string) {
	t.Helper()
	host, port := cancellationPeer(t)
	f := newProtectedFixture(t, "ops")
	if _, _, e := f.stage(t, host, port, activePassword("ops", "right"), SecretKindPassword); e != nil {
		t.Fatal(e)
	}
	db := &cancellationDB{TxBeginner: f.pool, fault: fault}
	f.store = credprotect.New(db)
	deps := connectorDeps(f)
	queue := deps.Retry.(*connectorRetry)
	connector, e := NewProtectedConnector(context.Background(), deps)
	if e != nil {
		t.Fatal(e)
	}
	parent, caller := context.Background(), context.Background()
	trigger := func() {}
	var wantCause error
	switch cause {
	case "parent-cancel":
		var cancel context.CancelFunc
		parent, cancel = context.WithCancel(parent)
		t.Cleanup(cancel)
		trigger = cancel
		wantCause = context.Canceled
	case "caller-cancel", "settlement-only-cancel":
		var cancel context.CancelFunc
		caller, cancel = context.WithCancel(caller)
		t.Cleanup(cancel)
		if cause == "caller-cancel" {
			trigger = cancel
			wantCause = context.Canceled
		} else {
			db.duringSettle = cancel
		}
	case "caller-deadline":
		var cancel context.CancelFunc
		caller, cancel = context.WithTimeout(caller, 750*time.Millisecond)
		t.Cleanup(cancel)
		wantCause = context.DeadlineExceeded
	case "work-deadline":
		wantCause = context.DeadlineExceeded
	}
	window, e := credprotect.NewReadWindow(parent)
	if cause == "work-deadline" {
		window, e = credprotect.NewMutationWindow(parent, time.Now().Add(credprotect.RecordingReserve+750*time.Millisecond))
	}
	if e != nil {
		t.Fatal(e)
	}
	request := connectorRequest(f, PasswordOnly)
	request.HandshakeTimeout = 3 * time.Second
	if cause == "transport-timeout" {
		request.HandshakeTimeout = 40 * time.Millisecond
	}
	original := netDial
	t.Cleanup(func() { netDial = original })
	var calls atomic.Int32
	netDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		calls.Add(1)
		failed := cause == "transport-error" || cause == "settlement-only-cancel"
		if phase == "tcp" {
			if failed {
				return nil, errors.New("fixture network failure")
			}
			trigger()
			<-ctx.Done()
			return nil, ctx.Err()
		}
		conn, e := original(ctx, network, address)
		if e != nil {
			return nil, e
		}
		return &cancellationConn{Conn: conn, entered: func() {
			if failed {
				_ = conn.Close()
				return
			}
			trigger()
			<-ctx.Done()
		}}, nil
	}
	client, report, e := connector.Connect(caller, request, window)
	if client != nil {
		_ = client.Close()
		t.Fatal("failed transport returned an owned client")
	}
	if len(report.Attempts) != 1 {
		t.Fatalf("leg count=%d err=%v", len(report.Attempts), e)
	}
	result := report.Attempts[0].Result
	if !result.Reserved || result.Kind != credprotect.KindVerification || result.Outcome != credprotect.OutcomeNotSubmitted || reportSubmitted(result.Report) || calls.Load() != 1 || db.settles.Load() != 1 {
		t.Fatalf("receipt or one-attempt bound lost: %+v calls=%d settles=%d err=%v", result, calls.Load(), db.settles.Load(), e)
	}
	var held, pending bool
	var storedOutcome, ended, tracking string
	if err := f.pool.QueryRow(context.Background(), `SELECT slot_held,outcome IS NULL,COALESCE(outcome,''),COALESCE(ended_reason,''),fence_tracking FROM credprotect_submissions WHERE id=$1`, result.Submission).Scan(&held, &pending, &storedOutcome, &ended, &tracking); err != nil {
		t.Fatal(err)
	}
	if fault == "before" {
		if !held || !pending || ended != "" {
			t.Fatal("failed commit changed reservation state")
		}
	} else if held || pending || storedOutcome != "not_submitted" || ended != "owner" {
		t.Fatalf("recorded outcome/slot lost: %v %v %s %s", held, pending, storedOutcome, ended)
	}
	if tracking != "unpassed" {
		t.Fatal("transport cancellation fabricated fence passage")
	}
	wantReason := credprotect.FailureCanceled
	if wantCause == nil {
		wantReason = credprotect.FailureTransport
	}
	if fault != "" {
		wantReason = credprotect.FailureNotRecorded
		if !errors.Is(e, ErrNotRecorded) || result.Settled.Released || result.Settled.Late || result.Settled.Overridden || len(queue.ids) != 1 || queue.ids[0] != result.Submission || queue.outcomes[0] != result.Outcome {
			t.Fatalf("recording failure lost precedence or retry receipt: %+v %v", result, e)
		}
	} else if !result.Settled.Released || result.Settled.Late || result.Settled.Overridden || len(queue.ids) != 0 {
		t.Fatalf("successful recording receipt changed: %+v", result.Settled)
	}
	var failure *credprotect.AttemptFailure
	if !errors.As(e, &failure) || failure.Reason != wantReason || report.Attempts[0].Failure == nil || report.Attempts[0].Failure.Reason != wantReason {
		t.Errorf("cause=%s reason=%v want=%s err=%v", cause, failure, wantReason, e)
	}
	if wantCause != nil {
		if !errors.Is(e, wantCause) || !errors.Is(report.Attempts[0].Failure, wantCause) {
			t.Errorf("lost transport-stop cause %v: %v", wantCause, e)
		}
	} else if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		t.Errorf("later cancellation or transport timer changed caller identity: %v", e)
	}
	if cause == "transport-timeout" && !errors.Is(e, ErrDialTimeout) {
		t.Errorf("lost actual transport timeout: %v", e)
	}
	if cause == "settlement-only-cancel" && !errors.Is(caller.Err(), context.Canceled) {
		t.Fatal("control did not cancel during settlement")
	}
}

// @spec system-credential-protection
// @ac AC-103
func TestOwnedCancellationLegacyBoundary(t *testing.T) {
	t.Run("system-credential-protection/AC-103", func(t *testing.T) {
		for _, phase := range []string{"tcp", "handshake"} {
			t.Run(phase, func(t *testing.T) {
				host, port := cancellationPeer(t)
				f := newProtectedFixture(t, "ops")
				_, auth, e := f.stage(t, host, port, activePassword("ops", "right"), SecretKindPassword)
				if e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				original := netDial
				t.Cleanup(func() { netDial = original })
				netDial = func(dctx context.Context, network, address string) (net.Conn, error) {
					if phase == "tcp" {
						cancel()
						<-dctx.Done()
						return nil, dctx.Err()
					}
					conn, e := original(dctx, network, address)
					if e != nil {
						return nil, e
					}
					return &cancellationConn{Conn: conn, entered: func() { cancel(); <-dctx.Done() }}, nil
				}
				client, result, e := ProtectedDial(ctx, auth, ProtectedOptions{Protection: f.store, Owner: f.owner, Kind: credprotect.KindVerification, Mode: ModeTOFU, Store: NewMemoryStore(), Timeout: time.Second})
				if client != nil {
					_ = client.Close()
					t.Fatal("legacy canceled dial returned client")
				}
				want := ErrConnect
				if phase == "handshake" {
					want = ErrDialTimeout
				}
				if !errors.Is(e, want) || errors.Is(e, context.Canceled) || !result.Settled.Released || result.Outcome != credprotect.OutcomeNotSubmitted {
					t.Fatalf("legacy direct-call reporting changed: %+v %v", result, e)
				}
			})
		}
	})
}
