package kensa

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-kensa-executor
// @ac AC-30
func TestKensaReadCancellationBeforeFinish(t *testing.T) {
	t.Run("system-kensa-executor/AC-30", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b, e := credprotect.NewReadBudget(ctx, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		id := uuid.New()
		op, e := f.coordinator.BeginWithBudget(ctx, ReadRequest{ID: id, HostID: f.host, Kind: ScanRead, Lease: queue.Lease{JobID: id, Token: uuid.New()}}, b)
		if e != nil {
			t.Fatal(e)
		}
		defer op.Close()
		cancel()
		if _, e = op.Finish(); !errors.Is(e, context.Canceled) {
			t.Fatal("between-command cancellation was lost", e)
		}
		if e = op.Record(func(ctx context.Context) error { return ctx.Err() }); e != nil {
			t.Fatal("cancellation lost recording tail", e)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-70
func TestKensaReadIncompleteExit(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-70", func(t *testing.T) {
		for _, mode := range []string{"signal", "lost-status", "malformed-uid"} {
			t.Run(mode, func(t *testing.T) {
				f := newOwnedReadHandlerFixture(t, func(s gossh.Session) {
					if strings.Contains(s.RawCommand(), "/usr/bin/id") {
						if mode == "malformed-uid" {
							_, _ = io.WriteString(s, "root\n")
						} else {
							_, _ = io.WriteString(s, "0\n")
						}
						_ = s.Exit(0)
						return
					}
					_, _ = io.WriteString(s, "partial")
					if mode == "signal" {
						_, _ = s.SendRequest("exit-signal", false, cryptossh.Marshal(struct {
							Signal            string
							Core              bool
							Message, Language string
						}{"TERM", false, "fixture", ""}))
					}
					_ = s.Close()
					<-s.Context().Done()
				})
				op := f.begin(t, ScanRead)
				factory, e := newReadFactory(op)
				if e != nil {
					t.Fatal(e)
				}
				client, e := factory.Connect(context.Background(), op.hostConfig())
				if e != nil {
					t.Fatal(e)
				}
				if r, e := client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e == nil || r != nil {
					t.Fatal("uncertain observation became numeric", r, e)
				}
				count := f.commands.Load()
				if _, e = client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e == nil || f.commands.Load() != count {
					t.Fatal("uncertain connection reused", e)
				}
				d, e := op.Finish()
				if e == nil {
					t.Fatal("incomplete execution disappeared")
				}
				if mode != "malformed-uid" {
					last := d.Ledger[len(d.Ledger)-1]
					if last.ExitStatus != nil || last.Complete {
						t.Fatal("fabricated status", last)
					}
				}
			})
		}
	})
}

// @spec system-kensa-executor
// @ac AC-31
// Preview's full ledger fails closed at its limit. A scan's ledger chains
// without limit and never stops a launch (AC-44, the scan half below).
func TestKensaReadLedgerOverflowStopsLaunch(t *testing.T) {
	t.Run("system-kensa-executor/AC-31", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, PreviewRead)
		factory, e := newReadFactory(op)
		if e != nil {
			t.Fatal(e)
		}
		client, e := factory.Connect(context.Background(), op.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		// Fill through the real bounded writer, then exercise actual Run admission.
		for i := 0; i < 5000; i++ {
			if e = op.state.appendEvidence(ReadCommandEvidence{InputSHA256: strings.Repeat("a", 64), Entry: strings.Repeat("e", 500)}); e != nil {
				break
			}
		}
		if !errors.Is(e, ErrReadLedgerFull) {
			t.Fatal("writer never reached its hard limit", e)
		}
		if _, e = client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); !errors.Is(e, ErrReadLedgerFull) || f.commands.Load() != 0 {
			t.Fatal("overflow launched", e)
		}
		d, e := op.Finish()
		if !errors.Is(e, ErrReadLedgerFull) || d.Reason != "evidence_limit" {
			t.Fatal("overflow disappeared", e)
		}
		// Scan side (AC-44): the same writer never fills for a scan. Full
		// entries past their cap are counted as dropped, and a launch runs.
		g := newOwnedReadFixture(t)
		scan := g.begin(t, ScanRead)
		sf, e := newReadFactory(scan)
		if e != nil {
			t.Fatal(e)
		}
		sc, e := sf.Connect(context.Background(), scan.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		for i := 0; i < 5000; i++ {
			if e = scan.state.appendEvidence(ReadCommandEvidence{InputSHA256: strings.Repeat("a", 64), Entry: strings.Repeat("e", 500)}); e != nil {
				t.Fatal("scan ledger refused an entry", i, e)
			}
		}
		if r, e := sc.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e != nil || r == nil || g.commands.Load() != 2 {
			t.Fatal("scan launch after many entries", e, g.commands.Load())
		}
		sd, e := scan.Finish()
		if e != nil || sd.Reason != "" || sd.LedgerDropped == 0 || len(sd.Ledger) > scanFullEntryCap {
			t.Fatal("scan ledger bounds", e, sd.Reason, sd.LedgerDropped, len(sd.Ledger))
		}
	})
}

// @spec system-kensa-executor
// @ac AC-32
func TestKensaFinishJoinsOwnedEngine(t *testing.T) {
	t.Run("system-kensa-executor/AC-32", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, ScanRead)
		entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		sentinel := errors.New("fixture engine cleanup outcome")
		engineDone := make(chan error, 1)
		go func() {
			engineDone <- runOwnedRead(context.Background(), op, f.coordinator.state.deps, ScanRead, func(ctx context.Context, _ *readFactory) error {
				close(entered)
				<-ctx.Done()
				close(canceled)
				<-release
				return sentinel
			})
		}()
		<-entered
		finished := make(chan error, 1)
		go func() { _, e := op.Finish(); finished <- e }()
		<-canceled
		var premature bool
		select {
		case <-finished:
			premature = true
		case <-time.After(50 * time.Millisecond):
		}
		close(release)
		if e := <-engineDone; !errors.Is(e, sentinel) {
			t.Error("engine cleanup outcome lost", e)
		}
		if premature {
			t.Fatal("Finish returned before owned engine cleanup joined")
		}
		if e := <-finished; !errors.Is(e, sentinel) {
			t.Fatal("joined error not published before Finish", e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-112
func TestKensaFailureStartsRecordingDeadline(t *testing.T) {
	t.Run("system-credential-protection/AC-112", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, ScanRead)
		failedAt := time.Now()
		op.state.latch(credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, nil, nil))
		if _, e := op.state.budget.Window(); e == nil {
			t.Fatal("failure kept original work window open while engine unwinds")
		}
		if e := op.state.budget.Record(func(ctx context.Context) error { return ctx.Err() }); e != nil {
			t.Fatal(e)
		}
		// ReadBudget's timer, rather than a child context's reported deadline,
		// imposes the fixed tail. Waiting before the second call cannot renew it.
		time.Sleep(750 * time.Millisecond)
		e := op.state.budget.Record(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
		if e == nil {
			t.Fatal("recording tail never expired")
		}
		if time.Since(failedAt) > credprotect.RecordingReserve+250*time.Millisecond {
			t.Fatal("failure renewed recording time while engine unwound")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-30
func TestKensaFinishedDiagnosticsStayFrozen(t *testing.T) {
	t.Run("system-kensa-executor/AC-30", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, ScanRead)
		factory, e := newReadFactory(op)
		if e != nil {
			t.Fatal(e)
		}
		client, e := factory.Connect(context.Background(), op.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		first, e := op.Finish()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e == nil {
			t.Fatal("finished transport ran")
		}
		if _, e = factory.Connect(context.Background(), op.hostConfig()); e == nil {
			t.Fatal("finished factory connected")
		}
		scan, _, e := NewProductionReadFuncs(f.coordinator.state.deps)
		if e != nil {
			t.Fatal(e)
		}
		if result, e := NewExecutor(nil, nil).WithScanFunc(scan).RunRead(context.Background(), op); e == nil || result != nil {
			t.Fatal("finished operation returned success", e)
		}
		again, e := op.Finish()
		if e != nil || !reflect.DeepEqual(first, again) {
			t.Fatal("late misuse changed frozen diagnostic outcome", e)
		}
		if f.commands.Load() != 0 || f.auth.Load() != 1 {
			t.Fatal("late misuse reached remote work")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-70
func TestKensaQueuedCancellationHasDiagnostic(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-70", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, ScanRead)
		transport, err := (&readFactory{op: op}).Connect(context.Background(), op.hostConfig())
		if err != nil {
			t.Fatal(err)
		}
		// Hold the owner queue before starting this caller. No command is in flight.
		<-op.state.commandGate
		caller, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, e := transport.Run(caller, "test -f /etc/os-release && cat /etc/os-release"); done <- e }()
		cancel()
		op.state.commandGate <- struct{}{}
		if err = <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
		diagnostic, err := op.Finish()
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if len(diagnostic.Ledger) != 1 {
			t.Fatalf("queued cancellation has %d ledger entries", len(diagnostic.Ledger))
		}
		v := diagnostic.Ledger[0]
		if v.Execution != owssh.ExecutionNotStarted || v.Reason != "canceled" || v.InputSHA256 == "" || diagnostic.Commands != 0 || f.commands.Load() != 0 {
			t.Fatalf("queued refusal fabricated execution: %+v", v)
		}
	})
}
