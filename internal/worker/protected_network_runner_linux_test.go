package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// @spec system-worker-subcommand
// @ac AC-23
func TestProtectedRunnersJoinRealNetwork(t *testing.T) {
	t.Run("system-worker-subcommand/AC-23", func(t *testing.T) {
		for _, runner := range []string{"dedicated", "serve"} {
			for _, phase := range []string{"tcp", "handshake", "command", "admission"} {
				t.Run(runner+"/"+phase, func(t *testing.T) { testProtectedRunnerNetwork(t, runner, phase) })
			}
		}
	})
}

func testProtectedRunnerNetwork(t *testing.T, runner, phase string) {
	t.Helper()
	f := protectedScan(t)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	entered := make(chan struct{})
	enter := sync.OnceFunc(func() { close(entered) })
	var commands, authentications atomic.Int64
	joined := make(chan struct{})
	if phase == "tcp" {
		raw, e := listener.(*net.TCPListener).SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		var listenErr error
		if e = raw.Control(func(fd uintptr) { listenErr = syscall.Listen(int(fd), 0) }); e != nil || listenErr != nil {
			t.Fatalf("loopback backlog: %v %v", e, listenErr)
		}
		filler, e := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", listener.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = filler.Close(); _ = listener.Close() })
		probe, e := (&net.Dialer{Timeout: 50 * time.Millisecond}).DialContext(context.Background(), "tcp", listener.Addr().String())
		if probe != nil {
			_ = probe.Close()
		}
		if e == nil {
			t.Fatal("backlog did not block TCP")
		}
	} else if phase == "handshake" {
		go func() {
			defer close(joined)
			c, e := listener.Accept()
			if e != nil {
				return
			}
			defer c.Close()
			enter()
			_, _ = io.Copy(io.Discard, c)
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			select {
			case <-joined:
			case <-time.After(time.Second):
				t.Error("handshake peer did not join")
			}
		})
	} else {
		peer := &gossh.Server{PasswordHandler: func(_ gossh.Context, p string) bool { authentications.Add(1); return p == "fixture-worker-password" }, Handler: func(s gossh.Session) {
			commands.Add(1)
			if strings.Contains(s.RawCommand(), "/usr/bin/id") {
				_, _ = io.WriteString(s, "0\n")
				_ = s.Exit(0)
				return
			}
			enter()
			<-s.Context().Done()
		}}
		go func() { defer close(joined); _ = peer.Serve(listener) }()
		t.Cleanup(func() { _ = peer.Close(); _ = listener.Close(); <-joined })
	}
	encrypted, e := f.wrapper.Encrypt([]byte("fixture-worker-password"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.pool.Exec(context.Background(), "UPDATE hosts SET ip_address='127.0.0.1',port=$2 WHERE id=$1", f.host, listener.Addr().(*net.TCPAddr).Port); e != nil {
		t.Fatal(e)
	}
	if _, e = f.pool.Exec(context.Background(), `INSERT INTO credentials(id,scope,scope_id,name,username,auth_method,encrypted_password,created_by) SELECT $1,'host',id,'worker','operator','password',$2,created_by FROM hosts WHERE id=$3`, uuid.New(), encrypted, f.host); e != nil {
		t.Fatal(e)
	}
	bounded, cancelLookup := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelLookup()
	module, e := exec.CommandContext(bounded, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
	if e != nil {
		t.Fatal(e)
	}
	// Eight seconds of work and the original ten-second recording reserve.
	// This trusted ceiling must win over the runner's thirty-second drain.
	deps := kensa.ReadDependencies{Process: f.process, Store: f.process.Observations(), KnownHosts: knownhosts.NewStore(f.pool), HostKeyMode: owssh.ModeTOFU, Policy: &scanReadPolicy{}, RulesDir: filepath.Join(strings.TrimSpace(string(module)), "rules"), ScanCeiling: 18 * time.Second}
	f.reads, e = kensa.NewReadCoordinator(deps)
	if e != nil {
		t.Fatal(e)
	}
	scan, _, e := kensa.NewProductionReadFuncs(deps)
	if e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	executor := kensa.NewExecutor(nil, nil).WithScanFunc(func(ctx context.Context, op *kensa.ReadOperation) (*kensa.Result, kensa.FailureReason, error) {
		r, reason, e := scan(ctx, op)
		result <- e
		return r, reason, e
	})
	f.worker, e = NewProtectedScanWorker(Config{Pool: f.pool, QueueKey: f.key, Executor: executor, PollInterval: time.Millisecond}, f.reads, f.terminal)
	if e != nil {
		t.Fatal(e)
	}
	release := func() {}
	if phase == "admission" {
		tx, e := f.pool.Begin(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		release = func() { _ = tx.Rollback(context.Background()) }
		defer release()
		if _, e = tx.Exec(context.Background(), "LOCK TABLE credprotect_submissions IN ACCESS EXCLUSIVE MODE"); e != nil {
			t.Fatal(e)
		}
	}
	id := enqueueScanJob(t, f.pool, f.host, f.key)
	if e = scanruns.Insert(context.Background(), f.pool, scanruns.Run{ID: id, HostID: f.host, TriggerSource: scanruns.TriggerScheduled}); e != nil {
		t.Fatal(e)
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var stop func()
	if runner == "dedicated" {
		go func() { _ = f.worker.Run(parent); close(done) }()
		stop = cancel
	} else {
		w := New(f.pool).WithConcurrency(2).WithScanProcessor(f.worker)
		w.Start(parent)
		stop = sync.OnceFunc(func() { go func() { w.Stop(); close(done) }() })
	}
	t.Cleanup(func() {
		release()
		cancel()
		stop()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("runner leaked")
		}
	})
	if phase == "tcp" {
		wait, end := context.WithTimeout(context.Background(), 7*time.Second)
		defer end()
		destination := fmt.Sprintf("0100007F:%04X", listener.Addr().(*net.TCPAddr).Port)
		for {
			raw, e := os.ReadFile("/proc/net/tcp")
			if e != nil {
				t.Fatal(e)
			}
			found := false
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) > 3 && fields[2] == destination && fields[3] == "02" {
					found = true
					break
				}
			}
			if found {
				enter()
				break
			}
			select {
			case <-wait.Done():
				t.Fatal("worker did not enter TCP SYN wait")
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	if phase == "admission" {
		wait, end := context.WithTimeout(context.Background(), 7*time.Second)
		defer end()
		for {
			var waiting int
			if e = f.pool.QueryRow(wait, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%credprotect_submissions%'").Scan(&waiting); e != nil {
				t.Fatal(e)
			}
			if waiting > 0 {
				enter()
				break
			}
			select {
			case <-wait.Done():
				t.Fatal("no admission wait")
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	select {
	case <-entered:
	case <-time.After(7 * time.Second):
		t.Fatal("real operation did not enter boundary")
	}
	stop()
	select {
	case <-done:
		t.Fatal("runner skipped active read join")
	case <-time.After(30 * time.Millisecond):
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("original work ceiling lost to drain timer")
	}
	select {
	case e := <-result:
		if !errors.Is(e, context.DeadlineExceeded) {
			t.Fatalf("original deadline identity: %v", e)
		}
	default:
		t.Fatal("owned engine not joined")
	}
	release()
	var status, reason string
	var held, unsettled, backoff int
	if e = f.pool.QueryRow(context.Background(), `SELECT r.status,r.failure_reason,(SELECT count(*) FROM credprotect_submissions WHERE slot_held),(SELECT count(*) FROM credprotect_submissions WHERE outcome_at IS NULL),(SELECT count(*) FROM host_backoff_state) FROM scan_runs r JOIN scan_terminal_receipts t ON t.scan_id=r.id WHERE r.id=$1`, id).Scan(&status, &reason, &held, &unsettled, &backoff); e != nil {
		t.Fatal(e)
	}
	if status != "failed" || reason != "timeout" || held != 0 || unsettled != 0 || backoff != 0 {
		t.Fatalf("terminal status=%s reason=%s held=%d unsettled=%d backoff=%d", status, reason, held, unsettled, backoff)
	}
	if phase == "command" && commands.Load() != 2 {
		t.Fatalf("commands after cancellation: %d", commands.Load())
	}
	if phase != "command" && (commands.Load() != 0 || authentications.Load() != 0) {
		t.Fatal("work launched after canceled setup")
	}
	if !f.process.Status().Available {
		t.Fatal("runner closed shared protection")
	}
}
