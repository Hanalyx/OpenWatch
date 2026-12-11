package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/Hanalyx/openwatch/internal/server/api"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-29
func TestProtectedPreviewRealCaptureAndOrigin(t *testing.T) {
	t.Run("api-remediation/AC-29", func(t *testing.T) {
		for _, mode := range []string{"capture", "endpoint-changed", "account-aba", "command-lost", "cached-denial", "operation-timeout"} {
			t.Run(mode, func(t *testing.T) { testProtectedPreviewReal(t, mode) })
		}
	})
}

// @spec system-sudo-refusal-reason
// @ac AC-05
func TestProtectedPreviewRealSudoPasswordRequired(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-05", func(t *testing.T) { testProtectedPreviewReal(t, "cached-password-required") })
}

// @spec api-remediation
// @ac AC-31
func TestProtectedPreviewTLSCancellation(t *testing.T) {
	t.Run("api-remediation/AC-31", func(t *testing.T) {
		for _, mode := range []string{"capture-canceled", "handshake-canceled", "admission-canceled", "tcp-canceled", "server-drain"} {
			t.Run(mode, func(t *testing.T) { testProtectedPreviewReal(t, mode) })
		}
	})
}

func testProtectedPreviewReal(t *testing.T, mode string) {
	t.Helper()
	_, pool, server := freshAPIServerWithHandles(t)
	host := seedHostForIntel(t, pool)
	id := seedPendingRemediation(t, pool, host, roleUserIDs[auth.RoleOpsLead], "sysctl-net-ipv4-ip-forward")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	enter := sync.OnceFunc(func() { close(entered) })
	var commands, authentications atomic.Int64
	launchAfterShutdown := make(chan struct{})
	launch := sync.OnceFunc(func() { close(launchAfterShutdown) })
	defer launch()
	shutting := make(chan struct{})
	if mode == "tcp-canceled" {
		raw, e := listener.(*net.TCPListener).SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		var listenErr error
		if e = raw.Control(func(fd uintptr) { listenErr = syscall.Listen(int(fd), 0) }); e != nil || listenErr != nil {
			t.Fatalf("bounded loopback backlog: %v %v", e, listenErr)
		}
		fill, e := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", listener.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = fill.Close(); _ = listener.Close() })
		probe, e := (&net.Dialer{Timeout: 50 * time.Millisecond}).DialContext(context.Background(), "tcp", listener.Addr().String())
		if probe != nil {
			_ = probe.Close()
		}
		if e == nil {
			t.Fatal("loopback backlog fixture did not block TCP setup")
		}
	} else if mode == "handshake-canceled" {
		joined := make(chan struct{})
		go func() {
			defer close(joined)
			connection, e := listener.Accept()
			if e != nil {
				return
			}
			defer connection.Close()
			enter()
			_, _ = io.Copy(io.Discard, connection)
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			select {
			case <-joined:
			case <-time.After(3 * time.Second):
				t.Error("handshake peer did not join")
			}
		})
	} else {
		peer := &gossh.Server{PasswordHandler: func(_ gossh.Context, password string) bool {
			authentications.Add(1)
			return password == "fixture-preview-password"
		}, Handler: func(s gossh.Session) {
			commands.Add(1)
			command := s.RawCommand()
			switch {
			case strings.Contains(command, "/usr/bin/id"):
				if mode == "server-drain" {
					enter()
					<-launchAfterShutdown
				}
				if mode == "command-lost" {
					_ = s.Close()
					return
				}
				if mode == "cached-denial" || mode == "cached-password-required" {
					_, _ = io.WriteString(s, "1000\n")
				} else {
					_, _ = io.WriteString(s, "0\n")
				}
			case command == "sysctl -n 'net.ipv4.ip_forward'":
				_, _ = io.WriteString(s, "0\n")
			case strings.HasPrefix(command, "if [ -e '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf'"):
				if mode == "capture-canceled" || mode == "server-drain" || mode == "operation-timeout" {
					enter()
					<-s.Context().Done()
					return
				}
				_, _ = io.WriteString(s, "__KENSA_ABSENT__")
			case mode == "cached-denial" && strings.HasPrefix(command, "'/usr/bin/sudo' '-n'") && strings.Contains(command, "sysctl -n"):
				_ = s.Exit(1)
				return
			case mode == "cached-password-required" && strings.HasPrefix(command, "'/usr/bin/sudo' '-n'") && strings.Contains(command, "sysctl -n"):
				_, _ = io.WriteString(s.Stderr(), "sudo: a password is required\n")
				_ = s.Exit(1)
				return
			default:
				t.Errorf("preview attempted mutation or unreviewed command: %q", command)
				_ = s.Exit(99)
				return
			}
			_ = s.Exit(0)
		}}
		joined := make(chan struct{})
		go func() { defer close(joined); _ = peer.Serve(listener) }()
		t.Cleanup(func() { _ = peer.Close(); _ = listener.Close(); <-joined })
	}
	key, err := secretkey.Active()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := key.Encrypt([]byte("fixture-preview-password"))
	if err != nil {
		t.Fatal(err)
	}
	credential := uuid.New()
	if _, err = pool.Exec(context.Background(), "UPDATE hosts SET ip_address='127.0.0.1',port=$2 WHERE id=$1", host, listener.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(context.Background(), `INSERT INTO credentials(id,scope,scope_id,name,username,auth_method,encrypted_password,created_by) VALUES($1,'host',$2,'preview','operator','password',$3,$4)`, credential, host, encrypted, roleUserIDs[auth.RoleOpsLead]); err != nil {
		t.Fatal(err)
	}
	lookup, stopLookup := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopLookup()
	module, err := exec.CommandContext(lookup, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
	if err != nil {
		t.Fatal(err)
	}
	process := server.handlers.protection
	deps := kensa.ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: systemconfig.NewStore(pool, nil), RulesDir: filepath.Join(strings.TrimSpace(string(module)), "rules")}
	if mode == "operation-timeout" {
		deps.PreviewCeiling = 13 * time.Second
	}
	reads, err := kensa.NewReadCoordinator(deps)
	if err != nil {
		t.Fatal(err)
	}
	_, preview, err := kensa.NewProductionReadFuncs(deps)
	if err != nil {
		t.Fatal(err)
	}
	outcome := make(chan error, 1)
	releaseRecord := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseRecord) })
	defer release()
	server.WithProtectedRemediationPlan(reads, func(ctx context.Context, op *kensa.ReadOperation) (*kensa.RemediationPlan, kensa.FailureReason, error) {
		plan, reason, e := preview(ctx, op)
		if e == nil {
			switch mode {
			case "endpoint-changed":
				_, e = pool.Exec(context.Background(), "UPDATE hosts SET port=port+1 WHERE id=$1", host)
			case "account-aba":
				_, e = pool.Exec(context.Background(), "UPDATE credentials SET username='changed' WHERE id=$1", credential)
				if e == nil {
					_, e = pool.Exec(context.Background(), "UPDATE credentials SET username='operator' WHERE id=$1", credential)
				}
			}
		}
		outcome <- e
		if mode == "server-drain" {
			<-releaseRecord
		}
		return plan, reason, e
	})
	var client *http.Client
	var baseURL string
	var stopServer context.CancelFunc
	var serverDone chan error
	if mode == "server-drain" {
		server.cfg.Server.Listen = "127.0.0.1:" + pickFreePort(t)
		server.cfg.Server.TLSCert, server.cfg.Server.TLSKey = mintSelfSignedCert(t, t.TempDir())
		server.srv.Addr = server.cfg.Server.Listen
		server.cm = newCertManager(server.cfg.Server.TLSCert, server.cfg.Server.TLSKey)
		server.srv.TLSConfig.GetCertificate = server.cm.getCertificate
		server.Routes().Get("/preview-ready", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		runCtx, stop := context.WithCancel(context.Background())
		stopServer = stop
		serverDone = make(chan error, 1)
		server.srv.RegisterOnShutdown(func() { close(shutting) })
		go func() { serverDone <- server.Run(runCtx) }()
		client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // local test certificate
		baseURL = "https://" + server.cfg.Server.Listen
		t.Cleanup(func() { release(); stop(); _ = server.srv.Close(); client.CloseIdleConnections() })
		ready := false
		for i := 0; i < 100; i++ {
			response, e := client.Get(baseURL + "/preview-ready")
			if e == nil {
				_ = response.Body.Close()
				ready = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !ready {
			t.Fatal("real server did not start")
		}
	} else {
		tlsServer := httptest.NewTLSServer(server.srv.Handler)
		defer tlsServer.Close()
		client, baseURL = tlsServer.Client(), tlsServer.URL
	}
	defer client.CloseIdleConnections()
	requestCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := asRole(t, http.MethodGet, baseURL+"/api/v1/remediation/requests/"+id.String()+"/plan", auth.RoleOpsLead, nil).WithContext(requestCtx)
	canceled := strings.HasSuffix(mode, "-canceled") || mode == "server-drain"
	var releaseAdmission func()
	if mode == "admission-canceled" {
		tx, e := pool.Begin(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		releaseAdmission = func() { _ = tx.Rollback(context.Background()) }
		defer releaseAdmission()
		if _, e = tx.Exec(context.Background(), "LOCK TABLE credprotect_submissions IN ACCESS EXCLUSIVE MODE"); e != nil {
			t.Fatal(e)
		}
	}
	if canceled {
		response := make(chan error, 1)
		go func() {
			r, e := client.Do(request)
			if r != nil {
				_ = r.Body.Close()
			}
			response <- e
		}()
		if mode == "tcp-canceled" {
			wait, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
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
					t.Fatal("preview never entered TCP SYN wait")
				case <-time.After(5 * time.Millisecond):
				}
			}
		}
		if mode == "admission-canceled" {
			wait, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			for {
				var waiting int
				e := pool.QueryRow(wait, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%credprotect_submissions%'").Scan(&waiting)
				if e != nil {
					t.Fatal(e)
				}
				if waiting > 0 {
					enter()
					break
				}
				select {
				case <-wait.Done():
					t.Fatal("preview did not wait on admission")
				case <-time.After(5 * time.Millisecond):
				}
			}
		}
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("preview did not reach cancellation boundary")
		}
		if mode == "server-drain" {
			stopServer()
			select {
			case <-shutting:
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown did not start")
			}
			// Start capture after shutdown so its own 30-second execution timeout
			// cannot win the earlier HTTP drain cutoff.
			time.Sleep(100 * time.Millisecond)
			launch()
			select {
			case e := <-outcome:
				if !errors.Is(e, context.Canceled) {
					t.Fatalf("drained preview identity: %v", e)
				}
			case e := <-serverDone:
				t.Fatalf("server returned before joining preview: %v", e)
			case <-time.After(35 * time.Second):
				t.Fatal("preview not canceled after shutdown grace")
			}
			select {
			case e := <-serverDone:
				t.Fatalf("server returned before preview recording: %v", e)
			default:
			}
			if !process.Status().Available {
				t.Fatal("protection closed before preview recording")
			}
			if e := pool.Ping(context.Background()); e != nil {
				t.Fatal(e)
			}
			release()
			select {
			case e := <-serverDone:
				if !errors.Is(e, context.DeadlineExceeded) {
					t.Fatalf("shutdown result: %v", e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("server did not join preview")
			}
			select {
			case <-response:
			case <-time.After(3 * time.Second):
				t.Fatal("HTTP client did not finish")
			}
		} else {
			cancel()
			select {
			case e := <-response:
				if !errors.Is(e, context.Canceled) {
					t.Fatalf("client cancel identity: %v", e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("client did not cancel")
			}
			select {
			case e := <-outcome:
				if !errors.Is(e, context.Canceled) {
					t.Fatalf("owned preview cancel identity: %v", e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("owned preview did not join cancellation")
			}
		}
		if releaseAdmission != nil {
			releaseAdmission()
		}
		if (mode == "handshake-canceled" || mode == "admission-canceled" || mode == "tcp-canceled") && (commands.Load() != 0 || authentications.Load() != 0) {
			t.Fatal("command launched after handshake cancel")
		}
		if (mode == "capture-canceled" || mode == "server-drain") && commands.Load() != 3 {
			t.Fatalf("later command after capture cancel: %d", commands.Load())
		}
	} else {
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if mode == "capture" {
			var plan api.RemediationPlan
			if err = json.Unmarshal(raw, &plan); err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusOK || plan.RuleId != "sysctl-net-ipv4-ip-forward" || plan.Before == nil || len(*plan.Before) == 0 || len(plan.Steps) == 0 {
				t.Fatalf("capture status=%d body=%s", response.StatusCode, raw)
			}
		} else if mode == "operation-timeout" {
			if response.StatusCode != http.StatusGatewayTimeout || !strings.Contains(string(raw), "timeout") {
				t.Fatalf("operation deadline status=%d body=%s", response.StatusCode, raw)
			}
		} else if mode == "command-lost" {
			if response.StatusCode != http.StatusBadGateway || !strings.Contains(string(raw), "execution_not_established") {
				t.Fatalf("lost command status=%d body=%s", response.StatusCode, raw)
			}
		} else if mode == "cached-denial" {
			// No marker and exit 1: sudo refused before the command ran.
			if response.StatusCode != http.StatusBadGateway || !strings.Contains(string(raw), `"reason":"sudo_refused"`) {
				t.Fatalf("cached denial status=%d body=%s", response.StatusCode, raw)
			}
		} else if mode == "cached-password-required" {
			if response.StatusCode != http.StatusBadGateway || !strings.Contains(string(raw), `"reason":"sudo_password_required"`) || strings.Contains(string(raw), "a password is required") {
				t.Fatalf("cached password required status=%d body=%s", response.StatusCode, raw)
			}
		} else if response.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "account_changed") {
			t.Fatalf("stale preview status=%d body=%s", response.StatusCode, raw)
		}
		expectedCommands := int64(3)
		if mode == "command-lost" {
			expectedCommands = 1
		} else if mode == "cached-denial" || mode == "cached-password-required" {
			expectedCommands = 2
		}
		if commands.Load() != expectedCommands || authentications.Load() != 1 {
			t.Fatalf("unexpected execution commands=%d authentications=%d", commands.Load(), authentications.Load())
		}
	}
	if !process.Status().Available {
		t.Fatal("preview closed protection resources")
	}
	var held, unsettled int
	if err = pool.QueryRow(context.Background(), "SELECT count(*) FILTER(WHERE slot_held),count(*) FILTER(WHERE outcome_at IS NULL) FROM credprotect_submissions WHERE host_id=$1", host).Scan(&held, &unsettled); err != nil {
		t.Fatal(err)
	}
	if held != 0 || unsettled != 0 {
		t.Fatalf("preview left unsettled submissions: slots=%d unresolved=%d", held, unsettled)
	}
}
