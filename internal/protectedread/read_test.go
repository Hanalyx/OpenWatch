package protectedread_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pr "github.com/Hanalyx/openwatch/internal/protectedread"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type forbiddenPolicy struct{ calls atomic.Int64 }

func (p *forbiddenPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	p.calls.Add(1)
	return systemconfig.SecurityConfig{AllowCredentialSudoPassword: true}, nil
}

// @spec system-liveness-loop
// @ac AC-37
// @spec system-ssh-connectivity
// @ac AC-18
func TestReadLivenessCachedOnly(t *testing.T) {
	t.Run("system-liveness-loop/AC-37", func(t *testing.T) {
		t.Run("system-ssh-connectivity/AC-18", func(t *testing.T) {
			for _, status := range []int{0, 1} {
				t.Run(fmt.Sprint(status), func(t *testing.T) {
					f := newReadFixture(t, status, "1001\n", "ops")
					p, pool, host, credential, service := f.process, f.pool, f.host, f.credential, f.service
					execs, stdinBytes, commands, policy := f.execs, f.stdinBytes, f.commands, f.policy
					_ = pool
					origin, err := p.Observations().CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: host, CredentialID: credential, Consumer: credprotect.ObservationScheduled})
					if err != nil {
						t.Fatal(err)
					}
					budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
					if err != nil {
						t.Fatal(err)
					}
					defer budget.Close()
					op, login, err := service.Begin(context.Background(), pr.Request{Origin: origin, Consumer: pr.Liveness, NetworkTimeout: 3 * time.Second, Budget: budget})
					if err != nil {
						t.Fatal(err)
					}
					defer op.Close()
					if len(login.Attempts) != 1 || !login.Attempts[0].Result.Reserved || !login.Attempts[0].Result.Settled.Released {
						t.Fatal("login settlement omitted")
					}
					if _, err = op.Read(context.Background(), pr.CommandID(65535)); err == nil || execs.Load() != 0 {
						t.Fatal("unknown command launched")
					}
					observed, err := op.Read(context.Background(), pr.PrivilegeTrue)
					if status == 0 {
						if err != nil || observed.Evaluation != credprotect.ObservationEvaluated || observed.Sudo == nil || observed.Sudo.Command.ExitStatus == nil || *observed.Sudo.Command.ExitStatus != 0 || observed.ObservedAt == nil {
							t.Fatal("cached success not observed", err)
						}
					} else {
						if observed.Evaluation != credprotect.ObservationNotEvaluated || observed.ObservedAt != nil || observed.Reason == "" {
							t.Fatal("nonzero cached command claimed an observation", err)
						}
					}
					if observed.Origin.Provenance() != origin.Provenance() {
						t.Fatal("observation replaced origin")
					}
					if execs.Load() != 1 || stdinBytes.Load() != 0 || policy.calls.Load() != 0 {
						t.Fatal("cached-only operation used policy, replay or stdin")
					}
					command := <-commands
					if strings.Contains(command, "-S") || !strings.Contains(command, "-n") || !strings.Contains(command, "/usr/bin/true") {
						t.Fatal("unexpected cached sentinel", command)
					}
					if err = op.Close(); err != nil {
						t.Fatal(err)
					}
					if _, err = op.Read(context.Background(), pr.PrivilegeTrue); err == nil || execs.Load() != 1 {
						t.Fatal("closed operation reused")
					}
				})
			}
		})
	})
}

type liveReadFixture struct {
	pool              *pgxpool.Pool
	process           *credprotect.Process
	host, credential  uuid.UUID
	service           *pr.Service
	execs, stdinBytes *atomic.Int64
	commands          chan string
	policy            *forbiddenPolicy
}

func newReadFixture(t *testing.T, status int, uid, username string, outputs ...func(string) (string, int)) *liveReadFixture {
	t.Helper()
	pool := dbtest.FreshPool(t)
	keyBytes := make([]byte, secretkey.KeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyPath, keyBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := secretkey.LoadFromFile(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := secretkey.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	p, err := credprotect.StartProcess(context.Background(), pool, key)
	if p != nil {
		t.Cleanup(p.Close)
	}
	if err != nil {
		t.Fatal(err)
	}
	var execs, stdinBytes atomic.Int64
	commands := make(chan string, 128)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &gossh.Server{PasswordHandler: func(_ gossh.Context, password string) bool { return password == "fixture-read-password" }, Handler: func(s gossh.Session) {
		execs.Add(1)
		select {
		case commands <- s.RawCommand():
		default:
			t.Error("fixture command log capacity exceeded")
			_ = s.Exit(255)
			return
		}
		raw, _ := io.ReadAll(s)
		stdinBytes.Add(int64(len(raw)))
		if strings.Contains(s.RawCommand(), "/usr/bin/id") {
			_, _ = io.WriteString(s, uid)
			_ = s.Exit(0)
		} else {
			if len(outputs) > 0 {
				text, code := outputs[0](s.RawCommand())
				// A "stderr:" prefix sends the rest to stderr, as sudo does.
				if rest, ok := strings.CutPrefix(text, "stderr:"); ok {
					_, _ = io.WriteString(s.Stderr(), rest)
				} else {
					_, _ = io.WriteString(s, text)
				}
				_ = s.Exit(code)
			} else {
				_ = s.Exit(status)
			}
		}
	}}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close(); <-done })
	user, host, credential := uuid.New(), uuid.New(), uuid.New()
	encrypted, err := key.Encrypt([]byte("fixture-read-password"))
	if err != nil {
		t.Fatal(err)
	}
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, []any{user, "reader-" + user.String(), user.String() + "@example.com"}},
		{`INSERT INTO hosts(id,hostname,ip_address,port,created_by) VALUES($1,'read-host','127.0.0.1',$2,$3)`, []any{host, listener.Addr().(*net.TCPAddr).Port, user}},
		{`INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,is_active,created_by) VALUES($1,'system','read-credential',$4,'password',$2,true,$3)`, []any{credential, encrypted, user, username}},
	}
	for _, q := range statements {
		if _, err = pool.Exec(context.Background(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	policy := &forbiddenPolicy{}
	service, err := pr.New(pr.Dependencies{Process: p, Observations: p.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}

	return &liveReadFixture{pool: pool, process: p, host: host, credential: credential, service: service, execs: &execs, stdinBytes: &stdinBytes, commands: commands, policy: policy}
}

// @spec system-ssh-connectivity
// @ac AC-67
func TestReadRootSelectionBeforeLaunch(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-67", func(t *testing.T) {
		for _, tc := range []struct {
			name, uid, username string
			wantSudo            bool
			wantExecs           int
		}{
			{"effective_root", "0\n", "ops", false, 2},
			{"display_root_is_not_root", "1001\n", "root", true, 2},
			{"invalid_uid", "root\n", "root", false, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newReadFixture(t, 1, tc.uid, tc.username)
				origin, err := f.process.Observations().CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: f.host, CredentialID: f.credential, Consumer: credprotect.ObservationCollector})
				if err != nil {
					t.Fatal(err)
				}
				budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				defer budget.Close()
				op, _, err := f.service.Begin(context.Background(), pr.Request{Origin: origin, Consumer: pr.Collector, NetworkTimeout: 3 * time.Second, Budget: budget})
				if err != nil {
					t.Fatal(err)
				}
				defer op.Close()
				result, _ := op.Read(context.Background(), pr.Shadow)
				if f.execs.Load() != int64(tc.wantExecs) || f.stdinBytes.Load() != 0 {
					t.Fatal("privileged read replayed, sent a password or inferred UID")
				}
				if tc.wantSudo && result.Sudo == nil {
					t.Fatal("non-root skipped sudo")
				}
				if !tc.wantSudo && tc.wantExecs == 2 && result.Plain == nil {
					t.Fatal("effective root did not use exact plain read")
				}
				if tc.wantExecs == 1 && (result.Plain != nil || result.Sudo != nil || result.Evaluation != credprotect.ObservationNotEvaluated) {
					t.Fatal("invalid UID launched a privileged read")
				}
				for range tc.wantExecs {
					cmd := <-f.commands
					if strings.Contains(cmd, "-S") {
						t.Fatal("missing profile allowed password mode")
					}
				}
			})
		}
	})
}
