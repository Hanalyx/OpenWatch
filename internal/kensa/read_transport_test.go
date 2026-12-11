package kensa

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type ownedReadFixture struct {
	pool           *pgxpool.Pool
	coordinator    *ReadCoordinator
	host           uuid.UUID
	auth, commands atomic.Int64
}

func requiredReadCorpus(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, e := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(strings.TrimSpace(string(raw)), "rules")
	if _, e = os.Stat(dir); e != nil {
		t.Fatal(e)
	}
	return dir
}
func newOwnedReadFixture(t *testing.T) *ownedReadFixture {
	return newOwnedReadHandlerFixture(t, nil)
}
func newOwnedReadHandlerFixture(t *testing.T, handler func(gossh.Session)) *ownedReadFixture {
	t.Helper()
	f := &ownedReadFixture{pool: dbtest.FreshPool(t)}
	ctx := context.Background()
	keyBytes := make([]byte, secretkey.KeySize)
	if _, e := rand.Read(keyBytes); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "key")
	if e := os.WriteFile(path, keyBytes, 0600); e != nil {
		t.Fatal(e)
	}
	if e := secretkey.LoadFromFile(path); e != nil {
		t.Fatal(e)
	}
	key, e := secretkey.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	process, e := credprotect.StartProcess(ctx, f.pool, key)
	if process != nil {
		t.Cleanup(process.Close)
	}
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	server := &gossh.Server{PasswordHandler: func(_ gossh.Context, password string) bool {
		f.auth.Add(1)
		return password == "fixture-kensa-password"
	}, Handler: func(s gossh.Session) {
		f.commands.Add(1)
		if handler != nil {
			handler(s)
			return
		}
		_, _ = io.Copy(io.Discard, s)
		_, _ = io.WriteString(s, "0\n")
		_ = s.Exit(0)
	}}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close(); <-done })
	owner, id := uuid.New(), uuid.New()
	f.host = uuid.New()
	encrypted, e := key.Encrypt([]byte("fixture-kensa-password"))
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,username,email,password_hash) VALUES($1,'kensa-reader','kensa-reader@example.test','fixture')`, []any{owner}},
		{`INSERT INTO hosts(id,hostname,ip_address,port,created_by) VALUES($1,'kensa-read','127.0.0.1',$2,$3)`, []any{f.host, listener.Addr().(*net.TCPAddr).Port, owner}},
		{`INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,created_by,is_default) VALUES($1,'system','kensa-read','ops','password',$2,$3,true)`, []any{id, encrypted, owner}},
	} {
		if _, e = f.pool.Exec(ctx, q.sql, q.args...); e != nil {
			t.Fatal(e)
		}
	}
	f.coordinator, e = NewReadCoordinator(ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(f.pool), HostKeyMode: owssh.ModeTOFU, Policy: &readPolicy{}, RulesDir: requiredReadCorpus(t)})
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *ownedReadFixture) begin(t *testing.T, kind ReadKind) *ReadOperation {
	t.Helper()
	b, e := credprotect.NewReadBudget(context.Background(), time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	r := ReadRequest{ID: uuid.New(), HostID: f.host, Kind: kind, PolicyVersion: "fixture"}
	if kind == ScanRead {
		r.Lease = queue.Lease{JobID: r.ID, Token: uuid.New()}
	} else {
		r.RuleID = "sysctl-net-ipv4-ip-forward"
	}
	op, e := f.coordinator.BeginWithBudget(context.Background(), r, b)
	if op != nil {
		t.Cleanup(func() { _ = op.Close() })
	} else {
		t.Cleanup(b.Close)
	}
	if e != nil {
		t.Fatal(e)
	}
	return op
}

// @spec system-ssh-connectivity
// @ac AC-68
func TestKensaOwnedFactoryIdentity(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-68", func(t *testing.T) {
		for _, kind := range []ReadKind{ScanRead, PreviewRead} {
			t.Run(fmt.Sprint(kind), func(t *testing.T) {
				f := newOwnedReadFixture(t)
				for _, change := range []func(*kensaapi.HostConfig){
					func(h *kensaapi.HostConfig) { h.Hostname = "192.0.2.1" }, func(h *kensaapi.HostConfig) { h.Port++ }, func(h *kensaapi.HostConfig) { h.User = "root" }, func(h *kensaapi.HostConfig) { h.FleetID = uuid.NewString() }, func(h *kensaapi.HostConfig) { h.KeyPath = "/untrusted/key" }, func(h *kensaapi.HostConfig) { h.Password = "untrusted" }, func(h *kensaapi.HostConfig) { h.SudoPassword = "untrusted" }, func(h *kensaapi.HostConfig) { h.Sudo = false }, func(h *kensaapi.HostConfig) { h.StrictHostKeys = true }, func(h *kensaapi.HostConfig) { h.Capabilities = kensaapi.CapabilitySet{"aide": true} },
				} {
					op := f.begin(t, kind)
					factory, e := newReadFactory(op)
					if e != nil {
						t.Fatal(e)
					}
					host := op.hostConfig()
					change(&host)
					client, e := factory.Connect(context.Background(), host)
					if e == nil || client != nil || f.auth.Load() != 0 {
						t.Fatal("conflicting HostConfig reached authentication", e)
					}
					if _, e = factory.Connect(context.Background(), op.hostConfig()); e == nil || f.auth.Load() != 0 {
						t.Fatal("failed operation reused", e)
					}
				}
				op := f.begin(t, kind)
				factory, e := newReadFactory(op)
				if e != nil {
					t.Fatal(e)
				}
				client, e := factory.Connect(context.Background(), op.hostConfig())
				if e != nil {
					t.Fatal("owned connection control", e)
				}
				if f.auth.Load() != 1 {
					t.Fatal("login replayed", f.auth.Load())
				}
				if _, e = factory.Connect(context.Background(), op.hostConfig()); e == nil || f.auth.Load() != 1 {
					t.Fatal("factory reconnected", e)
				}
				if e = client.Close(); e != nil {
					t.Fatal(e)
				}
				if e = client.Close(); e != nil {
					t.Fatal("close not idempotent", e)
				}
			})
		}
	})
}

// @spec system-kensa-executor
// @ac AC-28
func TestKensaOwnedFactoryRefusesFileTransfer(t *testing.T) {
	t.Run("system-kensa-executor/AC-28", func(t *testing.T) {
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
		if e = client.Put(context.Background(), "local", "remote", 0600); e == nil {
			t.Fatal("preview upload allowed")
		}
		if e = client.Get(context.Background(), "remote", "local"); e == nil {
			t.Fatal("preview download allowed")
		}
		if client.ControlChannelSensitive() {
			t.Fatal("read transport exposes mutation mode")
		}
		if f.commands.Load() != 0 {
			t.Fatal("file operation reached target")
		}
		_, e = op.Finish()
		if e == nil {
			t.Fatal("file-transfer refusal not latched")
		}
	})
}
