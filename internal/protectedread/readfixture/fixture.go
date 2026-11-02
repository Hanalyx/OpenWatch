// Package readfixture provides real protected SSH composition for application tests.
// Production entry points do not import this package.
package readfixture

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Policy struct {
	Calls atomic.Int64
	Allow bool
}

func (p *Policy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	p.Calls.Add(1)
	return systemconfig.SecurityConfig{AllowCredentialSudoPassword: p.Allow}, nil
}

type Fixture struct {
	Pool                               *pgxpool.Pool
	Host, Credential                   uuid.UUID
	Process                            *credprotect.Process
	Reads                              *protectedread.Service
	Policy                             *Policy
	Execs, Authentications, StdinBytes atomic.Int64
	Commands                           chan string
	CloseTransport                     func()
}

// New seeds an owned test database and connects real Store, process and adapter.
func New(t *testing.T, handler func(gossh.Session)) *Fixture {
	return newFixture(t, handler, nil, false)
}

// NewWithAuthBarrier pauses the real server's authentication callback for race tests.
func NewWithAuthBarrier(t *testing.T, handler func(gossh.Session), barrier func(gossh.Context)) *Fixture {
	return newFixture(t, handler, barrier, false)
}

// NewStreaming lets a prompt fixture read its own counted stdin. It changes no
// connector, process, policy or database behavior.
func NewStreaming(t *testing.T, handler func(gossh.Session)) *Fixture {
	return newFixture(t, handler, nil, true)
}
func newFixture(t *testing.T, handler func(gossh.Session), barrier func(gossh.Context), streaming bool) *Fixture {
	t.Helper()
	pool := dbtest.FreshPool(t)
	if err := secretkey.SetEphemeral(); err != nil {
		t.Fatal(err)
	}
	key, err := secretkey.Active()
	if err != nil {
		t.Fatal(err)
	}
	user, host, credential := uuid.New(), uuid.New(), uuid.New()
	encrypted, err := key.Encrypt([]byte("protected-fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, []any{user, user.String(), user.String() + "@example.test"}},
		{`INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'read-fixture','127.0.0.1',$2)`, []any{host, user}},
		{`INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,is_active,is_default,created_by) VALUES($1,'system','read-fixture','ops','password',$2,true,true,$3)`, []any{credential, encrypted, user}},
	} {
		if _, err = pool.Exec(context.Background(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	return attach(t, pool, host, credential, handler, barrier, streaming)
}

// Attach changes only a test host's endpoint and starts a joined SSH fixture.
// The selected credential must use the active test key; a random nonsecret fixture
// password is encrypted before the protected connector reads it from the Store.
func Attach(t *testing.T, pool *pgxpool.Pool, host, credential uuid.UUID, handler func(gossh.Session)) *Fixture {
	return attach(t, pool, host, credential, handler, nil, false)
}

// AttachWithAuthBarrier adds a joined authentication barrier to the existing
// owned SSH fixture. It changes no reservation, fence or settlement behavior.
func AttachWithAuthBarrier(t *testing.T, pool *pgxpool.Pool, host, credential uuid.UUID, handler func(gossh.Session), barrier func(gossh.Context)) *Fixture {
	return attach(t, pool, host, credential, handler, barrier, false)
}
func attach(t *testing.T, pool *pgxpool.Pool, host, credential uuid.UUID, handler func(gossh.Session), barrier func(gossh.Context), streaming bool) *Fixture {
	t.Helper()
	key, err := secretkey.Active()
	if err != nil {
		t.Fatal(err)
	}
	f := &Fixture{Pool: pool, Host: host, Credential: credential, Commands: make(chan string, 512), Policy: &Policy{Allow: true}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	password := uuid.NewString()
	encrypted, err := key.Encrypt([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(context.Background(), `UPDATE credentials SET auth_method='password',encrypted_password=$2 WHERE id=$1`, credential, encrypted); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(context.Background(), `UPDATE hosts SET ip_address='127.0.0.1',port=$2 WHERE id=$1`, host, listener.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	server := &gossh.Server{PasswordHandler: func(ctx gossh.Context, p string) bool {
		f.Authentications.Add(1)
		if barrier != nil {
			barrier(ctx)
		}
		return p == password
	}, Handler: func(s gossh.Session) {
		f.Execs.Add(1)
		select {
		case f.Commands <- s.RawCommand():
		default:
			t.Error("command fixture overflow")
			_ = s.Exit(255)
			return
		}
		if streaming {
			handler(&countedSession{Session: s, bytes: &f.StdinBytes})
			return
		}
		raw, _ := io.ReadAll(s)
		f.StdinBytes.Add(int64(len(raw)))
		handler(s)
	}}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	f.CloseTransport = func() { _ = server.Close(); _ = listener.Close(); <-done }
	t.Cleanup(f.CloseTransport)
	f.Process, err = credprotect.StartProcess(context.Background(), pool, key)
	if f.Process != nil {
		t.Cleanup(f.Process.Close)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.Reads, err = protectedread.New(protectedread.Dependencies{Process: f.Process, Observations: f.Process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: f.Policy})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// countedSession changes only accounting at the fixture's input boundary.
type countedSession struct {
	gossh.Session
	bytes *atomic.Int64
}

func (s *countedSession) Read(p []byte) (int, error) {
	n, e := s.Session.Read(p)
	s.bytes.Add(int64(n))
	return n, e
}
