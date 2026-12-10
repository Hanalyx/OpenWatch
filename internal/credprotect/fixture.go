//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// pw is a password secret whose identifier is n repeated, under key k1.
// fixtureKeyring is the real fingerprint keyring the current fixture
// built: two keys, the first current, as after a fingerprint-key rotation.
// The tests in this package do not run in parallel.
var fixtureKeyring testKeyring

var owner Owner

type fixture struct {
	t         *testing.T
	pool      *pgxpool.Pool
	store     *fixtureStore
	prepareMu sync.Mutex
	prepared  map[string]PreparedAuthentication
	subAuth   map[uuid.UUID]PreparedAuthentication
	dekPath   string
	clock     *fakeClock
	procs     *fakeProcs
	user      uuid.UUID
}

type testKeyring struct {
	keyring  fingerprint.Keyring
	wrapper  *secretkey.Key
	current  string // the current key's id
	previous string // the other key's id
}

// fakeClock is a controlled time source.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

// fakeProcs is a controlled process table: machine m1, with the PIDs in
// alive running.
type fakeProcs struct {
	mu       sync.Mutex
	alive    map[int]string
	identity *Owner
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := dbtest.FreshPool(t)
	ctx := context.Background()
	fixtureKeyring = newTestKeyring(t, pool)
	f := &fixture{
		t:     t,
		pool:  pool,
		clock: &fakeClock{t: time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)},
		procs: &fakeProcs{alive: map[int]string{4242: "100"}},
	}
	f.prepared = make(map[string]PreparedAuthentication)
	f.subAuth = make(map[uuid.UUID]PreparedAuthentication)
	rawDEK := make([]byte, secretkey.KeySize)
	if _, err := rand.Read(rawDEK); err != nil {
		t.Fatal(err)
	}
	f.dekPath = filepath.Join(t.TempDir(), "fixture-dek")
	if err := os.WriteFile(f.dekPath, rawDEK, 0600); err != nil {
		t.Fatal(err)
	}
	if err := secretkey.LoadFromFile(f.dekPath); err != nil {
		t.Fatal(err)
	}
	f.store = fixtureView(New(pool, WithClock(f.clock), WithProcesses(f.procs)), f)
	var err error
	owner, err = f.store.RegisterOwner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.user = uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, $4)`,
		f.user, "cp-"+f.user.String(), f.user.String()+"@example.com", "argon2id$dummy"); err != nil { // pragma: allowlist secret
		t.Fatalf("seed user: %v", err)
	}
	return f
}

func (f *fixture) host() uuid.UUID {
	f.t.Helper()
	id := uuid.Must(uuid.NewV7())
	if _, err := f.pool.Exec(context.Background(),
		`INSERT INTO hosts (id, hostname, ip_address, created_by) VALUES ($1, $2, '192.0.2.10'::inet, $3)`,
		id, "host-"+id.String(), f.user); err != nil {
		f.t.Fatalf("seed host: %v", err)
	}
	return id
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newTestKeyring returns the fixture keyring: built through fingerprint.Load
// on first use (one key, then a second added as a rotation would add it,
// then loaded again so the snapshot covers both), and restored row for row
// afterwards. Identifiers in the tests are arbitrary bytes under these real
// key ids.
func newTestKeyring(t *testing.T, pool *pgxpool.Pool) testKeyring {
	t.Helper()
	ctx := context.Background()
	if builtKeyring != nil {
		for _, q := range []string{`TRUNCATE credprotect_fingerprint_keys`, `DELETE FROM credprotect_keyring`} {
			if _, err := pool.Exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		for _, r := range builtKeyring.rows {
			if _, err := pool.Exec(ctx, `INSERT INTO credprotect_fingerprint_keys (id, wrapped, is_current, created_at)
				VALUES ($1, $2, $3, $4)`, r...); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := pool.Exec(ctx, `INSERT INTO credprotect_keyring (singleton, initialized_at, generation)
			VALUES (true, now(), $1)`, builtKeyring.generation); err != nil {
			t.Fatal(err)
		}
		return builtKeyring.ring
	}
	for _, q := range []string{
		`TRUNCATE credprotect_fingerprint_keys`,
		`DELETE FROM credprotect_keyring`,
		`INSERT INTO credprotect_keyring (singleton) VALUES (true)`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	raw := make([]byte, secretkey.KeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "credential.key")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := secretkey.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := fingerprint.Load(ctx, pool, w, time.Now())
	if err != nil {
		t.Fatalf("load keyring: %v", err)
	}
	material := make([]byte, fingerprint.KeySize)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	wrapped, err := w.Encrypt(material)
	if err != nil {
		t.Fatal(err)
	}
	second := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(ctx, `INSERT INTO credprotect_fingerprint_keys (id, wrapped, is_current, created_at)
		VALUES ($1, $2, false, now())`, second, wrapped); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE credprotect_keyring SET generation = generation + 1`); err != nil {
		t.Fatal(err)
	}
	kr, err := fingerprint.Load(ctx, pool, w, time.Now())
	if err != nil {
		t.Fatalf("reload keyring: %v", err)
	}
	ring := testKeyring{keyring: kr, wrapper: w, current: first.KeyIDs()[0], previous: second.String()}
	rows, err := pool.Query(ctx, `SELECT id, wrapped, is_current, created_at FROM credprotect_fingerprint_keys`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	built := &struct {
		ring       testKeyring
		rows       [][]any
		generation int64
	}{ring: ring, generation: kr.Generation}
	for rows.Next() {
		var id uuid.UUID
		var wrappedKey []byte
		var current bool
		var created time.Time
		if err := rows.Scan(&id, &wrappedKey, &current, &created); err != nil {
			t.Fatal(err)
		}
		built.rows = append(built.rows, []any{id, wrappedKey, current, created})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	builtKeyring = built
	return ring
}

// builtKeyring is the keyring the first fixture built, and its rows, so
// every later fixture can restore the identical keyring. Its snapshot then
// stays the same, and a secret a test built before its fixture still names
// the keyring that fixture holds.
var builtKeyring *struct {
	ring       testKeyring
	rows       [][]any
	generation int64
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (p *fakeProcs) Self() (Owner, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.identity != nil {
		return *p.identity, nil
	}
	return Owner{Machine: "m1", BootID: "b1", PIDNamespace: "pid:[1]", PID: 4242, Start: "100"}, nil
}

func (p *fakeProcs) Alive(pid int, start string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.alive[pid]
	return ok && s == start, nil
}

func (p *fakeProcs) kill(pid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.alive, pid)
}
