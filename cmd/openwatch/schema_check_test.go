// @spec system-schema-version-gate
//
// Schema version gate tests (CP bugs/OW-OW-219). serve and the dedicated
// worker are started as separate processes, re-execs of this test binary
// that call run() exactly as main does, against this package's isolated
// database. Skipped without OPENWATCH_TEST_DSN.

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
)

const (
	schemaChildEnv  = "OPENWATCH_SCHEMA_GATE_CHILD"
	schemaChildArgs = "OPENWATCH_SCHEMA_GATE_ARGS"
	// How long a refusing process may take to exit. A process that is still
	// running after this has started, which is the failure.
	refuseWithin = 20 * time.Second
)

// TestMain runs openwatch itself when this binary is started as a child by
// the TestSchemaGate_ tests, and the tests otherwise. The child body is not a
// test, so a normal run reports no skipped test (ci-strict counts a skip as
// not run).
func TestMain(m *testing.M) {
	if os.Getenv(schemaChildEnv) != "" {
		os.Exit(run(strings.Split(os.Getenv(schemaChildArgs), "\x1f"), os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// newestEmbedded returns the newest migration version embedded in this
// binary, read from the filenames independently of the code under test.
func newestEmbedded(t *testing.T) int64 {
	t.Helper()
	names, err := migrations.List()
	if err != nil {
		t.Fatal(err)
	}
	var newest int64
	for _, n := range names {
		if !strings.HasSuffix(n, ".sql") {
			continue
		}
		v, err := goose.NumericComponent(n)
		if err != nil {
			t.Fatalf("migration %s: %v", n, err)
		}
		if v > newest {
			newest = v
		}
	}
	if newest == 0 {
		t.Fatal("no embedded migrations found")
	}
	return newest
}

type gateEnv struct {
	dsn    string
	pool   *pgxpool.Pool
	config string
	listen string
	newest int64
	rules  string
}

func newGateEnv(t *testing.T) *gateEnv {
	t.Helper()
	dir := t.TempDir()
	return newGateEnvWithKey(t, filepath.Join(dir, "absent-evidence.key"), filepath.Join(dir, "absent-evidence-public"))
}

// newGateEnvWithKey is newGateEnv with the evidence signing key file and
// public key directory the child's config names (api-health AC-07 boots
// serve with a usable key, so remediation composes as far as Kensa's store).
func newGateEnvWithKey(t *testing.T, evidenceKey, evidencePublicDir string) *gateEnv {
	t.Helper()
	dsn := dbtest.DSN(t)
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeSelfSignedTLS(t, cert, key)
	jwt := filepath.Join(dir, "jwt_private.pem")
	writeRSAKey(t, jwt)
	dek := filepath.Join(dir, "credential.key")
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dek, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	listen := freeAddr(t)
	cfg := fmt.Sprintf(`[server]
listen = %q
tls_cert = %q
tls_key = %q

[database]
dsn = %q
max_connections = 4

[logging]
level = "info"

[identity]
jwt_private_key = %q
credential_key_file = %q

[kensa]
evidence_signing_key_file = %q
evidence_public_key_dir = %q
`, listen, cert, key, dsn, jwt, dek, evidenceKey, evidencePublicDir)
	cfgPath := filepath.Join(dir, "openwatch.toml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	// One fixture rule, so the worker's Kensa wiring loads and a worker that
	// passes the gate keeps running.
	rules, err := filepath.Abs(filepath.Join("..", "..", "internal", "kensa", "testdata", "evidencekey"))
	if err != nil {
		t.Fatal(err)
	}
	return &gateEnv{dsn: dsn, pool: pool, config: cfgPath, listen: listen, newest: newestEmbedded(t), rules: rules}
}

// start runs `openwatch --config <cfg> <subcommand>` as a child process.
// extraEnv entries come last, so one overrides a default here (os/exec keeps
// the last value of a duplicate key).
func (e *gateEnv) start(t *testing.T, subcommand string, extraEnv ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	cmd := e.command(t, subcommand, &out, extraEnv...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, &out
}

// command is start without starting: the child's output goes to out, which
// the caller may read while the child runs if out is safe for that.
func (e *gateEnv) command(t *testing.T, subcommand string, out io.Writer, extraEnv ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Dir = t.TempDir()
	env := []string{}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "OPENWATCH_") || strings.HasPrefix(kv, "OPENWATCH_TEST_DSN=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(env,
		schemaChildEnv+"=1",
		schemaChildArgs+"="+strings.Join([]string{"--config", e.config, subcommand}, "\x1f"),
		"OPENWATCH_KENSA_STORE_PATH="+filepath.Join(cmd.Dir, "remediation.db"),
		"OPENWATCH_KENSA_RULES_DIR="+e.rules,
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	return cmd
}

// waitExit waits for the child to exit by itself and returns its exit code.
// A child still running at the deadline has started: it is stopped, and
// reported as a failure, and the caller's other checks still run.
func waitExit(t *testing.T, cmd *exec.Cmd, out *bytes.Buffer, what string) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		return cmd.ProcessState.ExitCode()
	case <-time.After(refuseWithin):
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		t.Errorf("%s was still running after %s; it must refuse to start", what, refuseWithin)
		return 0
	}
}

// setVersion makes goose_db_version report want as the current version, the
// way goose itself records it, and restores the table afterwards.
func (e *gateEnv) setVersion(t *testing.T, want int64) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS _gate_goose_saved AS SELECT * FROM goose_db_version`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		if _, err := e.pool.Exec(ctx, `DELETE FROM goose_db_version`); err != nil {
			t.Errorf("restore goose_db_version: %v", err)
			return
		}
		if _, err := e.pool.Exec(ctx, `INSERT INTO goose_db_version SELECT * FROM _gate_goose_saved`); err != nil {
			t.Errorf("restore goose_db_version: %v", err)
			return
		}
		_, _ = e.pool.Exec(ctx, `DROP TABLE _gate_goose_saved`)
	})
	switch {
	case want < e.newest:
		// goose down deletes the rows of the versions it rolls back.
		if _, err := e.pool.Exec(ctx, `DELETE FROM goose_db_version WHERE version_id > $1`, want); err != nil {
			t.Fatal(err)
		}
	case want > e.newest:
		// A newer binary migrated this database.
		if _, err := e.pool.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, want); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *gateEnv) countStartupAudits(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = 'system.startup'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *gateEnv) watermarkRows(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM license_clock_watermark`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// seedProbeHost adds a host whose address is a local listener, so a serve
// that boots its liveness loop connects to it. It returns the count of
// accepted connections.
func (e *gateEnv) seedProbeHost(t *testing.T) *atomic.Int64 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	ctx := context.Background()
	userID, hostID := uuid.New(), uuid.New()
	if _, err := e.pool.Exec(ctx,
		`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'x')`,
		userID, "gate-"+userID.String()[:8], "gate-"+userID.String()[:8]+"@example.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx,
		`INSERT INTO hosts (id, hostname, ip_address, port, created_by) VALUES ($1, $2, '127.0.0.1'::inet, $3, $4)`,
		hostID, "gate-"+hostID.String()[:8], port, userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = e.pool.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, hostID)
		_, _ = e.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	return &accepted
}

// @ac AC-01
// @ac AC-02
// @ac AC-03
// @ac AC-04
// A process started against a schema older or newer than the binary's
// newest migration exits non-zero before it writes or contacts anything,
// and says which way the schema differs and what to do.
func TestSchemaGate_RefusesMismatchedSchema(t *testing.T) {
	e := newGateEnv(t)
	const (
		behind = "openwatch %[3]s: database schema is at %[1]d, this binary needs %[2]d; run openwatch migrate"
		ahead  = "openwatch %[3]s: database schema is at %[1]d, newer than this binary (%[2]d); migrations are forward-only, so install the openwatch release that migrated this database"
	)
	t.Run("system-schema-version-gate/AC-01", func(t *testing.T) { e.assertRefuses(t, "serve", -1, behind) })
	t.Run("system-schema-version-gate/AC-02", func(t *testing.T) { e.assertRefuses(t, "serve", +1, ahead) })
	t.Run("system-schema-version-gate/AC-03", func(t *testing.T) { e.assertRefuses(t, "worker", -1, behind) })
	t.Run("system-schema-version-gate/AC-04", func(t *testing.T) { e.assertRefuses(t, "worker", +1, ahead) })
}

// assertRefuses starts subcommand on a schema offset migrations from the
// binary's newest and checks that it refuses: a non-zero exit, the message,
// no database write and, for serve, no host contact.
func (e *gateEnv) assertRefuses(t *testing.T, subcommand string, offset int64, msg string) {
	t.Helper()
	at := e.newest + offset
	e.setVersion(t, at)
	var accepted *atomic.Int64
	if subcommand == "serve" {
		accepted = e.seedProbeHost(t)
	}
	audits, marks := e.countStartupAudits(t), e.watermarkRows(t)

	cmd, out := e.start(t, subcommand)
	code := waitExit(t, cmd, out, subcommand)

	if code == 0 {
		t.Errorf("%s exited 0 against schema %d; want non-zero", subcommand, at)
	}
	want := fmt.Sprintf(msg, at, e.newest, subcommand)
	if !strings.Contains(out.String(), want+"\n") {
		t.Errorf("output does not contain the line %q:\n%s", want, out.String())
	}
	if got := e.countStartupAudits(t); got != audits {
		t.Errorf("system.startup audit rows went from %d to %d; a refusing process must write nothing", audits, got)
	}
	if got := e.watermarkRows(t); got != marks {
		t.Errorf("license watermark rows went from %d to %d; a refusing process must write nothing", marks, got)
	}
	if accepted != nil {
		if n := accepted.Load(); n != 0 {
			t.Errorf("the seeded host received %d connection(s); a refusing process must contact no host", n)
		}
	}
}

// @ac AC-05
// A process started against a schema at exactly the binary's newest
// migration starts: serve answers its health endpoint, the worker keeps
// running, and both stop cleanly on SIGTERM.
func TestSchemaGate_MatchingSchemaStarts(t *testing.T) {
	t.Run("system-schema-version-gate/AC-05", testMatchingSchemaStarts)
}

func testMatchingSchemaStarts(t *testing.T) {
	e := newGateEnv(t)
	e.setVersion(t, e.newest)
	for _, sub := range []string{"serve", "worker"} {
		t.Run(sub, func(t *testing.T) {
			cmd, out := e.start(t, sub)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			stop := func() {
				_ = cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-done:
				case <-time.After(20 * time.Second):
					_ = cmd.Process.Kill()
					<-done
					t.Errorf("%s did not stop within 20s of SIGTERM", sub)
				}
			}
			deadline := time.Now().Add(30 * time.Second)
			if sub == "serve" {
				client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // self-signed test cert
				}}
				for {
					select {
					case <-done:
						t.Fatalf("serve exited against a matching schema:\n%s", out.String())
					default:
					}
					resp, err := client.Get("https://" + e.listen + "/api/v1/health")
					if err == nil {
						_ = resp.Body.Close()
						break
					}
					if time.Now().After(deadline) {
						stop()
						t.Fatalf("serve did not answer /api/v1/health within 30s: %v\n%s", err, out.String())
					}
					time.Sleep(250 * time.Millisecond)
				}
			} else {
				select {
				case <-done:
					t.Fatalf("worker exited against a matching schema:\n%s", out.String())
				case <-time.After(5 * time.Second):
				}
			}
			stop()
			if strings.Contains(out.String(), "database schema is at") {
				t.Errorf("%s reported a schema mismatch against a matching schema:\n%s", sub, out.String())
			}
		})
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func writeRSAKey(t *testing.T, path string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeSelfSignedTLS(t *testing.T, certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
}
