//go:build openwatch_adapter_fixture

package acceptance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"io"
	"net"
	"sync"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credential"
	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
	intelScheduler "github.com/Hanalyx/openwatch/internal/intelligence/scheduler"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func writerCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	return correlation.Set(ctx, correlation.Generate(correlation.PrefixRequest))
}
func writerExec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(writerCtx(t), sql, args...); err != nil {
		t.Fatal("writer fixture SQL", err)
	}
}
func writerSnapshot(t *testing.T, f cp.SudoTransportFixture) map[string][32]byte {
	t.Helper()
	out := f.Snapshot()
	// Remote observation has its own independently settled login. Compare the
	// retained target account and all policy/proof tables, while checking the
	// observing account's no-replay and settlement invariants separately.
	for _, table := range []string{"credprotect_identities", "credprotect_submissions", "credprotect_recoveries", "credprotect_verified_secrets"} {
		predicate := `identity_id IN (SELECT id FROM credprotect_identities WHERE username <> 'inventory-reader')`
		if table == "credprotect_identities" || table == "credprotect_submissions" {
			predicate = `username <> 'inventory-reader'`
		}
		var raw []byte
		if err := f.Pool.QueryRow(writerCtx(t), `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text FROM `+pgx.Identifier{table}.Sanitize()+` r WHERE `+predicate).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		out[table] = sha256.Sum256(raw)
	}

	for _, table := range []string{"host_intelligence_events", "job_queue", "host_discovery_backoff", "host_backoff_state"} {
		var raw []byte
		if err := f.Pool.QueryRow(writerCtx(t), `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text FROM `+pgx.Identifier{table}.Sanitize()+` r`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		out[table] = sha256.Sum256(raw)
	}
	return out
}
func writerWantSnapshot(t *testing.T, f cp.SudoTransportFixture, before map[string][32]byte) {
	t.Helper()
	after := writerSnapshot(t, f)
	for table, h := range before {
		if after[table] != h {
			t.Errorf("writer refusal changed %s", table)
		}
	}
}
func writerProjection(t *testing.T, f cp.SudoTransportFixture) (int64, []byte) {
	t.Helper()
	var epoch int64
	var raw []byte
	var same bool
	var revision int64
	if err := f.Pool.QueryRow(writerCtx(t), `SELECT p.epoch,p.projection,p.projection=openwatch_sudo_projection(p.host_id),h.auth_revision FROM credprotect_sudo_host_policy p JOIN hosts h ON h.id=p.host_id WHERE h.id=$1`, f.Account.HostID()).Scan(&epoch, &raw, &same, &revision); err != nil {
		t.Fatal(err)
	}
	if !same || revision != 2 {
		t.Fatalf("stored projection differs from observations or facts changed auth revision: equal=%t revision=%d", same, revision)
	}
	return epoch, raw
}
func writerWantEvents(t *testing.T, f cp.SudoTransportFixture, from int64, projection []byte) {
	t.Helper()
	rows, err := f.Pool.Query(writerCtx(t), `SELECT from_epoch,to_epoch,old_projection,new_projection FROM credprotect_sudo_policy_events e JOIN credprotect_sudo_host_policy p ON p.id=e.policy_id WHERE p.host_id=$1 AND e.from_epoch>=$2 ORDER BY e.to_epoch`, f.Account.HostID(), from)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	at := from
	for rows.Next() {
		var a, b int64
		var old, next []byte
		if err := rows.Scan(&a, &b, &old, &next); err != nil {
			t.Fatal(err)
		}
		if a != at || b != a+1 || !bytes.Equal(old, projection) {
			t.Fatal("policy event lost actual OLD or increment chain")
		}
		at = b
		projection = next
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	epoch, actual := writerProjection(t, f)
	if at != epoch || !bytes.Equal(projection, actual) {
		t.Fatal("policy event chain does not reach actual stored projection")
	}
}

type writerProbe struct {
	version                    string
	deny                       bool
	denyPackages, denyOS       bool
	uptime                     string
	groups                     string
	firewall                   bool
	before                     func(context.Context, string) error
	dials, commands, passwords atomic.Int32
}

func (p *writerProbe) run(ctx context.Context, cmd string) ([]byte, int, error) {
	p.commands.Add(1)
	if p.before != nil {
		if err := p.before(ctx, cmd); err != nil {
			return nil, 0, err
		}
	}
	if p.deny || p.denyPackages && strings.HasPrefix(cmd, "rpm -qa") || p.denyOS && cmd == "cat /etc/os-release" {
		return nil, 127, errors.New("synthetic probe unavailable")
	}
	switch {
	case cmd == "aa-status --enabled":
		return nil, 1, nil
	case cmd == "cat /etc/os-release":
		return []byte(fmt.Sprintf("NAME=RHEL\nVERSION=%s\nID=rhel\nVERSION_ID=%s\nPRETTY_NAME=RHEL\nPLATFORM_ID=platform:el9\n", p.version, p.version)), 0, nil
	case strings.HasPrefix(cmd, "rpm -qa"):
		return []byte("sudo " + p.version + "\n"), 0, nil
	case cmd == "cat /proc/uptime" && p.uptime != "":
		return []byte(p.uptime + " 0\n"), 0, nil
	case cmd == "getent group" && p.groups != "":
		return []byte(p.groups), 0, nil
	case cmd == "sudo -n ufw status" && p.firewall:
		return []byte("Status: active\n"), 0, nil
	default:
		return nil, 127, nil
	}
}
func (p *writerProbe) Run(ctx context.Context, cmd string) ([]byte, int, error) {
	return p.run(ctx, cmd)
}
func (p *writerProbe) RunWithStdin(context.Context, string, []byte) ([]byte, int, error) {
	p.passwords.Add(1)
	return nil, 0, errors.New("unexpected synthetic password write")
}
func (p *writerProbe) Close() error { return nil }

type writerRunner struct {
	run     func(context.Context, uuid.UUID) error
	calls   atomic.Int32
	entered chan struct{}
}

func (r *writerRunner) RunCycle(ctx context.Context, h uuid.UUID) ([]any, error) {
	r.calls.Add(1)
	defer func() {
		select {
		case r.entered <- struct{}{}:
		default:
		}
	}()
	return nil, r.run(ctx, h)
}

type actualWriter struct {
	endpoint *writerEndpoint
	process  *cp.Process
	reads    *protectedread.Service
	t        *testing.T
	f        cp.SudoTransportFixture
	kind     string
	pool     *pgxpool.Pool
	probe    *writerProbe
	lease    queue.Lease
	runner   *writerRunner
}

func newActualWriter(t *testing.T, kind string) *actualWriter {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := cp.NewSudoTransportFixture(t, "127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	writerExec(t, f.Pool, `UPDATE credentials SET is_default=true WHERE id=$1`, f.Account.CredentialID())
	// Observations come from a distinct account, so the retained sudo submission
	// can remain outstanding while a legitimate writer changes host policy.
	// Same-account contention is tested separately by the protected connector.
	hostID := f.Account.HostID()
	var actor uuid.UUID
	if err = f.Pool.QueryRow(context.Background(), `SELECT created_by FROM hosts WHERE id=$1`, hostID).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	if _, err = credential.NewService(f.Pool).NewCredential(context.Background(), credential.NewParams{Scope: credential.ScopeHost, ScopeID: &hostID, Name: "writer-observer", Username: "inventory-reader", AuthMethod: credential.AuthPassword, Password: "account-test-password", CreatedBy: actor}); err != nil {
		t.Fatal(err)
	}

	endpoint := &writerEndpoint{}
	server := &gossh.Server{PasswordHandler: func(ctx gossh.Context, password string) bool {
		if password != "account-test-password" {
			return false
		}
		endpoint.mu.Lock()
		defer endpoint.mu.Unlock()
		if len(endpoint.pending) == 0 {
			return false
		}
		p := endpoint.pending[0]
		endpoint.pending = endpoint.pending[1:]
		ctx.SetValue(writerProbeKey{}, p)
		p.dials.Add(1)
		return true
	}, Handler: func(session gossh.Session) {
		p, ok := session.Context().Value(writerProbeKey{}).(*writerProbe)
		if !ok {
			_ = session.Exit(255)
			return
		}
		stdin, _ := io.ReadAll(session)
		if len(stdin) > 0 {
			p.passwords.Add(1)
		}
		cmd := writerFixtureCommand(session.RawCommand())
		if cmd == "effective-uid" {
			_, _ = io.WriteString(session, "1001\n")
			_ = session.Exit(0)
			return
		}
		out, code, runErr := p.run(session.Context(), cmd)
		if runErr != nil {
			code = 127
		}
		_, _ = session.Write(out)
		_ = session.Exit(code)
	}}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close(); <-done })
	w := &actualWriter{t: t, f: f, kind: kind, pool: f.Pool, endpoint: endpoint}
	w.installReads()
	return w
}

type writerProbeKey struct{}
type writerEndpoint struct {
	mu      sync.Mutex
	pending []*writerProbe
}

func (e *writerEndpoint) enqueue(p *writerProbe) func() {
	e.mu.Lock()
	e.pending = append(e.pending, p)
	e.mu.Unlock()
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		for i, v := range e.pending {
			if v == p {
				e.pending = append(e.pending[:i], e.pending[i+1:]...)
				break
			}
		}
	}
}

type writerReadPolicy struct{}

func (writerReadPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{}, nil
}
func (w *actualWriter) installReads() {
	w.process = w.f.ObservationProcess(w.pool)
	var err error
	w.reads, err = protectedread.New(protectedread.Dependencies{Process: w.process, Observations: w.process.Observations(), KnownHosts: knownhosts.NewStore(w.pool), HostKeyMode: owssh.ModeTOFU, Policy: writerReadPolicy{}})
	if err != nil {
		w.t.Fatal(err)
	}
}
func writerFixtureCommand(raw string) string {
	switch {
	case strings.Contains(raw, "/usr/bin/id"):
		return "effective-uid"
	case strings.Contains(raw, "/etc/os-release"):
		return "cat /etc/os-release"
	case strings.Contains(raw, "rpm"):
		return "rpm -qa"
	case strings.Contains(raw, "/proc/uptime"):
		return "cat /proc/uptime"
	case strings.Contains(raw, "getent"):
		return "getent group"
	case strings.Contains(raw, "aa-status"):
		return "aa-status --enabled"
	case strings.Contains(raw, "ufw"):
		return "sudo -n ufw status"
	}
	return raw
}
func (w *actualWriter) prepare(version string) {
	w.t.Helper()
	w.probe = &writerProbe{version: version}
	ctx := writerCtx(w.t)
	if w.kind == "discovery" {
		var ok bool
		var err error
		w.lease, ok, err = discovery.ClaimRun(ctx, w.pool, w.f.Account.HostID())
		if err != nil || !ok {
			w.t.Fatalf("claim real discovery lease: %t %v", ok, err)
		}
	}
	if w.kind == "scheduler" {
		writerExec(w.t, w.pool, `UPDATE host_intelligence_state SET next_intelligence_at=NULL WHERE host_id=$1`, w.f.Account.HostID())
		w.runner = &writerRunner{run: func(context.Context, uuid.UUID) error { return nil }, entered: make(chan struct{}, 1)}
	}
}
func (w *actualWriter) collector() *collector.Service {
	return collector.NewService(w.pool, nil, nil).WithProtectedReads(w.process.Observations(), w.reads)
}
func (w *actualWriter) run(ctx context.Context) error {
	h := w.f.Account.HostID()
	if w.kind == "collector" || w.kind == "discovery" {
		defer w.endpoint.enqueue(w.probe)()
	}
	switch w.kind {
	case "hint":
		mode := connprofile.SudoPassword
		if w.probe.version != "1" {
			mode = connprofile.SudoNopasswd
		}
		return connprofile.NewStore(w.pool).RecordSudoMode(ctx, h, mode)
	case "collector":
		_, err := w.collector().RunCycle(ctx, h)
		return err
	case "discovery":
		service := discovery.NewService(w.pool, nil, nil).WithProtectedReads(w.process.Observations(), w.reads)
		_, err := service.Discover(ctx, h, w.lease)
		return err
	case "scheduler":
		return w.runScheduler(ctx)
	default:
		return errors.New("unknown writer")
	}
}

const writerSchedulerHeld = `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND objsubid=1 AND classid=((hashtext($1)::bigint >> 32)&4294967295)::oid AND objid=(hashtext($1)::bigint&4294967295)::oid)`

func (w *actualWriter) runScheduler(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	svc := intelScheduler.NewService(w.pool, w.runner).WithTickInterval(5 * time.Second)
	done := startSchedulerTick(runCtx, svc)
	defer func() { cancel(); svc.Stop(); <-done }()
	select {
	case <-w.runner.entered:
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		var held bool
		if err := w.f.Pool.QueryRow(ctx, writerSchedulerHeld, w.f.Account.HostID().String()).Scan(&held); err != nil {
			return err
		}
		if !held {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
	var ok bool
	if err := w.f.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM host_intelligence_state WHERE host_id=$1 AND next_intelligence_at>clock_timestamp()) AND NOT EXISTS(SELECT 1 FROM host_backoff_state WHERE host_id=$1 AND probe_type='intel')`, w.f.Account.HostID()).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errors.New("scheduler cadence transaction did not commit")
	}
	return nil
}
func writerDescriptor(f cp.SudoTransportFixture) cp.SudoDescriptor {
	return cp.SudoDescriptor{FormatVersion: "openwatch/sudo-invocation/v1", Digest: sha256.Sum256([]byte("writer-race-verification")), Purpose: cp.SudoVerify, HostID: f.Account.HostID(), Username: f.Account.Username(), Target: "root", Mode: "password"}
}
func writerRequest(f cp.SudoTransportFixture, ref cp.SudoProfileReference) cp.Request {
	return cp.Request{Authentication: f.Authentication, Kind: cp.KindVerification, Stage: "sudo", Owner: f.Owner, TTL: time.Hour, Sudo: &cp.SudoAdmission{Reference: ref, Descriptor: writerDescriptor(f)}}
}
func writerDatabaseFault(err error, message string) bool {
	var pgerr *pgconn.PgError
	return errors.As(err, &pgerr) && strings.Contains(pgerr.Message, message)
}

func writerNoDeadlock(t *testing.T, err error) {
	t.Helper()
	var pgerr *pgconn.PgError
	if errors.As(err, &pgerr) && pgerr.Code == "40P01" {
		t.Fatal("lock protocol deadlocked", err)
	}
}
func writerReceive(t *testing.T, ctx context.Context, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		writerNoDeadlock(t, err)
		return err
	case <-ctx.Done():
		t.Fatal("bounded writer operation did not return", ctx.Err())
		return ctx.Err()
	}
}
func writerRequireNoReplay(t *testing.T, w *actualWriter) {
	t.Helper()
	if w.kind == "collector" || w.kind == "discovery" {
		var unresolved int
		if err := w.pool.QueryRow(writerCtx(t), `SELECT count(*) FROM credprotect_submissions WHERE username='inventory-reader' AND (outcome IS NULL OR slot_held)`).Scan(&unresolved); err != nil || unresolved != 0 {
			t.Fatal("observer login left unsettled or held", err)
		}
		if w.probe.dials.Load() != 1 || w.probe.passwords.Load() != 0 {
			t.Fatalf("writer replay or password operation: dials=%d passwords=%d", w.probe.dials.Load(), w.probe.passwords.Load())
		}
	}
	if w.kind == "scheduler" && w.runner.calls.Load() != 1 {
		t.Fatal("scheduler skipped or replayed RunCycle")
	}
}

// @spec system-credential-protection
// @ac AC-87
func TestRealWriterPersistence(t *testing.T) {
	t.Run("system-credential-protection/AC-87", func(t *testing.T) {
		for _, kind := range []string{"hint", "collector", "discovery", "scheduler"} {
			for _, exists := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/existing-%t", kind, exists), func(t *testing.T) {
					w := newActualWriter(t, kind)
					ctx := writerCtx(t)
					if exists {
						w.prepare("1")
						if err := w.run(ctx); err != nil {
							t.Fatal("existing-row setup", err)
						}
					}
					w.prepare("1")
					ref := w.f.Issue(writerDescriptor(w.f))
					start, old := writerProjection(t, w.f)
					if err := w.run(ctx); err != nil {
						t.Fatal("real writer", err)
					}
					writerRequireNoReplay(t, w)
					epoch, _ := writerProjection(t, w.f)
					if kind == "scheduler" || exists {
						if epoch != start {
							t.Fatal("no-op/cadence writer changed epoch")
						}
					} else if epoch <= start {
						t.Fatal("first real observation did not invalidate")
					}
					writerWantEvents(t, w.f, start, old)
					if kind != "scheduler" {
						w.prepare("2")
						start, old = writerProjection(t, w.f)
						if err := w.run(ctx); err != nil {
							t.Fatal(err)
						}
						epoch, _ = writerProjection(t, w.f)
						if epoch <= start {
							t.Fatal("changed real writer did not advance epoch")
						}
						writerWantEvents(t, w.f, start, old)
						if sub, err := w.f.Store.Reserve(ctx, writerRequest(w.f, ref)); !errors.Is(err, cp.ErrSudoProfileStale) || sub.ID != uuid.Nil {
							t.Fatalf("old writer profile revived: %v", err)
						}
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-87
func TestRealWriterAtomicFailure(t *testing.T) {
	t.Run("system-credential-protection/AC-87", func(t *testing.T) {
		for _, kind := range []string{"hint", "collector", "discovery", "scheduler"} {
			for _, exists := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/existing-%t", kind, exists), func(t *testing.T) {
					w := newActualWriter(t, kind)
					ctx := writerCtx(t)
					if exists {
						w.prepare("1")
						if err := w.run(ctx); err != nil {
							t.Fatal(err)
						}
					}
					w.prepare("2")
					w.f.Issue(writerDescriptor(w.f))
					table := "credprotect_sudo_policy_events"
					if kind == "scheduler" {
						table = "host_backoff_state"
						writerExec(t, w.pool, `INSERT INTO host_backoff_state(host_id,probe_type,consecutive_failures,last_failure_at,suppress_until) VALUES($1,'intel',2,now(),now()-interval '1 hour')`, w.f.Account.HostID())
					}
					operation := "INSERT"
					if kind == "scheduler" {
						operation = "DELETE"
					}
					writerExec(t, w.pool, `CREATE FUNCTION writer_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'writer atomic fault'; END $$; CREATE TRIGGER writer_fault BEFORE `+operation+` ON `+pgx.Identifier{table}.Sanitize()+` FOR EACH ROW EXECUTE FUNCTION writer_fault()`)
					before := writerSnapshot(t, w.f)
					err := w.run(ctx)
					writerNoDeadlock(t, err)
					if err == nil {
						t.Fatal("faulted writer committed")
					}
					if kind != "scheduler" && !writerDatabaseFault(err, "writer atomic fault") {
						t.Fatal("writer missed intended fault", err)
					}
					if kind == "discovery" {
						writerWantDiscoveryFailure(t, w, before)
					} else {
						writerWantSnapshot(t, w.f, before)
					}
					writerRequireNoReplay(t, w)
					writerExec(t, w.pool, `DROP TRIGGER writer_fault ON `+pgx.Identifier{table}.Sanitize())
					// Run a new protected cycle as the positive control. The application
					// never retries the failed network cycle.
					if kind == "discovery" {
						if err := queue.FailLeased(ctx, w.pool, w.lease, "fixture release after rollback assertion"); err != nil {
							t.Fatal(err)
						}
					}
					w.prepare("2")
					if err := w.run(ctx); err != nil {
						t.Fatal("fault removed control", err)
					}
					writerProjection(t, w.f)
				})
			}
		}
	})
}

func writerSeedBeforePolicy(t *testing.T, w *actualWriter, state bool) []byte {
	t.Helper()
	ctx := writerCtx(t)
	source, err := os.ReadFile("../../db/migrations/0075_sudo_profiles.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(source), "-- +goose Down")
	if !ok {
		t.Fatal("missing migration boundary")
	}
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	restoreMutation := cp.EmptyMutationMigrationForAdapter(t, ctx, tx)
	if _, err := tx.Exec(ctx, down); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`UPDATE hosts SET os_family='rhel',os_version='1',architecture='x86_64',platform_identifier='platform:el9' WHERE id=$1`,
		`INSERT INTO host_system_info(host_id,os_name,os_version,os_version_full,os_id,os_pretty_name,platform_identifier,os_family,architecture,apparmor_enabled,category_freshness) VALUES($1,'RHEL','1','1','rhel','RHEL','platform:el9','rhel','x86_64',false,'{"os_release":{"status":"ok"},"apparmor":{"status":"ok"}}')`,
		`INSERT INTO host_connection_profile(host_id,sudo_mode) VALUES($1,'password')`,
	} {
		if _, err := tx.Exec(ctx, sql, w.f.Account.HostID()); err != nil {
			t.Fatal(err)
		}
	}
	if state {
		if _, err := tx.Exec(ctx, `INSERT INTO host_intelligence_state(host_id,snapshot,collected_at,category_freshness) VALUES($1,'{"packages":{"sudo":"1"}}',now(),'{"packages":{"status":"ok"}}')`, w.f.Account.HostID()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, up); err != nil {
		t.Fatal(err)
	}
	restoreMutation()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	var empty bool
	if err := w.pool.QueryRow(ctx, `SELECT openwatch_sudo_projection($1),NOT EXISTS(SELECT 1 FROM credprotect_sudo_host_policy)`, w.f.Account.HostID()).Scan(&raw, &empty); err != nil || !empty {
		t.Fatal("policy initialized before first entry", err)
	}
	var projection map[string]map[string]any
	if err := json.Unmarshal(raw, &projection); err != nil {
		t.Fatal(err)
	}
	if projection["hosts"]["os_version"] != "1" || projection["host_connection_profile"]["sudo_mode"] != "password" || projection["host_system_info"]["os_release"].(map[string]any)["os_id"] != "rhel" {
		t.Fatal("pre-migration canonical branches lost known facts")
	}
	if state && projection["host_intelligence_state"]["packages"].(map[string]any)["sudo"] != "1" {
		t.Fatal("pre-migration package branch lost")
	}
	return raw
}

// @spec system-credential-protection
// @ac AC-87
func TestRealWriterFirstCanonicalEntry(t *testing.T) {
	t.Run("system-credential-protection/AC-87", func(t *testing.T) {
		for _, kind := range []string{"hint", "collector", "discovery", "scheduler"} {
			for _, change := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/change-%t", kind, change), func(t *testing.T) {
					w := newActualWriter(t, kind)
					old := writerSeedBeforePolicy(t, w, kind != "scheduler")
					version := "1"
					if change {
						version = "2"
					}
					w.prepare(version)
					if err := w.run(writerCtx(t)); err != nil {
						t.Fatal("first real writer", err)
					}
					epoch, _ := writerProjection(t, w.f)
					if !change || kind == "scheduler" {
						if epoch != 1 {
							t.Fatal("first no-op did not retain epoch one")
						}
					} else if epoch <= 1 {
						t.Fatal("first change lost canonical OLD baseline")
					}
					writerWantEvents(t, w.f, 1, old)
					var count int
					if err := w.pool.QueryRow(writerCtx(t), `SELECT (SELECT count(*) FROM credprotect_sudo_profiles)+(SELECT count(*) FROM credprotect_sudo_evidence)+(SELECT count(*) FROM credprotect_sudo_challenges)+(SELECT count(*) FROM credprotect_sudo_submission_bindings)`).Scan(&count); err != nil || count != 0 {
						t.Fatal("writer initialization granted evidence", err)
					}
					table := "host_connection_profile"
					if kind == "collector" || kind == "scheduler" {
						table = "host_intelligence_state"
					}
					if kind == "discovery" {
						table = "host_system_info"
					}
					writerExec(t, w.pool, `UPDATE `+pgx.Identifier{table}.Sanitize()+` SET updated_at=updated_at+interval '1 second' WHERE host_id=$1`, w.f.Account.HostID())
					after, _ := writerProjection(t, w.f)
					if after != epoch {
						t.Fatal("timestamp-only write changed policy epoch")
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-87
func TestRealDiscoveryCompleteRollback(t *testing.T) {
	t.Run("system-credential-protection/AC-87", func(t *testing.T) {
		for _, loss := range []bool{false, true} {
			t.Run(fmt.Sprintf("lost-lease-%t", loss), func(t *testing.T) {
				w := newActualWriter(t, "discovery")
				ctx := writerCtx(t)
				writerExec(t, w.pool, `INSERT INTO host_connection_profile(host_id,ssh_auth_method) VALUES($1,'key')`, w.f.Account.HostID())
				w.prepare("2")
				w.probe.firewall = true
				ref := w.f.Issue(writerDescriptor(w.f))
				if loss {
					writerExec(t, w.pool, `UPDATE job_queue SET lease_token=gen_random_uuid() WHERE id=$1`, w.lease.JobID)
				} else {
					writerExec(t, w.pool, `CREATE FUNCTION discovery_final_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'discovery final fault'; END $$; CREATE TRIGGER zz_discovery_final_fault AFTER INSERT OR UPDATE ON host_connection_profile FOR EACH ROW EXECUTE FUNCTION discovery_final_fault()`)
				}
				before := writerSnapshot(t, w.f)
				err := w.run(ctx)
				if loss {
					if !errors.Is(err, queue.ErrLeaseLost) {
						t.Fatal("lost lease missed ownership check", err)
					}
				} else if err == nil || !writerDatabaseFault(err, "discovery final fault") {
					t.Fatal("discovery did not reach final hint fault", err)
				}
				if loss {
					writerWantSnapshot(t, w.f, before)
				} else {
					writerWantDiscoveryFailure(t, w, before)
				}
				writerRequireNoReplay(t, w)
				if got, err := w.f.Store.ResolveSudoProfile(ctx, w.f.Account, writerDescriptor(w.f)); err != nil || got != ref {
					t.Fatal("rolled-back discovery invalidated existing evidence", err)
				}
				if !loss {
					writerExec(t, w.pool, `DROP TRIGGER zz_discovery_final_fault ON host_connection_profile`)
					if err := queue.FailLeased(ctx, w.pool, w.lease, "fixture release after rollback assertion"); err != nil {
						t.Fatal(err)
					}
					w.prepare("2")
					w.probe.firewall = true
					if err := w.run(ctx); err != nil {
						t.Fatal("complete discovery control", err)
					}
					var mode string
					if err := w.pool.QueryRow(ctx, `SELECT sudo_mode FROM host_connection_profile WHERE host_id=$1`, w.f.Account.HostID()).Scan(&mode); err != nil || mode != "nopasswd" {
						t.Fatal("positive discovery did not persist learned hint", err)
					}
					writerProjection(t, w.f)
				}
			})
		}
	})
}

func writerWantDiscoveryFailure(t *testing.T, w *actualWriter, before map[string][32]byte) {
	t.Helper()
	writerWantSnapshot(t, w.f, before)
	var processing bool
	if err := w.pool.QueryRow(writerCtx(t), `SELECT status='processing' FROM job_queue WHERE id=$1`, w.lease.JobID).Scan(&processing); err != nil || !processing {
		t.Fatal("failed atomic save committed lease completion", err)
	}
}

// @spec system-credential-protection
// @ac AC-88
func TestRealObservationContinuity(t *testing.T) {
	t.Run("system-credential-protection/AC-88", func(t *testing.T) {
		for _, kind := range []string{"collector", "discovery"} {
			t.Run(kind, func(t *testing.T) {
				w := newActualWriter(t, kind)
				ctx := writerCtx(t)
				w.prepare("1")
				w.probe.groups = "wheel:x:10:b,a\n"
				w.probe.uptime = "100"
				if err := w.run(ctx); err != nil {
					t.Fatal(err)
				}
				ref := w.f.Issue(writerDescriptor(w.f))
				sub, err := w.f.Store.Reserve(ctx, writerRequest(w.f, ref))
				if err != nil {
					t.Fatal(err)
				}
				epoch, projection := writerProjection(t, w.f)
				w.prepare("1")
				w.probe.groups = "wheel:x:10:a,b,a\n"
				w.probe.uptime = "110"
				if err := w.run(ctx); err != nil {
					t.Fatal(err)
				}
				after, _ := writerProjection(t, w.f)
				if after != epoch {
					t.Fatal("set normalization or ordinary uptime invalidated")
				}
				writerWantEvents(t, w.f, epoch, projection)
				for _, step := range []string{"B", "partial", "same-partial", "unknown", "same-unknown", "A"} {
					t.Run(step, func(t *testing.T) {
						before, old := writerProjection(t, w.f)
						w.prepare("2")
						w.probe.groups = "wheel:x:10:a,b\n"
						w.probe.uptime = "120"
						if step == "partial" || step == "same-partial" {
							if kind == "collector" {
								w.probe.denyPackages = true
							} else {
								w.probe.denyOS = true
							}
						}
						if step == "unknown" || step == "same-unknown" {
							w.probe.deny = true
						}
						if step == "A" {
							w.probe.version = "1"
							w.probe.uptime = "130"
						}
						if err := w.run(ctx); err != nil {
							if kind != "discovery" || !w.probe.deny || protectedread.Reason(err) != "execution_not_established" {
								t.Fatal(err)
							}
						}
						writerRequireNoReplay(t, w)
						after, _ := writerProjection(t, w.f)
						if strings.HasPrefix(step, "same-") {
							if after != before {
								t.Fatal("same unknown projection invalidated again")
							}
						} else if after <= before {
							t.Fatal("observed state transition failed to invalidate")
						}
						writerWantEvents(t, w.f, before, old)
						if step == "partial" || step == "same-partial" || step == "unknown" || step == "same-unknown" {
							var stored string
							sql := `SELECT snapshot->'packages'->>'sudo' FROM host_intelligence_state WHERE host_id=$1`
							if kind == "discovery" {
								sql = `SELECT os_version FROM host_system_info WHERE host_id=$1`
							}
							if err := w.pool.QueryRow(ctx, sql, w.f.Account.HostID()).Scan(&stored); err != nil || stored != "2" {
								t.Fatal("unobserved category was not carried forward", err)
							}
						}
						refused := writerSnapshot(t, w.f)
						if got, err := w.f.Store.Reserve(ctx, writerRequest(w.f, ref)); !errors.Is(err, cp.ErrSudoProfileStale) || got.ID != uuid.Nil {
							t.Fatalf("A-to-B-to-A or unknown transition revived old evidence: %v", err)
						}
						for _, stage := range []cp.FenceStage{cp.FenceSudoLaunch, cp.FenceSudoPrompt} {
							if err := w.f.Store.Fence(ctx, sub.ID, stage, w.f.Authentication); !errors.Is(err, cp.ErrSudoProfileStale) {
								t.Fatalf("old observation fence revived: %v", err)
							}
						}
						writerWantSnapshot(t, w.f, refused)
					})
				}
				if kind == "collector" {
					current := w.f.Issue(writerDescriptor(w.f))
					before, old := writerProjection(t, w.f)
					w.prepare("1")
					w.probe.groups = "wheel:x:10:b,a\n"
					w.probe.uptime = "10"
					if err := w.run(ctx); err != nil {
						t.Fatal(err)
					}
					after, now := writerProjection(t, w.f)
					if after != before+1 || !bytes.Equal(now, old) {
						t.Fatal("reboot did not invalidate an unchanged policy projection")
					}
					var reboot bool
					if err := w.pool.QueryRow(ctx, `SELECT operation='reboot' FROM credprotect_sudo_policy_events WHERE to_epoch=$1`, after).Scan(&reboot); err != nil || !reboot {
						t.Fatal("reboot cause not retained", err)
					}
					if _, err := w.f.Store.Reserve(ctx, writerRequest(w.f, current)); !errors.Is(err, cp.ErrSudoProfileStale) {
						t.Fatal("reboot left prior evidence usable", err)
					}
					before = after
					w.prepare("1")
					w.probe.groups = "wheel:x:10:a,b\n"
					w.probe.uptime = "10"
					if err := w.run(ctx); err != nil {
						t.Fatal(err)
					}
					after, _ = writerProjection(t, w.f)
					if after != before {
						t.Fatal("same reboot snapshot repeated event")
					}
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-88
func TestRealCollectorOutOfOrderKeepsNewest(t *testing.T) {
	t.Run("system-credential-protection/AC-88", func(t *testing.T) {
		w := newActualWriter(t, "collector")
		ctx := writerCtx(t)
		w.prepare("1")
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		refA := w.f.Issue(writerDescriptor(w.f))
		start, old := writerProjection(t, w.f)
		a := *w
		a.prepare("1")
		entered, release := make(chan struct{}), make(chan struct{})
		var pauseOnce sync.Once
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()
		a.probe.before = func(commandCtx context.Context, _ string) error {
			var pauseErr error
			pauseOnce.Do(func() {
				close(entered)
				select {
				case <-release:
				case <-commandCtx.Done():
					pauseErr = commandCtx.Err()
				}
			})
			return pauseErr
		}
		done := make(chan error, 1)
		go func() { done <- a.run(ctx) }()
		select {
		case <-entered:
		case err := <-done:
			t.Fatal("old cycle did not reach network barrier", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		// The older origin is in network work with no database lock held.
		b := *w
		b.prepare("2")
		if err := b.run(ctx); err != nil {
			t.Fatal("newer observation control", err)
		}
		var newer time.Time
		var events int
		if err := w.pool.QueryRow(ctx, `SELECT collected_at,(SELECT count(*) FROM host_intelligence_events) FROM host_intelligence_state WHERE host_id=$1`, w.f.Account.HostID()).Scan(&newer, &events); err != nil {
			t.Fatal(err)
		}
		refB := w.f.Issue(writerDescriptor(w.f))
		unblock()
		if err := writerReceive(t, ctx, done); err != nil {
			t.Fatal(err)
		}
		var older time.Time
		var afterEvents int
		var pkg string
		if err := w.pool.QueryRow(ctx, `SELECT collected_at,snapshot->'packages'->>'sudo',(SELECT count(*) FROM host_intelligence_events) FROM host_intelligence_state WHERE host_id=$1`, w.f.Account.HostID()).Scan(&older, &pkg, &afterEvents); err != nil {
			t.Fatal(err)
		}
		epoch, _ := writerProjection(t, w.f)
		if !older.Equal(newer) || pkg != "2" || afterEvents != events || epoch != start+1 {
			t.Fatal("late old cycle replaced newer facts, age, events or policy epoch")
		}
		writerWantEvents(t, w.f, start, old)
		for _, ref := range []cp.SudoProfileReference{refA} {
			before := writerSnapshot(t, w.f)
			if _, err := w.f.Store.Reserve(ctx, writerRequest(w.f, ref)); !errors.Is(err, cp.ErrSudoProfileStale) {
				t.Fatal("out-of-order source revived old authority", err)
			}
			writerWantSnapshot(t, w.f, before)
		}
		if _, err := w.f.Store.Reserve(ctx, writerRequest(w.f, refB)); err != nil {
			t.Fatal("discarded older result invalidated current evidence", err)
		}
		writerRequireNoReplay(t, &a)
		writerRequireNoReplay(t, &b)
	})
}

type writerTryKey struct{}
type writerPoolTrace struct {
	saturated, tryDone      chan struct{}
	saturationSent, trySent atomic.Bool
}

func (tr *writerPoolTrace) TraceAcquireStart(ctx context.Context, pool *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	if pool.Config().MaxConns == 1 && pool.Stat().AcquiredConns() == 1 && tr.saturationSent.CompareAndSwap(false, true) {
		close(tr.saturated)
	}
	return ctx
}
func (*writerPoolTrace) TraceAcquireEnd(context.Context, *pgxpool.Pool, pgxpool.TraceAcquireEndData) {
}
func (*writerPoolTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "pg_try_advisory_xact_lock") {
		return context.WithValue(ctx, writerTryKey{}, true)
	}
	return ctx
}
func (tr *writerPoolTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(writerTryKey{}) != nil && tr.trySent.CompareAndSwap(false, true) {
		close(tr.tryDone)
	}
}
func writerSmallPool(t *testing.T, w *actualWriter, n int32) *writerPoolTrace {
	t.Helper()
	tr := &writerPoolTrace{saturated: make(chan struct{}), tryDone: make(chan struct{})}
	config := w.pool.Config().Copy()
	config.MaxConns = n
	config.MinConns = 0
	config.ConnConfig.Tracer = tr
	pool, err := pgxpool.NewWithConfig(writerCtx(t), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	w.pool = pool
	w.installReads()
	return tr
}

// @spec system-credential-protection
// @ac AC-94
func TestRealSchedulerSeparateTransactions(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		for _, fault := range []bool{false, true} {
			t.Run(fmt.Sprintf("cadence-fault-%t", fault), func(t *testing.T) {
				w := newActualWriter(t, "collector")
				ctx := writerCtx(t)
				w.prepare("1")
				if err := w.run(ctx); err != nil {
					t.Fatal(err)
				}
				w.kind = "scheduler"
				w.prepare("2")
				ref := w.f.Issue(writerDescriptor(w.f))
				before, old := writerProjection(t, w.f)
				writerExec(t, w.pool, `INSERT INTO host_backoff_state(host_id,probe_type,consecutive_failures,suppress_until) VALUES($1,'intel',2,now()-interval '1 hour')`, w.f.Account.HostID())
				writerSmallPool(t, w, 2)
				w.runner.run = func(ctx context.Context, _ uuid.UUID) error {
					defer w.endpoint.enqueue(w.probe)()
					_, err := w.collector().RunCycle(ctx, w.f.Account.HostID())
					return err
				}
				if fault {
					writerExec(t, w.pool, `CREATE FUNCTION cadence_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'cadence fault'; END $$; CREATE TRIGGER cadence_fault BEFORE DELETE ON host_backoff_state FOR EACH ROW EXECUTE FUNCTION cadence_fault()`)
				}
				err := w.run(ctx)
				if fault {
					if err == nil || !strings.Contains(err.Error(), "cadence transaction did not commit") {
						t.Fatal("outer cadence failure not reached", err)
					}
				} else if err != nil {
					t.Fatal("two-connection scheduler/collector control", err)
				}
				if w.runner.calls.Load() != 1 || w.probe.dials.Load() != 1 || w.probe.passwords.Load() != 0 {
					t.Fatal("scheduler guard replayed the real collector")
				}
				var pkg string
				var cadence, backoff bool
				if err := w.pool.QueryRow(ctx, `SELECT snapshot->'packages'->>'sudo',next_intelligence_at IS NOT NULL,EXISTS(SELECT 1 FROM host_backoff_state WHERE host_id=$1 AND probe_type='intel') FROM host_intelligence_state WHERE host_id=$1`, w.f.Account.HostID()).Scan(&pkg, &cadence, &backoff); err != nil || pkg != "2" || cadence == fault || backoff != fault {
					t.Fatalf("collector and cadence transaction boundaries lost: pkg=%q cadence=%t backoff=%t err=%v", pkg, cadence, backoff, err)
				}
				epoch, _ := writerProjection(t, w.f)
				if epoch != before+1 {
					t.Fatal("outer rollback erased separately committed collector policy event")
				}
				writerWantEvents(t, w.f, before, old)
				if _, err := w.f.Store.Reserve(ctx, writerRequest(w.f, ref)); !errors.Is(err, cp.ErrSudoProfileStale) {
					t.Fatal("collector commit did not invalidate profile", err)
				}
				if fault {
					writerExec(t, w.pool, `DROP TRIGGER cadence_fault ON host_backoff_state`)
					var retained []byte
					if err := w.pool.QueryRow(ctx, `SELECT jsonb_build_array(snapshot,category_freshness,collected_at) FROM host_intelligence_state WHERE host_id=$1`, w.f.Account.HostID()).Scan(&retained); err != nil {
						t.Fatal(err)
					}
					firstProbe := w.probe
					w.prepare("2")
					if err := w.run(ctx); err != nil {
						t.Fatal("cadence-only control", err)
					}
					var actual []byte
					if err := w.pool.QueryRow(ctx, `SELECT jsonb_build_array(snapshot,category_freshness,collected_at) FROM host_intelligence_state WHERE host_id=$1`, w.f.Account.HostID()).Scan(&actual); err != nil {
						t.Fatal(err)
					}
					after, _ := writerProjection(t, w.f)
					if after != epoch || !bytes.Equal(actual, retained) || firstProbe.dials.Load() != 1 {
						t.Fatal("cadence repair replayed collector or replaced its snapshot")
					}
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-94
func TestRealSchedulerSinglePoolCancellation(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		w := newActualWriter(t, "scheduler")
		ctx := writerCtx(t)
		w.prepare("2")
		w.f.Issue(writerDescriptor(w.f))
		trace := writerSmallPool(t, w, 1)
		w.runner.run = func(ctx context.Context, _ uuid.UUID) error {
			defer w.endpoint.enqueue(w.probe)()
			_, err := w.collector().RunCycle(ctx, w.f.Account.HostID())
			return err
		}
		before := writerSnapshot(t, w.f)
		wait, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- w.run(wait) }()
		select {
		case <-trace.saturated:
		case <-ctx.Done():
			t.Fatal("nested collector did not request saturated pool", ctx.Err())
		}
		cancel()
		if err := writerReceive(t, ctx, done); err == nil {
			t.Fatal("one-connection nested collection succeeded unexpectedly")
		}
		if w.runner.calls.Load() != 1 || w.probe.dials.Load() != 0 || w.probe.passwords.Load() != 0 {
			t.Fatal("saturated pool replayed collector or reached transport")
		}
		writerWantSnapshot(t, w.f, before)
	})
}

// @spec system-credential-protection
// @ac AC-94
func TestRealSchedulerPrefixContention(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		w := newActualWriter(t, "scheduler")
		ctx := writerCtx(t)
		w.prepare("2")
		ref := w.f.Issue(writerDescriptor(w.f))
		trace := writerSmallPool(t, w, 2)
		tx, err := w.f.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1)::bigint)`, w.f.Account.HostID().String()); err != nil {
			t.Fatal(err)
		}
		// A held scheduler BIGINT key must not block the distinct policy namespace.
		sub, err := w.f.Store.Reserve(ctx, writerRequest(w.f, ref))
		if err != nil {
			t.Fatal("scheduler prefix blocked profile admission", err)
		}
		for _, stage := range []cp.FenceStage{cp.FenceSudoLaunch, cp.FenceSudoPrompt} {
			if err := w.f.Store.Fence(ctx, sub.ID, stage, w.f.Authentication); err != nil {
				t.Fatal(err)
			}
		}
		before := writerSnapshot(t, w.f)
		wait, cancel := context.WithCancel(ctx)
		defer cancel()
		svc := intelScheduler.NewService(w.pool, w.runner).WithTickInterval(5 * time.Second)
		done := make(chan error, 1)
		go func() { done <- svc.Run(wait) }()
		select {
		case <-trace.tryDone:
		case <-ctx.Done():
			t.Fatal("scheduler try-lock was not executed", ctx.Err())
		}
		cancel()
		svc.Stop()
		<-done
		if w.runner.calls.Load() != 0 {
			t.Fatal("contended scheduler prefix ran a cycle")
		}
		writerWantSnapshot(t, w.f, before)
	})
}
