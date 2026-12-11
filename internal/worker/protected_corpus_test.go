package worker

import (
	"context"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// @spec system-current-corpus
// @ac AC-24
// failed-check replaced unsupported-check (OW-96): a scan now runs commands
// outside the reviewed catalog, so the incomplete check is one whose session
// ends with no exit status.
func TestProtectedWorkerIncompleteKeepsCurrentCorpus(t *testing.T) {
	t.Run("system-current-corpus/AC-24", func(t *testing.T) {
		for _, mode := range []string{"swallowed-detection", "failed-check"} {
			t.Run(mode, func(t *testing.T) {
				f := protectedScan(t)
				ctx := context.Background()
				previous := seedCompletedScanRun(t, f.pool, f.host, time.Now().Add(-time.Hour))
				if _, e := f.pool.Exec(ctx, `INSERT INTO host_rule_state(host_id,rule_id,current_status,severity,last_checked_at,check_count,last_scan_id,framework_refs,first_seen_at,last_changed_at) VALUES($1,'prior-failing-rule','fail','high',now()-interval '1 hour',7,$2,'{}',now()-interval '1 hour',now()-interval '1 hour')`, f.host, previous); e != nil {
					t.Fatal(e)
				}
				snapshot := func() string {
					t.Helper()
					var raw string
					if e := f.pool.QueryRow(ctx, `SELECT jsonb_build_object('current',(SELECT jsonb_agg(to_jsonb(x)) FROM host_rule_state_current x),'state',(SELECT jsonb_agg(to_jsonb(x)) FROM host_rule_state x),'schedule',(SELECT jsonb_agg(to_jsonb(x)) FROM host_compliance_schedule x),'drift',(SELECT jsonb_agg(to_jsonb(x)) FROM audit_events x WHERE action='compliance.drift.detected'),'feed',(SELECT jsonb_agg(to_jsonb(x)) FROM notifications x),'backoff',(SELECT jsonb_agg(to_jsonb(x)) FROM host_backoff_state x))::text`).Scan(&raw); e != nil {
						t.Fatal(e)
					}
					return raw
				}
				before := snapshot()
				listener, e := net.Listen("tcp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				var commands, authentications atomic.Int64
				peer := &gossh.Server{PasswordHandler: func(_ gossh.Context, p string) bool { authentications.Add(1); return p == "fixture-corpus-password" }, Handler: func(s gossh.Session) {
					commands.Add(1)
					switch {
					case strings.Contains(s.RawCommand(), "/usr/bin/id"):
						_, _ = io.WriteString(s, "0\n")
						_ = s.Exit(0)
					case mode == "swallowed-detection":
						_ = s.Close()
						<-s.Context().Done()
					case s.RawCommand() == "cat /etc/os-release 2>/dev/null":
						_, _ = io.WriteString(s, "ID=rhel\nVERSION_ID=9\n")
						_ = s.Exit(0)
					default:
						_ = s.Close()
						<-s.Context().Done()
					}
				}}
				joined := make(chan struct{})
				go func() { defer close(joined); _ = peer.Serve(listener) }()
				defer func() { _ = peer.Close(); _ = listener.Close(); <-joined }()
				encrypted, e := f.wrapper.Encrypt([]byte("fixture-corpus-password"))
				if e != nil {
					t.Fatal(e)
				}
				if _, e = f.pool.Exec(ctx, "UPDATE hosts SET ip_address='127.0.0.1',port=$2 WHERE id=$1", f.host, listener.Addr().(*net.TCPAddr).Port); e != nil {
					t.Fatal(e)
				}
				if _, e = f.pool.Exec(ctx, `INSERT INTO credentials(id,scope,scope_id,name,username,auth_method,encrypted_password,created_by) SELECT $1,'host',id,'corpus','operator','password',$2,created_by FROM hosts WHERE id=$3`, uuid.New(), encrypted, f.host); e != nil {
					t.Fatal(e)
				}
				bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				module, e := exec.CommandContext(bounded, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
				if e != nil {
					t.Fatal(e)
				}
				deps := kensa.ReadDependencies{Process: f.process, Store: f.process.Observations(), KnownHosts: knownhosts.NewStore(f.pool), HostKeyMode: owssh.ModeTOFU, Policy: &scanReadPolicy{}, RulesDir: filepath.Join(strings.TrimSpace(string(module)), "rules")}
				reads, e := kensa.NewReadCoordinator(deps)
				if e != nil {
					t.Fatal(e)
				}
				scan, _, e := kensa.NewProductionReadFuncs(deps)
				if e != nil {
					t.Fatal(e)
				}
				worker, e := NewProtectedScanWorker(Config{Pool: f.pool, QueueKey: f.key, Executor: kensa.NewExecutor(nil, nil).WithScanFunc(scan)}, reads, f.terminal)
				if e != nil {
					t.Fatal(e)
				}
				job, jobCtx := f.claim(t)
				supervisor, e := NewReadSupervisor(ctx, time.Second)
				if e != nil {
					t.Fatal(e)
				}
				defer supervisor.Join()
				scope, e := supervisor.Claim(jobCtx, job, time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				worker.ProcessScan(scope, job)
				var state, reason string
				var history, held, unsettled int
				var selected uuid.UUID
				if e = f.pool.QueryRow(ctx, `SELECT r.status,r.failure_reason,(SELECT count(*) FROM scan_results WHERE scan_id=$1),(SELECT scan_id FROM corpus_current_scan($2)),(SELECT count(*) FROM credprotect_submissions WHERE slot_held),(SELECT count(*) FROM credprotect_submissions WHERE outcome_at IS NULL) FROM scan_runs r JOIN scan_terminal_receipts t ON t.scan_id=r.id WHERE r.id=$1`, job.ID, f.host).Scan(&state, &reason, &history, &selected, &held, &unsettled); e != nil {
					t.Fatal(e)
				}
				if state != "failed" || reason == "" || history != 0 || selected != previous || held != 0 || unsettled != 0 {
					t.Fatalf("incomplete scan published: status=%s reason=%s history=%d selected=%s held=%d unsettled=%d", state, reason, history, selected, held, unsettled)
				}
				if snapshot() != before {
					t.Fatal("incomplete real scan changed current state, denominator, score inputs, drift or feed")
				}
				if authentications.Load() != 1 || commands.Load() < 2 {
					t.Fatal("fixture never exercised real protected Kensa")
				}
				if mode == "swallowed-detection" && commands.Load() != 2 {
					t.Fatal("swallowed failure launched later commands")
				}
			})
		}
	})
}
