package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// runSudoHosts runs the real subcommand with OPENWATCH_DATABASE_DSN set.
func runSudoHosts(t *testing.T, dsn string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("OPENWATCH_DATABASE_DSN", dsn)
	dir := t.TempDir()
	out, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	errf, err := os.Create(filepath.Join(dir, "err"))
	if err != nil {
		t.Fatal(err)
	}
	code := run(append([]string{"sudo-password-hosts"}, args...), out, errf)
	_ = out.Close()
	_ = errf.Close()
	o, _ := os.ReadFile(out.Name())
	e, _ := os.ReadFile(errf.Name())
	return code, string(o), string(e)
}

type sudoHostSeed struct {
	name, address, mode string
	deleted             bool
	scans               []struct{ status, reason string } // oldest first
}

func seedSudoHosts(t *testing.T, pool *pgxpool.Pool, hosts []sudoHostSeed) {
	t.Helper()
	ctx := context.Background()
	user := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, user, "seed-"+user.String(), user.String()+"@example.com"); err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour)
	for _, h := range hosts {
		id := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO hosts(id,hostname,ip_address,port,created_by) VALUES($1,$2,$3,22,$4)`, id, h.name, h.address, user); err != nil {
			t.Fatal(err)
		}
		if h.mode != "" {
			if _, err := pool.Exec(ctx, `INSERT INTO host_connection_profile(host_id,sudo_mode,updated_at) VALUES($1,$2,'2026-11-30T12:00:00Z')`, id, h.mode); err != nil {
				t.Fatal(err)
			}
		}
		for i, s := range h.scans {
			at := base.Add(time.Duration(i) * time.Minute)
			if _, err := pool.Exec(ctx, `INSERT INTO scan_runs(id,host_id,trigger_source,status,queued_at,started_at,finished_at,failure_reason) VALUES($1,$2,'on_demand',$3,$4,$4,$4,NULLIF($5,''))`, uuid.New(), id, s.status, at, s.reason); err != nil {
				t.Fatal(err)
			}
		}
		if h.deleted {
			if _, err := pool.Exec(ctx, `UPDATE hosts SET deleted_at=now() WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}
	}
}

type scanSeed = struct{ status, reason string }

// @spec system-sudo-hosts
// @ac AC-01
func TestSudoPasswordHostsLists(t *testing.T) {
	t.Run("system-sudo-hosts/AC-01", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		dsn := pool.Config().ConnString()
		seedSudoHosts(t, pool, []sudoHostSeed{
			{name: "alpha", address: "192.0.2.10", mode: "password", scans: []scanSeed{{"completed", ""}, {"failed", "sudo_password_required"}}},
			{name: "bravo", address: "192.0.2.11", mode: "nopasswd", scans: []scanSeed{{"failed", "sudo_refused"}}},
			{name: "charlie", address: "192.0.2.12", mode: "password", deleted: true, scans: []scanSeed{{"failed", "sudo_refused"}}},
			{name: "delta", address: "192.0.2.13", scans: []scanSeed{{"failed", "sudo_refused"}, {"completed", ""}}},
			{name: "echo", address: "192.0.2.14", mode: "root", scans: []scanSeed{{"failed", "execution_not_established"}}},
			{name: "fox\x1b[31mtrot", address: "192.0.2.15", mode: "password"},
		})
		code, out, errs := runSudoHosts(t, dsn)
		if code != 0 || errs != "" {
			t.Fatalf("exit %d stderr %q", code, errs)
		}
		recorded, failed, ok := strings.Cut(out, sudoHostsFailedHeading)
		if !ok || !strings.HasPrefix(recorded, "Hosts that may be affected") {
			t.Fatalf("sections missing:\n%s", out)
		}
		for _, want := range []string{"  alpha  192.0.2.10  recorded 2026-11-30T12:00:00Z", "  fox?[31mtrot  192.0.2.15  recorded", "already given passwordless sudo", "sudo -n true"} {
			if !strings.Contains(recorded, want) {
				t.Errorf("recorded section lacks %q:\n%s", want, recorded)
			}
		}
		for _, absent := range []string{"bravo", "charlie", "delta", "echo", "\x1b"} {
			if strings.Contains(recorded, absent) {
				t.Errorf("recorded section lists %q:\n%s", absent, recorded)
			}
		}
		for _, want := range []string{"  alpha  192.0.2.10  sudo_password_required  ", "  bravo  192.0.2.11  sudo_refused  "} {
			if !strings.Contains(failed, want) {
				t.Errorf("failed section lacks %q:\n%s", want, failed)
			}
		}
		for _, absent := range []string{"charlie", "delta", "echo", "fox", "Not available"} {
			if strings.Contains(failed, absent) {
				t.Errorf("failed section lists %q:\n%s", absent, failed)
			}
		}
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		password, _ := u.User.Password()
		for _, detail := range []string{dsn, password, u.Host} {
			if detail != "" && strings.Contains(out, detail) {
				t.Fatal("output carries database connection details")
			}
		}

		// The upgrade notice names the same recorded hosts and nothing else.
		code, notice, errs := runSudoHosts(t, dsn, "--notice")
		if code != 0 || errs != "" || !strings.HasPrefix(notice, "WARNING: 2 host(s) used a sudo password") || !strings.Contains(notice, "  alpha  192.0.2.10  recorded") || strings.Contains(notice, "bravo") || !strings.Contains(notice, "sudo -n true") {
			t.Fatalf("notice: exit %d %q %q", code, notice, errs)
		}
	})
}

// @spec system-sudo-hosts
// @ac AC-02
func TestSudoPasswordHostsEmptyAndUnmigrated(t *testing.T) {
	t.Run("system-sudo-hosts/AC-02", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		dsn := pool.Config().ConnString()
		code, out, errs := runSudoHosts(t, dsn)
		if code != 0 || errs != "" || strings.Count(out, "  none\n") != 2 {
			t.Fatalf("empty: exit %d %q %q", code, out, errs)
		}
		if code, notice, errs := runSudoHosts(t, dsn, "--notice"); code != 0 || notice != "" || errs != "" {
			t.Fatalf("empty notice: exit %d %q %q", code, notice, errs)
		}
		// Before the upgrade's migration no scan records the reason yet: say
		// so instead of reporting that no host failed.
		latest, err := latestMigration()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(context.Background(), `DELETE FROM goose_db_version WHERE version_id=$1`, latest); err != nil {
			t.Fatal(err)
		}
		code, out, errs = runSudoHosts(t, dsn)
		_, failed, _ := strings.Cut(out, sudoHostsFailedHeading)
		if code != 0 || errs != "" || !strings.Contains(failed, "Not available yet") || strings.Contains(failed, "none") {
			t.Fatalf("unmigrated: exit %d %q %q", code, out, errs)
		}
	})
}

// @spec system-sudo-hosts
// @ac AC-03
func TestSudoPasswordHostsReadOnly(t *testing.T) {
	t.Run("system-sudo-hosts/AC-03", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		var writeErr, showErr error
		var bound string
		sudoHostsInTx = func(ctx context.Context, tx pgx.Tx) error {
			// The server, not only this process, bounds each statement.
			showErr = tx.QueryRow(ctx, `SHOW statement_timeout`).Scan(&bound)
			_, writeErr = tx.Exec(ctx, `CREATE TABLE sudo_hosts_write_probe(id int)`)
			return nil
		}
		t.Cleanup(func() { sudoHostsInTx = nil })
		if code, _, errs := runSudoHosts(t, pool.Config().ConnString()); code != 0 || errs != "" {
			t.Fatalf("exit %d %q", code, errs)
		}
		var pg *pgconn.PgError
		if !errors.As(writeErr, &pg) || pg.Code != "25006" {
			t.Fatalf("a write inside the listing's transaction was not refused as read only: %v", writeErr)
		}
		if showErr != nil || bound != "10s" {
			t.Fatalf("default statement_timeout=%q err=%v, want 10s", bound, showErr)
		}
	})
}

// @spec system-sudo-hosts
// @ac AC-04
func TestSudoPasswordHostsFailsClosedAndBounded(t *testing.T) {
	t.Run("system-sudo-hosts/AC-04", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		dsn := pool.Config().ConnString()
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		// Unreachable: nothing listens on port 1.
		bad := *u
		bad.Host = "127.0.0.1:1"
		code, out, errs := runSudoHosts(t, bad.String(), "--timeout", "3s")
		password, _ := u.User.Password()
		// The whole message is fixed text: no driver error, user, host or DSN.
		if code != 1 || out != "" || errs != "openwatch sudo-password-hosts: cannot reach the database\n" || password != "" && strings.Contains(errs, password) {
			t.Fatalf("unreachable: exit %d %q %q", code, out, errs)
		}

		// Slow: another session holds the table, so the query blocks. The
		// server's statement_timeout ends it within the bound.
		ctx := context.Background()
		holder, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.Rollback(ctx) }()
		if _, err := holder.Exec(ctx, `LOCK TABLE host_connection_profile IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		code, out, errs = runSudoHosts(t, dsn, "--timeout", "1s")
		elapsed := time.Since(start)
		if code != 1 || out != "" || errs != "openwatch sudo-password-hosts: timed out after 1s; nothing was listed\n" || elapsed > 5*time.Second {
			t.Fatalf("slow: exit %d after %s %q %q", code, elapsed, out, errs)
		}
		var waiting int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name='openwatch sudo-password-hosts' AND state='active'`).Scan(&waiting); err != nil || waiting != 0 {
			t.Fatalf("the blocked query outlived the command: %d %v", waiting, err)
		}
	})
}

// sudoHostsFailedHeading is section (b)'s exact heading. It names both
// reasons it lists: sudo_password_required and sudo_refused.
const sudoHostsFailedHeading = "Hosts whose latest scan failed because sudo refused OpenWatch's account without a password:"
