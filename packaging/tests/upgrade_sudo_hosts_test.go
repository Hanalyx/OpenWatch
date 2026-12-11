// @spec system-sudo-hosts
//
// AC traceability (this file):
//
//	AC-05  TestUpgrade_SudoPasswordHostsNotice

package packaging_test

import (
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @ac AC-05
// AC-05: the upgrade helper lists the hosts that used a sudo password before
// it stops the service, without ever blocking the upgrade. The real script
// runs against stub systemctl and a stub openwatch whose sudo-password-hosts
// is this tree's real binary, reading the database in LIST_DSN.
func TestUpgrade_SudoPasswordHostsNotice(t *testing.T) {
	t.Run("system-sudo-hosts/AC-05", func(t *testing.T) {
		root := appDir(t)
		work := t.TempDir()
		real := filepath.Join(work, "openwatch-real")
		build := exec.Command("go", "build", "-o", real, "./cmd/openwatch")
		build.Dir = root
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build openwatch: %v\n%s", err, out)
		}
		stubs := filepath.Join(work, "stubs")
		if err := os.Mkdir(stubs, 0o755); err != nil {
			t.Fatal(err)
		}
		calls := filepath.Join(work, "calls")
		stub := map[string]string{
			"systemctl": "#!/bin/sh\necho \"systemctl $*\" >> " + calls + "\nexit 0\n",
			"openwatch": "#!/bin/sh\necho \"openwatch $*\" >> " + calls + "\n" +
				"if [ \"$1\" = sudo-password-hosts ]; then OPENWATCH_DATABASE_DSN=\"$LIST_DSN\" exec " + real + " \"$@\"; fi\n" +
				"exit 0\n",
		}
		for name, body := range stub {
			if err := os.WriteFile(filepath.Join(stubs, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		script := filepath.Join(root, "packaging", "common", "openwatch-upgrade.sh")
		run := func(t *testing.T, dsn string) (int, string, string, time.Duration) {
			t.Helper()
			_ = os.Remove(calls)
			conf := filepath.Join(t.TempDir(), "upgrade.conf")
			if err := os.WriteFile(conf, []byte("AUTO_BACKUP=no\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script)
			cmd.Env = []string{
				"PATH=" + stubs + ":/usr/bin:/bin",
				"HOME=" + work,
				"OPENWATCH_UPGRADE_CONF=" + conf,
				"OPENWATCH_SECRETS_ENV=" + filepath.Join(work, "no-secrets.env"),
				"LIST_DSN=" + dsn,
			}
			start := time.Now()
			out, _ := cmd.CombinedOutput()
			elapsed := time.Since(start)
			c, _ := os.ReadFile(calls)
			return cmd.ProcessState.ExitCode(), string(out), string(c), elapsed
		}
		proceeded := func(t *testing.T, code int, out, calls string) {
			t.Helper()
			list := strings.Index(calls, "openwatch sudo-password-hosts --notice")
			stop := strings.Index(calls, "systemctl stop openwatch.service")
			migrate := strings.Index(calls, "openwatch migrate\n")
			start := strings.Index(calls, "systemctl start openwatch.service")
			if code != 0 || list < 0 || !(list < stop && stop < migrate && migrate < start) || !strings.Contains(out, "migration succeeded") {
				t.Fatalf("the upgrade did not list first and then proceed: exit %d\n%s\ncalls:\n%s", code, out, calls)
			}
		}

		pool := dbtest.FreshPool(t)
		dsn := pool.Config().ConnString()
		ctx := context.Background()

		t.Run("no hosts", func(t *testing.T) {
			code, out, c, _ := run(t, dsn)
			proceeded(t, code, out, c)
			if strings.Contains(out, "WARNING") || strings.Contains(out, "sudo password") {
				t.Fatalf("a notice with no affected hosts:\n%s", out)
			}
		})

		t.Run("hosts present", func(t *testing.T) {
			user, host := uuid.New(), uuid.New()
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, []any{user, "upgrade-" + user.String(), user.String() + "@example.com"}},
				{`INSERT INTO hosts(id,hostname,ip_address,port,created_by) VALUES($1,'needs-password','192.0.2.20',22,$2)`, []any{host, user}},
				{`INSERT INTO host_connection_profile(host_id,sudo_mode) VALUES($1,'password')`, []any{host}},
			} {
				if _, err := pool.Exec(ctx, q.sql, q.args...); err != nil {
					t.Fatal(err)
				}
			}
			code, out, c, _ := run(t, dsn)
			proceeded(t, code, out, c)
			if !strings.Contains(out, "WARNING: 1 host(s) used a sudo password") || !strings.Contains(out, "needs-password  192.0.2.20") || !strings.Contains(out, "sudo -n true") {
				t.Fatalf("no warning naming the host:\n%s", out)
			}
		})

		t.Run("database unreachable", func(t *testing.T) {
			u, err := url.Parse(dsn)
			if err != nil {
				t.Fatal(err)
			}
			u.Host = "127.0.0.1:1"
			code, out, c, _ := run(t, u.String())
			proceeded(t, code, out, c)
			if strings.Count(out, "could not list the hosts that used a sudo password") != 1 || strings.Contains(out, u.Host) {
				t.Fatalf("want one notice:\n%s", out)
			}
		})

		t.Run("slow query", func(t *testing.T) {
			holder, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(ctx) }()
			if _, err := holder.Exec(ctx, `LOCK TABLE host_connection_profile IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			code, out, c, elapsed := run(t, dsn)
			proceeded(t, code, out, c)
			if strings.Count(out, "could not list the hosts that used a sudo password") != 1 || elapsed < 9*time.Second || elapsed > 25*time.Second {
				t.Fatalf("want one notice after the 10s bound, took %s:\n%s", elapsed, out)
			}
		})
	})
}
