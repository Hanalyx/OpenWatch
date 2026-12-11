// @spec release-upgrade
//
// AC traceability (this file):
//
//	AC-05  TestUpgrade_MigrateFailureLeavesServiceStopped

package packaging_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// @ac AC-05
// AC-05, by running the helper: the real openwatch-upgrade.sh runs against a
// stub systemctl and a stub openwatch that record their calls. The stub's
// `migrate --backup-dir D` writes a pre-upgrade dump into D, as the real
// binary does before it applies anything, then exits with MIGRATE_EXIT. No
// Kensa store exists, so the store check (AC-13) is skipped. The database
// DSN is a sentinel, in secrets.env and in the helper's own environment.
//
// A failed migrate: exit 1, the service stopped and never started, the
// failure and the restore path on stderr, the dump kept, and the DSN in
// neither stream. A migrate that succeeds: exit 0, stop, then the status
// check, then the migrate with its backup, then start.
func TestUpgrade_MigrateFailureLeavesServiceStopped(t *testing.T) {
	t.Run("release-upgrade/AC-05", func(t *testing.T) {
		const dsn = "postgres://ow:SENTINEL-DSN-PW@db.invalid/ow" // pragma: allowlist secret
		script := filepath.Join(appDir(t), "packaging", "common", "openwatch-upgrade.sh")

		type outcome struct {
			code           int
			stdout, stderr string
			calls          string
			backups        string
			secrets        string
		}
		run := func(t *testing.T, migrateExit string) outcome {
			t.Helper()
			work := t.TempDir()
			stubs := filepath.Join(work, "stubs")
			if err := os.Mkdir(stubs, 0o755); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(work, "calls")
			stub := map[string]string{
				"systemctl": "#!/bin/sh\necho \"systemctl $*\" >> " + calls + "\nexit 0\n",
				"openwatch": "#!/bin/sh\necho \"openwatch $*\" >> " + calls + "\n" +
					"[ \"$1\" = --env-file ] && shift 2\n" +
					"[ \"$1 $2\" = \"migrate --status\" ] && exit 0\n" +
					"if [ \"$1\" = migrate ]; then\n" +
					"  shift\n" +
					"  while [ $# -gt 0 ]; do\n" +
					"    if [ \"$1\" = --backup-dir ]; then mkdir -p \"$2\" && echo '-- pre-upgrade dump' > \"$2/openwatch-pre-upgrade-20261211T000000Z.sql\"; shift; fi\n" +
					"    shift\n" +
					"  done\n" +
					"  exit ${MIGRATE_EXIT:-0}\n" +
					"fi\n" +
					"exit 0\n",
			}
			for name, body := range stub {
				if err := os.WriteFile(filepath.Join(stubs, name), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			backups := filepath.Join(work, "backups")
			conf := filepath.Join(work, "upgrade.conf")
			if err := os.WriteFile(conf, []byte("AUTO_BACKUP=yes\nBACKUP_DIR="+backups+
				"\nKENSA_STORE="+filepath.Join(work, "absent-remediation.db")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			secrets := filepath.Join(work, "secrets.env")
			if err := os.WriteFile(secrets, []byte("OPENWATCH_DATABASE_DSN="+dsn+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script)
			cmd.Env = []string{
				"PATH=" + stubs + ":/usr/bin:/bin",
				"HOME=" + work,
				"OPENWATCH_UPGRADE_CONF=" + conf,
				"OPENWATCH_SECRETS_ENV=" + secrets,
				"OPENWATCH_DATABASE_DSN=" + dsn,
				"MIGRATE_EXIT=" + migrateExit,
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			_ = cmd.Run()
			c, _ := os.ReadFile(calls)
			return outcome{cmd.ProcessState.ExitCode(), stdout.String(), stderr.String(), string(c), backups, secrets}
		}
		dumpKept := func(t *testing.T, o outcome) {
			t.Helper()
			if m, _ := filepath.Glob(filepath.Join(o.backups, "openwatch-pre-upgrade-*.sql")); len(m) != 1 {
				t.Errorf("pre-upgrade dumps in %s = %d, want the one migrate wrote", o.backups, len(m))
			}
		}
		noDSN := func(t *testing.T, o outcome) {
			t.Helper()
			for name, s := range map[string]string{"stdout": o.stdout, "stderr": o.stderr} {
				if strings.Contains(s, "SENTINEL-DSN-PW") {
					t.Errorf("%s carries the database DSN:\n%s", name, s)
				}
			}
		}
		// migrate gets the DSN as data (--env-file), and its backup dir.
		migrateCall := func(o outcome) string {
			return "openwatch --env-file " + o.secrets + " migrate --backup-dir " + o.backups + "\n"
		}

		t.Run("migrate_fails", func(t *testing.T) {
			o := run(t, "3")
			if o.code != 1 {
				t.Errorf("exit %d, want 1\nstdout:\n%s\nstderr:\n%s", o.code, o.stdout, o.stderr)
			}
			if !strings.Contains(o.calls, "systemctl stop openwatch.service\n") {
				t.Errorf("the service was not stopped:\n%s", o.calls)
			}
			if strings.Contains(o.calls, "systemctl start") {
				t.Errorf("the service was started after a failed migrate:\n%s", o.calls)
			}
			if !strings.Contains(o.calls, migrateCall(o)) {
				t.Errorf("migrate was not run with the env file and backup dir:\n%s", o.calls)
			}
			for _, want := range []string{"MIGRATION FAILED", "STOPPED", o.backups + "/openwatch-pre-upgrade-*.sql"} {
				if !strings.Contains(o.stderr, want) {
					t.Errorf("stderr lacks %q:\n%s", want, o.stderr)
				}
			}
			if strings.Contains(o.stdout, "MIGRATION FAILED") {
				t.Errorf("the failure is reported on stdout, not stderr:\n%s", o.stdout)
			}
			dumpKept(t, o)
			noDSN(t, o)
		})

		t.Run("control_migrate_succeeds", func(t *testing.T) {
			o := run(t, "0")
			if o.code != 0 {
				t.Errorf("exit %d, want 0\nstdout:\n%s\nstderr:\n%s", o.code, o.stdout, o.stderr)
			}
			order := []string{
				"systemctl stop openwatch.service\n",
				"openwatch --env-file " + o.secrets + " migrate --status\n",
				migrateCall(o),
				"systemctl start openwatch.service\n",
			}
			at := -1
			for _, step := range order {
				i := strings.Index(o.calls, step)
				if i < 0 || i < at {
					t.Errorf("calls are not stop, status, migrate, start in that order (at %q):\n%s", step, o.calls)
					break
				}
				at = i
			}
			if !strings.Contains(o.stdout, "migration succeeded") {
				t.Errorf("stdout lacks the success line:\n%s", o.stdout)
			}
			dumpKept(t, o)
			noDSN(t, o)
		})
	})
}
