// @spec system-kensa-evidence-key

package evidencekey_test

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/envfile"
)

// envCorpus holds the line forms a secrets.env can contain. Every name
// starts with T_ so the comparison ignores the rest of the environment.
const envCorpus = `T_PLAIN=value
T_SPACES=   padded value
T_DOLLAR=/srv/op/k$HOME.key
T_BRACE=${HOME}/x
T_SUBST=$(touch /tmp/ow106-pwned)
T_BACKTICK=` + "`touch /tmp/ow106-pwned2`" + `
T_SQ='single $HOME quoted'
T_DQ="double \$HOME and \"quote\" and \\ back"
T_DQ_OTHER="keep \n backslash"
T_MIXED='a'b"c"
T_ESC=back\ slash
T_CONT=first\
second
# a comment
; another comment
T_EMPTY=
T_LAST=one
T_LAST=two
export T_EXPORT=x
1BAD=x
T_TRAIL=value   # not a comment
`

// systemdBox is a container of the prepared systemd image running systemd
// as PID 1, ready to use. It runs without a network: the image already holds
// systemd and openssl, so boot-systemd.sh finds /sbin/init and execs it, and
// nothing inside systemdBootLimit can wait on a package mirror.
func systemdBox(t *testing.T, app, bin string) string {
	t.Helper()
	image := systemdBoxImage(t)
	id := dockerRunDetached(t, "--privileged", "--cgroupns=host", "--network", "none",
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
		"-v", filepath.Join(app, "packaging", "tests", "boot-systemd.sh")+":/boot.sh:ro",
		"-v", filepath.Join(app, "packaging", "common")+":/src:ro",
		"-v", bin+":/usr/bin/openwatch:ro",
		image, "bash", "/boot.sh", "rpm")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	waitForSystemd(t, id)
	return id
}

// systemdBoxBase is the base image of the systemd box, and
// systemdBoxDockerfile installs what boot-systemd.sh would otherwise install
// at boot (systemd, which provides /sbin/init on this family) and what
// provisioning needs (openssl).
const (
	systemdBoxBase       = "rockylinux:9"
	systemdBoxDockerfile = "FROM " + systemdBoxBase + "\n" +
		"RUN dnf install -y systemd openssl && dnf clean all\n"
)

// systemdBoxImage prepares the systemd image once per test binary, under
// imagePrepLimit and outside systemdBootLimit, and checks that it can boot
// without installing anything.
func systemdBoxImage(t *testing.T) string {
	t.Helper()
	return preparedImage(t, "ow106-systemd-rpm", systemdBoxDockerfile,
		"bash", "-c", "test -x /sbin/init && command -v openssl >/dev/null")
}

// The two limits of wait_for_systemd in run-setup-container-test.sh: boot
// (PID 1 started from an image that already holds systemd) and then
// settling. Installing systemd is not part of either: systemdBoxImage does
// it before the container starts. A healthy hosted runner boots this image
// in seconds, so a stall fails early with its state.
const (
	systemdBootLimit   = 90 * time.Second
	systemdSettleLimit = 60 * time.Second
)

// waitForSystemd waits until /run/systemd/system exists and then until
// systemctl is-system-running reports running or degraded. It fails at once
// when the container stops, and every failure prints what the container was
// doing.
func waitForSystemd(t *testing.T, id string) {
	t.Helper()
	// The latest probe results, kept for the failure report.
	lastBoot, lastState := "test -d /run/systemd/system: not run", "systemctl is-system-running: not run"
	stateProbe := func() bool {
		out, err := boundedExec(10*time.Second, "docker", "exec", id, "systemctl", "is-system-running")
		s := strings.TrimSpace(string(out))
		lastState = fmt.Sprintf("systemctl is-system-running: output %q, error %v", s, err)
		return s == "running" || s == "degraded"
	}
	bootProbe := func() bool {
		out, err := boundedExec(10*time.Second, "docker", "exec", id, "test", "-d", "/run/systemd/system")
		lastBoot = fmt.Sprintf("test -d /run/systemd/system: output %q, error %v", strings.TrimSpace(string(out)), err)
		stateProbe()
		return err == nil
	}
	fail := func(why string) {
		t.Helper()
		t.Fatalf("systemd did not come up in the container: %s\n--- last probes\n%s\n%s\n%s",
			why, redact(lastBoot), redact(lastState), systemdDiagnostics(id))
	}
	wait := func(limit time.Duration, probe func() bool) bool {
		deadline := time.Now().Add(limit)
		for {
			if state, running := containerState(id); !running {
				fail("the container is not running: " + state)
			}
			if probe() {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
			time.Sleep(time.Second)
		}
	}
	if !wait(systemdBootLimit, bootProbe) {
		fail(fmt.Sprintf("/run/systemd/system did not appear within %s", systemdBootLimit))
	}
	if !wait(systemdSettleLimit, stateProbe) {
		fail(fmt.Sprintf("systemd did not reach running or degraded within %s of booting", systemdSettleLimit))
	}
}

// boundedExec runs a command with a time limit, so a stuck docker exec
// cannot use up the package's test timeout.
func boundedExec(limit time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// containerState reports docker's view of the container and whether it is
// running. An inspect error counts as not running.
func containerState(id string) (string, bool) {
	out, err := boundedExec(10*time.Second, "docker", "inspect", "-f",
		"status={{.State.Status}} exit_code={{.State.ExitCode}} oom_killed={{.State.OOMKilled}} error={{printf \"%q\" .State.Error}}", id)
	s := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Sprintf("docker inspect failed: %v %s", err, s), false
	}
	return s, strings.HasPrefix(s, "status=running ")
}

// systemdDiagnostics gathers a bounded, redacted report: docker's state,
// the image ID, the container's log and, while it still runs, systemd's
// version, the OS release, pending jobs, failed units and the boot journal.
func systemdDiagnostics(id string) string {
	var b strings.Builder
	section := func(title string, name string, args ...string) {
		out, err := boundedExec(30*time.Second, name, args...)
		fmt.Fprintf(&b, "--- %s", title)
		if err != nil {
			fmt.Fprintf(&b, " (error: %v)", err)
		}
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(redact(string(tail(out))), "\n"))
	}
	state, running := containerState(id)
	fmt.Fprintf(&b, "--- docker inspect state\n%s\n", redact(state))
	section("image", "docker", "inspect", "-f", "{{.Config.Image}} {{.Image}}", id)
	section("docker logs --tail 200", "docker", "logs", "--tail", "200", id)
	if running {
		for _, c := range [][]string{
			{"rpm", "-q", "systemd"},
			{"cat", "/etc/rocky-release"},
			{"systemctl", "list-jobs", "--no-pager"},
			{"systemctl", "--failed", "--no-pager"},
			{"journalctl", "-b", "--no-pager", "-n", "150"},
		} {
			section(strings.Join(c, " "), "docker", append([]string{"exec", id}, c...)...)
		}
	}
	return b.String()
}

func boxExec(t *testing.T, id string, args ...string) string {
	t.Helper()
	return runOut(t, "docker", append([]string{"exec", id}, args...)...)
}

func boxWrite(t *testing.T, id, path, body string) {
	t.Helper()
	cmd := exec.Command("docker", "exec", "-i", id, "bash", "-c", "cat > "+path)
	cmd.Stdin = strings.NewReader(body)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write %s: %v %s", path, err, out)
	}
}

// @ac AC-24
// Package scripts read secrets.env as data with systemd's rules: the parser
// and systemd agree on every line form, a key path with a literal "$"
// resolves identically for the installer and the service, and nothing in
// the file is executed.
func TestKensaEvidenceKey_EnvFileReadAsData(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-24", func(t *testing.T) {
		requireContainerTests(t)
		app := appDir(t)
		bin := buildStaticOpenwatch(t, app)
		id := systemdBox(t, app, bin)

		t.Run("parser_matches_systemd", func(t *testing.T) {
			boxWrite(t, id, "/corpus.env", envCorpus)
			out := boxExec(t, id, "systemd-run", "--wait", "--pipe", "--quiet",
				"-p", "EnvironmentFile=/corpus.env", "/usr/bin/env", "-0")
			systemd := map[string]string{}
			for _, kv := range strings.Split(out, "\x00") {
				if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "T_") {
					systemd[k] = v
				}
			}
			ours := map[string]string{}
			for _, a := range envfile.Parse([]byte(envCorpus)) {
				ours[a.Key] = a.Value
			}
			keys := map[string]bool{}
			for k := range systemd {
				keys[k] = true
			}
			for k := range ours {
				keys[k] = true
			}
			var names []string
			for k := range keys {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				sv, sok := systemd[k]
				ov, ook := ours[k]
				if sv != ov || sok != ook {
					t.Errorf("%s: systemd %q (set %v), parser %q (set %v)", k, sv, sok, ov, ook)
				}
			}
			if len(names) < 12 {
				t.Errorf("only %d corpus variables compared; the corpus did not load", len(names))
			}
			for _, f := range []string{"/tmp/ow106-pwned", "/tmp/ow106-pwned2"} {
				if boxExec(t, id, "bash", "-c", "test -e "+f+" && echo yes || echo no") != "no" {
					t.Errorf("%s exists: a value was executed", f)
				}
			}
		})

		t.Run("literal_dollar_path_same_at_install_and_runtime", func(t *testing.T) {
			boxWrite(t, id, "/secrets.env", "KENSA_SIGNING_KEY=/srv/op/k$HOME.key\nOPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR=\"/srv/p$1 dir\"\n")
			install := boxExec(t, id, "/usr/bin/openwatch", "--env-file", "/secrets.env", "evidence-key", "paths")
			runtime := boxExec(t, id, "systemd-run", "--wait", "--pipe", "--quiet",
				"-p", "EnvironmentFile=/secrets.env", "/usr/bin/openwatch", "evidence-key", "paths")
			if install != runtime {
				t.Errorf("installer resolved\n%s\nbut the service resolved\n%s", install, runtime)
			}
			want := "key_file=/srv/op/k$HOME.key\nkey_source=KENSA_SIGNING_KEY\npublic_key_dir=/srv/p$1 dir"
			if install != want {
				t.Errorf("installer resolved\n%s\nwant\n%s", install, want)
			}
		})

		t.Run("provisioning_does_not_evaluate_secrets", func(t *testing.T) {
			boxExec(t, id, "bash", "-c", "command -v openssl >/dev/null || { echo 'openssl is missing from the prepared systemd image' >&2; exit 1; }; getent group openwatch >/dev/null || groupadd -r openwatch; id openwatch >/dev/null 2>&1 || useradd -r -g openwatch openwatch; mkdir -p /var/lib/openwatch")
			boxWrite(t, id, "/etc/openwatch-secrets.env", "KENSA_SIGNING_KEY=/srv/op/k$(touch /tmp/ow106-provision-pwned).key\n")
			cmd := exec.Command("docker", "exec", "-e", "OPENWATCH_SECRETS_ENV=/etc/openwatch-secrets.env",
				"-e", "OPENWATCH_KEYS_DIR=/srv/keys", id, "bash", "/src/provision-identity-keys.sh") // pragma: allowlist secret (a path, not a secret)
			out, _ := cmd.CombinedOutput()
			if boxExec(t, id, "bash", "-c", "test -e /tmp/ow106-provision-pwned && echo yes || echo no") != "no" {
				t.Error("provisioning executed a command substitution from secrets.env")
			}
			if !strings.Contains(string(out), "/srv/op/k$(touch /tmp/ow106-provision-pwned).key") {
				t.Errorf("provisioning did not report the literal operator key path; output:\n%s", tail(out))
			}
		})
	})
}

// @ac AC-26
// Provisioning with a key path or public key directory that holds a control
// character stops before it changes anything on disk and reports the stable
// code. The filesystem check compares /srv (keys, operator paths) and the
// fixture's service directory, roots included, before the helper runs and
// after it exits: type, mode, owner, size and mtime of every entry. Checks
// of the check: a k.key or a pub/ created in the service directory after a
// refusal, or a mode change on that directory, is reported, and ordinary
// provisioning, absolute or relative, shows the files it created.
func TestKensaEvidenceKey_ProvisioningRefusesUnsupportedPath(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-26", func(t *testing.T) {
		requireContainerTests(t)
		app := appDir(t)
		bin := buildStaticOpenwatch(t, app)
		runOut(t, "bash", "-c", "printf 'FROM rockylinux:9\\nRUN dnf -y -q install openssl && dnf clean all\\n' | docker build -q -t "+labProvImage+" - >/dev/null")
		// tree records every entry under /srv and the service directory,
		// NUL-separated so a name holding a newline stays one entry.
		const tree = `find /srv "$SVC" -printf '%y %m %u:%g %s %T@ %p\0' | sort -z`
		run := func(secrets, inject string, env ...string) provisionRun {
			t.Helper()
			script := `SVC="${OPENWATCH_SERVICE_DIR:-/var/lib/openwatch}"; ` +
				`groupadd -r openwatch && useradd -r -g openwatch openwatch && mkdir -p /srv "$SVC" && ` +
				`printf '%s' "$SECRETS" > /etc/ow-secrets.env && ` + tree + ` > /tmp/before && ` +
				`{ bash /src/provision-identity-keys.sh; echo "exit=$?"; } > /tmp/log 2>&1; ` +
				`eval "$INJECT"; ` + tree + ` > /tmp/after; ` +
				`cat /tmp/log; printf '\n=== OW106 BEFORE ===\n'; cat /tmp/before; printf '\n=== OW106 AFTER ===\n'; cat /tmp/after`
			cmd := exec.Command("docker", "run", "--rm",
				"-v", filepath.Join(app, "packaging", "common")+":/src:ro",
				"-v", bin+":/usr/bin/openwatch:ro",
				"-e", "SECRETS="+secrets,
				"-e", "INJECT="+inject,
				"-e", "OPENWATCH_SECRETS_ENV=/etc/ow-secrets.env",
				"-e", "OPENWATCH_KEYS_DIR=/srv/keys") // pragma: allowlist secret (a path, not a secret)
			for _, e := range env {
				cmd.Args = append(cmd.Args, "-e", e)
			}
			cmd.Args = append(cmd.Args, labProvImage, "bash", "-c", script)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("container: %v\n%s", err, tail(out))
			}
			log, rest, ok1 := strings.Cut(string(out), "\n=== OW106 BEFORE ===\n")
			before, after, ok2 := strings.Cut(rest, "\n=== OW106 AFTER ===\n")
			if !ok1 || !ok2 || before == "" || after == "" {
				t.Fatalf("container output lacks the filesystem snapshots:\n%s", tail(out))
			}
			r := provisionRun{log: log, code: -1, added: map[string]bool{}}
			if i := strings.LastIndex(log, "exit="); i >= 0 {
				_, _ = fmt.Sscanf(log[i:], "exit=%d", &r.code)
			}
			r.changes = treeChanges(before, after)
			for _, c := range r.changes {
				if strings.HasPrefix(c, "+ ") {
					r.added[c[2:]] = true
				}
			}
			return r
		}

		// Ordinary provisioning: the check sees what the helper creates.
		t.Run("control_ordinary_absolute_paths", func(t *testing.T) {
			r := run("OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=/srv/op/k.key\nOPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR=/srv/pub\n", "")
			if r.code != 0 {
				t.Fatalf("control provisioning exit %d\n%s", r.code, tail([]byte(r.log)))
			}
			for _, want := range []string{"/srv/keys/jwt_private.pem", "/srv/keys/credential.key", "/srv/op/k.key", "/srv/pub"} {
				if !r.added[want] {
					t.Errorf("control: %s is not among the changes the check saw:\n%s", want, strings.Join(r.changes, "\n"))
				}
			}
		})
		t.Run("control_ordinary_relative_paths", func(t *testing.T) {
			r := run("OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=k.key\nOPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR=pub\n", "")
			if r.code != 0 {
				t.Fatalf("control provisioning exit %d\n%s", r.code, tail([]byte(r.log)))
			}
			for _, want := range []string{"/var/lib/openwatch/k.key", "/var/lib/openwatch/pub"} {
				if !r.added[want] {
					t.Errorf("control: %s is not among the changes the check saw:\n%s", want, strings.Join(r.changes, "\n"))
				}
			}
		})

		cases := []struct{ name, secrets, reason, serviceDir string }{
			{"multiline_key_path", "KENSA_SIGNING_KEY=\"/srv/op/first\nsecond.key\"\n",
				`the Kensa evidence signing key path "/srv/op/first\nsecond.key" contains a control character; use a path without one`, ""},
			{"multiline_configured_key_file", "OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=\"/srv/op/first\nsecond.key\"\n",
				`the Kensa evidence signing key path "/srv/op/first\nsecond.key" contains a control character; use a path without one`, ""},
			{"tab_in_public_dir", "OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR=\"/srv/pub\tdir\"\n",
				`the Kensa evidence public key directory "/srv/pub\tdir" contains a control character; use a path without one`, ""},
			// Clean relative settings that take on a control character
			// from the service's working directory.
			{"working_directory_key_path", "OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=k.key\nOPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR=/srv/pub\n",
				`the Kensa evidence signing key path "/var/lib/ow\nsvc/k.key" contains a control character; use a path without one`, "/var/lib/ow\nsvc"},
			{"working_directory_public_dir", "OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=/srv/op/k.key\nOPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR=pub\n",
				`the Kensa evidence public key directory "/var/lib/ow\tsvc/pub" contains a control character; use a path without one`, "/var/lib/ow\tsvc"},
		}
		refusal := func(t *testing.T, name, inject string) provisionRun {
			t.Helper()
			for _, c := range cases {
				if c.name != name {
					continue
				}
				var env []string
				if c.serviceDir != "" {
					env = append(env, "OPENWATCH_SERVICE_DIR="+c.serviceDir)
				}
				r := run(c.secrets, inject, env...)
				if r.code != 1 {
					t.Errorf("exit %d, want 1", r.code)
				}
				for _, want := range []string{"code=evidence_key_unsupported_path", "reason=" + c.reason,
					"openwatch evidence-key paths refused the configuration; nothing was changed"} {
					if !strings.Contains(r.log, want) {
						t.Errorf("output lacks %q:\n%s", want, tail([]byte(r.log)))
					}
				}
				return r
			}
			t.Fatalf("no case %s", name)
			return provisionRun{}
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				if r := refusal(t, c.name, ""); len(r.changes) != 0 {
					t.Errorf("provisioning changed /srv or the service directory before refusing:\n%s", strings.Join(r.changes, "\n"))
				}
			})
		}

		// Checks of the check: the file and the directory each refusal
		// above must not create, made after the refusal, are reported, and
		// so is a mode change on the service directory itself.
		for _, inj := range []struct{ name, refusal, inject, want string }{
			{"check_sees_unexpected_key_file", "working_directory_key_path", `touch "$SVC/k.key"`, "+ /var/lib/ow\nsvc/k.key"},
			{"check_sees_unexpected_public_dir", "working_directory_public_dir", `mkdir "$SVC/pub"`, "+ /var/lib/ow\tsvc/pub"},
			{"check_sees_service_dir_mode_change", "working_directory_key_path", `chmod 0700 "$SVC"`, "~ /var/lib/ow\nsvc"},
		} {
			t.Run(inj.name, func(t *testing.T) {
				r := refusal(t, inj.refusal, inj.inject)
				if !slices.Contains(r.changes, inj.want) {
					t.Errorf("the filesystem check missed %q; changes seen:\n%s", inj.want, strings.Join(r.changes, "\n"))
				}
			})
		}
	})
}

// provisionRun is one AC-26 container run: the helper's output and exit
// status, and the entries that differ between the snapshots.
type provisionRun struct {
	log     string
	code    int
	changes []string        // "+ <path>", "- <path>" or "~ <path>"
	added   map[string]bool // paths of "+" changes
}

// treeChanges compares two NUL-separated find -printf '%y %m %u:%g %s %T@ %p'
// listings and returns each path added, removed or changed (type, mode,
// owner, size or mtime), sorted.
func treeChanges(before, after string) []string {
	parse := func(s string) map[string]string {
		m := map[string]string{}
		for _, e := range strings.Split(s, "\x00") {
			f := strings.SplitN(e, " ", 6)
			if len(f) == 6 {
				m[f[5]] = strings.Join(f[:5], " ")
			}
		}
		return m
	}
	b, a := parse(before), parse(after)
	var out []string
	for p, meta := range a {
		switch old, ok := b[p]; {
		case !ok:
			out = append(out, "+ "+p)
		case old != meta:
			out = append(out, "~ "+p)
		}
	}
	for p := range b {
		if _, ok := a[p]; !ok {
			out = append(out, "- "+p)
		}
	}
	sort.Strings(out)
	return out
}
