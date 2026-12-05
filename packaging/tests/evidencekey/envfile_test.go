// @spec system-kensa-evidence-key

package evidencekey_test

import (
	"fmt"
	"os/exec"
	"path/filepath"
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

// systemdBox is a rockylinux:9 container running systemd as PID 1.
func systemdBox(t *testing.T, app, bin string) string {
	t.Helper()
	id := runOut(t, "docker", "run", "-d", "--privileged", "--cgroupns=host",
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
		"-v", filepath.Join(app, "packaging", "tests", "boot-systemd.sh")+":/boot.sh:ro",
		"-v", filepath.Join(app, "packaging", "common")+":/src:ro",
		"-v", bin+":/usr/bin/openwatch:ro",
		"rockylinux:9", "bash", "/boot.sh", "rpm")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		out, _ := exec.Command("docker", "exec", id, "systemctl", "is-system-running").CombinedOutput()
		if s := strings.TrimSpace(string(out)); s == "running" || s == "degraded" {
			return id
		}
		time.Sleep(time.Second)
	}
	t.Fatal("systemd never came up in the container")
	return ""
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
			boxExec(t, id, "bash", "-c", "command -v openssl >/dev/null || dnf -y -q install openssl >/dev/null 2>&1; getent group openwatch >/dev/null || groupadd -r openwatch; id openwatch >/dev/null 2>&1 || useradd -r -g openwatch openwatch; mkdir -p /var/lib/openwatch")
			boxWrite(t, id, "/etc/openwatch-secrets.env", "KENSA_SIGNING_KEY=/srv/op/k$(touch /tmp/ow106-provision-pwned).key\n")
			cmd := exec.Command("docker", "exec", "-e", "OPENWATCH_SECRETS_ENV=/etc/openwatch-secrets.env",
				"-e", "OPENWATCH_KEYS_DIR=/srv/keys", id, "bash", "/src/provision-identity-keys.sh")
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
// code. A control run with ordinary paths shows the same check sees the
// files provisioning creates.
func TestKensaEvidenceKey_ProvisioningRefusesUnsupportedPath(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-26", func(t *testing.T) {
		requireContainerTests(t)
		app := appDir(t)
		bin := buildStaticOpenwatch(t, app)
		runOut(t, "bash", "-c", "printf 'FROM rockylinux:9\\nRUN dnf -y -q install openssl && dnf clean all\\n' | docker build -q -t "+labProvImage+" - >/dev/null")
		// Everything provisioning could create lives under /srv.
		created := "find /srv -mindepth 1 | sort"
		run := func(secrets string, env ...string) (string, int, string) {
			t.Helper()
			script := "groupadd -r openwatch && useradd -r -g openwatch openwatch && mkdir -p \"${OPENWATCH_SERVICE_DIR:-/var/lib/openwatch}\" && " +
				"printf '%s' \"$SECRETS\" > /etc/ow-secrets.env && " +
				"{ bash /src/provision-identity-keys.sh; echo \"exit=$?\"; } 2>&1; echo '--- created'; " + created
			cmd := exec.Command("docker", "run", "--rm",
				"-v", filepath.Join(app, "packaging", "common")+":/src:ro",
				"-v", bin+":/usr/bin/openwatch:ro",
				"-e", "SECRETS="+secrets,
				"-e", "OPENWATCH_SECRETS_ENV=/etc/ow-secrets.env",
				"-e", "OPENWATCH_KEYS_DIR=/srv/keys")
			for _, e := range env {
				cmd.Args = append(cmd.Args, "-e", e)
			}
			cmd.Args = append(cmd.Args, labProvImage, "bash", "-c", script)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("container: %v\n%s", err, tail(out))
			}
			log, files, _ := strings.Cut(string(out), "--- created\n")
			code := -1
			if i := strings.LastIndex(log, "exit="); i >= 0 {
				_, _ = fmt.Sscanf(log[i:], "exit=%d", &code)
			}
			return log, code, strings.TrimSpace(files)
		}

		t.Run("control_ordinary_paths", func(t *testing.T) {
			log, code, files := run("OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=/srv/op/k.key\nOPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR=/srv/pub\n")
			if code != 0 {
				t.Fatalf("control provisioning exit %d\n%s", code, tail([]byte(log)))
			}
			for _, want := range []string{"/srv/keys/jwt_private.pem", "/srv/keys/credential.key", "/srv/op/k.key", "/srv/pub"} {
				if !strings.Contains(files+"\n", want+"\n") {
					t.Errorf("control: %s was not created; the check cannot see provisioning's files:\n%s", want, files)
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
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				var env []string
				if c.serviceDir != "" {
					env = append(env, "OPENWATCH_SERVICE_DIR="+c.serviceDir)
				}
				log, code, files := run(c.secrets, env...)
				if code != 1 {
					t.Errorf("exit %d, want 1", code)
				}
				for _, want := range []string{"code=evidence_key_unsupported_path", "reason=" + c.reason,
					"openwatch evidence-key paths refused the configuration; nothing was changed"} {
					if !strings.Contains(log, want) {
						t.Errorf("output lacks %q:\n%s", want, tail([]byte(log)))
					}
				}
				if files != "" {
					t.Errorf("provisioning changed the filesystem before refusing:\n%s", files)
				}
			})
		}
	})
}
