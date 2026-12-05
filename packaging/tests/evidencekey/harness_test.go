package evidencekey_test

// Self-tests for the harness itself. They need no docker or database, so
// they run in every lane, including under -race.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Diagnostics carry no credential and no response body: checked with
// synthetic secrets through every formatter the harness uses in a failure.
func TestHarness_DiagnosticsCarryNoSecrets(t *testing.T) {
	dsn := "postgres://ow:synthetic-db-pass@127.0.0.1:5432/owdb?sslmode=disable" // pragma: allowlist secret (synthetic)
	text := strings.Join([]string{
		"connect " + dsn,
		"chpasswd ops:" + labSSHPass,
		"login password " + labAdminPass,
		`{"dsn":"` + dsn + `"}`,
	}, "\n")
	out := redact(text, dsn)
	for _, secret := range []string{"synthetic-db-pass", labSSHPass, labAdminPass} {
		if strings.Contains(out, secret) {
			t.Errorf("redact left a secret in:\n%s", out)
		}
	}
	// A response body never reaches a message: apiResult prints status and
	// error code only.
	// The error code is server text as well, so it is not printed either.
	r := apiResult{status: 401, code: "synthetic-code-" + labAdminPass, body: map[string]any{"access_token": "synthetic-token-value", "password": labAdminPass}}
	if s := r.String(); strings.Contains(s, "synthetic-token-value") || strings.Contains(s, labAdminPass) || strings.Contains(s, "synthetic-code") {
		t.Errorf("apiResult.String carries server text: %s", s)
	}
	if s := r.String(); s != "status 401 with an error body" {
		t.Errorf("apiResult.String = %q, want the status and that an error came back", s)
	}
	// A DSN password is found without being named.
	if out := redact("dial " + dsn); strings.Contains(out, "synthetic-db-pass") {
		t.Errorf("redact missed an unnamed DSN password: %s", out)
	}
}

// The startup log is read while the child writes it, without a data race,
// and stop waits for the child exactly once even when called twice.
func TestHarness_ProcessLogIsSynchronized(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fixture")
	script := "#!/bin/sh\nprintf '%s\\n' '{\"level\":\"INFO\",\"msg\":\"kensa evidence signing key loaded\",\"key_id\":\"k\"}'\nexec sleep 30\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, work: dir, bin: bin}
	p := l.start("serve")
	if st := p.startup(); st == nil || st["key_id"] != "k" {
		t.Fatalf("startup line not read: %v", st)
	}
	p.stop()
	p.stop()
	if p.cmd.ProcessState == nil {
		t.Error("stop did not wait for the child")
	}
}
