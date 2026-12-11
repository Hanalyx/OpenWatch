// @spec api-health
//
// AC traceability (this file):
//
//	AC-07  TestServe_HealthDegradedWhenKensaStoreWillNotOpen
//
// serve is booted as a child process (the schema gate's re-exec harness,
// schema_check_test.go), so cmdServe itself hands the remediation-unavailable
// code to the server (CP bugs/OW-OW-220). Its boot store check runs in the
// background, so each boot waits for the check's outcome in serve's log
// before it reads health. Skipped without OPENWATCH_TEST_DSN.

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// servedHealth is one boot of serve: what /api/v1/health answered, and
// everything the child wrote, read after it stopped.
type servedHealth struct {
	code int
	body []byte
	log  string
}

// storeCheckOutcomes are the log messages serve's boot store check ends
// with, one per boot.
var storeCheckOutcomes = []string{
	"kensa store check passed",
	"kensa store check failed twice",
	"kensa store check: no store yet",
	"kensa store check skipped",
}

// bootServeForHealth starts serve with extraEnv, waits for /api/v1/health to
// answer and for the boot store check to finish, records health's answer,
// then stops serve with SIGTERM.
func bootServeForHealth(t *testing.T, e *gateEnv, extraEnv ...string) servedHealth {
	t.Helper()
	out := &lockedLog{}
	cmd := e.command(t, "serve", out, extraEnv...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Errorf("serve did not stop within 20s of SIGTERM")
		}
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // self-signed test cert
	}}
	checked := func() bool {
		log := out.String()
		for _, o := range storeCheckOutcomes {
			if strings.Contains(log, o) {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		select {
		case <-done:
			t.Fatalf("serve exited before answering /api/v1/health:\n%s", out.String())
		default:
		}
		var resp *http.Response
		err := errors.New("the boot store check has not finished")
		if checked() {
			resp, err = client.Get("https://" + e.listen + "/api/v1/health")
		}
		if err == nil {
			body, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			stop()
			if rerr != nil {
				t.Fatalf("read /api/v1/health: %v", rerr)
			}
			return servedHealth{code: resp.StatusCode, body: body, log: out.String()}
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("serve did not answer /api/v1/health after its store check within 45s: %v\n%s", err, out.String())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// pemBodyLines returns the base64 lines of a PEM file, the key's bytes as
// they would appear if anything printed the file.
func pemBodyLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(raw), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "-----") {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		t.Fatalf("precondition: %s holds no PEM body", path)
	}
	return lines
}

// @ac AC-07
// AC-07 through serve: with a usable evidence key and a Kensa store that will
// not open, serve's boot store check logs kensa_store_unavailable and
// /api/v1/health answers 200 "degraded" with no cause, no code and no key
// material, and the store and its directory are left as they were. With no
// store yet, the same boot is healthy and creates no file: the protected path
// composes Kensa only per operation. Both boots log the key they sign with
// (system-kensa-evidence-key C-03), since the key is checked at boot whatever
// the store. An unusable key is refused at boot without degrading health.
func TestServe_HealthDegradedWhenKensaStoreWillNotOpen(t *testing.T) {
	t.Run("api-health/AC-07", func(t *testing.T) {
		keyFile, keyID := keptKey(t)
		e := newGateEnvWithKey(t, keyFile, filepath.Join(filepath.Dir(keyFile), "public"))
		e.setVersion(t, e.newest)
		keyLines := pemBodyLines(t, keyFile)

		health := func(t *testing.T, h servedHealth) string {
			t.Helper()
			if h.code != http.StatusOK {
				t.Errorf("health status code = %d, want 200; body %s", h.code, h.body)
			}
			var got struct {
				Status      string `json:"status"`
				DBConnected bool   `json:"db_connected"`
				Version     string `json:"version"`
			}
			if err := json.Unmarshal(h.body, &got); err != nil {
				t.Fatalf("health body %q: %v", h.body, err)
			}
			if !got.DBConnected || got.Version == "" {
				t.Errorf("health = %+v, want db_connected and a version", got)
			}
			for _, leak := range append([]string{keyFile, keyID}, keyLines...) {
				if bytes.Contains(h.body, []byte(leak)) {
					t.Errorf("the health body carries key material or its path (%q): %s", leak, h.body)
				}
			}
			for _, leak := range keyLines {
				if strings.Contains(h.log, leak) {
					t.Errorf("serve's log carries the private key's bytes")
					break
				}
			}
			return got.Status
		}

		t.Run("corrupt_store", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			junk := bytes.Repeat([]byte("openwatch test: this file is not a SQLite database\n"), 80)
			if err := os.WriteFile(store, junk, 0o600); err != nil {
				t.Fatal(err)
			}
			h := bootServeForHealth(t, e, "OPENWATCH_KENSA_STORE_PATH="+store)
			if st := health(t, h); st != "degraded" {
				t.Errorf("status = %q, want degraded\nserve log:\n%s", st, h.log)
			}
			for _, leak := range []string{"kensa_store_unavailable", "engine_unavailable", "kensa", "store", "remediation.db", "engine"} {
				if bytes.Contains(h.body, []byte(leak)) {
					t.Errorf("the health body names the cause (%q): %s", leak, h.body)
				}
			}
			if !strings.Contains(h.log, "kensa_store_unavailable") {
				t.Errorf("serve's boot log does not record kensa_store_unavailable:\n%s", h.log)
			}
			if !strings.Contains(h.log, "kensa evidence signing key loaded") || !strings.Contains(h.log, keyID) {
				t.Errorf("serve's boot log does not show key %s loaded:\n%s", keyID, h.log)
			}
			if after, err := os.ReadFile(store); err != nil || !bytes.Equal(after, junk) {
				t.Errorf("the store changed or went away (err %v)", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Errorf("the store's directory holds %d entries (err %v), want only the store", len(entries), err)
			}
		})

		t.Run("control_no_store_yet", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			h := bootServeForHealth(t, e, "OPENWATCH_KENSA_STORE_PATH="+store)
			if st := health(t, h); st != "healthy" {
				t.Errorf("status = %q, want healthy\nserve log:\n%s", st, h.log)
			}
			if strings.Contains(h.log, "kensa_store_unavailable") {
				t.Errorf("serve's boot log records kensa_store_unavailable with no store:\n%s", h.log)
			}
			if !strings.Contains(h.log, "kensa evidence signing key loaded") || !strings.Contains(h.log, keyID) {
				t.Errorf("serve's boot log does not show key %s loaded:\n%s", keyID, h.log)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("serve created %d entries beside an absent store (err %v), want none", len(entries), err)
			}
		})

		t.Run("unusable_key_stays_healthy", func(t *testing.T) {
			// The same server, database and credential key, with the
			// evidence key file moved away for this boot only.
			aside := keyFile + ".aside"
			if err := os.Rename(keyFile, aside); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.Rename(aside, keyFile); err != nil {
					t.Fatal(err)
				}
			}()
			dir := t.TempDir()
			h := bootServeForHealth(t, e, "OPENWATCH_KENSA_STORE_PATH="+filepath.Join(dir, "remediation.db"))
			if st := health(t, h); st != "healthy" {
				t.Errorf("status = %q with an unusable evidence key, want healthy\nserve log:\n%s", st, h.log)
			}
			if !strings.Contains(h.log, "remediation unavailable") || !strings.Contains(h.log, "evidence_key_missing") {
				t.Errorf("serve's boot log does not record the key refusal:\n%s", h.log)
			}
		})
	})
}
