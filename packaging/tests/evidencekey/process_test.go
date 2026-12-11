// @spec system-kensa-evidence-key

package evidencekey_test

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/google/uuid"
)

// @ac AC-09
// With the signing key missing, a scan of the fixture completes while serve
// logs the refusal. The plan preview with the key missing is AC-08's own lab
// below, since preview needs the pinned corpus and this lab has one rule.
func TestKensaEvidenceKey_ScanWithUnusableKey(t *testing.T) {
	l := newLab(t)
	l.evidenceEnv = []string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=" + filepath.Join(l.work, "absent.key")}
	s := l.startServe()
	l.login()

	t.Run("system-kensa-evidence-key/AC-09", func(t *testing.T) {
		if st := s.startup(); st["level"] != "ERROR" || st["code"] != kensa.EvidenceKeyMissing {
			t.Fatalf("startup log level %v code %v, want ERROR %s", st["level"], st["code"], kensa.EvidenceKeyMissing)
		}
		r := l.api("POST", "/api/v1/hosts/"+l.hostID+"/scans", map[string]any{})
		if r.status != 202 {
			t.Fatalf("scan: %s", r)
		}
		scanID, _ := r.body["scan_id"].(string)
		var scan map[string]any
		deadline := time.Now().Add(120 * time.Second)
		for time.Now().Before(deadline) {
			scan, _ = l.api("GET", "/api/v1/scans/"+scanID, nil).body["scan"].(map[string]any)
			if st, _ := scan["status"].(string); st != "" && st != "queued" && st != "running" {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		total := 0.0
		for _, k := range []string{"rules_pass", "rules_fail", "rules_skipped", "rules_error"} {
			v, _ := scan[k].(float64)
			total += v
		}
		if scan["status"] != "completed" || total != 1 {
			t.Errorf("scan status %v with %v rule results, want completed with 1", scan["status"], total)
		}
	})
}

// planRule has supported preview reads in the reviewed catalog; the lab rule
// has none, so its preview refuses whatever the key.
const planRule = "sysctl-net-ipv4-ip-forward"

// @ac AC-08
// Restated in 1.3.0 (OW-96): the plan preview with the key missing runs on a
// lab whose rules directory is the whole pinned corpus, for a rule the
// reviewed catalog can preview, and the preview changes nothing on the host.
func TestKensaEvidenceKey_PlanWithUnusableKey(t *testing.T) {
	l := newPinnedCorpusLab(t)
	l.evidenceEnv = []string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=" + filepath.Join(l.work, "absent.key")}
	s := l.startServe()
	l.login()

	t.Run("system-kensa-evidence-key/AC-08", func(t *testing.T) {
		if st := s.startup(); st["plan_preview"] != true {
			t.Errorf("startup log plan_preview %v, want true", st["plan_preview"])
		}
		// The runtime value is read on its own and must be 0 or 1. A host
		// that cannot read it would make "unchanged" trivially true, and is
		// not a host the sysctl rule's preview can capture.
		state := func() string {
			v := l.sshExec("sh", "-c", "sysctl -n net.ipv4.ip_forward 2>&1 || true")
			if v != "0" && v != "1" {
				t.Fatalf("lab host net.ipv4.ip_forward read %q, want 0 or 1", v)
			}
			return v + " " + l.sshExec("sh", "-c", "cat /etc/sysctl.conf /etc/sysctl.d/* 2>/dev/null | sha256sum")
		}
		before := state()
		id := l.newRequestFor(planRule)
		r := l.api("GET", "/api/v1/remediation/requests/"+id.String()+"/plan", nil)
		steps, _ := r.body["steps"].([]any)
		if r.status != 200 || len(steps) == 0 {
			t.Errorf("plan with the key missing: %s with %d steps, want 200 with the live steps", r, len(steps))
		}
		if after := state(); after != before {
			t.Errorf("host sysctl state changed across the plan (planning changes nothing)")
		}
	})
}

// refusedApply asks serve to execute the request while no reviewed mutation
// catalog is admitted. Serve answers 503 remediation.unavailable, the request
// stays approved, and no action or job is queued for any request. OW-123 AC-1
// admits the catalog and restores the signing proof these criteria made.
func (l *lab) refusedApply(id uuid.UUID) {
	l.t.Helper()
	// A lab upgraded from v0.8.6 keeps the completed job of the remediation
	// it ran before the upgrade, so the queue is not empty to begin with.
	// This request must have no action or job, and no other request may gain
	// one: every count is compared with its value before the execute.
	counts := func() (status string, actions, jobs, allActions, allJobs int) {
		l.t.Helper()
		if err := l.pool.QueryRow(context.Background(), `SELECT status,
			(SELECT count(*) FROM mutation_actions WHERE request_id=$1),
			(SELECT count(*) FROM job_queue WHERE job_type='remediation' AND payload->>'request_id'=$1::text),
			(SELECT count(*) FROM mutation_actions),
			(SELECT count(*) FROM job_queue WHERE job_type='remediation')
			FROM remediation_requests WHERE id=$1`, id).Scan(&status, &actions, &jobs, &allActions, &allJobs); err != nil {
			l.t.Fatalf("read refused request: %v", err)
		}
		return
	}
	_, _, _, actionsBefore, jobsBefore := counts()
	if r := l.api("POST", "/api/v1/remediation/requests/"+id.String()+":execute", map[string]any{}); r.status != 503 || r.code != "remediation.unavailable" {
		l.t.Errorf("execute: %s, want status 503 remediation.unavailable", r)
	}
	status, actions, jobs, allActions, allJobs := counts()
	if status != "approved" || actions != 0 || jobs != 0 {
		l.t.Errorf("after a refused execute: request %s, its mutation actions %d, its remediation jobs %d; want approved, 0, 0", status, actions, jobs)
	}
	if allActions != actionsBefore || allJobs != jobsBefore {
		l.t.Errorf("a refused execute changed the totals: mutation actions %d to %d, remediation jobs %d to %d", actionsBefore, allActions, jobsBefore, allJobs)
	}
}

// wantKeyReported checks the startup line that reports the checked key.
func wantKeyReported(t *testing.T, name string, p *proc, keyID string) map[string]any {
	t.Helper()
	st := p.startup()
	if st["level"] != "INFO" || st["msg"] != "kensa evidence signing key loaded" || st["key_id"] != keyID {
		t.Errorf("%s startup line level %v msg %v key %v, want INFO kensa evidence signing key loaded with key %s", name, st["level"], st["msg"], st["key_id"], keyID)
	}
	return st
}

// applyCommands counts the fixture's logged commands that would change the
// rule's file. Reads of it by scans are not counted.
func applyCommands(cmds []string) int {
	n := 0
	for _, c := range cmds {
		if strings.Contains(c, "/etc/group-") && (strings.Contains(c, "chmod") || strings.Contains(c, "chown") || strings.Contains(c, "install ")) {
			n++
		}
	}
	return n
}

// @ac AC-10
// Restated from 1.0.0 (OW-106), "serve signs evidence with the provisioned
// key, and an auditor verifies it with only the kept public key": serve
// reports the provisioned key at startup and refuses apply without contacting
// the host, because no reviewed mutation catalog is admitted. That signing
// uses the reported key is proven at the evidenceKeySigning seam; OW-123 AC-1
// restores this end-to-end proof.
func TestKensaEvidenceKey_ServeReportsKeyAndRefusesApply(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-10", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		wantKeyReported(t, "serve", s, k1)
		l.enableCommandLog()
		id := l.newRequest()
		before := len(l.sshCommands())
		l.refusedApply(id)
		time.Sleep(2 * time.Second)
		if n := applyCommands(l.sshCommands()[before:]); n != 0 {
			t.Errorf("%d commands changing /etc/group- reached the host after a refused execute", n)
		}
		if mode := l.hostMode(); mode != "600" {
			t.Errorf("host mode %s, want 600 (unchanged)", mode)
		}
	})
}

// @ac AC-11
// Restated from 1.0.0 (OW-106), "the standalone worker signs with the same
// key while serve runs": serve and the standalone worker, both running, each
// report the same key at startup, and apply is refused with nothing queued
// for either to take. OW-123 AC-1 restores the proof that each signs with it.
func TestKensaEvidenceKey_WorkerReportsSameKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-11", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		w := l.start("worker")
		sl := wantKeyReported(t, "serve", s, k1)
		wl := wantKeyReported(t, "worker", w, k1)
		if sl["public_key"] == nil || sl["public_key"] != wl["public_key"] {
			t.Errorf("serve and worker report public keys %v and %v, want the same kept file", sl["public_key"], wl["public_key"])
		}
		l.refusedApply(l.newRequest())
		if mode := l.hostMode(); mode != "600" {
			t.Errorf("host mode %s, want 600 (unchanged)", mode)
		}
	})
}

// @ac AC-12
// Restated from 1.0.0 (OW-106), "a record written before a restart verifies
// after it with the kept public key, and the new process signs with the same
// key": a restarted serve reports the same key and public key file as before
// the restart, and apply stays refused. OW-123 AC-1 restores the record proof.
func TestKensaEvidenceKey_RestartReportsSameKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-12", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		first := wantKeyReported(t, "serve", s, k1)
		s.stop()

		s2 := l.startServe()
		l.login()
		second := wantKeyReported(t, "restarted serve", s2, k1)
		if first["public_key"] == nil || first["public_key"] != second["public_key"] {
			t.Errorf("public key file %v before the restart and %v after, want the same", first["public_key"], second["public_key"])
		}
		l.refusedApply(l.newRequest())
	})
}

// @ac AC-13
// Restated from 1.0.0 (OW-106), "a record written before a key rotation
// verifies after it, using only the kept public keys, and depends on the old
// public key": after rotation serve reports the new key, both public key files
// are kept, and apply stays refused. OW-123 AC-1 restores the record proof.
func TestKensaEvidenceKey_RotationReportsNewKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-13", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		wantKeyReported(t, "serve", s, k1)
		s.stop()

		if out, code := l.provision("--rotate-kensa-evidence-key"); code != 0 {
			t.Fatalf("rotation exit %d: %s", code, redact(out))
		}
		k2 := keyIDOf(t, l.keyFile)
		if k2 == k1 {
			t.Fatal("rotation kept the same key")
		}
		s2 := l.startServe()
		l.login()
		wantKeyReported(t, "serve after rotation", s2, k2)
		entries, _ := os.ReadDir(l.pubDir)
		var files []string
		for _, e := range entries {
			files = append(files, e.Name())
		}
		sort.Strings(files)
		want := []string{k1 + ".pub", k2 + ".pub"}
		sort.Strings(want)
		if strings.Join(files, ",") != strings.Join(want, ",") {
			t.Errorf("public key files %v, want %v", files, want)
		}
		l.refusedApply(l.newRequest())
	})
}

// @ac AC-14
// Restated from 1.0.0 (OW-106), where the request ended failed with the
// key's not-started note: serve and the standalone worker, run together with
// an unusable key, each log the key's refusal at startup, :execute is refused
// with nothing queued, and no connection reaches the host while they run. A
// usable key gets the same refusal, because no reviewed mutation catalog is
// admitted; the key's own refusal of a queued apply is proven by
// TestProtectedApplyRefusedFailsBeforeHost, and OW-123 AC-1 restores it here.
func TestKensaEvidenceKey_UnusableKeyRefusesApply(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-14", func(t *testing.T) {
		l := newLab(t)
		// Only remediation may reach the fixture from here on, and the
		// count must see contact that runs no command.
		l.pauseBackgroundContact()
		l.connectionControls(t)
		k1bytes, err := os.ReadFile(l.keyFile)
		if err != nil {
			t.Fatal(err)
		}
		unreadable := filepath.Join(l.work, "unreadable.key")
		if err := os.WriteFile(unreadable, k1bytes, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(unreadable, 0)
		garbage := filepath.Join(l.work, "garbage.key")
		g := make([]byte, 64)
		_, _ = rand.Read(g)
		if err := os.WriteFile(garbage, g, 0o600); err != nil {
			t.Fatal(err)
		}
		absent := filepath.Join(l.work, "absent.key")
		cases := []struct {
			name, code, reason string
			env                []string
		}{
			{"missing", kensa.EvidenceKeyMissing, "the Kensa evidence signing key " + absent + " does not exist",
				[]string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=" + absent}},
			{"unreadable", kensa.EvidenceKeyUnreadable, "the Kensa evidence signing key " + unreadable + " cannot be read",
				[]string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=" + unreadable}},
			{"invalid", kensa.EvidenceKeyInvalid, "the Kensa evidence signing key " + garbage + " is not an Ed25519 private key",
				[]string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=" + garbage}},
			{"not_configured", kensa.EvidenceKeyNotConfigured, "no Kensa evidence signing key is configured",
				[]string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE=", "KENSA_SIGNING_KEY="}},
			// Control: a usable key gets the same refusal and no contact.
			// The positive controls of the count are connectionControls.
			{"usable_key_control", "", "", nil},
		}
		// One request serves every case: a refused execute leaves it
		// approved, and a second open request for the host and rule is 409.
		var id uuid.UUID
		for _, c := range cases {
			for _, sub := range []string{"serve", "worker"} {
				t.Run(c.name+"/"+sub, func(t *testing.T) {
					if c.name == "unreadable" && os.Geteuid() == 0 {
						t.Skip("root ignores file permissions")
					}
					l.resetHostMode()
					l.evidenceEnv = c.env
					// Counted from before any process starts until after
					// both have stopped: the whole lifetime, not one window.
					before := l.sshConnections(t)
					s := l.startServe()
					l.login()
					p := s
					if sub == "worker" {
						p = l.start("worker")
					}
					if id == uuid.Nil {
						id = l.newRequest()
					}
					l.refusedApply(id)
					log := p.startup()
					p.stop()
					s.stop()
					contacts := l.settledConnections(t) - before
					if c.code == "" {
						wantKeyReported(t, sub, p, keyIDOf(t, l.keyFile))
					} else if log["level"] != "ERROR" || log["code"] != c.code || log["reason"] != c.reason {
						t.Errorf("startup log level %v code %v reason %q, want ERROR %s %q", log["level"], log["code"], log["reason"], c.code, c.reason)
					}
					if n := l.journalRows(id); n != 0 {
						t.Errorf("journal rows %d, want 0", n)
					}
					if contacts != 0 {
						t.Errorf("%d connections reached the fixture while %s ran, want none", contacts, sub)
					}
					if mode := l.hostMode(); mode != "600" {
						t.Errorf("host mode %s, want 600 (unchanged)", mode)
					}
				})
			}
		}
	})
}
