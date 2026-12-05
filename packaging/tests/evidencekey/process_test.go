// @spec system-kensa-evidence-key

package evidencekey_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/remediation"
)

func wantSigned(t *testing.T, l *lab, name string, rec record, keyID string, trust string) {
	t.Helper()
	if rec.form != remediation.EvidenceSignedOriginal {
		t.Errorf("%s: reader form %q, want signed_original", name, rec.form)
	}
	if rec.keyID != keyID {
		t.Errorf("%s: signing_key_id %s, want %s", name, rec.keyID, keyID)
	}
	if code, out := l.verify(rec, trust); code != 0 || !strings.Contains(out, `"valid":true`) {
		t.Errorf("%s: kensa verify exit %d: %s", name, code, out)
	}
}

// @ac AC-09
// @ac AC-08
// With the signing key missing, a scan of the fixture completes and the
// read-only plan preview stays live, while serve logs the refusal.
func TestKensaEvidenceKey_ScanAndPlanWithUnusableKey(t *testing.T) {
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

	t.Run("system-kensa-evidence-key/AC-08", func(t *testing.T) {
		if st := s.startup(); st["plan_preview"] != true {
			t.Errorf("startup log plan_preview %v, want true", st["plan_preview"])
		}
		id := l.newRequest()
		r := l.api("GET", "/api/v1/remediation/requests/"+id.String()+"/plan", nil)
		steps, _ := r.body["steps"].([]any)
		if r.status != 200 || len(steps) == 0 {
			t.Errorf("plan with the key missing: %s with %d steps, want 200 with the live steps", r, len(steps))
		}
		if mode := l.hostMode(); mode != "600" {
			t.Errorf("host mode after plan = %s, want 600 (planning changes nothing)", mode)
		}
	})
}

// @ac AC-10
func TestKensaEvidenceKey_ServeSigns(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-10", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		if st := s.startup(); st["msg"] != "kensa evidence signing key loaded" || st["key_id"] != k1 {
			t.Fatalf("startup log %v key %v, want key %s loaded", st["msg"], st["key_id"], k1)
		}
		l.enableCommandLog()
		id := l.newRequest()
		before := len(l.sshCommands())
		if st := l.execute(id); st != "executed" {
			t.Fatalf("request %s, want executed; log tail:\n%s", st, s.logTail(l.dsn))
		}
		// Positive control for AC-14's contact check: an apply that runs
		// shows up in the fixture's SSH command log as commands on the
		// rule's file.
		if n := touching(l.sshCommands()[before:], "/etc/group-"); n == 0 {
			t.Error("the apply ran no SSH command naming /etc/group-; the command log does not observe contact")
		}
		if mode := l.hostMode(); mode != "644" {
			t.Errorf("host mode %s, want 644", mode)
		}
		wantSigned(t, l, "record", l.record(id), k1, l.trustDir())
	})
}

// @ac AC-11
func TestKensaEvidenceKey_WorkerSignsWithSameKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-11", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		w := l.start("worker")
		if st := s.startup(); st["key_id"] != k1 {
			t.Fatalf("serve startup key %v, want %s", st["key_id"], k1)
		}
		if st := w.startup(); st["key_id"] != k1 {
			t.Fatalf("worker startup key %v, want %s", st["key_id"], k1)
		}
		trust := l.trustDir()

		// Both processes run throughout. To decide which one takes a job,
		// the other is paused (SIGSTOP) while it is processed, then resumed.
		viaWorker := l.newRequest()
		s.pause()
		l.enqueueExecute(viaWorker)
		stWorker := l.waitTerminal(viaWorker)
		s.resume()

		l.resetHostMode()
		viaServe := l.newRequest()
		w.pause()
		stServe := l.execute(viaServe)
		w.resume()

		for _, c := range []struct {
			by, status string
			rec        record
		}{{"worker", stWorker, l.record(viaWorker)}, {"serve", stServe, l.record(viaServe)}} {
			if c.status != "executed" {
				t.Errorf("%s request %s, want executed", c.by, c.status)
				continue
			}
			if !l.tookIt(c.by, c.rec.kensaID) {
				t.Errorf("%s's Kensa store does not hold transaction %s", c.by, c.rec.kensaID)
			}
			wantSigned(t, l, c.by+" record", c.rec, k1, trust)
		}
	})
}

// @ac AC-12
func TestKensaEvidenceKey_VerifiesAfterRestart(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-12", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		a := l.newRequest()
		if st := l.execute(a); st != "executed" {
			t.Fatalf("record A: %s", st)
		}
		s.stop()

		s2 := l.startServe()
		l.login()
		if st := s2.startup(); st["key_id"] != k1 {
			t.Errorf("new process key %v, want %s", st["key_id"], k1)
		}
		wantSigned(t, l, "record A after restart", l.record(a), k1, l.trustDir())
		l.resetHostMode()
		b := l.newRequest()
		if st := l.execute(b); st != "executed" {
			t.Fatalf("record B: %s", st)
		}
		if rec := l.record(b); rec.keyID != k1 {
			t.Errorf("record B key %s, want %s", rec.keyID, k1)
		}
	})
}

// @ac AC-13
func TestKensaEvidenceKey_VerifiesAfterRotation(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-13", func(t *testing.T) {
		l := newLab(t)
		k1 := keyIDOf(t, l.keyFile)
		s := l.startServe()
		l.login()
		a := l.newRequest()
		if st := l.execute(a); st != "executed" {
			t.Fatalf("record A: %s", st)
		}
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
		if st := s2.startup(); st["key_id"] != k2 {
			t.Errorf("startup key after rotation %v, want %s", st["key_id"], k2)
		}
		l.resetHostMode()
		c := l.newRequest()
		if st := l.execute(c); st != "executed" {
			t.Fatalf("record C: %s", st)
		}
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
		trust := l.trustDir()
		wantSigned(t, l, "record A", l.record(a), k1, trust)
		wantSigned(t, l, "record C", l.record(c), k2, trust)
		code, out := l.verify(l.record(a), l.trustDir(k2))
		if code != 1 || !strings.Contains(out, "not found in trust dir") {
			t.Errorf("record A without K1.pub: exit %d %s, want 1 and not found in trust dir", code, out)
		}
	})
}

// @ac AC-14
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
			// Control: under the same maintenance setting, a usable key
			// applies and the count rises, so maintenance does not hide
			// remediation's contact.
			{"usable_key_control", "", "", nil},
		}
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
					id := l.newRequest()
					var p *proc
					var st string
					if sub == "serve" {
						p = s
						st = l.execute(id)
					} else {
						s.stop()
						p = l.start("worker")
						l.enqueueExecute(id)
						st = l.waitTerminal(id)
					}
					log := p.startup()
					p.stop()
					s.stop()
					contacts := l.settledConnections(t) - before
					if c.code == "" {
						if st != "executed" {
							t.Errorf("control request %s, want executed", st)
						}
						if contacts < 1 {
							t.Errorf("control: the connection count moved by %d during the apply, want a positive increase", contacts)
						}
						if mode := l.hostMode(); mode != "644" {
							t.Errorf("control host mode %s, want 644", mode)
						}
						return
					}
					if log["level"] != "ERROR" || log["code"] != c.code || log["reason"] != c.reason {
						t.Errorf("startup log level %v code %v reason %q, want ERROR %s %q", log["level"], log["code"], log["reason"], c.code, c.reason)
					}
					if st != "failed" {
						t.Errorf("request %s, want failed", st)
					}
					if n := l.note(id); n != "Remediation did not start: "+c.reason+". No host change was made." {
						t.Errorf("review_note %q", n)
					}
					if n := l.journalRows(id); n != 0 {
						t.Errorf("journal rows %d, want 0", n)
					}
					if contacts != 0 {
						t.Errorf("%d connections reached the fixture while %s ran with a refused key, want none", contacts, sub)
					}
					if mode := l.hostMode(); mode != "600" {
						t.Errorf("host mode %s, want 600 (unchanged)", mode)
					}
				})
			}
		}
	})
}
