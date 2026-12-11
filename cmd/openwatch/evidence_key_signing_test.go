// @spec system-kensa-evidence-key

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

// startupSigning runs evidenceKeySigning with the key file configured and
// returns the signing and the one log record it wrote.
func startupSigning(t *testing.T, keyFile string) (signing struct {
	keyID   string
	refused *mutationresult.Refusal
	compose func(func() error) (string, error)
}, record map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	cfg := &config.Config{}
	cfg.Kensa.EvidenceSigningKeyFile = keyFile
	cfg.Kensa.EvidencePublicKeyDir = os.Getenv("OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR")
	s := evidenceKeySigning(context.Background(), cfg)
	slog.SetDefault(prev)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("startup wrote %d log lines, want 1: %s", len(lines), buf.String())
	}
	if e := json.Unmarshal([]byte(lines[0]), &record); e != nil {
		t.Fatal(e)
	}
	signing.keyID, signing.refused, signing.compose = s.KeyID, s.Refused, s.Compose
	return signing, record
}

// @ac AC-05
// A usable key is reported once at startup, and each composition loads that
// key and returns its ID. If the key stops being usable after startup, the
// composition refuses with the key's own code before Kensa composes.
func TestEvidenceKeySigning_UsableKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-05", func(t *testing.T) {
		evidenceKeyEnv(t)
		key, id := keptKey(t)
		s, record := startupSigning(t, key)
		if record["level"] != "INFO" || record["msg"] != "kensa evidence signing key loaded" || record["key_id"] != id || record["path"] != key {
			t.Fatalf("startup line %v", record)
		}
		if s.keyID != id || s.refused != nil || s.compose == nil {
			t.Fatalf("signing key %q refused %v compose %v", s.keyID, s.refused, s.compose != nil)
		}
		var during string
		got, e := s.compose(func() error { during = os.Getenv(kensa.KensaSigningKeyEnv); return nil })
		if e != nil || got != id || during == "" || during == key {
			t.Fatalf("compose returned %q, %v; KENSA_SIGNING_KEY during composition %q, want a staged copy", got, e, during)
		}
		if v := os.Getenv(kensa.KensaSigningKeyEnv); v != "" {
			t.Fatalf("KENSA_SIGNING_KEY = %q after composition", v)
		}

		if e := os.Remove(key); e != nil {
			t.Fatal(e)
		}
		composed := false
		_, e = s.compose(func() error { composed = true; return nil })
		var refused *mutationresult.Refusal
		if composed || !errors.As(e, &refused) || refused.Code != mutationresult.RefusalEvidenceKeyMissing || !refused.Valid() {
			t.Fatalf("composition after the key was removed: composed=%v refusal=%v error=%v", composed, refused, e)
		}
	})
}

// @ac AC-06
// An unusable key is reported once as an ERROR with its code and reason, and
// every operation is refused with that code; the process keeps running.
func TestEvidenceKeySigning_UnusableKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		evidenceKeyEnv(t)
		keptKey(t)
		absent := filepath.Join(t.TempDir(), "absent.key")
		s, record := startupSigning(t, absent)
		want := "the Kensa evidence signing key " + absent + " does not exist"
		if record["level"] != "ERROR" || record["code"] != kensa.EvidenceKeyMissing || record["reason"] != want || record["plan_preview"] != true {
			t.Fatalf("startup line %v", record)
		}
		if s.compose != nil || s.keyID != "" || s.refused == nil || s.refused.Code != mutationresult.RefusalEvidenceKeyMissing || s.refused.Message != want {
			t.Fatalf("signing key %q compose %v refused %v", s.keyID, s.compose != nil, s.refused)
		}

		long := filepath.Join(t.TempDir(), strings.Repeat("k", 250), strings.Repeat("e", 250), "absent.key")
		s, _ = startupSigning(t, long)
		if s.refused == nil || s.refused.Code != mutationresult.RefusalEvidenceKeyMissing || !s.refused.Valid() || strings.Contains(s.refused.Message, long) {
			t.Fatalf("a refusal naming a long path must keep its code with a fixed message: %v", s.refused)
		}
	})
}

// @ac AC-06
// Every stable code a key check can return is a refusal code the terminal
// records; otherwise a refusal would be recorded as engine_unavailable.
func TestEvidenceKeyCodesAreRefusalCodes(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		for _, code := range []string{kensa.EvidenceKeyNotConfigured, kensa.EvidenceKeyMissing, kensa.EvidenceKeyUnreadable,
			kensa.EvidenceKeyInsecureMode, kensa.EvidenceKeyInvalid, kensa.EvidencePublicKeyMissing, kensa.EvidencePublicKeyInvalid,
			kensa.EvidenceKeyUnsupportedPath, kensa.RuleCorpusUnavailable, kensa.EngineUnavailable} {
			if !slices.Contains(mutationresult.RefusalCodes, code) {
				t.Errorf("kensa code %s is not a refusal code", code)
			}
			r := evidenceKeyRefusal(&kensa.EvidenceKeyError{Code: code})
			if r.Code != code && code != kensa.RuleCorpusUnavailable && code != kensa.EngineUnavailable {
				t.Errorf("evidenceKeyRefusal(%s) = %s", code, r.Code)
			}
		}
	})
}
