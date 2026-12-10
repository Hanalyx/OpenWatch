// @spec api-remediation
//
// AC traceability (this file):
//
//	AC-27  TestUnavailableNotice_EveryCodeHasFixedTextWithoutPaths

package kensa

import (
	"strings"
	"testing"
)

// @ac AC-27
// AC-27, refusals: every refusal code has its own fixed notification text,
// and none of it carries the path, key ID or directory that the code's
// Message names. A code added without a notice would fall to the generic
// text, so the table lists them all.
func TestUnavailableNotice_EveryCodeHasFixedTextWithoutPaths(t *testing.T) {
	t.Run("api-remediation/AC-27", func(t *testing.T) {
		const (
			path  = "/srv/SENTINEL-key/evidence.key"
			dir   = "/srv/SENTINEL-pub"
			keyID = "SENTINELKEYID"
		)
		codes := []string{
			EvidenceKeyNotConfigured, EvidenceKeyMissing, EvidenceKeyUnreadable,
			EvidenceKeyInsecureMode, EvidenceKeyInvalid, EvidencePublicKeyMissing,
			EvidencePublicKeyInvalid, EvidenceKeyUnsupportedPath,
			RuleCorpusUnavailable, EngineUnavailable, KensaStoreUnavailable,
		}
		seen := map[string]string{}
		for _, code := range codes {
			notice := UnavailableNotice(code)
			if notice == "" || notice == unavailableNoticeFallback {
				t.Errorf("%s: notice = %q, want its own fixed text", code, notice)
			}
			if other, dup := seen[notice]; dup {
				t.Errorf("%s and %s share the notice %q", code, other, notice)
			}
			seen[notice] = code
			if strings.Contains(notice, "SENTINEL") {
				t.Errorf("%s: notice %q carries a path or key ID", code, notice)
			}
			// The message for the same code does name them, which is why
			// the notification does not use it.
			msg := (&EvidenceKeyError{Code: code, Path: path, Dir: dir, KeyID: keyID}).Message()
			if strings.HasPrefix(code, "evidence_") && code != EvidenceKeyNotConfigured && !strings.Contains(msg, "SENTINEL") {
				t.Errorf("%s: precondition: Message %q names no path", code, msg)
			}
		}
		if got := UnavailableNotice("some_future_code"); got != unavailableNoticeFallback {
			t.Errorf("unknown code: notice = %q, want the fallback %q", got, unavailableNoticeFallback)
		}
	})
}
