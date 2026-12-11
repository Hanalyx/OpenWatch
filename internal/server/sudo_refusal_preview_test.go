package server

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/server/api"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-sudo-refusal-reason
// @ac AC-05
func TestPreviewNamesSudoRefusal(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-05", func(t *testing.T) {
		for _, c := range []struct {
			err    error
			reason string
			copy   []string
		}{
			{credprotect.NewAttemptFailure(credprotect.FailureSudoPasswordRequired, owssh.ErrSudoPasswordRequired, nil), "sudo_password_required", []string{"needs a password", "OpenWatch sends none", "passwordless sudo", "root with an SSH key", "sudo -n true"}},
			{errors.Join(owssh.ErrExecutionNotEstablished, owssh.ErrSudoPasswordRequired), "sudo_password_required", []string{"needs a password"}},
			{credprotect.NewAttemptFailure(credprotect.FailureSudoRefused, owssh.ErrSudoRefused, nil), "sudo_refused", []string{"refused OpenWatch's account without a password", "passwordless sudo", "root with an SSH key", "sudo -n true"}},
			{errors.Join(owssh.ErrExecutionNotEstablished, owssh.ErrSudoRefused), "sudo_refused", []string{"refused OpenWatch's account"}},
		} {
			w := httptest.NewRecorder()
			writePlanFailure(w, c.err)
			var env struct {
				Error struct {
					Code         string         `json:"code"`
					HumanMessage string         `json:"human_message"`
					Detail       map[string]any `json:"detail"`
				} `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
				t.Fatal(err)
			}
			if w.Code != 502 || env.Error.Code != "remediation.plan_failed" || env.Error.Detail["reason"] != c.reason {
				t.Fatalf("%s: status=%d body=%s", c.reason, w.Code, w.Body.String())
			}
			for _, want := range c.copy {
				if !strings.Contains(env.Error.HumanMessage, want) {
					t.Fatalf("%s: message %q lacks %q", c.reason, env.Error.HumanMessage, want)
				}
			}
			if strings.ContainsRune(env.Error.HumanMessage, '—') {
				t.Fatalf("%s: message uses an em dash", c.reason)
			}
		}
		// A plain execution_not_established keeps its generic message.
		w := httptest.NewRecorder()
		writePlanFailure(w, owssh.ErrExecutionNotEstablished)
		if w.Code != 502 || !strings.Contains(w.Body.String(), `"reason":"execution_not_established"`) || strings.Contains(w.Body.String(), "sudo") {
			t.Fatalf("plain not-established: %d %s", w.Code, w.Body.String())
		}
	})
}

// @spec system-sudo-refusal-reason
// @ac AC-08
func TestFreshnessReasonEnumNamesSudoRefusal(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-08", func(t *testing.T) {
		for _, reason := range []credprotect.FailureReason{credprotect.FailureSudoPasswordRequired, credprotect.FailureSudoRefused} {
			if !api.FreshnessEntryReason(reason).Valid() {
				t.Fatalf("FreshnessEntry.reason enum lacks %s", reason)
			}
		}
	})
}
