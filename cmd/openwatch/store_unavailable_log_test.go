// @spec api-remediation
//
// AC traceability (this file):
//
//	AC-28  TestApplyRemediationWiring_StoreDetailOnlyInBootLog

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/kensa"
)

// @ac AC-28
// AC-28, the boot log: Kensa's text about the store reaches the startup
// ERROR log, and nothing a request records. The refusal Remediate and
// Rollback return carries the code and the fixed message only.
func TestApplyRemediationWiring_StoreDetailOnlyInBootLog(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		const kensaText = "kensa: open store: store: migrate: file is not a database"
		w := kensa.RemediationWiring{
			UnavailableCode:     kensa.KensaStoreUnavailable,
			UnavailableMessage:  kensa.KensaStoreUnavailableMessage,
			UnavailableDetail:   "open Kensa remediation store /var/lib/openwatch/kensa/remediation.db: " + kensaText,
			PlanUnavailableCode: kensa.EngineUnavailable,
		}
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		exec := applyRemediationWiring(context.Background(), kensa.NewExecutor(nil, nil), w)
		slog.SetDefault(prev)

		var entry map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &entry); err != nil {
			t.Fatalf("want exactly one JSON log line, got %q: %v", buf.String(), err)
		}
		if entry["level"] != "ERROR" || entry["code"] != kensa.KensaStoreUnavailable ||
			!strings.Contains(entry["detail"].(string), kensaText) {
			t.Errorf("boot log = %v, want ERROR with code %s and Kensa's text in detail", entry, kensa.KensaStoreUnavailable)
		}

		_, remErr := exec.Remediate(context.Background(), uuid.New(), "sysctl-net-ipv4-ip-forward")
		_, rbErr := exec.Rollback(context.Background(), uuid.New(), uuid.New())
		for name, err := range map[string]error{"remediate": remErr, "rollback": rbErr} {
			var refused *kensa.RemediationUnavailableError
			if !errors.As(err, &refused) {
				t.Fatalf("%s: err = %v, want a RemediationUnavailableError", name, err)
			}
			if refused.Code != kensa.KensaStoreUnavailable || refused.Message != kensa.KensaStoreUnavailableMessage {
				t.Errorf("%s: refusal %q %q, want the store code and fixed message", name, refused.Code, refused.Message)
			}
			if strings.Contains(err.Error(), "open store") || strings.Contains(err.Error(), "remediation.db") {
				t.Errorf("%s: %q carries Kensa's text or the store path", name, err)
			}
		}
	})
}
