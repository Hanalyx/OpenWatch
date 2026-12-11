package scanresult

import "encoding/json"

// ProtectedReadSummary is the public projection, never the private command ledger.
type ProtectedReadSummary struct {
	Version        int    `json:"version"`
	Coverage       string `json:"coverage"`
	Reason         string `json:"reason,omitempty"`
	Commands       int64  `json:"commands"`
	Attempts       int64  `json:"attempts"`
	PasswordWrites int64  `json:"password_writes"`
	Supported      int64  `json:"supported"`
	Unsupported    int64  `json:"unsupported"`
	// CorpusPinned is nil for a scan recorded before it was kept.
	CorpusPinned  *bool `json:"corpus_pinned,omitempty"`
	TotalCommands int64 `json:"total_commands,omitempty"`
	TruncatedAt   int64 `json:"truncated_at,omitempty"`
}

func protectedReadSummary(raw []byte, status, reason string) *ProtectedReadSummary {
	if len(raw) == 0 {
		return nil
	}
	var summary ProtectedReadSummary
	if len(raw) > 1<<20 || json.Unmarshal(raw, &summary) != nil || summary.Version != 1 || summary.Commands < 0 || summary.Attempts < 0 || summary.PasswordWrites < 0 || summary.Supported < 0 || summary.Unsupported < 0 || summary.TotalCommands < 0 || summary.TruncatedAt < 0 || summary.TruncatedAt > summary.TotalCommands {
		return &ProtectedReadSummary{Version: 1, Coverage: "unavailable", Reason: "unavailable"}
	}
	// Coverage is derived from the authoritative run, never a caller JSON field.
	summary.Coverage = "unavailable"
	if status == "completed" {
		summary.Coverage = "complete"
		summary.Reason = ""
		return &summary
	}
	if reason != "" {
		summary.Reason = reason
	}
	summary.Reason = publicReadReason(summary.Reason)
	return &summary
}
func publicReadReason(reason string) string {
	switch reason {
	case "blocked", "paused", "verifying", "not_verifying", "slot_busy", "cooldown", "allowance_used", "recovery_required", "no_profile", "account_changed", "protection_unavailable", "host_key_refused", "transport", "canceled", "timeout", "auth_unsuccessful", "unsupported_profile", "not_recorded", "method_not_offered", "local_decrypt_failed", "invalid_key", "weak_key", "execution_not_established", "sudo_password_required", "sudo_refused", "admission_expired", "policy_refused", "no_credential", "corpus_unavailable", "evidence_limit", "output_cap", "recording_unknown", "kensa_error", "superseded", "hmac_rejected", "host_busy":
		return reason
	default:
		return "unavailable"
	}
}
