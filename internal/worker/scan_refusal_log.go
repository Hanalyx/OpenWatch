package worker

import (
	"context"
	"log/slog"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
	"github.com/google/uuid"
)

// classRefusedInput is the class of a read refused before any command
// because a Kensa input, the corpus or the variables, is not the reviewed one.
const classRefusedInput = "Kensa inputs outside the reviewed catalog"

// scanRefusalClass names what a refused protected scan was refused for, from
// its recorded stable code and its read diagnostics. The class is a fixed
// text: it never carries a command or a variable value.
func scanRefusalClass(reason string, d kensa.ReadDiagnostics) string {
	switch reason {
	case "policy_refused":
		if d.Unsupported > 0 {
			return "command outside the reviewed catalog"
		}
		if d.RefusedInput != "" {
			return classRefusedInput
		}
		return "read policy"
	case "host_key_refused", "method_not_offered", "unsupported_profile", "invalid_key", "weak_key":
		return "connection policy"
	case "protection_unavailable", "blocked", "paused", "verifying", "not_verifying", "recovery_required", "no_profile", "no_credential", "account_changed":
		return "credential protection"
	}
	return "other refusal"
}

// warnScanRefused writes one WARN for a protected scan whose terminal was
// just recorded with a refused decision: the scan and host IDs, the rule ID
// when the read named one, the class of what was refused, the stable code
// the receipt recorded, and counts from the read diagnostics. Never a
// command's bytes, its hash, or a variable's value.
func warnScanRefused(ctx context.Context, scanID, hostID uuid.UUID, ruleID string, receipt scanterminal.Receipt, d kensa.ReadDiagnostics) {
	if receipt.Decision() != scanterminal.DispositionRefused {
		return
	}
	slog.WarnContext(ctx, "protected scan refused", scanRefusalAttrs(scanID, hostID, ruleID, receipt.Reason(), d)...)
}

// scanRefusalAttrs is the WARN's fields, apart from the receipt.
func scanRefusalAttrs(scanID, hostID uuid.UUID, ruleID, reason string, d kensa.ReadDiagnostics) []any {
	class := scanRefusalClass(reason, d)
	attrs := []any{"scan_id", scanID, "host_id", hostID, "reason", reason, "class", class,
		"refused_commands", d.Unsupported, "commands", d.Commands}
	if ruleID != "" {
		attrs = append(attrs, "rule_id", ruleID)
	}
	if d.CorpusVariant != "" {
		attrs = append(attrs, "corpus_variant", d.CorpusVariant)
	}
	// The input is named exactly when the class says an input was refused.
	if class == classRefusedInput {
		attrs = append(attrs, "refused_input", d.RefusedInput)
	}
	return attrs
}
