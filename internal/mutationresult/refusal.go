package mutationresult

import "unicode"

// Refusal is a stable, operator-facing reason a protected operation refused
// before any host contact (system-kensa-evidence-key C-04, C-05, C-06). Code
// is from a closed set; Message is the fixed sentence for the code and never
// raw dependency text.
type Refusal struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Refusal codes. The evidence key, corpus, engine and store codes have the
// same names and meanings as kensa's stable codes, which a kensa test pins
// equal to these. evidence_key_changed is the protected path's own: the key a
// composition loaded is not the one this process reported at startup.
const (
	RefusalEvidenceKeyNotConfigured   = "evidence_key_not_configured"
	RefusalEvidenceKeyMissing         = "evidence_key_missing"
	RefusalEvidenceKeyUnreadable      = "evidence_key_unreadable"
	RefusalEvidenceKeyInsecureMode    = "evidence_key_insecure_mode"
	RefusalEvidenceKeyInvalid         = "evidence_key_invalid"
	RefusalEvidencePublicKeyMissing   = "evidence_public_key_missing"
	RefusalEvidencePublicKeyInvalid   = "evidence_public_key_invalid"
	RefusalEvidenceKeyUnsupportedPath = "evidence_key_unsupported_path"
	RefusalRuleCorpusUnavailable      = "rule_corpus_unavailable"
	RefusalEngineUnavailable          = "engine_unavailable"
	RefusalKensaStoreUnavailable      = "kensa_store_unavailable"
	RefusalEvidenceKeyChanged         = "evidence_key_changed"
)

// RefusalCodes is the closed set, in a fixed order.
var RefusalCodes = []string{
	RefusalEvidenceKeyNotConfigured, RefusalEvidenceKeyMissing, RefusalEvidenceKeyUnreadable,
	RefusalEvidenceKeyInsecureMode, RefusalEvidenceKeyInvalid, RefusalEvidencePublicKeyMissing,
	RefusalEvidencePublicKeyInvalid, RefusalEvidenceKeyUnsupportedPath, RefusalRuleCorpusUnavailable,
	RefusalEngineUnavailable, RefusalKensaStoreUnavailable, RefusalEvidenceKeyChanged,
}

// MaxRefusalMessage bounds a stored refusal message.
const MaxRefusalMessage = 512

// Fixed messages for the codes whose message names no server path.
const (
	RefusalEvidenceKeyChangedMessage = "the Kensa evidence signing key changed after this process started; restart it to use the new key"
	RefusalEngineUnavailableMessage  = "the Kensa remediation engine could not start on this server"
)

func (r *Refusal) Error() string {
	if r == nil {
		return "mutation: refused"
	}
	return "mutation: refused: " + r.Code
}

// Valid reports whether the code is in the closed set and the message is a
// non-empty single line of at most MaxRefusalMessage bytes.
func (r *Refusal) Valid() bool {
	if r == nil || r.Message == "" || len(r.Message) > MaxRefusalMessage {
		return false
	}
	known := false
	for _, c := range RefusalCodes {
		known = known || c == r.Code
	}
	if !known {
		return false
	}
	for _, c := range r.Message {
		if unicode.IsControl(c) || c == unicode.ReplacementChar {
			return false
		}
	}
	return true
}
