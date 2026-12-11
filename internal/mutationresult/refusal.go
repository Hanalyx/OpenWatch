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
// same names and meanings as kensa's stable codes. evidence_key_changed is
// the protected path's own: the key a composition loaded is not the one this
// process reported at startup.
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

// RefusalCodes is the closed set, in a fixed order. PostgreSQL holds the same
// set in openwatch_mutation_refusal_codes (migration 0079); a test pins them
// equal.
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
	RefusalEvidenceKeyChangedMessage    = "the Kensa evidence signing key changed after this process started; restart it to use the new key"
	RefusalEngineUnavailableMessage     = "the Kensa remediation engine could not start on this server"
	RefusalKensaStoreUnavailableMessage = "the Kensa remediation store could not be opened on this server; " +
		"see docs/runbooks/KENSA_REMEDIATION_STORE.md"
)

// RefusalRuleCorpusUnavailableMessage is the fixed text for
// rule_corpus_unavailable.
const RefusalRuleCorpusUnavailableMessage = "the Kensa rule corpus is not loaded on this server"

// RefusalNoticeFallback is the notice for a code RefusalNotice does not name.
const RefusalNoticeFallback = "remediation is unavailable on this server"

// RefusalNotice is the fixed text for a refusal code, for the
// remediation-failure notification (api-remediation AC-27). Every
// remediation:execute holder reads that notification, so it names no server
// path, key ID or directory; a refusal's Message, which can, stays on the
// request for the operator who fixes it.
func RefusalNotice(code string) string {
	switch code {
	case RefusalEvidenceKeyNotConfigured:
		return "no Kensa evidence signing key is configured"
	case RefusalEvidenceKeyMissing:
		return "the Kensa evidence signing key does not exist"
	case RefusalEvidenceKeyUnreadable:
		return "the Kensa evidence signing key cannot be read"
	case RefusalEvidenceKeyInsecureMode:
		return "the Kensa evidence signing key is not a private key file with mode 0600"
	case RefusalEvidenceKeyInvalid:
		return "the Kensa evidence signing key is not an Ed25519 private key"
	case RefusalEvidencePublicKeyMissing:
		return "the public key for the Kensa evidence signing key is not kept"
	case RefusalEvidencePublicKeyInvalid:
		return "the kept public key does not match the Kensa evidence signing key"
	case RefusalEvidenceKeyUnsupportedPath:
		return "a Kensa evidence key path contains a control character"
	case RefusalRuleCorpusUnavailable:
		return RefusalRuleCorpusUnavailableMessage
	case RefusalEngineUnavailable:
		return RefusalEngineUnavailableMessage
	case RefusalKensaStoreUnavailable:
		return RefusalKensaStoreUnavailableMessage
	case RefusalEvidenceKeyChanged:
		return RefusalEvidenceKeyChangedMessage
	}
	return RefusalNoticeFallback
}

// kensaStoreOpenPrefix is how pkg/kensa wraps a store that will not open.
const kensaStoreOpenPrefix = "kensa: open store: "

// CompositionRefusal classifies an error pkg/kensa returned from composing an
// engine, unwrapped: a store that will not open is kensa_store_unavailable,
// anything else is an engine that could not start. The raw text is never
// part of the refusal.
func CompositionRefusal(err error) *Refusal {
	if err != nil && len(err.Error()) >= len(kensaStoreOpenPrefix) && err.Error()[:len(kensaStoreOpenPrefix)] == kensaStoreOpenPrefix {
		return &Refusal{Code: RefusalKensaStoreUnavailable, Message: RefusalKensaStoreUnavailableMessage}
	}
	return &Refusal{Code: RefusalEngineUnavailable, Message: RefusalEngineUnavailableMessage}
}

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
