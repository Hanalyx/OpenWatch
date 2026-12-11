package scanterminal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/google/uuid"
)

type canonicalOrigin struct {
	Operation, Host, Credential                            uuid.UUID
	HostRevision, CredentialRevision, Generation, Captured int64
	Hostname, Endpoint, Username                           string
	Port                                                   uint16
}
type canonicalRule struct {
	ID, Status, Severity, Skip string
	Refs                       map[string][]string
	EvidenceBytes              int
	EvidenceSHA256             [32]byte
}
type canonicalPolicy struct {
	Version       string
	Ladder        map[string]int64
	ThresholdBits [3]uint64
}
type canonicalRead struct {
	EngineStart                                                int64
	Catalog                                                    *kensa.ReadCatalogCoverage
	Origin                                                     *canonicalOrigin
	CorpusVariant, Engine                                      string
	Version                                                    int
	Ledger                                                     []kensa.ReadCommandEvidence
	Login                                                      []kensa.ReadAttempt
	Reason                                                     string
	Rules                                                      int
	Commands, Attempts, PasswordWrites, Supported, Unsupported int64
	ResultStart, ResultEnd                                     int64
	Outcomes                                                   []canonicalRule
}

func canonicalPolicyFor(c *claimState) canonicalPolicy {
	p := canonicalPolicy{Version: c.schedule.PolicyVersion, Ladder: map[string]int64{}, ThresholdBits: [3]uint64{math.Float64bits(c.thresholds.MajorWorseningPP), math.Float64bits(c.thresholds.MinorWorseningPP), math.Float64bits(c.thresholds.ImprovementPP)}}
	for k, v := range c.schedule.Ladder {
		p.Ladder[string(k)] = int64(v)
	}
	return p
}
func freezeBytes(st *terminalState) (FrozenTerminal, error) {
	if st.request.RetiredLock == 0 {
		st.request.FrozenPolicy = canonicalPolicyFor(st.claim)
	}
	raw, e := json.Marshal(st.request)
	if e != nil {
		return FrozenTerminal{}, e
	}
	raw = append([]byte(terminalPrefix), raw...)
	if len(raw) > 1<<20 || len(st.diagnostic) > 1<<20 {
		return FrozenTerminal{}, ErrInvalid
	}
	st.raw = raw
	st.digest = sha256.Sum256(raw)
	return FrozenTerminal{state: st}, nil
}

// FreezeTerminal joins the operation, verifies identity and copies its final
// evidence once. Database-only retries reuse the returned sealed value.
func FreezeTerminal(c ScanClaim, t ScanTicket, o *kensa.ReadOperation, result *kensa.Result, cause error) (FrozenTerminal, error) {
	if c.state == nil || o == nil {
		return FrozenTerminal{}, ErrInvalid
	}
	r := o.Request()
	if r.ID != c.state.lease.JobID || r.HostID != c.state.host || r.Lease != c.state.lease || r.Kind != kensa.ScanRead || r.PolicyVersion != c.state.policy {
		return FrozenTerminal{}, ErrInvalid
	}
	d, finishErr := o.Finish()
	// The operation's first unavailable read dominates an engine error derived
	// from that read. A swallowed refusal must never become a host backoff.
	if finishErr != nil {
		cause = finishErr
	}
	return freezeFinished(c, t, o.Origin(), d, result, cause)
}
func freezeFinished(c ScanClaim, t ScanTicket, origin credprotect.ObservationOrigin, d kensa.ReadDiagnostics, result *kensa.Result, cause error) (FrozenTerminal, error) {
	if c.state == nil || t.state != nil && t.state.claim != c.state || d.Version != 1 || d.RequestID != c.state.lease.JobID || d.HostID != c.state.host || d.CompletedAt.IsZero() || d.Bounds.Start.IsZero() || !d.Bounds.Start.Before(d.Bounds.End) {
		return FrozenTerminal{}, ErrInvalid
	}
	st := &terminalState{claim: c.state, ticket: t.state, completed: d.CompletedAt, origin: origin}
	st.request = canonicalRequest{ScanID: c.state.lease.JobID, HostID: c.state.host, LeaseToken: c.state.lease.Token, PayloadSHA256: c.state.payloadHash, Correlation: c.state.correlation, Policy: c.state.policy, Start: d.Bounds.Start.UnixNano(), Admission: d.Bounds.Admission.UnixNano(), Work: d.Bounds.Work.UnixNano(), End: d.Bounds.End.UnixNano(), Completed: d.CompletedAt.UnixNano()}
	if t.state != nil {
		st.request.ClaimID = t.state.id
		st.request.Sequence = t.state.sequence
	}
	v := origin.Provenance()
	rd := canonicalRead{CorpusVariant: d.CorpusVariant, Engine: kensa.KensaModuleVersion, Rules: d.Rules, Commands: d.Commands, Attempts: d.Attempts, PasswordWrites: d.PasswordWrites, Supported: d.Supported, Unsupported: d.Unsupported}
	if v.OperationID != uuid.Nil {
		if !v.Equal(d.Origin) || v.HostID != c.state.host || origin.Consumer() != credprotect.ObservationKensaScan {
			return FrozenTerminal{}, ErrInvalid
		}
		rd.Origin = &canonicalOrigin{Operation: v.OperationID, Host: v.HostID, Credential: v.CredentialID, HostRevision: v.HostRevision, CredentialRevision: v.CredentialRevision, Generation: v.Generation, Captured: v.CapturedAt.UnixNano(), Hostname: v.Hostname, Endpoint: v.Endpoint, Username: v.Username, Port: v.Port}
	}
	if d.EngineStartedAt != nil {
		if d.EngineStartedAt.IsZero() || d.EngineStartedAt.Before(d.Bounds.Start) || d.CompletedAt.Before(*d.EngineStartedAt) {
			return FrozenTerminal{}, ErrInvalid
		}
		rd.EngineStart = d.EngineStartedAt.UnixNano()
	}
	if cause == nil {
		if rd.EngineStart == 0 || result == nil || t.state == nil || rd.Origin == nil || d.CorpusVariant == "" || len(c.state.schedule.Ladder) != 6 {
			return FrozenTerminal{}, ErrInvalid
		}
		if _, ok := origin.Account(); !ok {
			return FrozenTerminal{}, ErrInvalid
		}
		for _, value := range c.state.schedule.Ladder {
			if value < scheduler.MinIntervalFloor || value > scheduler.MaxIntervalCap {
				return FrozenTerminal{}, ErrInvalid
			}
		}
		if e := drift.ValidateThresholds(c.state.thresholds); e != nil {
			return FrozenTerminal{}, e
		}
		for _, v := range []float64{c.state.thresholds.MajorWorseningPP, c.state.thresholds.MinorWorseningPP, c.state.thresholds.ImprovementPP} {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return FrozenTerminal{}, ErrInvalid
			}
		}
		st.complete = true
	} else {

		st.request.Reason = protectedread.Reason(cause)
		var refusal *credprotect.AttemptFailure
		switch {
		case recordingFailed(cause):
			st.request.Reason = string(credprotect.FailureNotRecorded)
		case errors.Is(cause, context.Canceled):
			st.request.Reason = "canceled"
		case errors.As(cause, &refusal) && refusal.Reason != credprotect.FailureCanceled:
			st.request.Reason = string(refusal.Reason)
		case errors.Is(cause, context.DeadlineExceeded):
			st.request.Reason = "timeout"
		case errors.Is(cause, kensa.ErrKensaInternal):
			st.request.Reason = "kensa_error"
		}

		_, accountPresent := origin.Account()
		st.hostFailure = t.state != nil && rd.Origin != nil && accountPresent && d.Attempts > 0 && (st.request.Reason == "transport" || st.request.Reason == "kensa_error")
		st.request.HostFailure = st.hostFailure
	}
	if result != nil {
		if result.HostID != c.state.host || result.PolicyVersion != c.state.policy || result.StartedAt.IsZero() || result.CompletedAt.Before(result.StartedAt) || !utf8.ValidString(d.CorpusVariant) {
			return FrozenTerminal{}, ErrInvalid
		}
		rd.ResultStart = result.StartedAt.UnixNano()
		rd.ResultEnd = result.CompletedAt.UnixNano()
		if st.complete && len(result.Outcomes) != d.Rules {
			return FrozenTerminal{}, ErrInvalid
		}
		copied := *result
		copied.Outcomes = make([]kensa.RuleOutcome, len(result.Outcomes))
		for i, r := range result.Outcomes {
			if r.RuleID == "" || !utf8.ValidString(r.RuleID) || !utf8.ValidString(r.Severity) || !utf8.ValidString(r.SkipReason) || len(r.Evidence) > scanresult.MaxEvidenceBytes || len(r.Evidence) > 0 && !json.Valid(r.Evidence) {
				return FrozenTerminal{}, ErrInvalid
			}
			switch r.Status {
			case kensa.StatusPass, kensa.StatusFail, kensa.StatusSkipped, kensa.StatusError:
			default:
				return FrozenTerminal{}, ErrInvalid
			}
			r.Evidence = bytes.Clone(r.Evidence)
			refs := make(map[string][]string, len(r.FrameworkRefs))
			for k, v := range r.FrameworkRefs {
				if !utf8.ValidString(k) {
					return FrozenTerminal{}, ErrInvalid
				}
				refs[k] = append([]string(nil), v...)
				for _, s := range v {
					if !utf8.ValidString(s) {
						return FrozenTerminal{}, ErrInvalid
					}
				}
				sort.Strings(refs[k])
			}
			r.FrameworkRefs = refs
			copied.Outcomes[i] = r
		}
		sort.Slice(copied.Outcomes, func(i, j int) bool { return copied.Outcomes[i].RuleID < copied.Outcomes[j].RuleID })
		for i, r := range copied.Outcomes {
			if i > 0 && copied.Outcomes[i-1].RuleID == r.RuleID {
				return FrozenTerminal{}, ErrInvalid
			}
			rd.Outcomes = append(rd.Outcomes, canonicalRule{ID: r.RuleID, Status: string(r.Status), Severity: r.Severity, Skip: r.SkipReason, Refs: r.FrameworkRefs, EvidenceBytes: len(r.Evidence), EvidenceSHA256: sha256.Sum256(r.Evidence)})
		}
		st.result = &copied
	}
	st.request.Read = &rd
	diagnostic, e := json.Marshal(d)
	if e != nil {
		return FrozenTerminal{}, e
	}
	var copiedDiagnostic kensa.ReadDiagnostics
	if e = json.Unmarshal(diagnostic, &copiedDiagnostic); e != nil {
		return FrozenTerminal{}, e
	}
	rd.Catalog = copiedDiagnostic.Catalog
	rd.Version = copiedDiagnostic.Version
	rd.Ledger = copiedDiagnostic.Ledger
	rd.Login = copiedDiagnostic.Login
	rd.Reason = copiedDiagnostic.Reason
	st.diagnostic = diagnostic
	return freezeBytes(st)
}

// timeFromNanos keeps canonical timestamps independent of local formatting.
func timeFromNanos(n int64) time.Time { return time.Unix(0, n).UTC() }
