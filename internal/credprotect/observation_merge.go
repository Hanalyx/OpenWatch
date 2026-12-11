package credprotect

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
)

// ObservationEvaluation never encodes a missing observation as false.
type ObservationEvaluation string

const (
	ObservationEvaluated    ObservationEvaluation = "evaluated"
	ObservationNotEvaluated ObservationEvaluation = "not_evaluated"
)

// FieldObservation is parser output from one declared field read.
type FieldObservation struct {
	Evaluation ObservationEvaluation
	Reason     string
	Value      json.RawMessage
	ObservedAt time.Time
}

// ObservedField keeps attempt and value provenance separately across refusals.
type ObservedField struct {
	Generation    int64                  `json:"generation"`
	Evaluation    ObservationEvaluation  `json:"evaluation"`
	Reason        string                 `json:"reason,omitempty"`
	AttemptOrigin ObservationProvenance  `json:"attempt_origin"`
	ValueOrigin   *ObservationProvenance `json:"value_origin,omitempty"`
	Value         json.RawMessage        `json:"value,omitempty"`
	ObservedAt    *time.Time             `json:"observed_at,omitempty"`
}

// ObservationState is durable attribution, not an authority token.
type ObservationState struct {
	Version int                      `json:"version"`
	Fields  map[string]ObservedField `json:"fields"`
}

func NewObservationState() ObservationState {
	return ObservationState{Version: 1, Fields: map[string]ObservedField{}}
}

// ObservationMerge reports only fields actually accepted under current locks.
type ObservationMerge struct {
	State       ObservationState
	Applied     map[string]bool
	Disposition string
}

func observationFieldAllowed(c ObservationConsumer, k string) bool {
	var list string
	switch c {
	case ObservationDiscovery:
		list = "os_release uname memory disk hostname fqdn selinux apparmor firewall schedule ssh_hint sudo_hint"
	case ObservationCollector:
		list = "users.passwd users.shadow groups packages services kernel_release ports interfaces interface_stats routes firewall uptime mountpoints reboot schedule ssh_hint sudo_hint"
	case ObservationScheduled:
		list = "ping banner privilege schedule ssh_hint sudo_hint"
	case ObservationBanner:
		list = "banner schedule"
	default:
		return false
	}
	if c == ObservationCollector && strings.HasPrefix(k, "config:") {
		switch strings.TrimPrefix(k, "config:") {
		case "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config":
			return true
		default:
			return false
		}
	}
	for _, known := range strings.Fields(list) {
		if k == known {
			return true
		}
	}
	return false
}
func endpointField(c ObservationConsumer, k string) bool {
	return k == "schedule" || (c == ObservationBanner || c == ObservationScheduled) && (k == "ping" || k == "banner")
}

// MergeObservations must run inside WithObservationWrite. A row lock protects
// the state passed here and its replacement; wall-clock time never orders saves.
func MergeObservations(prior ObservationState, w ObservationWrite, updates map[string]FieldObservation) (ObservationMerge, error) {
	result := ObservationMerge{State: NewObservationState(), Applied: map[string]bool{}, Disposition: "superseded"}
	if w.origin.state == nil || prior.Version != 1 || prior.Fields == nil {
		return result, ErrInvalid
	}
	for key, v := range prior.Fields {
		if v.Generation < 0 || !(observationFieldAllowed(ObservationScheduled, key) || observationFieldAllowed(ObservationDiscovery, key) || observationFieldAllowed(ObservationCollector, key)) {
			return result, ErrInvalid
		}
		v.Value = bytes.Clone(v.Value)
		result.State.Fields[key] = v
	}
	for key, v := range updates {
		if !observationFieldAllowed(w.origin.Consumer(), key) || v.Evaluation != ObservationEvaluated && v.Evaluation != ObservationNotEvaluated {
			return result, ErrInvalid
		}
		if v.Evaluation == ObservationEvaluated && (!json.Valid(v.Value) || v.ObservedAt.IsZero()) || v.Evaluation == ObservationNotEvaluated && v.Reason == "" {
			return result, ErrInvalid
		}
	}
	for key, v := range updates {
		valid := w.AccountValid()
		if endpointField(w.origin.Consumer(), key) {
			valid = w.EndpointValid()
		}
		// A captured absence can record a refusal, never an observed account value.
		// It stays bound to the original endpoint and does not select a new default.
		if !valid && !w.origin.state.account.valid() && w.EndpointValid() && v.Evaluation == ObservationNotEvaluated {
			valid = true
		}
		if !valid {
			if len(result.Applied) == 0 {
				result.Disposition = "stale_origin"
			}
			continue
		}
		old := result.State.Fields[key]
		if old.Generation >= w.Generation() {
			continue
		}
		old.Generation = w.Generation()
		old.Evaluation = v.Evaluation
		old.Reason = v.Reason
		old.AttemptOrigin = w.Provenance()
		if v.Evaluation == ObservationEvaluated {
			p := w.Provenance()
			at := v.ObservedAt
			old.ValueOrigin = &p
			old.Value = bytes.Clone(v.Value)
			old.ObservedAt = &at
			old.Reason = ""
		}
		result.State.Fields[key] = old
		result.Applied[key] = true
		result.Disposition = "applied"
	}
	return result, nil
}

// FreshCoverage requires one complete origin/generation, never partial reads.
func (s ObservationState) FreshCoverage(keys ...string) bool {
	if len(keys) == 0 {
		return false
	}
	var first ObservationProvenance
	for i, k := range keys {
		f, ok := s.Fields[k]
		if !ok || f.Evaluation != ObservationEvaluated || f.ValueOrigin == nil || f.Generation != f.ValueOrigin.Generation {
			return false
		}
		if i == 0 {
			first = *f.ValueOrigin
		} else if !first.Equal(*f.ValueOrigin) {
			return false
		}
	}
	return true
}
