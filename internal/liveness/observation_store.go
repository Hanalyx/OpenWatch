package liveness

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/observationhint"

	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/jackc/pgx/v5"
)

func boolObservation(value bool, now time.Time) cp.FieldObservation {
	raw, _ := json.Marshal(value)
	return cp.FieldObservation{Evaluation: cp.ObservationEvaluated, Value: raw, ObservedAt: now}
}
func skippedObservation(reason string) cp.FieldObservation {
	return cp.FieldObservation{Evaluation: cp.ObservationNotEvaluated, Reason: reason}
}
func observationBool(s cp.ObservationState, key string) (bool, bool) {
	f, ok := s.Fields[key]
	if !ok || f.Evaluation != cp.ObservationEvaluated || f.ValueOrigin == nil {
		return false, false
	}
	var value bool
	if json.Unmarshal(f.Value, &value) != nil {
		return false, false
	}
	return value, true
}

// saveObservation applies only current, newer fields. State and enabled history
// commit together; the caller emits transitions only after this returns nil.
func (s *Service) saveObservation(ctx context.Context, store *cp.Store, origin cp.ObservationOrigin, r MultiLayerResult) (MonitoringState, MonitoringState, bool, error) {
	now := s.clock()
	p := origin.Provenance()
	priorBand, band := StateUnknown, StateUnknown
	changed := false
	legacyChanged := false
	priorLegacy, newLegacy := StatusUnknown, StatusUnknown
	err := store.WithObservationWrite(ctx, origin, func(w cp.ObservationWrite) error {
		if err := observationhint.MergeObservation(ctx, w, r.Hints); err != nil {
			return err
		}
		db := w.DB()
		state := cp.NewObservationState()
		var raw []byte
		var prior LayerCounters
		status := string(StatusUnknown)
		var response *int
		var lastError *string
		var stateAt, nextAt *time.Time
		var consecutive int
		e := db.QueryRow(ctx, `SELECT monitoring_state,reachability_status,observation_state,
   ping_consecutive_failures,ping_consecutive_successes,ssh_consecutive_failures,ssh_consecutive_successes,
   privilege_consecutive_failures,privilege_consecutive_successes,last_response_ms,last_error_type,
   last_state_change_at,next_probe_at,consecutive_failures FROM host_liveness WHERE host_id=$1 FOR UPDATE`, p.HostID).Scan(
			&priorBand, &status, &raw, &prior.PingFail, &prior.PingOK, &prior.SSHFail, &prior.SSHOK, &prior.PrivilegeFail, &prior.PrivilegeOK, &response, &lastError, &stateAt, &nextAt, &consecutive)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return e
		}
		hasPrior := e == nil
		if e == nil {
			if e = json.Unmarshal(raw, &state); e != nil {
				return e
			}
		}
		updates := map[string]cp.FieldObservation{"schedule": boolObservation(true, now)}
		if origin.Consumer() != cp.ObservationBanner {
			updates["ping"] = skippedObservation("not_attempted")
			if r.PingOK || r.PingErr != nil {
				updates["ping"] = boolObservation(r.PingOK, now)
			}
			reason := r.PrivilegeReason
			if reason == "" {
				reason = "not_evaluated"
			}
			updates["privilege"] = skippedObservation(reason)
			if r.PrivilegeAttempted {
				updates["privilege"] = boolObservation(r.PrivilegeOK, now)
			}
		}
		updates["banner"] = skippedObservation("not_attempted")
		if r.SSHAttempted {
			updates["banner"] = boolObservation(r.SSHOK, now)
		}
		merged, e := cp.MergeObservations(state, w, updates)
		if e != nil {
			return e
		}
		priorLegacy = Status(status)
		priorConsecutive := consecutive
		accepted := r
		if !merged.Applied["ping"] {
			accepted.PingOK = false
			accepted.PingErr = nil
		}
		if !merged.Applied["banner"] {
			accepted.SSHAttempted = false
			accepted.SSHOK = false
			accepted.SSHErr = nil
		}
		if !merged.Applied["privilege"] {
			accepted.PrivilegeAttempted = false
			accepted.PrivilegeOK = false
			accepted.PrivilegeErr = nil
		}
		next := AdvanceCounters(prior, accepted)
		combined := accepted
		if v, ok := observationBool(merged.State, "ping"); ok {
			combined.PingOK = v
		}
		if v, ok := observationBool(merged.State, "banner"); ok {
			combined.SSHAttempted = true
			combined.SSHOK = v
		}
		if v, ok := observationBool(merged.State, "privilege"); ok {
			combined.PrivilegeAttempted = true
			combined.PrivilegeOK = v
		} else {
			combined.PrivilegeAttempted = false
		}
		combined.FirstFailedLayer = LayerNone
		if _, ok := observationBool(merged.State, "ping"); ok && !combined.PingOK {
			combined.FirstFailedLayer = LayerPing
		} else if combined.SSHAttempted && !combined.SSHOK {
			combined.FirstFailedLayer = LayerSSH
		} else if combined.PrivilegeAttempted && !combined.PrivilegeOK {
			combined.FirstFailedLayer = LayerPrivilege
		}
		thresholds := s.multiThresholds
		if thresholds == (MultiLayerThresholds{}) {
			thresholds = DefaultMultiLayerThresholds()
		}
		band = priorBand
		if len(merged.Applied) > 0 {
			band = DeriveMonitoringState(priorBand, next, thresholds, combined)
			if band == StateOnline && priorBand != StateOnline && !accepted.PrivilegeAttempted {
				band = priorBand
			}
			changed = band != priorBand
			if merged.Applied["banner"] && r.SSHAttempted {
				status = string(StatusUnreachable)
				if r.SSHOK {
					status = string(StatusReachable)
				}
			}
			if merged.Applied["ping"] && r.PingErr != nil {
				status = string(StatusUnreachable)
			}
			if merged.Applied["schedule"] {
				n := now.Add(bandIntervalForMonitoringState(band, s.readConfig()))
				nextAt = &n
				ms := int(r.TotalRTT / time.Millisecond)
				response = &ms
				code := multiLayerErrorType(r)
				lastError = nil
				if code != "" {
					lastError = &code
				}
			}
			if stateAt == nil || changed {
				at := now
				stateAt = &at
			}
			consecutive = next.PingFail + next.SSHFail + next.PrivilegeFail
			if origin.Consumer() == cp.ObservationBanner {
				band = priorBand
				changed = false
				if merged.Applied["banner"] && r.SSHAttempted {
					newLegacy, consecutive, legacyChanged = s.computeNewState(hasPrior, priorLegacy, priorConsecutive, ProbeResult{Reachable: r.SSHOK, Error: r.SSHErr, ResponseTime: r.TotalRTT})
					status = string(newLegacy)
				}
				if merged.Applied["schedule"] {
					n := now.Add(bandIntervalFor(Status(status), consecutive, s.readConfig()))
					nextAt = &n
				}
			}

			encoded, e := json.Marshal(merged.State)
			if e != nil {
				return e
			}
			privilege := merged.State.Fields["privilege"]
			evaluation := "unknown"
			var reason *string
			var attemptAt, observedAt *time.Time
			var value *bool
			if privilege.Generation > 0 {
				evaluation = string(privilege.Evaluation)
				if privilege.Reason != "" {
					v := privilege.Reason
					reason = &v
				}
				at := privilege.AttemptOrigin.CapturedAt
				attemptAt = &at
				observedAt = privilege.ObservedAt
				if privilege.ValueOrigin != nil {
					var v bool
					if e = json.Unmarshal(privilege.Value, &v); e != nil {
						return e
					}
					value = &v
				}
			}
			_, e = db.Exec(ctx, `INSERT INTO host_liveness(host_id,reachability_status,monitoring_state,last_probe_at,
    last_response_ms,consecutive_failures,last_state_change_at,last_error_type,next_probe_at,updated_at,
    ping_consecutive_failures,ping_consecutive_successes,ssh_consecutive_failures,ssh_consecutive_successes,
    privilege_consecutive_failures,privilege_consecutive_successes,observation_state,
    privilege_evaluation,privilege_reason,privilege_attempt_at,privilege_observed_at,privilege_value)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$4,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
    ON CONFLICT(host_id) DO UPDATE SET reachability_status=EXCLUDED.reachability_status,monitoring_state=EXCLUDED.monitoring_state,
    last_probe_at=CASE WHEN $22 THEN EXCLUDED.last_probe_at ELSE host_liveness.last_probe_at END,
    last_response_ms=EXCLUDED.last_response_ms,consecutive_failures=EXCLUDED.consecutive_failures,
    last_state_change_at=EXCLUDED.last_state_change_at,last_error_type=EXCLUDED.last_error_type,next_probe_at=EXCLUDED.next_probe_at,
    updated_at=EXCLUDED.updated_at,ping_consecutive_failures=EXCLUDED.ping_consecutive_failures,ping_consecutive_successes=EXCLUDED.ping_consecutive_successes,
    ssh_consecutive_failures=EXCLUDED.ssh_consecutive_failures,ssh_consecutive_successes=EXCLUDED.ssh_consecutive_successes,
    privilege_consecutive_failures=EXCLUDED.privilege_consecutive_failures,privilege_consecutive_successes=EXCLUDED.privilege_consecutive_successes,
    observation_state=EXCLUDED.observation_state,privilege_evaluation=EXCLUDED.privilege_evaluation,privilege_reason=EXCLUDED.privilege_reason,
    privilege_attempt_at=EXCLUDED.privilege_attempt_at,privilege_observed_at=EXCLUDED.privilege_observed_at,privilege_value=EXCLUDED.privilege_value`,
				p.HostID, status, string(band), now, response, consecutive, stateAt, lastError, nextAt,
				next.PingFail, next.PingOK, next.SSHFail, next.SSHOK, next.PrivilegeFail, next.PrivilegeOK, encoded, evaluation, reason, attemptAt, observedAt, value, merged.Applied["schedule"])
			if e != nil {
				return e
			}
		}
		if !s.historyEnabled {
			return nil
		}
		var ping, banner, privilege *bool
		if r.PingOK || r.PingErr != nil {
			v := r.PingOK
			ping = &v
		}
		if r.SSHAttempted {
			v := r.SSHOK
			banner = &v
		}
		if r.PrivilegeAttempted {
			v := r.PrivilegeOK
			privilege = &v
		}
		evaluation := "not_evaluated"
		reason := r.PrivilegeReason
		if reason == "" {
			reason = "not_evaluated"
		}
		if r.PrivilegeAttempted {
			evaluation = "evaluated"
			reason = ""
		}
		originJSON, e := json.Marshal(p)
		if e != nil {
			return e
		}
		var failedLayer *string
		if r.FirstFailedLayer != LayerNone {
			v := string(r.FirstFailedLayer)
			failedLayer = &v
		}
		var responseMS *int
		if r.TotalRTT > 0 {
			v := int(r.TotalRTT / time.Millisecond)
			responseMS = &v
		}
		var errorMessage *string
		for _, cause := range []error{r.PingErr, r.SSHErr, r.PrivilegeErr} {
			if cause != nil {
				v := cause.Error()
				errorMessage = &v
				break
			}
		}
		// Equal previous_state makes non-transitions explicit even for old readers.
		_, e = db.Exec(ctx, `INSERT INTO host_monitoring_history(host_id,check_time,monitoring_state,previous_state,ping_ok,ssh_ok,privilege_ok,operation_id,observation_generation,observation_origin,observation_disposition,privilege_evaluation,privilege_reason,failed_layer,response_time_ms,error_message,error_type)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) ON CONFLICT(operation_id) DO NOTHING`,
			p.HostID, now, string(band), string(priorBand), ping, banner, privilege, p.OperationID, p.Generation, originJSON, merged.Disposition, evaluation, reason, failedLayer, responseMS, errorMessage, multiLayerErrorType(r))
		return e
	})
	if err != nil {
		return priorBand, priorBand, false, err
	}
	if legacyChanged {
		s.metrics.StateTransitionCount.Add(1)
		probe := ProbeResult{Reachable: r.SSHOK, Error: r.SSHErr, ResponseTime: r.TotalRTT}
		s.emitTransition(ctx, p.HostID, probe, newLegacy)
		s.publishHeartbeat(ctx, p.HostID, probe, priorLegacy, newLegacy, now)
	}
	return band, priorBand, changed, nil
}
