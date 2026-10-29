package collector

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/Hanalyx/openwatch/internal/observationhint"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// persistObservation recomputes changes from the locked current snapshot.
// Events and accepted fields commit together; callers publish only afterward.
func (s *Service) persistObservation(ctx context.Context, store *credprotect.Store, origin credprotect.ObservationOrigin, updates map[string]credprotect.FieldObservation, hints ...connprofile.Profile) ([]Event, error) {
	var events []Event
	if store == nil || origin.Consumer() != credprotect.ObservationCollector {
		return nil, credprotect.ErrInvalid
	}
	err := store.WithObservationWrite(ctx, origin, func(w credprotect.ObservationWrite) error {
		_, capturedAccount := origin.Account()
		if !w.AccountValid() && (capturedAccount || !w.EndpointValid()) {
			return credprotect.ErrAccountSnapshotChanged
		}
		for _, hint := range hints {
			if err := observationhint.MergeObservation(ctx, w, hint); err != nil {
				return err
			}
		}
		tx := w.DB()
		host := w.Provenance().HostID
		rows, err := tx.Query(ctx, `SELECT host_id FROM host_connection_profile WHERE host_id=$1 FOR UPDATE`, host)
		if err != nil {
			return err
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		var snapRaw, stateRaw, freshRaw []byte
		err = tx.QueryRow(ctx, `SELECT snapshot,observation_state,category_freshness FROM host_intelligence_state WHERE host_id=$1 FOR UPDATE`, host).Scan(&snapRaw, &stateRaw, &freshRaw)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		prior := Snapshot{}
		state := credprotect.NewObservationState()
		fresh := map[string]snapFreshnessEntry{}
		if err == nil {
			for _, part := range []struct {
				raw  []byte
				into any
			}{{snapRaw, &prior}, {stateRaw, &state}, {freshRaw, &fresh}} {
				if err = json.Unmarshal(part.raw, part.into); err != nil {
					return err
				}
			}
		}
		merged, err := credprotect.MergeObservations(state, w, updates)
		if err != nil {
			return err
		}
		if len(merged.Applied) == 0 {
			return nil
		}
		next, err := projectObservedFields(prior, merged)
		if err != nil {
			return err
		}
		for key := range merged.Applied {
			if at := merged.State.Fields[key].ObservedAt; at != nil && at.After(next.CollectedAt) {
				next.CollectedAt = *at
			}
		}
		// The aggregate row timestamp is required even for a first refusal.
		// Once facts exist, only a newly observed field can advance their age.
		if next.CollectedAt.IsZero() {
			next.CollectedAt = w.Provenance().CapturedAt
		}
		baseline, err := cloneSnapshot(prior)
		if err != nil {
			return err
		}
		// Never compare a new target with values attributed to an earlier account
		// or endpoint. Unknown legacy provenance cannot establish a change either.
		for key := range merged.Applied {
			before := state.Fields[key]
			if before.ValueOrigin == nil || !sameObservationTarget(*before.ValueOrigin, w.Provenance()) {
				if err = copyObservedField(&baseline, next, key); err != nil {
					return err
				}
			}
		}
		events = Diff(baseline, next)
		shadow := merged.State.Fields["users.shadow"]
		oldShadow := state.Fields["users.shadow"]
		shadowComparable := merged.Applied["users.shadow"] && shadow.Evaluation == credprotect.ObservationEvaluated && oldShadow.ValueOrigin != nil && sameObservationTarget(*oldShadow.ValueOrigin, w.Provenance())
		if !shadowComparable {
			kept := events[:0]
			for _, event := range events {
				if event.Code != CodeAccountUserLocked && event.Code != CodeAccountUserUnlocked && event.Code != CodeAccountPasswordExpired {
					kept = append(kept, event)
				}
			}
			events = kept
		}
		updateObservationFreshness(fresh, merged)
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		metadata, err := json.Marshal(merged.State)
		if err != nil {
			return err
		}
		freshness, err := json.Marshal(fresh)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO host_intelligence_state(host_id,snapshot,collected_at,category_freshness,observation_state,created_at,updated_at)
   VALUES($1,$2,$3,$4,$5,now(),now()) ON CONFLICT(host_id) DO UPDATE SET snapshot=EXCLUDED.snapshot,collected_at=EXCLUDED.collected_at,category_freshness=EXCLUDED.category_freshness,observation_state=EXCLUDED.observation_state,updated_at=now()`, host, raw, next.CollectedAt, freshness, metadata); err != nil {
			return err
		}
		correlationID, _ := correlation.From(ctx)
		for _, event := range events {
			detail, err := json.Marshal(event.Detail)
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `INSERT INTO host_intelligence_events(id,host_id,event_code,severity,detail,occurred_at,detected_at,correlation_id) VALUES($1,$2,$3,$4,$5,$6,now(),$7) ON CONFLICT(host_id,event_code,occurred_at) DO NOTHING`, uuid.New(), host, string(event.Code), event.Severity, detail, next.CollectedAt, correlationID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}
func sameObservationTarget(a, b credprotect.ObservationProvenance) bool {
	return a.HostID == b.HostID && a.HostRevision == b.HostRevision && a.CredentialID == b.CredentialID && a.CredentialRevision == b.CredentialRevision && a.Hostname == b.Hostname && a.Endpoint == b.Endpoint && a.Port == b.Port && a.Username == b.Username
}
func cloneSnapshot(s Snapshot) (Snapshot, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return Snapshot{}, err
	}
	var copy Snapshot
	err = json.Unmarshal(raw, &copy)
	return copy, err
}
func copyShadow(to UserSnapshot, from UserSnapshot) UserSnapshot {
	to.Locked = from.Locked
	to.LastChangeDays = from.LastChangeDays
	to.MaxDays = from.MaxDays
	to.PasswordExpiresAt = from.PasswordExpiresAt
	return to
}
func simpleFields(s *Snapshot) map[string]any {
	return map[string]any{"groups": &s.Groups, "packages": &s.Packages, "services": &s.Services, "kernel_release": &s.KernelRelease, "ports": &s.ListeningPorts, "interfaces": &s.NetworkInterfaces, "routes": &s.Routes, "firewall": &s.FirewallRuleCount, "uptime": &s.UptimeSeconds, "mountpoints": &s.Mountpoints, "reboot": &s.RebootRequired}
}
func projectObservedFields(prior Snapshot, merged credprotect.ObservationMerge) (Snapshot, error) {
	next, err := cloneSnapshot(prior)
	if err != nil {
		return Snapshot{}, err
	}
	accepted := func(key string) bool {
		return merged.Applied[key] && merged.State.Fields[key].Evaluation == credprotect.ObservationEvaluated
	}
	if accepted("users.passwd") {
		users := map[string]UserSnapshot{}
		if err = json.Unmarshal(merged.State.Fields["users.passwd"].Value, &users); err != nil {
			return Snapshot{}, err
		}
		for name, user := range users {
			if previous, ok := prior.Users[name]; ok && previous.UID == user.UID {
				users[name] = copyShadow(user, previous)
			} else {
				users[name] = copyShadow(user, UserSnapshot{})
			}
		}
		next.Users = users
	}
	if accepted("users.shadow") {
		users := map[string]UserSnapshot{}
		if err = json.Unmarshal(merged.State.Fields["users.shadow"].Value, &users); err != nil {
			return Snapshot{}, err
		}
		for name, user := range next.Users {
			if shadow, ok := users[name]; ok && user.UID == shadow.UID {
				next.Users[name] = copyShadow(user, shadow)
			}
		}
	}
	for key, destination := range simpleFields(&next) {
		if accepted(key) {
			if err = replaceObservedValue(merged.State.Fields[key].Value, destination); err != nil {
				return Snapshot{}, err
			}
		}
	}
	if accepted("interfaces") {
		old := map[string]NetworkInterface{}
		for _, iface := range prior.NetworkInterfaces {
			old[iface.Name] = iface
		}
		for i, iface := range next.NetworkInterfaces {
			if previous, ok := old[iface.Name]; ok {
				next.NetworkInterfaces[i].Driver = previous.Driver
				next.NetworkInterfaces[i].SpeedMbps = previous.SpeedMbps
				next.NetworkInterfaces[i].Duplex = previous.Duplex
				next.NetworkInterfaces[i].RxBytes = previous.RxBytes
				next.NetworkInterfaces[i].TxBytes = previous.TxBytes
			}
		}
	}
	if accepted("interface_stats") {
		var stats map[string]sysfsStats
		if err = json.Unmarshal(merged.State.Fields["interface_stats"].Value, &stats); err != nil {
			return Snapshot{}, err
		}
		next.NetworkInterfaces = MergeNetworkInterfaces(next.NetworkInterfaces, stats)
	}

	for key := range merged.Applied {
		if !strings.HasPrefix(key, "config:") || !accepted(key) {
			continue
		}
		var hash string
		if err = json.Unmarshal(merged.State.Fields[key].Value, &hash); err != nil {
			return Snapshot{}, err
		}
		if next.ConfigHashes == nil {
			next.ConfigHashes = map[string]string{}
		}
		next.ConfigHashes[strings.TrimPrefix(key, "config:")] = hash
	}
	return next, nil
}
func copyObservedField(dst *Snapshot, src Snapshot, key string) error {
	if key == "users.passwd" {
		raw, err := json.Marshal(src.Users)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, &dst.Users)
	}
	if key == "users.shadow" {
		for name, user := range dst.Users {
			if value, ok := src.Users[name]; ok {
				dst.Users[name] = copyShadow(user, value)
			}
		}
		return nil
	}
	if strings.HasPrefix(key, "config:") {
		if dst.ConfigHashes == nil {
			dst.ConfigHashes = map[string]string{}
		}
		path := strings.TrimPrefix(key, "config:")
		dst.ConfigHashes[path] = src.ConfigHashes[path]
		return nil
	}
	source := simpleFields(&src)[key]
	target := simpleFields(dst)[key]
	if source == nil || target == nil {
		return nil
	}
	raw, err := json.Marshal(source)
	if err != nil {
		return err
	}
	return replaceObservedValue(raw, target)
}
func updateObservationFreshness(fresh map[string]snapFreshnessEntry, merged credprotect.ObservationMerge) {
	categories := map[string][]string{
		"users": {"users.passwd", "users.shadow"}, "groups": {"groups"}, "packages": {"packages"}, "services": {"services"}, "kernel_release": {"kernel_release"}, "listening_ports": {"ports"}, "network_interfaces": {"interfaces", "interface_stats"}, "routes": {"routes"}, "firewall_rule_count": {"firewall"}, "uptime": {"uptime"}, "mountpoints": {"mountpoints"}, "reboot": {"reboot"},
		"config_hashes": {"config:/etc/passwd", "config:/etc/shadow", "config:/etc/sudoers", "config:/etc/ssh/sshd_config"},
	}
	for category, keys := range categories {
		changed := false
		entry, exists := fresh[category]
		reason := "partial"
		for _, key := range keys {
			if !merged.Applied[key] {
				continue
			}
			changed = true
			field := merged.State.Fields[key]
			if field.AttemptOrigin.CapturedAt.After(entry.AttemptAt) {
				entry.AttemptAt = field.AttemptOrigin.CapturedAt
			}
			if field.Reason != "" {
				reason = field.Reason
			}
		}
		if !changed {
			continue
		}
		if merged.State.FreshCoverage(keys...) {
			entry.Status = "ok"
			entry.Reason = ""
			for _, key := range keys {
				if at := merged.State.Fields[key].ObservedAt; at != nil && at.After(entry.ObservedAt) {
					entry.ObservedAt = *at
				}
			}
			fresh[category] = entry
		} else if exists {
			entry.Status = "stale"
			entry.Reason = reason
			fresh[category] = entry
		}
	}
}

// replaceObservedValue replaces an observed collection as a whole. Decoding an
// empty object into an existing Go map would otherwise retain its old entries.
func replaceObservedValue(raw []byte, destination any) error {
	pointer := reflect.ValueOf(destination)
	value := reflect.New(pointer.Type().Elem())
	if err := json.Unmarshal(raw, value.Interface()); err != nil {
		return err
	}
	pointer.Elem().Set(value.Elem())
	return nil
}
