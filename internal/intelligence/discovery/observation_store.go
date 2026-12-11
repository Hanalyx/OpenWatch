package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Hanalyx/openwatch/internal/observationhint"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/jackc/pgx/v5"
)

// persistObservation commits only origin-valid, newer fields under the run lease.
// A discarded result may complete its lease, but cannot change facts or emit a
// successful observation. The caller emits notifications only after this returns.
func (s *Service) persistObservation(ctx context.Context, store *credprotect.Store, origin credprotect.ObservationOrigin, lease queue.Lease, f SystemFacts, obs *observations) (bool, error) {
	applied := false
	stale := false
	if store == nil || origin.Consumer() != credprotect.ObservationDiscovery {
		return false, credprotect.ErrInvalid
	}
	err := store.WithObservationWrite(ctx, origin, func(w credprotect.ObservationWrite) error {
		tx := w.DB()
		hostID := w.Provenance().HostID
		_, capturedAccount := origin.Account()
		if !w.AccountValid() && (capturedAccount || !w.EndpointValid()) {
			stale = true
			return queue.CompleteLeased(ctx, tx, lease)
		}
		if f.schedule != nil && f.schedule.networkError != nil {
			if err := queue.FailLeased(ctx, tx, lease, "host.discovery: "+f.schedule.networkError.Error()); err != nil {
				return err
			}
		} else if err := queue.CompleteLeased(ctx, tx, lease); err != nil {
			return err
		}
		if obs != nil {
			if err := observationhint.MergeObservation(ctx, w, connprofile.Profile{SSHAuthMethod: obs.sshAuth, SudoMode: obs.sudo}); err != nil {
				return err
			}
		}
		// Parent locks serialize first inserts as well as updates. Lock projections
		// in their declared order, including the connection hint row first.
		rows, err := tx.Query(ctx, `SELECT host_id FROM host_connection_profile WHERE host_id=$1 FOR UPDATE`, hostID)
		if err != nil {
			return err
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		priorState := credprotect.NewObservationState()
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT observation_state FROM host_system_info WHERE host_id=$1 FOR UPDATE`, hostID).Scan(&raw)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if err = json.Unmarshal(raw, &priorState); err != nil {
				return err
			}
		}
		updates := map[string]credprotect.FieldObservation{}
		value, err := json.Marshal(f)
		if err != nil {
			return err
		}
		for _, category := range allFactCategories {
			if f.Observed[category] {
				at := f.ObservationTimes[category]
				if at.IsZero() {
					at = f.CollectedAt
				}
				updates[string(category)] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: value, ObservedAt: at}
			} else if reason := f.Attempts[category]; reason != "" {
				updates[string(category)] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: reason}
			}
		}
		if f.schedule != nil {
			raw, err := json.Marshal(f.schedule)
			if err != nil {
				return err
			}
			updates["schedule"] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: raw, ObservedAt: w.Provenance().CapturedAt}
		}
		merged, err := credprotect.MergeObservations(priorState, w, updates)
		if err != nil {
			return err
		}
		if len(merged.Applied) == 0 {
			return nil
		}
		prior, freshRaw, exists, err := readPriorFacts(ctx, tx, hostID)
		if err != nil {
			return err
		}
		priorFresh := map[string]freshnessEntry{}
		if exists && len(freshRaw) > 0 {
			if err = json.Unmarshal(freshRaw, &priorFresh); err != nil {
				return err
			}
		}
		accepted := make(map[FactCategory]bool)
		for _, category := range allFactCategories {
			key := string(category)
			if !merged.Applied[key] {
				continue
			}
			field := merged.State.Fields[key]
			accepted[category] = field.Evaluation == credprotect.ObservationEvaluated
			if accepted[category] {
				applied = true
			}
			if field.ObservedAt != nil {
				entry := freshnessEntry{ObservedAt: *field.ObservedAt, AttemptAt: field.AttemptOrigin.CapturedAt, Status: "stale", Reason: field.Reason}
				if accepted[category] {
					entry.Status = "ok"
					entry.Reason = ""
				}
				priorFresh[key] = entry
			}
		}
		if merged.Applied["schedule"] && f.schedule != nil {
			if f.schedule.networkError != nil {
				if err := recordFailure(ctx, tx, hostID, s.clock(), f.schedule.networkError.Error()); err != nil {
					return err
				}
			} else if applied {
				if err := clearFailures(ctx, tx, hostID); err != nil {
					return err
				}
			}
		}
		f.Observed = accepted
		mergeUnobserved(&f, prior)
		// Refusal-only first observations keep value fields unknown. The aggregate
		// collection time is metadata, never proof of complete field coverage.
		if exists && (!applied || f.CollectedAt.Before(prior.CollectedAt)) {
			f.CollectedAt = prior.CollectedAt
		}
		if f.CollectedAt.IsZero() {
			f.CollectedAt = w.Provenance().CapturedAt
		}
		freshJSON, err := json.Marshal(priorFresh)
		if err != nil {
			return err
		}
		stateJSON, err := json.Marshal(merged.State)
		if err != nil {
			return err
		}
		const upsertSystemInfo = `
		INSERT INTO host_system_info (
			host_id,
			os_name, os_version, os_version_full, os_id, os_id_like,
			os_pretty_name, platform_identifier, os_family,
			kernel_name, kernel_release, kernel_version, architecture,
			mem_total_mb, mem_available_mb, swap_total_mb,
			disk_total_gb, disk_used_gb, disk_free_gb,
			hostname, fqdn,
			selinux_status, apparmor_enabled,
			firewall_service, firewall_status,
			collected_at, category_freshness, observation_state, created_at, updated_at
		) VALUES (
			$1,
			$2, $3, $4, $5, $6,
			$7, $8, $9,
			$10, $11, $12, $13,
			$14, $15, $16,
			$17, $18, $19,
			$20, $21,
			$22, $23,
			$24, $25,
			$26, $27, $28, now(), now()
		)
		ON CONFLICT (host_id) DO UPDATE SET
			os_name             = EXCLUDED.os_name,
			os_version          = EXCLUDED.os_version,
			os_version_full     = EXCLUDED.os_version_full,
			os_id               = EXCLUDED.os_id,
			os_id_like          = EXCLUDED.os_id_like,
			os_pretty_name      = EXCLUDED.os_pretty_name,
			platform_identifier = EXCLUDED.platform_identifier,
			os_family           = EXCLUDED.os_family,
			kernel_name         = EXCLUDED.kernel_name,
			kernel_release      = EXCLUDED.kernel_release,
			kernel_version      = EXCLUDED.kernel_version,
			architecture        = EXCLUDED.architecture,
			mem_total_mb        = EXCLUDED.mem_total_mb,
			mem_available_mb    = EXCLUDED.mem_available_mb,
			swap_total_mb       = EXCLUDED.swap_total_mb,
			disk_total_gb       = EXCLUDED.disk_total_gb,
			disk_used_gb        = EXCLUDED.disk_used_gb,
			disk_free_gb        = EXCLUDED.disk_free_gb,
			hostname            = EXCLUDED.hostname,
			fqdn                = EXCLUDED.fqdn,
			selinux_status      = EXCLUDED.selinux_status,
			apparmor_enabled    = EXCLUDED.apparmor_enabled,
			firewall_service    = EXCLUDED.firewall_service,
			firewall_status     = EXCLUDED.firewall_status,
			collected_at        = EXCLUDED.collected_at,
			category_freshness  = EXCLUDED.category_freshness,
            observation_state = EXCLUDED.observation_state,
			updated_at          = now()`

		if _, err := tx.Exec(ctx, upsertSystemInfo,
			hostID,
			nilIfEmpty(f.OSName), nilIfEmpty(f.OSVersion), nilIfEmpty(f.OSVersionFull),
			nilIfEmpty(f.OSID), nilIfEmpty(f.OSIDLike),
			nilIfEmpty(f.OSPrettyName), nilIfEmpty(f.PlatformIdentifier), nilIfEmpty(f.OSFamily),
			nilIfEmpty(f.KernelName), nilIfEmpty(f.KernelRelease), nilIfEmpty(f.KernelVersion), nilIfEmpty(f.Architecture),
			nilIfZero(f.MemTotalMB), nilIfZero(f.MemAvailableMB), nilIfZero(f.SwapTotalMB),
			nilIfZero(f.DiskTotalGB), nilIfZero(f.DiskUsedGB), nilIfZero(f.DiskFreeGB),
			nilIfEmpty(f.Hostname), nilIfEmpty(f.FQDN),
			nilIfEmpty(f.SELinuxStatus), f.AppArmorEnabled,
			nilIfEmpty(f.FirewallService), nilIfEmpty(f.FirewallStatus),
			f.CollectedAt, freshJSON, stateJSON,
		); err != nil {
			return fmt.Errorf("discovery: upsert host_system_info: %w", err)
		}

		if accepted[CatOSRelease] || accepted[CatUname] {
			_, err = tx.Exec(ctx, `UPDATE hosts SET os_family=$2,os_version=$3,architecture=$4,platform_identifier=$5,os_discovered_at=$6,updated_at=now() WHERE id=$1 AND deleted_at IS NULL`, hostID, nilIfEmpty(f.OSFamily), nilIfEmpty(f.OSVersion), nilIfEmpty(f.Architecture), nilIfEmpty(f.PlatformIdentifier), f.CollectedAt)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if stale {
		return false, credprotect.ErrAccountSnapshotChanged
	}
	return applied, nil
}
