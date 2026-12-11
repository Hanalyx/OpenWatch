package server

import (
	"context"
	"encoding/json"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/host"
	"github.com/Hanalyx/openwatch/internal/server/api"
	"github.com/google/uuid"
)

func readObservationView(ctx context.Context, q credprotect.ObservationReader, host uuid.UUID, consumer credprotect.ObservationConsumer, raw []byte) (map[string]credprotect.ObservedFieldView, error) {
	state := credprotect.NewObservationState()
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, err
	}
	return credprotect.ReadObservationView(ctx, q, host, consumer, state)
}
func apiObservationProvenance(p credprotect.ObservationProvenance) *api.ObservationProvenance {
	if p.OperationID == uuid.Nil || p.Generation <= 0 {
		return nil
	}
	out := &api.ObservationProvenance{CapturedAt: p.CapturedAt, Endpoint: p.Endpoint, Generation: p.Generation, HostId: p.HostID, HostRevision: p.HostRevision, Hostname: p.Hostname, OperationId: p.OperationID, Port: int(p.Port)}
	if p.CredentialID != uuid.Nil {
		out.CredentialId = &p.CredentialID
		out.CredentialRevision = &p.CredentialRevision
		out.Username = &p.Username
	}
	return out
}
func apiObservationAttempts(view map[string]credprotect.ObservedFieldView) *api.ObservationAttempts {
	out := api.ObservationAttempts{}
	for key, v := range view {
		if key == "schedule" || key == "ssh_hint" || key == "sudo_hint" {
			continue
		}
		f := v.Field
		row := api.FieldObservationStatus{Evaluation: api.FieldObservationStatusEvaluation(f.Evaluation), OriginStatus: "unknown", AttemptOriginStatus: "unknown", ObservedAt: f.ObservedAt, Generation: &f.Generation}
		if !row.Evaluation.Valid() {
			row.Evaluation = "unknown"
		}
		row.AttemptOrigin = apiObservationProvenance(f.AttemptOrigin)
		if row.AttemptOrigin != nil {
			row.AttemptAt = &f.AttemptOrigin.CapturedAt
			row.AttemptOriginStatus = "origin_changed"
			if v.AttemptCurrent {
				row.AttemptOriginStatus = "current"
			}
		}
		if f.ValueOrigin != nil {
			row.ValueOrigin = apiObservationProvenance(*f.ValueOrigin)
			if row.ValueOrigin != nil {
				row.OriginStatus = "origin_changed"
				if v.ValueCurrent {
					row.OriginStatus = "current"
				}
			}
		}
		reason := f.Reason
		if row.OriginStatus == "origin_changed" || row.AttemptOriginStatus == "origin_changed" {
			reason = "origin_changed"
		}
		if reason != "" {
			row.Reason = &reason
		}
		out[key] = row
	}
	return &out
}
func maskObservationFreshness(fresh *api.CategoryFreshness, view map[string]credprotect.ObservedFieldView, groups map[string][]string) {
	if fresh == nil {
		return
	}
	for category, entry := range *fresh {
		keys, known := groups[category]
		reason := ""
		if !known {
			reason = "unknown"
		}
		var operation uuid.UUID
		for _, key := range keys {
			v, ok := view[key]
			if !ok || v.Field.ValueOrigin == nil {
				reason = "unknown"
				break
			}
			if !v.ValueCurrent || !v.AttemptCurrent {
				reason = "origin_changed"
				break
			}
			if v.Field.Evaluation != credprotect.ObservationEvaluated || v.Field.Generation != v.Field.ValueOrigin.Generation {
				reason = v.Field.Reason
				if reason == "" {
					reason = "not_evaluated"
				}
				break
			}
			if operation == uuid.Nil {
				operation = v.Field.ValueOrigin.OperationID
			} else if operation != v.Field.ValueOrigin.OperationID {
				reason = "partial"
				break
			}
		}
		if reason != "" {
			entry.Status = "stale"
			r := api.FreshnessEntryReason(reason)
			if !r.Valid() {
				r = "unknown"
			}
			entry.Reason = &r
			(*fresh)[category] = entry
		}
	}
}

var discoveryObservationGroups = map[string][]string{
	"os_release": {"os_release"}, "uname": {"uname"}, "memory": {"memory"}, "disk": {"disk"}, "hostname": {"hostname"}, "fqdn": {"fqdn"}, "selinux": {"selinux"}, "apparmor": {"apparmor"}, "firewall": {"firewall"},
}

func maskSystemInfo(resp *api.HostSystemInfo, view map[string]credprotect.ObservedFieldView) {
	if !view["os_release"].ValueCurrent {
		resp.OsName = nil
		resp.OsVersion = nil
		resp.OsVersionFull = nil
		resp.OsId = nil
		resp.OsIdLike = nil
		resp.OsPrettyName = nil
		resp.PlatformIdentifier = nil
		resp.OsFamily = nil
	}
	if !view["uname"].ValueCurrent {
		resp.KernelName = nil
		resp.KernelRelease = nil
		resp.KernelVersion = nil
		resp.Architecture = nil
	}
	if !view["memory"].ValueCurrent {
		resp.MemTotalMb = nil
		resp.MemAvailableMb = nil
		resp.SwapTotalMb = nil
	}
	if !view["disk"].ValueCurrent {
		resp.DiskTotalGb = nil
		resp.DiskUsedGb = nil
		resp.DiskFreeGb = nil
	}
	if !view["hostname"].ValueCurrent {
		resp.Hostname = nil
	}
	if !view["fqdn"].ValueCurrent {
		resp.Fqdn = nil
	}
	if !view["selinux"].ValueCurrent {
		resp.SelinuxStatus = nil
	}
	if !view["apparmor"].ValueCurrent {
		resp.ApparmorEnabled = nil
	}
	if !view["firewall"].ValueCurrent {
		resp.FirewallService = nil
		resp.FirewallStatus = nil
	}
	resp.ObservationAttempts = apiObservationAttempts(view)
	maskObservationFreshness(resp.CategoryFreshness, view, discoveryObservationGroups)
}

var intelligenceObservationGroups = map[string][]string{
	"users": {"users.passwd", "users.shadow"}, "groups": {"groups"}, "packages": {"packages"}, "services": {"services"}, "listening_ports": {"ports"}, "network_interfaces": {"interfaces", "interface_stats"}, "routes": {"routes"}, "firewall_rule_count": {"firewall"}, "kernel_release": {"kernel_release"}, "uptime": {"uptime", "reboot"}, "mountpoints": {"mountpoints"}, "config_hashes": {"config:/etc/passwd", "config:/etc/shadow", "config:/etc/sudoers", "config:/etc/ssh/sshd_config"},
}

func maskIntelligence(resp *api.IntelligenceState, view map[string]credprotect.ObservedFieldView) {
	for field, key := range map[string]string{"groups": "groups", "packages": "packages", "services": "services", "listening_ports": "ports", "network_interfaces": "interfaces", "routes": "routes", "firewall_rule_count": "firewall", "kernel_release": "kernel_release", "uptime_seconds": "uptime", "reboot_required": "reboot", "mountpoints": "mountpoints"} {
		if !view[key].ValueCurrent {
			delete(resp.Snapshot, field)
		}
	}
	if !view["users.passwd"].ValueCurrent {
		delete(resp.Snapshot, "users")
	} else if !view["users.shadow"].ValueCurrent {
		if users, ok := resp.Snapshot["users"].(map[string]any); ok {
			for _, value := range users {
				if user, ok := value.(map[string]any); ok {
					for _, key := range []string{"locked", "last_change_days", "max_days", "password_expires_at"} {
						delete(user, key)
					}
				}
			}
		}
	}
	if !view["interface_stats"].ValueCurrent {
		if interfaces, ok := resp.Snapshot["network_interfaces"].([]any); ok {
			for _, value := range interfaces {
				if item, ok := value.(map[string]any); ok {
					for _, key := range []string{"mtu", "driver", "speed_mbps", "duplex", "rx_bytes", "tx_bytes"} {
						delete(item, key)
					}
				}
			}
		}
	}
	if hashes, ok := resp.Snapshot["config_hashes"].(map[string]any); ok {
		for path := range hashes {
			if !view["config:"+path].ValueCurrent {
				delete(hashes, path)
			}
		}
		if len(hashes) == 0 {
			delete(resp.Snapshot, "config_hashes")
		}
	}
	resp.ObservationAttempts = apiObservationAttempts(view)
	maskObservationFreshness(resp.CategoryFreshness, view, intelligenceObservationGroups)
}

func apiPrivilegeObservation(v credprotect.ObservedFieldView) *api.ObservationStatus {
	attempts := apiObservationAttempts(map[string]credprotect.ObservedFieldView{"privilege": v})
	f := (*attempts)["privilege"]
	out := &api.ObservationStatus{Evaluation: api.ObservationStatusEvaluation(f.Evaluation), OriginStatus: api.ObservationStatusOriginStatus(f.OriginStatus), Reason: f.Reason, AttemptAt: f.AttemptAt, ObservedAt: f.ObservedAt, Generation: f.Generation}
	if v.ValueCurrent && len(v.Field.Value) > 0 {
		var value bool
		if json.Unmarshal(v.Field.Value, &value) == nil {
			out.Value = &value
		}
	}
	return out
}
func maskLiveness(out *api.HostLiveness, view map[string]credprotect.ObservedFieldView) {
	out.ObservationAttempts = apiObservationAttempts(view)
	out.PrivilegeObservation = apiPrivilegeObservation(view["privilege"])
	if !view["ping"].ValueCurrent {
		out.PingConsecutiveFailures = nil
		out.PingConsecutiveSuccesses = nil
	}
	if !view["banner"].ValueCurrent {
		out.SshConsecutiveFailures = nil
		out.SshConsecutiveSuccesses = nil
	}
	if !view["privilege"].ValueCurrent {
		out.PrivilegeConsecutiveFailures = nil
		out.PrivilegeConsecutiveSuccesses = nil
	}
	if !view["ping"].ValueCurrent && !view["banner"].ValueCurrent {
		out.ReachabilityStatus = "unknown"
		out.ConsecutiveFailures = nil
	}
	if out.MonitoringState != nil && *out.MonitoringState != "maintenance" {
		networkDown := false
		for _, key := range []string{"ping", "banner"} {
			var value bool
			v := view[key]
			if v.ValueCurrent && json.Unmarshal(v.Field.Value, &value) == nil && !value {
				networkDown = true
			}
		}
		if (!view["privilege"].ValueCurrent || !view["banner"].ValueCurrent) && !networkDown {
			state := api.HostLivenessMonitoringState("unknown")
			out.MonitoringState = &state
		}
	}
}

// bindHostLiveness refuses a cross-snapshot join. Origin validation in the batch
// reader uses its own repeatable-read snapshot; it must also match the host row
// already selected for this response, including revision changes that return to A.
func bindHostLiveness(h host.Host, live *api.HostLiveness) *api.HostLiveness {
	if live == nil || live.ObservationAttempts == nil {
		return live
	}
	matches := func(p *api.ObservationProvenance) bool {
		return p != nil && p.HostId == h.ID && p.HostRevision == h.AuthRevision && p.Hostname == h.Hostname && p.Endpoint == h.IPAddress && p.Port == h.Port
	}
	for _, field := range *live.ObservationAttempts {
		if field.OriginStatus == "current" && !matches(field.ValueOrigin) {
			return nil
		}
		if field.AttemptOriginStatus == "current" && !matches(field.AttemptOrigin) {
			return nil
		}
	}
	return live
}
