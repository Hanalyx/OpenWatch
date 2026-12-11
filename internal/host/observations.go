package host

import (
	"context"
	"encoding/json"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

func applyObservationViews(ctx context.Context, q credprotect.ObservationReader, hosts []Host, raw [][]byte) error {
	requests := make([]credprotect.ObservationViewRequest, len(hosts))
	for i, h := range hosts {
		state := credprotect.NewObservationState()
		if len(raw[i]) > 0 {
			if err := json.Unmarshal(raw[i], &state); err != nil {
				return err
			}
		}
		requests[i] = credprotect.ObservationViewRequest{HostID: h.ID, Consumer: credprotect.ObservationDiscovery, State: state}
	}
	views, err := credprotect.ReadObservationViews(ctx, q, requests)
	if err != nil {
		return err
	}
	for i, view := range views {
		h := &hosts[i]
		h.Observations = view
		if !view["os_release"].ValueCurrent {
			h.OSFamily = nil
			h.OSVersion = nil
			h.PlatformIdentifier = nil
		}
		if !view["uname"].ValueCurrent {
			h.Architecture = nil
		}
		h.OSDiscoveredAt = nil
		for _, key := range []string{"os_release", "uname"} {
			v := view[key]
			if v.ValueCurrent && v.Field.ObservedAt != nil && (h.OSDiscoveredAt == nil || v.Field.ObservedAt.After(*h.OSDiscoveredAt)) {
				at := *v.Field.ObservedAt
				h.OSDiscoveredAt = &at
			}
		}
	}
	return nil
}
