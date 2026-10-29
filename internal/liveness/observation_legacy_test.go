package liveness

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
)

func (s *Service) persistMultiLayer(ctx context.Context, hostID uuid.UUID, r MultiLayerResult) (MonitoringState, MonitoringState, bool, error) {
	store := credprotect.New(s.pool)
	origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: hostID, Consumer: credprotect.ObservationScheduled})
	if err != nil {
		return StateUnknown, StateUnknown, false, err
	}
	return s.saveObservation(ctx, store, origin, r)
}
