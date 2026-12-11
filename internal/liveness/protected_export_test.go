package liveness

import (
	"context"

	"github.com/google/uuid"
)

// ProbeScheduledForTest delegates to the actual scheduled entry. No policy or
// persistence is copied, and this bridge is absent from production builds.
func (s *Service) ProbeScheduledForTest(ctx context.Context, host uuid.UUID) error {
	_, _, _, err := s.probeMultiLayerHost(ctx, host, "", 0)
	return err
}
