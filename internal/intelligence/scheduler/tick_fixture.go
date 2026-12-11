//go:build openwatch_adapter_fixture

package scheduler

import "context"

// TickForFixture runs one scheduler tick now: the same work Run does each
// time its ticker fires. Fixture-built tests use it so a single cadence
// transaction does not wait out MinTickInterval. Production builds do not
// export it.
func (s *Service) TickForFixture(ctx context.Context) {
	s.initSem()
	s.tickOnce(ctx)
}
