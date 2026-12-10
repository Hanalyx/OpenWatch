//go:build openwatch_adapter_fixture

package credprotect

// WithClock replaces database time with c. It is compiled only with the
// openwatch_adapter_fixture tag, which only go test commands set, so a
// production build has no way to replace database time (spec C-21).
func WithClock(c clock) Option { return func(s *Store) { s.clock = c } }
