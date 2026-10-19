package credprotect

// WithClock replaces database time with c. It is defined in a _test.go file
// so that only this package's tests can select it; a production build has no
// way to replace database time (spec C-21).
func WithClock(c clock) Option { return func(s *Store) { s.clock = c } }
