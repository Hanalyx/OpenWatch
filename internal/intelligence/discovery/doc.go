// Package discovery captures OS, kernel, hardware and security observations.
// It passes a sealed origin and a single read budget to protectedread before
// network work. No raw credential or SSH client crosses this package boundary.
//
// Typed commands share one protected connection. Missing privilege preserves
// unread facts and their ages. The final origin-checked transaction merges newer
// fields, updates host mirrors and completes the queue lease atomically.
// Audit and bus notifications follow a committed observation.
package discovery
