// Package acceptance holds credprotect's black-box adapter and real-writer
// tests. Every test file builds only with -tags=openwatch_adapter_fixture.
//
// This file carries no build tag on purpose. CI and strict list packages
// with an untagged `go list ./...` and then test that list with the tag. A
// directory whose files are all tag-only drops out of the untagged list, and
// its tests would never run.
package acceptance
