//go:build openwatch_adapter_fixture

package ssh

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	cryptossh "golang.org/x/crypto/ssh"
)

// NewAdapterFixtureSession is excluded from normal builds. It adds one fixed
// command to a private test catalog; it grants no evidence or host permission.
func NewAdapterFixtureSession(t testing.TB, ctx context.Context, client *cryptossh.Client, account credprotect.AccountSnapshot, deps SudoSessionDependencies) (*SudoCommandSession, ManifestSelection, error) {
	t.Helper()
	s, err := NewSudoSession(ctx, client, account, deps)
	if err != nil {
		return nil, ManifestSelection{}, err
	}
	lock, err := compiledSources()
	if err != nil {
		return nil, ManifestSelection{}, err
	}
	entry := adapterFixtureEntry(lock)
	entries := []catalogEntry{entry}
	for _, e := range s.catalog.entries {
		entries = append(entries, e)
	}
	catalog, err := validateCatalog(lock, entries)
	if err != nil {
		return nil, ManifestSelection{}, err
	}
	s.catalog = catalog
	return s, adapterFixtureSelection(entry), nil
}

func adapterFixtureEntry(lock sourceLock) catalogEntry {
	pin := ""
	for _, source := range lock.Sources {
		if source.Kind == "openwatch" {
			pin = source.Pin
		}
	}
	entry := catalogEntry{manifest: "adapter-fixture/fixed", version: "1", id: "read-os", pin: pin, consumer: "discovery", operation: "read", input: "cat /etc/os-release", source: "internal/intelligence/discovery/discovery.go", form: "direct", exit: "zero_or_error", executable: "/usr/bin/cat", args: []string{"/etc/os-release"}, modes: []CommandMode{CommandCached, CommandPassword}, max: ExecutionLimits{TimeoutMillis: 60000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}}
	return entry
}

func adapterFixtureSelection(entry catalogEntry) ManifestSelection {
	return ManifestSelection{ManifestID: entry.manifest, ManifestVersion: entry.version, EntryID: entry.id, SourcePin: entry.pin, Consumer: entry.consumer, Operation: entry.operation, InputCommand: []byte(entry.input)}
}

// AdapterFixtureMutationSelection returns fixed test metadata, not admission.
func AdapterFixtureMutationSelection(t testing.TB) (ManifestSelection, error) {
	t.Helper()
	lock, err := compiledSources()
	if err != nil {
		return ManifestSelection{}, err
	}
	return adapterFixtureSelection(adapterFixtureEntry(lock)), nil
}
