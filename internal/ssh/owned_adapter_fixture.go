//go:build openwatch_adapter_fixture

package ssh

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	cryptossh "golang.org/x/crypto/ssh"
)

// NewAdapterFixtureOwnedClient wraps the existing single fixed test entry in
// the real owned client. It issues no evidence and is absent from normal builds.
func NewAdapterFixtureOwnedClient(t testing.TB, ctx context.Context, raw *cryptossh.Client, a credprotect.AccountSnapshot, deps ProtectedDependencies, use ConnectionUse, limits ExecutionLimits) (*ProtectedClient, ManifestSelection, credprotect.SudoDescriptor, credprotect.SudoDescriptor, error) {
	t.Helper()
	s, selection, e := NewAdapterFixtureSession(t, ctx, raw, a, SudoSessionDependencies{Protection: deps.Store, Owner: deps.Owner, Profiles: NewStoredSudoProfiles(deps.Store)})
	if e != nil {
		return nil, ManifestSelection{}, credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	c, e := newProtectedClient(ctx, raw, a, deps, use)
	if e != nil {
		return nil, ManifestSelection{}, credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	c.sudo.catalog = s.catalog
	lock, e := compiledSources()
	if e != nil {
		return nil, selection, credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	c.plain, e = validatePlainCatalog(lock, []plainEntry{{selection: selection, source: "internal/intelligence/discovery/discovery.go", command: string(selection.InputCommand), max: limits}})
	if e != nil {
		return nil, selection, credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	command, e := c.sudo.ResolveCommand(ctx, selection, CommandPassword, limits)
	if e != nil {
		return nil, selection, credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	verify, e := c.sudo.ResolveVerification(ctx, limits)
	if e != nil {
		return nil, selection, credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	cd, e := DescribeSudoInvocation(command)
	if e != nil {
		return nil, selection, cd, credprotect.SudoDescriptor{}, e
	}
	vd, e := DescribeSudoVerification(verify)
	return c, selection, cd, vd, e
}

// ConfigureAdapterFixtureMutationClient keeps the real connector, budget and
// settlement path, adding only the existing fixed read command for tests.
func ConfigureAdapterFixtureMutationClient(t testing.TB, c *ProtectedClient) (ManifestSelection, error) {
	t.Helper()
	if c == nil || c.raw == nil {
		return ManifestSelection{}, ErrInvalidInvocation
	}
	session, selection, e := NewAdapterFixtureSession(t, context.Background(), c.raw, c.account, SudoSessionDependencies{Protection: c.deps.Store, Owner: c.deps.Owner, Profiles: NewStoredSudoProfiles(c.deps.Store)})
	if e != nil {
		return ManifestSelection{}, e
	}
	lock, e := compiledSources()
	if e != nil {
		return ManifestSelection{}, e
	}
	entries := make([]plainEntry, 0, len(c.plain.entries)+1)
	for _, entry := range c.plain.entries {
		entries = append(entries, entry)
	}
	entries = append(entries, plainEntry{selection: selection, source: "internal/intelligence/discovery/discovery.go", command: string(selection.InputCommand), max: ExecutionLimits{TimeoutMillis: 60000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}})
	plain, e := validatePlainCatalog(lock, entries)
	if e != nil {
		return ManifestSelection{}, e
	}
	c.sudo.catalog = session.catalog
	c.plain = plain
	return selection, nil
}

// AdapterFixtureMutationDescriptors derives only fixed catalog metadata. The
// temporary session has no connection or dependencies and never leaves this
// function. No invocation or execution permission is returned.
func AdapterFixtureMutationDescriptors(t testing.TB, account credprotect.AccountSnapshot, limits ExecutionLimits) (credprotect.SudoDescriptor, credprotect.SudoDescriptor, error) {
	t.Helper()
	catalog, e := productionCatalog()
	if e != nil {
		return credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	lock, e := compiledSources()
	if e != nil {
		return credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	entry := adapterFixtureEntry(lock)
	entries := []catalogEntry{entry}
	for _, v := range catalog.entries {
		entries = append(entries, v)
	}
	checked, e := validateCatalog(lock, entries)
	if e != nil {
		return credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	session := &SudoCommandSession{account: account, catalog: checked}
	command, e := session.resolve(entry, CommandPassword, limits)
	if e != nil {
		return credprotect.SudoDescriptor{}, credprotect.SudoDescriptor{}, e
	}
	cd, e := DescribeSudoInvocation(command)
	if e != nil {
		return cd, credprotect.SudoDescriptor{}, e
	}
	for _, v := range checked.entries {
		if v.verification {
			invocation, e := session.resolve(v, CommandPassword, limits)
			if e != nil {
				return cd, credprotect.SudoDescriptor{}, e
			}
			vd, e := DescribeSudoVerification(SudoVerification{invocation: invocation})
			return cd, vd, e
		}
	}
	return cd, credprotect.SudoDescriptor{}, ErrManifest
}
