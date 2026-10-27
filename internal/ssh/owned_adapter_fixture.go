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
