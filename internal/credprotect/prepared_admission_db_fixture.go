//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
)

func accountAuth(t *testing.T, f *fixture, h uuid.UUID, username, password string) PreparedAuthentication {
	t.Helper()
	ctx := context.Background()
	c, err := credential.NewService(f.pool).NewCredential(ctx, credential.NewParams{Scope: credential.ScopeSystem, Name: "account-test-" + uuid.NewString(), Username: username, AuthMethod: credential.AuthPassword, Password: password, CreatedBy: f.user})
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.store.PrepareAccount(ctx, h, c)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.store.PrepareAuthentication(ctx, a, SecretPassword, &fixtureKeyring.keyring)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func accountFixture(t *testing.T) (*fixture, uuid.UUID, PreparedAuthentication) {
	t.Helper()
	f := newFixture(t)
	if err := secretkey.SetEphemeral(); err != nil {
		t.Fatal(err)
	}
	h := f.host()
	p := accountAuth(t, f, h, "ops", "account-test-password")
	return f, h, p
}
