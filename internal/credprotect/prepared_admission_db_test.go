package credprotect

import (
	"context"
	"errors"
	"testing"
	"time"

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

// @spec system-credential-protection
// @ac AC-67
func TestPreparedReservation(t *testing.T) {
	t.Run("system-credential-protection/AC-67", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		sub, err := f.store.Store.Reserve(ctx, Request{Authentication: p, Kind: KindVerification, Stage: "ssh", Owner: owner, TTL: time.Minute})
		if err != nil {
			t.Fatalf("prepared reservation must record a checked binding: %v", err)
		}
		if sub.ID == uuid.Nil {
			t.Fatal("no reservation")
		}
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='other' WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Store.Reserve(ctx, Request{Authentication: p, Kind: KindVerification, Stage: "ssh", Owner: owner, TTL: time.Minute}); !errors.Is(err, ErrAccountSnapshotChanged) {
			t.Fatalf("stale admission cause: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-68
func TestPreparedFence(t *testing.T) {
	t.Run("system-credential-protection/AC-68", func(t *testing.T) {
		f, _, p := accountFixture(t)
		ctx := context.Background()
		sub, err := f.store.Store.Reserve(ctx, Request{Authentication: p, Kind: KindVerification, Stage: "ssh", Owner: owner, TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Store.Fence(ctx, sub.ID, FenceSSHPassword, p); err != nil {
			t.Fatalf("bound fence must accept its checked preparation: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-82
func TestPreparedObservation(t *testing.T) {
	t.Run("system-credential-protection/AC-82", func(t *testing.T) {
		f, _, p := accountFixture(t)
		ctx := context.Background()
		st, err := f.store.Store.Status(ctx, p)
		if err != nil || st.Mode != ModeVerifying {
			t.Fatalf("checked status must observe initial verification: %+v %v", st, err)
		}
		id, err := f.store.Store.Resolve(ctx, p.Account())
		if err != nil || id == uuid.Nil {
			t.Fatalf("checked account resolution: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-71
func TestPreparedLegacyClassification(t *testing.T) {
	t.Run("system-credential-protection/AC-71", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		if err := f.store.ConfirmLocal(ctx, h, "ops", f.user, "known local account"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `INSERT INTO credprotect_credential_classes (credential_id,scope,classified_at) VALUES ($1,'local',clock_timestamp())`, p.Account().CredentialID()); err != nil {
			t.Fatal(err)
		}
		st, err := f.store.Store.Status(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Class != ClassUnconfirmed {
			t.Fatalf("NULL legacy classification narrowed checked account: %s", st.Class)
		}
	})
}
