package credential

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func authRevision(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) int64 {
	t.Helper()
	var n int64
	if err := pool.QueryRow(context.Background(), `SELECT auth_revision FROM credentials WHERE id=$1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func revisionCredential(t *testing.T, svc *Service, user uuid.UUID, name string) uuid.UUID {
	t.Helper()
	id, err := svc.NewCredential(context.Background(), NewParams{Scope: ScopeSystem, Name: name, Username: "ops", AuthMethod: AuthPassword, Password: "revision-test-password", CreatedBy: user})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// @spec system-credential-store
// @ac AC-16
func TestAuthRevisionServiceWriters(t *testing.T) {
	t.Run("system-credential-store/AC-16", func(t *testing.T) {
		svc, pool, user := freshService(t)
		ctx := context.Background()
		id := revisionCredential(t, svc, user, "revision writer")
		if authRevision(t, pool, id) != 1 {
			t.Fatal("create revision")
		}
		name := "renamed"
		sameUsername := "ops"
		if _, err := svc.Update(ctx, UpdateParams{ID: id, Name: &name, Username: &sameUsername}); err != nil {
			t.Fatal(err)
		}
		if authRevision(t, pool, id) != 1 {
			t.Fatal("metadata/no-op bumped revision")
		}
		password := "changed-password"
		username := "changed-user"
		if _, err := svc.Update(ctx, UpdateParams{ID: id, Password: &password, Username: &username}); err != nil {
			t.Fatal(err)
		}
		if authRevision(t, pool, id) != 2 {
			t.Fatal("one statement changed several fields more than once")
		}
		if err := svc.SoftDelete(ctx, id); err != nil {
			t.Fatal(err)
		}
		if authRevision(t, pool, id) != 3 {
			t.Fatal("deactivation did not bump")
		}
		if err := svc.SoftDelete(ctx, id); err != nil {
			t.Fatal(err)
		}
		if authRevision(t, pool, id) != 3 {
			t.Fatal("repeat deletion bumped")
		}
	})
}

// @spec system-credential-store
// @ac AC-17
func TestAuthRevisionCloneAndDefault(t *testing.T) {
	t.Run("system-credential-store/AC-17", func(t *testing.T) {
		svc, pool, user := freshService(t)
		ctx := context.Background()
		source := revisionCredential(t, svc, user, "source")
		yes := true
		if _, err := svc.Update(ctx, UpdateParams{ID: source, IsDefault: &yes}); err != nil {
			t.Fatal(err)
		}
		clone, err := svc.CloneCredential(ctx, CloneParams{SourceID: source, Scope: ScopeSystem, Name: "clone", CreatedBy: user})
		if err != nil {
			t.Fatal(err)
		}
		var a, b []byte
		if err := pool.QueryRow(ctx, `SELECT encrypted_password FROM credentials WHERE id=$1`, source).Scan(&a); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT encrypted_password FROM credentials WHERE id=$1`, clone).Scan(&b); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) || authRevision(t, pool, source) != 1 || authRevision(t, pool, clone) != 1 {
			t.Fatal("clone changed source or copied ciphertext/revision")
		}
		if _, err := svc.Update(ctx, UpdateParams{ID: clone, IsDefault: &yes}); err != nil {
			t.Fatal(err)
		}
		if authRevision(t, pool, source) != 1 || authRevision(t, pool, clone) != 1 {
			t.Fatal("default selection bumped authentication revision")
		}
		if err := svc.SoftDelete(ctx, source); err != nil {
			t.Fatal(err)
		}
		if authRevision(t, pool, source) != 2 {
			t.Fatal("deactivation did not revoke source revision")
		}
	})
}

// @spec system-credential-store
// @ac AC-18
func TestSelectIDWithTransactionReader(t *testing.T) {
	t.Run("system-credential-store/AC-18", func(t *testing.T) {
		svc, pool, user := freshService(t)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		h := seedHost(t, pool, user)
		if _, err := SelectIDWith(ctx, pool, h); !errors.Is(err, ErrNoCredential) {
			t.Fatalf("empty selector: %v", err)
		}
		system := revisionCredential(t, svc, user, "default")
		yes := true
		if _, err := svc.Update(ctx, UpdateParams{ID: system, IsDefault: &yes}); err != nil {
			t.Fatal(err)
		}
		first, err := svc.NewCredential(ctx, NewParams{Scope: ScopeHost, ScopeID: &h, Name: "host first", Username: "ops", AuthMethod: AuthPassword, Password: "selector", CreatedBy: user})
		if err != nil {
			t.Fatal(err)
		}
		second, err := svc.CloneCredential(ctx, CloneParams{SourceID: first, Scope: ScopeHost, ScopeID: &h, Name: "host second", CreatedBy: user})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE credentials SET created_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, first); err != nil {
			t.Fatal(err)
		}
		secretkey.Reset()
		id, err := SelectIDWith(ctx, pool, h)
		if err != nil || id != second {
			t.Fatalf("newest host selection depends on decryption: %s %v", id, err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `UPDATE credentials SET is_active=false WHERE scope='host' AND scope_id=$1`, h); err != nil {
			t.Fatal(err)
		}
		id, err = SelectIDWith(ctx, tx, h)
		if err != nil || id != system {
			t.Fatalf("selection ignored supplied transaction: %s %v", id, err)
		}
	})
}
