package main

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-108
func TestProtectionCompositionDrainsAfterConsumers(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		if err := secretkey.SetEphemeral(); err != nil {
			t.Fatal(err)
		}
		protection, err := startCredentialProtection(context.Background(), pool)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(protection.Close)
		a, err := protection.process.Admission()
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		actor, host := uuid.New(), uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO users (id,username,email,password_hash) VALUES ($1,'lifecycle-actor','lifecycle@example.invalid','not-a-login')`, actor); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO hosts (id,hostname,ip_address,created_by) VALUES ($1,'lifecycle-host','192.0.2.1',$2)`, host, actor); err != nil {
			t.Fatal(err)
		}
		cred, err := credential.NewService(pool).NewCredential(ctx, credential.NewParams{Scope: credential.ScopeSystem, Name: "lifecycle", Username: "lifecycle", AuthMethod: credential.AuthPassword, Password: uuid.NewString(), CreatedBy: actor})
		if err != nil {
			t.Fatal(err)
		}
		account, err := a.Store.PrepareAccount(ctx, host, cred)
		if err != nil {
			t.Fatal(err)
		}
		ring, err := a.Keyrings.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := a.Store.PrepareAuthentication(ctx, account, credprotect.SecretPassword, &ring)
		if err != nil {
			t.Fatal(err)
		}
		sub, err := a.Store.Reserve(ctx, credprotect.Request{Authentication: auth, Kind: credprotect.KindVerification, Stage: "ssh", Owner: a.Owner, TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		observed := make(chan error, 1)
		protection.Go(func(ctx context.Context) {
			<-ctx.Done()
			observed <- a.Retry.Enqueue(context.Background(), sub.ID, credprotect.OutcomeUnknown)
		})
		protection.Close()
		if err := <-observed; err != nil {
			t.Fatalf("consumer's final outcome was refused: %v", err)
		}
		result, err := a.Store.Settle(ctx, sub.ID, credprotect.OutcomeUnknown)
		if err != nil || !result.Duplicate {
			t.Fatalf("composition returned before final outcome was durable: %+v %v", result, err)
		}
		if st := protection.process.Status(); !st.Stopped || st.Retry.Dropped != 0 {
			t.Fatalf("composition left work behind: %+v", st)
		}
	})
}
