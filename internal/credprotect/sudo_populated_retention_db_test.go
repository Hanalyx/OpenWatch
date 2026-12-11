//go:build openwatch_adapter_fixture

package credprotect

import (
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/retention"
	"github.com/google/uuid"
)

func populatedSweepControls(t *testing.T, sf *sudoFixture) func() {
	t.Helper()
	ctx := boundedCtx(t)
	f := sf.f
	provider := newID()
	if _, err := f.pool.Exec(ctx, `INSERT INTO sso_providers(id,name,issuer,client_id,client_secret_enc) VALUES($1,'retention-fixture','https://fixture.invalid','fixture-client',$2)`, provider, []byte("fixture-unused-ciphertext")); err != nil {
		t.Fatal(err)
	}
	for _, old := range []bool{false, true} {
		when := time.Now().Add(48 * time.Hour)
		label := "fresh"
		otp := "654321"
		if old {
			when = time.Now().Add(-48 * time.Hour)
			label = "old"
			otp = "123456"
		}
		if _, err := f.pool.Exec(ctx, `INSERT INTO idempotency_keys(actor_id,key,request_hash,response_status,response_body,expires_at) VALUES('fixture-actor',$1,'fixture-request',200,'{}',$2)`, label, when); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `INSERT INTO sso_auth_states(state,provider_id,nonce,code_verifier,expires_at) VALUES($1,$2,'fixture-nonce','fixture-verifier',$3)`, label, provider, when); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `INSERT INTO auth_mfa_otp_uses(user_id,otp,used_at) VALUES($1,$2,$3)`, f.user, otp, when); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		if f.count(`SELECT count(*) FROM idempotency_keys WHERE key='old'`) != 0 || f.count(`SELECT count(*) FROM idempotency_keys WHERE key='fresh'`) != 1 {
			t.Fatal("populated sweep did not delete only expired idempotency control")
		}
		if f.count(`SELECT count(*) FROM sso_auth_states WHERE state='old'`) != 0 || f.count(`SELECT count(*) FROM sso_auth_states WHERE state='fresh'`) != 1 {
			t.Fatal("populated sweep did not delete only expired SSO control")
		}
		if f.count(`SELECT count(*) FROM auth_mfa_otp_uses WHERE otp='123456'`) != 0 || f.count(`SELECT count(*) FROM auth_mfa_otp_uses WHERE otp='654321'`) != 1 {
			t.Fatal("populated sweep did not delete only expired OTP control")
		}
	}
}

// @spec system-credential-protection
// @ac AC-95
func TestSudoPopulatedRetentionGraph(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		sf := newSudoFixture(t)
		f := sf.f
		ctx := boundedCtx(t)
		f.confirm(sf.host, sf.auth.Account().Username())
		bindClass(t, f, sf.auth.Account(), Target{Scope: ScopeLocal})
		c := sf.begin(t)
		first, err := sf.issuer.Commit(ctx, c, sf.artifact(c))
		if err != nil {
			t.Fatal(err)
		}
		next, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor, Actor: SudoEvidenceActor{f.user, newID(), "retained renewal"}, FamilyID: c.context.FamilyID})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sf.issuer.Commit(ctx, next, sf.artifact(next)); err != nil {
			t.Fatal(err)
		}
		if f.count(`SELECT count(*) FROM credprotect_sudo_profiles WHERE revision=2 AND prior_profile_id=$1`, first.id) != 1 {
			t.Fatal("populated graph has no linked profile revisions")
		}
		rejected := sf.reserve(t, first)
		if err := connprofile.NewStore(f.pool).RecordSudoMode(ctx, sf.host, connprofile.SudoPassword); err != nil {
			t.Fatal(err)
		}
		if _, err := f.StoreBase().Settle(ctx, rejected.ID, OutcomeUnsupportedProfile); err != nil {
			t.Fatal(err)
		}
		account := func(username string) *sudoFixture {
			t.Helper()
			h := f.host()
			auth := accountAuth(t, f, h, username, "retention-fixture-password")
			return sudoFixtureFor(t, f, h, auth)
		}
		pendingSF := account("retained-pending")
		pendingRef := pendingSF.issue(t)
		pending := pendingSF.reserve(t, pendingRef)
		proofSF := account("retained-unpassed")
		unpassed := proofSF.reserve(t, proofSF.issue(t))
		nativeSF := account("retained-native")
		native := nativeSF.reserve(t, nativeSF.issue(t))
		if err := f.StoreBase().Fence(ctx, native.ID, FenceSudoLaunch, nativeSF.auth); err != nil {
			t.Fatal(err)
		}
		successSF := account("retained-success")
		f.confirm(successSF.host, successSF.auth.Account().Username())
		bindClass(t, f, successSF.auth.Account(), Target{Scope: ScopeLocal})
		success := successSF.reserve(t, successSF.issue(t))
		if r, err := f.StoreBase().Settle(ctx, success.ID, OutcomeVerified); err != nil || r.Recovery == uuid.Nil {
			t.Fatal("populated graph lacks recovery", err)
		}
		bindClass(t, f, successSF.auth.Account(), Target{Scope: ScopeUnconfirmed})
		if f.count(`SELECT count(*) FROM credprotect_credential_classes WHERE credential_id=$1`, successSF.auth.Account().credential) != 0 {
			t.Fatal("classification current row not removed")
		}
		f.clock.Advance(3 * time.Hour)
		if r, err := f.StoreBase().ReleaseIfUntransmittable(ctx, unpassed.ID); err != nil || !r.Released {
			t.Fatal("populated graph lacks untransmittable proof", err)
		}
		f.procs.kill(owner.PID)
		if r, err := f.StoreBase().ReleaseIfTerminated(ctx, native.ID); err != nil || !r.Released {
			t.Fatal("populated graph lacks native proof", err)
		}
		for _, table := range append(append([]string{}, sudoSchemaTables...), "credprotect_classification_events", "credprotect_classification_heads", "credprotect_restrictions", "credprotect_owner_registrations", "credprotect_untransmittable_proofs", "credprotect_termination_proofs", "credprotect_recoveries", "credprotect_verified_secrets") {
			if sudoCount(t, f, table) == 0 {
				t.Fatal("populated retention table is empty", table)
			}
			p, ok := retention.Lookup(table)
			if !ok || p.State != retention.StateNever || p.TTLColumn != "" || p.Grace != 0 || p.Reason == "" {
				t.Fatal("retained table lacks never policy", table)
			}
		}
		if f.count(`SELECT count(*) FROM credprotect_sudo_profiles WHERE expires_at<=$1`, f.clock.Now()) == 0 || f.count(`SELECT count(*) FROM credprotect_sudo_revocations`) == 0 || f.count(`SELECT count(*) FROM credprotect_sudo_policy_events`) == 0 {
			t.Fatal("graph lacks expired and revoked history")
		}
		// Delete live parents by the normal guard to include retained-only history.
		if _, err := f.pool.Exec(ctx, `DELETE FROM credentials WHERE id=$1`, sf.auth.Account().credential); err != nil {
			t.Fatal(err)
		}
		if _, err := fixtureMaintenanceExec(ctx, f.pool, `DELETE FROM hosts WHERE id=$1`, sf.host); err != nil {
			t.Fatal(err)
		}
		checkControls := populatedSweepControls(t, sf)
		before := sudoAcceptanceSnapshot(t, f)
		for pass := 0; pass < 2; pass++ {
			if err := retention.NewSweeper(f.pool, nil).WithBatchSize(1).Sweep(ctx); err != nil {
				t.Fatal("populated retention sweep refused", err)
			}
			checkControls()
			wantSudoAcceptanceSnapshot(t, f, before)
		}
		// The retained pending association is still usable after both sweeps.
		result, err := f.StoreBase().Settle(ctx, pending.ID, OutcomeUnsupportedProfile)
		if err != nil || !result.Late || !result.Released {
			t.Fatal("retention lost pending settlement", err)
		}
		if f.count(`SELECT count(*) FROM credprotect_sudo_revocations WHERE source_submission_id=$1`, pending.ID) != 1 {
			t.Fatal("post-sweep violation lost retained association")
		}
		after := sudoAcceptanceSnapshot(t, f)
		if err := retention.NewSweeper(f.pool, nil).WithBatchSize(1).Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		checkControls()
		wantSudoAcceptanceSnapshot(t, f, after)
	})
}
