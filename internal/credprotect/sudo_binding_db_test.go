//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-85
func TestSudoRejectsKeyPreparation(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		ctx := context.Background()
		key, err := sf.f.prepareSecret(ctx, sf.auth.Account().credential, sf.host, keySecret(42))
		if err != nil {
			t.Fatal(err)
		}
		control, err := sf.f.StoreBase().Reserve(ctx, Request{Authentication: key, Kind: KindVerification, Stage: "ssh", Owner: owner, TTL: time.Minute})
		if err != nil {
			t.Fatal("key control did not reach admission", err)
		}
		if _, err = sf.f.StoreBase().Settle(ctx, control.ID, OutcomeNotSubmitted); err != nil {
			t.Fatal(err)
		}
		_, err = sf.f.StoreBase().Reserve(ctx, Request{Authentication: key, Kind: KindVerification, Stage: "sudo", Owner: owner, TTL: time.Minute, Sudo: &SudoAdmission{ref, sf.descriptor}})
		if err == nil {
			t.Fatal("key preparation admitted as password sudo")
		}
	})
}
