//go:build openwatch_adapter_fixture

package credprotect

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

type sudoIsolationProfile struct {
	auth PreparedAuthentication
	d    SudoDescriptor
	ref  SudoProfileReference
}

func sudoIsolationRequest(p sudoIsolationProfile) Request {
	return Request{Authentication: p.auth, Kind: KindOrdinary, Stage: "sudo", Owner: owner, TTL: 2 * time.Hour, Sudo: &SudoAdmission{p.ref, p.d}}
}

func sudoIsolationEpoch(t *testing.T, sf *sudoFixture, ref SudoProfileReference) (uuid.UUID, int64) {
	t.Helper()
	var gate uuid.UUID
	var epoch int64
	if err := sf.f.pool.QueryRow(boundedCtx(t), `SELECT g.id,g.epoch FROM credprotect_sudo_account_gates g JOIN credprotect_sudo_profiles p ON p.gate_id=g.id WHERE p.id=$1`, ref.id).Scan(&gate, &epoch); err != nil {
		t.Fatal(err)
	}
	return gate, epoch
}

// @spec system-credential-protection
// @ac AC-89
func TestSudoIsolationViolationScope(t *testing.T) {
	t.Run("system-credential-protection/AC-89", func(t *testing.T) {
		for _, timing := range []string{"owner", "expiry-first-with-held-peer"} {
			t.Run(timing, func(t *testing.T) {
				sf := newSudoFixture(t)
				ctx := boundedCtx(t)
				b := accountAuth(t, sf.f, sf.host, "ops", "isolation-second-secret")
				otherRoot := accountAuth(t, sf.f, sf.host, "other-root", "isolation-other-root")
				otherHostID := sf.f.host()
				otherHost := accountAuth(t, sf.f, otherHostID, "ops", "isolation-other-host-secret")
				if sf.auth.value.secret.Same(b.value.secret) {
					t.Fatal("secret isolation fixture is not distinct")
				}
				for _, auth := range []PreparedAuthentication{sf.auth, b, otherRoot, otherHost} {
					sub := boundReserve(t, sf.f, auth, KindVerification)
					if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeVerified); err != nil {
						t.Fatal("activate command fixture", err)
					}
				}
				profiles := make([]sudoIsolationProfile, 0, 5)
				for i, auth := range []PreparedAuthentication{sf.auth, b, b, otherRoot, otherHost} {
					d := sf.descriptor
					d.Purpose = SudoCommand
					d.HostID = auth.Account().host
					d.Username = auth.Account().username
					d.Digest[0] ^= byte(i + 1)
					profiles = append(profiles, sudoIsolationProfile{auth, d, sudoMatrixIssue(t, sf, auth, d)})
				}
				targetGate, targetEpoch := sudoIsolationEpoch(t, sf, profiles[0].ref)
				if targetEpoch != 1 {
					t.Fatal("initial target gate epoch", targetEpoch)
				}
				for _, p := range profiles[1:3] {
					gate, epoch := sudoIsolationEpoch(t, sf, p.ref)
					if gate != targetGate || epoch != 1 {
						t.Fatal("different secret or command did not share host/root gate")
					}
				}
				if sudoCount(t, sf.f, "credprotect_sudo_account_gates") != 3 {
					t.Fatal("host/root coordination fixture did not produce three gates")
				}
				unaffected := make(map[uuid.UUID][]byte)
				for _, p := range profiles[3:] {
					gate, _ := sudoIsolationEpoch(t, sf, p.ref)
					if gate == targetGate {
						t.Fatal("host/root isolation fixture shares target gate")
					}
					unaffected[gate] = jsonBytes(sudoSchemaRow(t, sf, "credprotect_sudo_account_gates", "id", gate))
				}
				r := sudoIsolationRequest(profiles[0])
				r.TTL = time.Minute
				a, err := sf.f.StoreBase().Reserve(ctx, r)
				if err != nil {
					t.Fatal("violating command reservation", err)
				}
				var held Submission
				if timing != "owner" {
					sf.f.clock.Advance(2 * time.Minute)
					if n, err := sf.f.StoreBase().Expire(ctx); err != nil || n != 1 {
						t.Fatalf("expiry fixture count=%d err=%v", n, err)
					}
					if _, err := sf.f.StoreBase().ReleaseIfUntransmittable(ctx, a.ID); err != nil {
						t.Fatal("safe peer-slot release", err)
					}
					held, err = sf.f.StoreBase().Reserve(ctx, sudoIsolationRequest(profiles[1]))
					if err != nil {
						t.Fatal("different-secret peer control", err)
					}
					if err := sf.f.StoreBase().Fence(ctx, held.ID, FenceSudoLaunch, b); err != nil {
						t.Fatal("peer fence before violation control", err)
					}
				}
				before := sudoAcceptanceSnapshot(t, sf.f)
				res, err := sf.f.StoreBase().Settle(ctx, a.ID, OutcomeUnsupportedProfile)
				if err != nil || len(res.Blocks) != 1 {
					t.Fatalf("violation settlement effects missing: result=%+v err=%v", res, err)
				}
				if res.Late != (timing != "owner") {
					t.Fatal("violation timing fixture changed")
				}
				after := sudoAcceptanceSnapshot(t, sf.f)
				for _, table := range []string{"credprotect_sudo_profiles", "credprotect_sudo_evidence", "credprotect_sudo_challenges", "credprotect_sudo_submission_bindings", "credprotect_sudo_host_policy", "credprotect_sudo_policy_events", "credprotect_untransmittable_proofs"} {
					if before[table] != after[table] {
						t.Errorf("account violation changed retained state: %s", table)
					}
				}
				gate, epoch := sudoIsolationEpoch(t, sf, profiles[0].ref)
				if gate != targetGate || epoch != 2 || sudoCount(t, sf.f, "credprotect_sudo_revocations") != 1 {
					t.Fatal("account violation failed to advance only its shared gate")
				}
				for gate, row := range unaffected {
					if !bytes.Equal(row, jsonBytes(sudoSchemaRow(t, sf, "credprotect_sudo_account_gates", "id", gate))) {
						t.Fatal("account violation changed unrelated gate")
					}
				}
				for _, p := range profiles[:3] {
					before := sudoAcceptanceSnapshot(t, sf.f)
					if ref, err := sf.f.StoreBase().ResolveSudoProfile(ctx, p.auth.Account(), p.d); !errors.Is(err, ErrSudoProfileUnavailable) || ref.id != uuid.Nil {
						t.Fatalf("old-epoch peer profile resolved: %v", err)
					}
					if sub, err := sf.f.StoreBase().Reserve(ctx, sudoIsolationRequest(p)); !errors.Is(err, ErrSudoProfileStale) || sub.ID != uuid.Nil {
						t.Fatalf("old-epoch peer profile reserved: %v", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, before)
				}
				if held.ID != uuid.Nil {
					for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
						before := sudoAcceptanceSnapshot(t, sf.f)
						if err := sf.f.StoreBase().Fence(ctx, held.ID, stage, b); !errors.Is(err, ErrSudoProfileStale) {
							t.Fatalf("old-epoch held peer passed fence: %v", err)
						}
						wantSudoAcceptanceSnapshot(t, sf.f, before)
					}
					if _, err := sf.f.StoreBase().Settle(ctx, held.ID, OutcomeNotSubmitted); err != nil {
						t.Fatal("peer settlement after revocation", err)
					}
				}
				for _, p := range profiles[3:] {
					resolved, err := sf.f.StoreBase().ResolveSudoProfile(ctx, p.auth.Account(), p.d)
					if err != nil || resolved != p.ref {
						t.Fatal("unrelated host/root profile invalidated", err)
					}
					sub, err := sf.f.StoreBase().Reserve(ctx, sudoIsolationRequest(p))
					if err != nil {
						t.Fatal("unrelated host/root admission invalidated", err)
					}
					for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
						if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, p.auth); err != nil {
							t.Fatal("unrelated host/root fence invalidated", err)
						}
					}
					if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeNotSubmitted); err != nil {
						t.Fatal(err)
					}
				}
				if timing != "owner" && sudoCount(t, sf.f, "credprotect_untransmittable_proofs") != 1 {
					t.Fatal("violation removed prior termination proof")
				}
				before = sudoAcceptanceSnapshot(t, sf.f)
				if res, err := sf.f.StoreBase().Settle(ctx, a.ID, OutcomeUnsupportedProfile); err != nil || !res.Duplicate {
					t.Fatal("repeated account violation not duplicate", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
	})
}
