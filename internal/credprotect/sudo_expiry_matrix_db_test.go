//go:build openwatch_adapter_fixture

package credprotect

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-86
func TestSudoExpiryChallengeAndEvidenceWindows(t *testing.T) {
	t.Run("system-credential-protection/AC-86", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		ref := sf.issue(t)
		sf.f.clock.Advance(2 * time.Minute)
		before := sudoAcceptanceSnapshot(t, sf.f)
		resolved, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor)
		if err != nil || resolved != ref {
			t.Fatal("closed issuance window prevented use of issued evidence", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		sub := sf.reserve(t, ref)
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); err != nil {
				t.Fatal("unexpired evidence fence control", err)
			}
		}
		sf.f.clock.Advance(58 * time.Minute)
		for _, at := range []string{"equal", "later"} {
			t.Run(at, func(t *testing.T) {
				if at == "later" {
					sf.f.clock.Advance(time.Microsecond)
				}
				before := sudoAcceptanceSnapshot(t, sf.f)
				if got, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); !errors.Is(err, ErrSudoProfileUnavailable) || got.id != uuid.Nil {
					t.Fatalf("expired evidence resolved: %v", err)
				}
				if got, err := sf.f.StoreBase().Reserve(ctx, sudoMatrixRequest(sf, ref)); !errors.Is(err, ErrSudoProfileStale) || got.ID != uuid.Nil {
					t.Fatalf("expired evidence reserved: %v", err)
				}
				for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
					if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); !errors.Is(err, ErrSudoProfileStale) {
						t.Fatalf("expired evidence passed %s: %v", stage, err)
					}
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
	})
}

// Real PostgreSQL locks establish the wait before the test clock advances.
// Each control releases the same lock without crossing the relevant deadline.
// @spec system-credential-protection
// @ac AC-86
func TestSudoExpiryLockMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-86", func(t *testing.T) {
		for _, entry := range []string{"resolve", "reserve", string(FenceSudoLaunch), string(FenceSudoPrompt)} {
			points := []string{"guard", "host", "credential"}
			if entry != "resolve" {
				points = append(points, "submission-write")
			}
			if entry != "resolve" && entry != "reserve" {
				points = append(points, "submission-row")
			}
			for _, point := range points {
				windows := []string{"control", "profile"}
				if entry != "resolve" && entry != "reserve" {
					windows = append(windows, "deadline")
				}
				for _, window := range windows {
					t.Run(entry+"/"+point+"/"+window, func(t *testing.T) {
						sf := newSudoFixture(t)
						ctx := boundedCtx(t)
						ref := sf.issue(t)
						r := sudoMatrixRequest(sf, ref)
						if window == "deadline" {
							r.TTL = 5 * time.Minute
						}
						var sub Submission
						if entry != "resolve" && entry != "reserve" {
							var err error
							sub, err = sf.f.StoreBase().Reserve(ctx, r)
							if err != nil {
								t.Fatal("wait fixture reservation", err)
							}
							if entry == string(FenceSudoPrompt) && point != "submission-write" {
								if err := sf.f.StoreBase().Fence(ctx, sub.ID, FenceSudoLaunch, sf.auth); err != nil {
									t.Fatal("launch before prompt control", err)
								}
							}
						}
						before := sudoAcceptanceSnapshot(t, sf.f)
						var hold *lockHolder
						relation := ""
						switch point {
						case "guard":
							hold = sf.f.holdTx(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host)
						case "host":
							hold = sf.f.holdTx(ctx, `SELECT id FROM hosts WHERE id=$1 FOR UPDATE`, sf.host)
						case "credential":
							hold = sf.f.holdTx(ctx, `SELECT id FROM credentials WHERE id=$1 FOR UPDATE`, sf.auth.Account().credential)
						case "submission-row":
							hold = sf.f.holdTx(ctx, `SELECT id FROM credprotect_submissions WHERE id=$1 FOR UPDATE`, sub.ID)
						case "submission-write":
							hold = sf.f.holdTx(ctx, `LOCK TABLE credprotect_submissions IN SHARE MODE`)
							relation = "credprotect_submissions"
						}
						done := make(chan error, 1)
						go func() {
							var err error
							switch entry {
							case "resolve":
								var got SudoProfileReference
								got, err = sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor)
								if err != nil && got.id != uuid.Nil {
									err = errors.New("failed Resolve leaked reference")
								}
							case "reserve":
								var got Submission
								got, err = sf.f.StoreBase().Reserve(ctx, r)
								if err != nil && got.ID != uuid.Nil {
									err = errors.New("failed Reserve leaked submission")
								}
							default:
								err = sf.f.StoreBase().Fence(ctx, sub.ID, FenceStage(entry), sf.auth)
							}
							done <- err
						}()
						hold.awaitWaiter(ctx, relation, time.Now().Add(15*time.Second), done)
						if window == "profile" {
							sf.f.clock.Advance(time.Hour + time.Microsecond)
						}
						if window == "deadline" {
							sf.f.clock.Advance(5*time.Minute + time.Microsecond)
						}
						hold.release(ctx)
						err := receive(t, ctx, done)
						if window == "control" {
							if err != nil {
								t.Fatal("same-lock unexpired control refused", err)
							}
							return
						}
						want := ErrSudoProfileStale
						if entry == "resolve" {
							want = ErrSudoProfileUnavailable
						}
						if window == "deadline" {
							want = ErrFenceRefused
						}
						if !errors.Is(err, want) {
							t.Fatalf("wait crossed %s but admission did not refuse correctly: want %v got %v", window, want, err)
						}
						wantSudoAcceptanceSnapshot(t, sf.f, before)
					})
				}
			}
		}
	})
}
