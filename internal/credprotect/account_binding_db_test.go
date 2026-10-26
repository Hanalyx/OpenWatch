package credprotect

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func boundReserve(t *testing.T, f *fixture, p PreparedAuthentication, kind Kind) Submission {
	t.Helper()
	sub, err := f.store.Store.Reserve(context.Background(), Request{Authentication: p, Kind: kind, Stage: "ssh", Owner: owner, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return sub
}
func refreshAuth(t *testing.T, f *fixture, host, cred uuid.UUID) PreparedAuthentication {
	t.Helper()
	a, err := f.store.PrepareAccount(context.Background(), host, cred)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.store.PrepareAuthentication(context.Background(), a, SecretPassword, &fixtureKeyring.keyring)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func exactMode(t *testing.T, f *fixture, p PreparedAuthentication) Mode {
	t.Helper()
	st, err := f.store.Store.Status(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode
}
func bindClass(t *testing.T, f *fixture, a AccountSnapshot, to Target) ClassificationChange {
	t.Helper()
	ctx := context.Background()
	state, err := f.store.Classification(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	change, err := f.store.Store.Classify(ctx, ClassificationRequest{Account: a, To: to, ExpectedHead: state.HeadID, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "bound acceptance"})
	if err != nil {
		t.Fatal(err)
	}
	return change
}

// @spec system-credential-protection
// @ac AC-64
func TestBoundAccountIsolation(t *testing.T) {
	t.Run("system-credential-protection/AC-64", func(t *testing.T) {
		f, h, a := accountFixture(t)
		ctx := context.Background()
		c := a.Account().credential
		sub := boundReserve(t, f, a, KindVerification)
		f.settle(sub.ID, OutcomeVerified)
		duplicate := accountAuth(t, f, h, "ops", "account-test-password")
		if exactMode(t, f, duplicate) != ModeActive {
			t.Fatal("duplicate credential lost shared secret history")
		}
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='other-account' WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		b := refreshAuth(t, f, h, c)
		if b.value.secret.Same(a.value.secret) || exactMode(t, f, b) != ModeVerifying {
			t.Fatal("override account inherited A's verification")
		}
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username=NULL WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		freshA := refreshAuth(t, f, h, c)
		if exactMode(t, f, freshA) != ModeActive {
			t.Fatal("A's history lost after override round trip")
		}
	})
}

// @spec system-credential-protection
// @ac AC-69
func TestBoundHostABA(t *testing.T) {
	t.Run("system-credential-protection/AC-69", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		v := boundReserve(t, f, p, KindVerification)
		f.settle(v.ID, OutcomeVerified)
		held := boundReserve(t, f, p, KindOrdinary)
		for _, username := range []any{"other", nil} {
			if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username=$2 WHERE id=$1`, h, username); err != nil {
				t.Fatal(err)
			}
		}
		fresh := refreshAuth(t, f, h, p.Account().credential)
		if fresh.Account().username != p.Account().username || fresh.Account().hostRevision != p.Account().hostRevision+2 {
			t.Fatal("ABA was not recorded")
		}
		if err := f.store.Store.Fence(ctx, held.ID, FenceSSHPassword, p); !errors.Is(err, ErrAccountSnapshotChanged) {
			t.Fatalf("old ABA fence: %v", err)
		}
		f.settle(held.ID, OutcomeUnknown)
		if exactMode(t, f, fresh) != ModeBlocked {
			t.Fatal("A's outcome/history redirected after ABA")
		}
	})
}

// @spec system-credential-protection
// @ac AC-70
func TestBoundCredentialABA(t *testing.T) {
	t.Run("system-credential-protection/AC-70", func(t *testing.T) {
		for _, override := range []bool{false, true} {
			for _, field := range []string{"username", "password"} {
				t.Run(fmt.Sprintf("override-%v-%s", override, field), func(t *testing.T) {
					f, h, p := accountFixture(t)
					ctx := context.Background()
					c := p.Account().credential
					if override {
						if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='fixed-account' WHERE id=$1`, h); err != nil {
							t.Fatal(err)
						}
						p = refreshAuth(t, f, h, c)
					}
					held := boundReserve(t, f, p, KindVerification)
					if field == "username" {
						for _, value := range []string{"other", "ops"} {
							if _, err := f.pool.Exec(ctx, `UPDATE credentials SET username=$2 WHERE id=$1`, c, value); err != nil {
								t.Fatal(err)
							}
						}
					} else {
						var original []byte
						if err := f.pool.QueryRow(ctx, `SELECT encrypted_password FROM credentials WHERE id=$1`, c).Scan(&original); err != nil {
							t.Fatal(err)
						}
						changed := "new-secret"
						if _, err := credential.NewService(f.pool).Update(ctx, credential.UpdateParams{ID: c, Password: &changed}); err != nil {
							t.Fatal(err)
						}
						if _, err := f.pool.Exec(ctx, `UPDATE credentials SET encrypted_password=$2 WHERE id=$1`, c, original); err != nil {
							t.Fatal(err)
						}
					}
					fresh := refreshAuth(t, f, h, c)
					if fresh.Account().credentialRevision != p.Account().credentialRevision+2 || !fresh.value.secret.Same(p.value.secret) {
						t.Fatal("ABA did not restore identity with a later revision")
					}
					if err := f.store.Store.Fence(ctx, held.ID, FenceSSHPassword, p); !errors.Is(err, ErrAccountSnapshotChanged) {
						t.Fatalf("old credential ABA passed: %v", err)
					}
					f.settle(held.ID, OutcomeUnknown)
					if exactMode(t, f, fresh) != ModeBlocked {
						t.Fatal("restored secret lost recorded history")
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-72
func TestBoundClassificationAccountsAndRaces(t *testing.T) {
	t.Run("system-credential-protection/AC-72", func(t *testing.T) {
		f, ha, a := accountFixture(t)
		ctx := context.Background()
		first := bindClass(t, f, a.Account(), Target{Scope: ScopeLocal})
		hb := f.host()
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='B' WHERE id=$1`, hb); err != nil {
			t.Fatal(err)
		}
		b := refreshAuth(t, f, hb, a.Account().credential)
		req := ClassificationRequest{Account: b.Account(), To: Target{Scope: ScopeLocal}, ExpectedHead: first.EventID, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "A to B"}
		for _, heldAuth := range []PreparedAuthentication{a, b} {
			held := boundReserve(t, f, heldAuth, KindVerification)
			if _, err := f.store.Store.Classify(ctx, req); !errors.Is(err, ErrOutstanding) {
				t.Fatalf("classification bypassed outstanding account: %v", err)
			}
			f.settle(held.ID, OutcomeNotSubmitted)
		}
		var wg sync.WaitGroup
		results := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() { defer wg.Done(); _, err := f.store.Store.Classify(ctx, req); results <- err }()
		}
		wg.Wait()
		close(results)
		wins := 0
		for err := range results {
			if err == nil {
				wins++
			} else if !errors.Is(err, ErrClassificationChanged) {
				t.Fatal(err)
			}
		}
		if wins != 1 {
			t.Fatalf("%d concurrent winners", wins)
		}
		if f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, a.Account().credential) != 2 {
			t.Fatal("concurrent classification branched history")
		}
		if !reflect.DeepEqual(orderedAccountKeys([]int64{4, -1, 4, -1, 0}), []int64{-1, 0, 4}) {
			t.Fatal("advisory collision/order helper")
		}
		_ = ha
	})
}

// @spec system-credential-protection
// @ac AC-73
func TestBoundDirectoryResolution(t *testing.T) {
	t.Run("system-credential-protection/AC-73", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		into := f.directory("into", "ops", AdmissionUsable)
		candidate := f.directory("candidate", "ops", AdmissionCandidate)
		change := bindClass(t, f, p.Account(), Target{Scope: ScopeDirectory, Directory: candidate})
		legacy := f.cred("ops")
		if _, err := f.pool.Exec(ctx, `INSERT INTO credprotect_credential_classes (credential_id,scope,directory_identity_id,classified_at) VALUES ($1,'directory',$2,clock_timestamp())`, legacy, candidate); err != nil {
			t.Fatal(err)
		}
		if err := f.store.ResolveSame(ctx, candidate, into, f.user, "same account"); err != nil {
			t.Fatal(err)
		}
		state, err := f.store.Classification(ctx, p.Account())
		if err != nil {
			t.Fatal(err)
		}
		if state.HeadID != change.EventID || state.ClassifiedUsername == nil || *state.ClassifiedUsername != "ops" || state.Target.Directory != into {
			t.Fatalf("binding/history changed on resolution: %+v", state)
		}
		la, err := f.store.PrepareAccount(ctx, h, legacy)
		if err != nil {
			t.Fatal(err)
		}
		ls, err := f.store.Classification(ctx, la)
		if err != nil {
			t.Fatal(err)
		}
		if ls.ClassifiedUsername != nil || ls.HeadID != uuid.Nil {
			t.Fatal("resolution inferred legacy account/event")
		}
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='different' WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		fresh := refreshAuth(t, f, h, p.Account().credential)
		st, err := f.store.Store.Status(ctx, fresh)
		if err != nil {
			t.Fatal(err)
		}
		if st.Class != ClassUnconfirmed {
			t.Fatal("stale directory binding narrowed new account")
		}
	})
}

// @spec system-credential-protection
// @ac AC-74
func TestBoundPinnedDefault(t *testing.T) {
	t.Run("system-credential-protection/AC-74", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		svc := credential.NewService(f.pool)
		initial := boundReserve(t, f, p, KindVerification)
		f.settle(initial.ID, OutcomeVerified)
		clone, err := svc.CloneCredential(ctx, credential.CloneParams{SourceID: p.Account().credential, Scope: credential.ScopeSystem, Name: "bound clone", CreatedBy: f.user})
		if err != nil {
			t.Fatal(err)
		}
		cloneAuth := refreshAuth(t, f, h, clone)
		if cloneAuth.Account().credentialRevision != 1 || exactMode(t, f, cloneAuth) != ModeActive {
			t.Fatal("clone refunded or lost root secret history")
		}
		yes := true
		if _, err := svc.Update(ctx, credential.UpdateParams{ID: p.Account().credential, IsDefault: &yes}); err != nil {
			t.Fatal(err)
		}
		selected, err := f.store.PrepareAccount(ctx, h, uuid.Nil)
		if err != nil || selected.credential != p.Account().credential {
			t.Fatalf("default selection: %v", err)
		}
		other := accountAuth(t, f, h, "ops", "second-password")
		if _, err := svc.Update(ctx, credential.UpdateParams{ID: other.Account().credential, IsDefault: &yes}); err != nil {
			t.Fatal(err)
		}
		selected, err = f.store.PrepareAccount(ctx, h, uuid.Nil)
		if err != nil || selected.credential != other.Account().credential {
			t.Fatalf("new default selection: %v", err)
		}
		if err := f.store.CheckAccount(ctx, p.Account()); err != nil {
			t.Fatalf("default demotion revoked pin: %v", err)
		}
		scoped, err := svc.CloneCredential(ctx, credential.CloneParams{SourceID: other.Account().credential, Scope: credential.ScopeHost, ScopeID: &h, Name: "host precedence", CreatedBy: f.user})
		if err != nil {
			t.Fatal(err)
		}
		selected, err = f.store.PrepareAccount(ctx, h, uuid.Nil)
		if err != nil || selected.credential != scoped {
			t.Fatalf("host selection did not override default: %v", err)
		}
		if err := f.store.CheckAccount(ctx, other.Account()); err != nil {
			t.Fatal("new host selection revoked an existing system pin")
		}

		if err := svc.SoftDelete(ctx, p.Account().credential); err != nil {
			t.Fatal(err)
		}
		if err := f.store.CheckAccount(ctx, p.Account()); !errors.Is(err, ErrAccountSnapshotChanged) {
			t.Fatalf("inactive pin accepted: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-76
func TestBoundReaderPool(t *testing.T) {
	t.Run("system-credential-protection/AC-76", func(t *testing.T) {
		for _, n := range []int32{1, 2, 4} {
			t.Run(fmt.Sprintf("pool-%d", n), func(t *testing.T) {
				f, _, _ := accountFixture(t)
				cfg := f.pool.Config()
				cfg.MaxConns = n
				pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer pool.Close()
				store := New(pool, WithClock(f.clock), WithProcesses(f.procs))
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				inputs := make([]PreparedAuthentication, n)
				subs := make([]Submission, n)
				for i := range n {
					inputs[i] = accountAuth(t, f, f.host(), fmt.Sprintf("independent-%d", i), "reader-password")
					subs[i] = boundReserve(t, f, inputs[i], KindVerification)
				}
				entered := make(chan struct{}, n)
				release := make(chan struct{})
				done := make(chan error, n)
				for i := range n {
					go func() {
						done <- store.fenceObserved(ctx, subs[i].ID, FenceSSHPassword, inputs[i], func(ctx context.Context, q Reader) error {
							if _, ok := q.(pgx.Tx); !ok {
								return errors.New("reader is not the fence transaction")
							}
							entered <- struct{}{}
							select {
							case <-release:
								return nil
							case <-ctx.Done():
								return ctx.Err()
							}
						})
					}()
				}
				for range n {
					select {
					case <-entered:
					case <-ctx.Done():
						t.Fatal("nested pool read or reverse lock edge")
					}
				}
				close(release)
				for range n {
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-79
func TestBoundOutcomesAfterDeletion(t *testing.T) {
	t.Run("system-credential-protection/AC-79", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		f.confirm(h, "ops")
		bindClass(t, f, p.Account(), Target{Scope: ScopeLocal})
		held := boundReserve(t, f, p, KindVerification)
		var recorded uuid.UUID
		if err := f.pool.QueryRow(ctx, `SELECT bound_host_record_id FROM credprotect_submissions WHERE id=$1`, held.ID).Scan(&recorded); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `DELETE FROM credentials WHERE id=$1`, p.Account().credential); err != nil {
			t.Fatal(err)
		}
		if _, err := fixtureMaintenanceExec(ctx, f.pool, `DELETE FROM hosts WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `UPDATE credprotect_keyring SET initialized_at=NULL`); err != nil {
			t.Fatal(err)
		}
		res, err := f.store.Settle(ctx, held.ID, OutcomeVerified)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Released || res.Recovery == uuid.Nil {
			t.Fatalf("missing live rows suppressed recorded outcome: %+v", res)
		}
		if f.count(`SELECT count(*) FROM credprotect_recoveries WHERE submission_id=$1 AND identity_id=$2`, held.ID, recorded) != 1 {
			t.Fatal("recovery was not on retained host-record ID")
		}
		if f.count(`SELECT count(*) FROM credprotect_classification_heads WHERE credential_id=$1`, p.Account().credential) != 1 {
			t.Fatal("credential deletion removed history head")
		}
	})
}

// @spec system-credential-protection
// @ac AC-79
func TestBoundRecoveryIDsAndProofAfterDeletion(t *testing.T) {
	t.Run("system-credential-protection/AC-79", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		otherHost, otherCredential := f.host(), f.cred("ops")
		observer, err := f.prepareSecret(ctx, otherCredential, otherHost, keySecret(99))
		if err != nil {
			t.Fatal(err)
		}
		held := boundReserve(t, f, p, KindVerification)
		if err := f.store.Store.Fence(ctx, held.ID, FenceSSHPassword, p); err != nil {
			t.Fatal(err)
		}
		for _, item := range []struct {
			table string
			id    uuid.UUID
		}{{"credentials", p.Account().credential}, {"hosts", h}} {
			if _, err := fixtureMaintenanceExec(ctx, f.pool, "DELETE FROM "+item.table+" WHERE id=$1", item.id); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.pool.Exec(ctx, `UPDATE credprotect_keyring SET initialized_at=NULL`); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(2 * time.Minute)
		if _, err := f.store.Expire(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := f.store.Store.Status(ctx, observer)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.Recovery.Submissions) != 1 {
			t.Fatal("expired owner disappeared after live-row deletion")
		}
		report := st.Recovery.Submissions[0]
		if report.Host == nil || *report.Host != h || report.Credential == nil || *report.Credential != p.Account().credential {
			t.Fatal("bound recovery report lost its recorded host/credential IDs")
		}
		blocks := f.count(`SELECT count(*) FROM credprotect_restrictions`)
		f.procs.kill(owner.PID)
		result, err := f.store.ReleaseIfTerminated(ctx, held.ID)
		if err != nil || !result.Released {
			t.Fatalf("proof after deletion/keyring damage: %+v %v", result, err)
		}
		if f.count(`SELECT count(*) FROM credprotect_restrictions`) != blocks {
			t.Fatal("proof lifted old protection")
		}
	})
}

// @spec system-credential-protection
// @ac AC-79
func TestBoundOverrideConflictAfterHostDeletion(t *testing.T) {
	t.Run("system-credential-protection/AC-79", func(t *testing.T) {
		f, h, _ := accountFixture(t)
		ctx := context.Background()
		f.confirm(h, "ops")
		rootCredential := f.cred("ops")
		rootAuth, err := f.prepareSecret(ctx, rootCredential, h, keySecret(97))
		if err != nil {
			t.Fatal(err)
		}
		initial := boundReserve(t, f, rootAuth, KindVerification)
		f.settle(initial.ID, OutcomeVerified)
		local := accountAuth(t, f, h, "ops", "local-password")
		bindClass(t, f, local.Account(), Target{Scope: ScopeLocal})
		initial = boundReserve(t, f, local, KindVerification)
		f.settle(initial.ID, OutcomeVerified)
		first := boundReserve(t, f, local, KindOrdinary)
		if err := f.store.Override(ctx, first.ID, f.user, "first unresolved owner", true); err != nil {
			t.Fatal(err)
		}
		second := boundReserve(t, f, rootAuth, KindOrdinary)
		if _, err := fixtureMaintenanceExec(ctx, f.pool, `DELETE FROM hosts WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		if err := f.store.Override(ctx, second.ID, f.user, "must not open another slot", true); !errors.Is(err, ErrOverrideBound) {
			t.Fatalf("lost recorded-host conflict allowed second override: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-71
func TestBoundLocalClassificationDoesNotFollowOverride(t *testing.T) {
	t.Run("system-credential-protection/AC-71", func(t *testing.T) {
		f, h, a := accountFixture(t)
		ctx := context.Background()
		f.confirm(h, "ops")
		f.confirm(h, "B")
		first := bindClass(t, f, a.Account(), Target{Scope: ScopeLocal})
		status, err := f.store.Store.Status(ctx, a)
		if err != nil || status.Class != ClassConfirmedLocal {
			t.Fatalf("A local classification: %v", err)
		}
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='B' WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		b := refreshAuth(t, f, h, a.Account().credential)
		status, err = f.store.Store.Status(ctx, b)
		if err != nil || status.Class != ClassUnconfirmed {
			t.Fatalf("A class plus B confirmation narrowed B: %s %v", status.Class, err)
		}
		change, err := f.store.Store.Classify(ctx, ClassificationRequest{Account: b.Account(), To: Target{Scope: ScopeLocal}, ExpectedHead: first.EventID, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "explicit B classification"})
		if err != nil || change.Sequence != 2 {
			t.Fatalf("explicit B classification: %v", err)
		}
		status, err = f.store.Store.Status(ctx, b)
		if err != nil || status.Class != ClassConfirmedLocal {
			t.Fatalf("B class was not bound: %s %v", status.Class, err)
		}
		otherHost := f.host()
		f.confirm(otherHost, "ops")
		freshA := refreshAuth(t, f, otherHost, a.Account().credential)
		status, err = f.store.Store.Status(ctx, freshA)
		if err != nil || status.Class != ClassUnconfirmed {
			t.Fatal("one credential silently retained two account classifications")
		}
	})
}

// @spec system-credential-protection
// @ac AC-72
func TestBoundClassificationLocksBeforeRows(t *testing.T) {
	t.Run("system-credential-protection/AC-72", func(t *testing.T) {
		f, _, a := accountFixture(t)
		first := bindClass(t, f, a.Account(), Target{Scope: ScopeLocal})
		h := f.host()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='B' WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		b := refreshAuth(t, f, h, a.Account().credential)
		hold := f.holdTx(ctx, `SELECT 1 FROM credentials WHERE id=$1 FOR UPDATE`, a.Account().credential)
		done := make(chan error, 1)
		go func() {
			_, err := f.store.Store.Classify(ctx, ClassificationRequest{Account: b.Account(), To: Target{Scope: ScopeLocal}, ExpectedHead: first.EventID, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "wait and edit"})
			done <- err
		}()
		hold.awaitWaiter(ctx, "", time.Now().Add(4*time.Second), done)
		for _, name := range []string{"ops", "b"} {
			var available bool
			if err := f.pool.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, "credprotect:"+name).Scan(&available); err != nil {
				t.Fatal(err)
			}
			if available {
				t.Errorf("classification did not hold %s before credential row", name)
			}
		}
		if _, err := hold.tx.Exec(ctx, `UPDATE credentials SET username='edited-under-host-override' WHERE id=$1`, a.Account().credential); err != nil {
			t.Fatal(err)
		}
		if err := hold.tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrAccountSnapshotChanged) {
			t.Fatalf("classification failed to recheck revision after wait: %v", err)
		}
		if f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, a.Account().credential) != 1 {
			t.Fatal("stale classification recorded history")
		}
	})
}

// @spec system-credential-protection
// @ac AC-67
func TestBoundAdmissionSeesConcurrentEdits(t *testing.T) {
	t.Run("system-credential-protection/AC-67", func(t *testing.T) {
		for _, table := range []string{"hosts", "credentials"} {
			for _, operation := range []string{"prepare account", "prepare auth", "status", "reserve", "request"} {
				t.Run(table+"/"+operation, func(t *testing.T) {
					f, h, p := accountFixture(t)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					id := h
					if table == "credentials" {
						id = p.Account().credential
					}
					hold := f.holdTx(ctx, "SELECT 1 FROM "+table+" WHERE id=$1 FOR UPDATE", id)
					done := make(chan error, 1)
					go func() {
						var err error
						switch operation {
						case "prepare account":
							var value AccountSnapshot
							value, err = f.store.PrepareAccount(ctx, h, p.Account().credential)
							if err != nil && value.valid() {
								err = errors.New("usable account on failed preparation")
							}
						case "prepare auth":
							var value PreparedAuthentication
							value, err = f.store.PrepareAuthentication(ctx, p.Account(), SecretPassword, &fixtureKeyring.keyring)
							if err != nil && value.valid() {
								err = errors.New("usable auth on failed preparation")
							}
						case "status":
							_, err = f.store.Store.Status(ctx, p)
						case "reserve":
							_, err = f.store.Store.Reserve(ctx, Request{Authentication: p, Kind: KindVerification, Stage: "ssh", Owner: owner, TTL: time.Minute})
						case "request":
							_, err = f.store.Store.RequestVerification(ctx, p, f.user)
						}
						done <- err
					}()
					hold.awaitWaiter(ctx, "", time.Now().Add(4*time.Second), done)
					if _, err := hold.tx.Exec(ctx, "UPDATE "+table+" SET username='edited-while-waiting' WHERE id=$1", id); err != nil {
						t.Fatal(err)
					}
					if err := hold.tx.Commit(ctx); err != nil {
						t.Fatal(err)
					}
					if err := <-done; !errors.Is(err, ErrAccountSnapshotChanged) {
						t.Fatalf("%s admitted stale snapshot: %v", operation, err)
					}
					if f.count(`SELECT count(*) FROM credprotect_submissions`) != 0 || f.count(`SELECT count(*) FROM credprotect_verification_requests`) != 0 {
						t.Fatal("stale admission recorded work")
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-68
func TestBoundFenceSeesConcurrentFieldEdits(t *testing.T) {
	t.Run("system-credential-protection/AC-68", func(t *testing.T) {
		for _, item := range []struct{ table, set string }{{"hosts", "username='new-account'"}, {"hosts", "ip_address='192.0.2.88'::inet"}, {"hosts", "port=2222"}, {"hosts", "deleted_at=clock_timestamp()"}, {"credentials", "username='new-account'"}, {"credentials", "is_active=false"}, {"credentials", "encrypted_password=encrypted_password||'\\x00'::bytea"}} {
			t.Run(item.table+"/"+item.set, func(t *testing.T) {
				f, h, p := accountFixture(t)
				held := boundReserve(t, f, p, KindVerification)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				id := h
				if item.table == "credentials" {
					id = p.Account().credential
				}
				hold := f.holdTx(ctx, "SELECT 1 FROM "+item.table+" WHERE id=$1 FOR UPDATE", id)
				done := make(chan error, 1)
				go func() { done <- f.store.Store.Fence(ctx, held.ID, FenceSSHPassword, p) }()
				hold.awaitWaiter(ctx, "", time.Now().Add(4*time.Second), done)
				if _, err := hold.tx.Exec(ctx, "UPDATE "+item.table+" SET "+item.set+" WHERE id=$1", id); err != nil {
					t.Fatal(err)
				}
				if err := hold.tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, ErrFenceRefused) || !errors.Is(err, ErrAccountSnapshotChanged) {
					t.Fatalf("concurrent edit passed fence: %v", err)
				}
				f.wantPassage(held.ID, "unpassed", "", time.Time{})
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-79
func TestBoundJointRecoveryAfterDeletion(t *testing.T) {
	t.Run("system-credential-protection/AC-79", func(t *testing.T) {
		f, h, d, c, v, bd, bh := jointSetup(t)
		ctx := context.Background()
		if _, err := f.pool.Exec(ctx, `DELETE FROM credentials WHERE id=$1`, c); err != nil {
			t.Fatal(err)
		}
		if _, err := fixtureMaintenanceExec(ctx, f.pool, `DELETE FROM hosts WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `DELETE FROM credprotect_fingerprint_keys`); err != nil {
			t.Fatal(err)
		}
		res, err := f.store.Store.Settle(ctx, v.ID, OutcomeVerified)
		if err != nil || res.Recovery == uuid.Nil || res.HostRecovery == uuid.Nil {
			t.Fatalf("recorded joint recovery: %+v %v", res, err)
		}
		for id, block := range map[uuid.UUID]uuid.UUID{res.Recovery: bd, res.HostRecovery: bh} {
			if f.count(`SELECT count(*) FROM credprotect_recoveries WHERE id=$1 AND lifted=ARRAY[$2::uuid]`, id, block) != 1 {
				t.Fatal("recorded scope lost its own recovery")
			}
		}
		if f.count(`SELECT count(*) FROM credprotect_recoveries WHERE id=$1 AND identity_id=$2`, res.Recovery, d) != 1 {
			t.Fatal("directory recovery moved")
		}
	})
}
