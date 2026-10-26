package credprotect

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type sudoFixture struct {
	f          *fixture
	host       uuid.UUID
	auth       PreparedAuthentication
	issuer     *SudoEvidenceIssuer
	descriptor SudoDescriptor
}

func newSudoFixture(t *testing.T) *sudoFixture {
	t.Helper()
	f, h, a := accountFixture(t)
	return sudoFixtureFor(t, f, h, a)
}
func sudoFixtureFor(t *testing.T, f *fixture, h uuid.UUID, a PreparedAuthentication) *sudoFixture {
	t.Helper()
	s := f.StoreBase()
	key := []byte("isolated-fixture-authenticator")
	source := &sudoSource{id: "fixture", version: "1", manifest: sha256.Sum256([]byte("fixture-only/v1")), duration: time.Minute, lifetime: time.Hour, proofLimit: 4096}
	source.verify = func(_ context.Context, raw []byte, c SudoValidationContext) (sudoReceipt, error) {
		var v struct {
			Receipt sudoReceipt
			MAC     []byte
		}
		if json.Unmarshal(raw, &v) != nil {
			return sudoReceipt{}, ErrSudoEvidenceInvalid
		}
		m := hmac.New(sha256.New, key)
		_, _ = m.Write(jsonBytes(v.Receipt))
		if !hmac.Equal(v.MAC, m.Sum(nil)) {
			return sudoReceipt{}, ErrSudoEvidenceInvalid
		}
		return v.Receipt, nil
	}
	s.sudoSources = map[string]*sudoSource{sudoSourceKey(source.id, source.version): source}
	issuer, err := NewSudoEvidenceIssuer(s, SudoEvidenceSource{source})
	if err != nil {
		t.Fatal(err)
	}
	return &sudoFixture{f, h, a, issuer, SudoDescriptor{"openwatch/sudo-invocation/v1", sha256.Sum256([]byte("fixture-command")), SudoVerify, h, a.Account().Username(), "root", "password"}}
}
func (sf *sudoFixture) begin(t *testing.T) SudoValidationChallenge {
	t.Helper()
	c, err := sf.issuer.Begin(context.Background(), SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor, Actor: SudoEvidenceActor{sf.f.user, newID(), "fixture validation"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func (sf *sudoFixture) artifact(c SudoValidationChallenge) []byte {
	return fixtureShortReceipt(sf, c, time.Hour)
}
func fixtureShortReceipt(sf *sudoFixture, c SudoValidationChallenge, lifetime time.Duration) []byte {
	r := sudoReceipt{c.context, c.context.StartedAt, c.context.StartedAt.Add(lifetime), []byte("verified nonsecret fixture proof"), "fixture policy coverage", true, 1, 1}
	m := hmac.New(sha256.New, []byte("isolated-fixture-authenticator"))
	_, _ = m.Write(jsonBytes(r))
	return jsonBytes(struct {
		Receipt sudoReceipt
		MAC     []byte
	}{r, m.Sum(nil)})
}
func (sf *sudoFixture) issue(t *testing.T) SudoProfileReference {
	t.Helper()
	c := sf.begin(t)
	r, err := sf.issuer.Commit(context.Background(), c, sf.artifact(c))
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func (sf *sudoFixture) reserve(t *testing.T, r SudoProfileReference) Submission {
	t.Helper()
	sub, err := sf.f.StoreBase().Reserve(context.Background(), Request{Authentication: sf.auth, Kind: KindVerification, Stage: "sudo", Owner: owner, TTL: 2 * time.Hour, Sudo: &SudoAdmission{r, sf.descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	return sub
}
func sudoCount(t *testing.T, f *fixture, table string) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func sudoEpoch(t *testing.T, sf *sudoFixture) int64 {
	t.Helper()
	var n int64
	if err := sf.f.pool.QueryRow(context.Background(), `SELECT epoch FROM credprotect_sudo_host_policy WHERE host_id=$1`, sf.host).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// @spec system-credential-protection
// @ac AC-83
func TestSudoIssuerAuthority(t *testing.T) {
	t.Run("system-credential-protection/AC-83", func(t *testing.T) {
		sf := newSudoFixture(t)
		if _, err := OpenSudoEvidenceSource("fixture", "1"); !errors.Is(err, ErrSudoEvidenceUnavailable) {
			t.Fatal(err)
		}
		if _, err := NewSudoEvidenceIssuer(sf.f.StoreBase(), SudoEvidenceSource{}); !errors.Is(err, ErrSudoEvidenceUnavailable) {
			t.Fatal(err)
		}
		normal := New(sf.f.pool)
		if _, err := NewSudoEvidenceIssuer(normal, SudoEvidenceSource{sf.issuer.source}); !errors.Is(err, ErrSudoEvidenceUnavailable) {
			t.Fatal(err)
		}
		c := sf.begin(t)
		if _, err := sf.issuer.Commit(context.Background(), c, []byte(`{"InvokingUser":true}`)); !errors.Is(err, ErrSudoEvidenceInvalid) {
			t.Fatal(err)
		}
		if sudoCount(t, sf.f, "credprotect_sudo_evidence") != 0 {
			t.Fatal("forged receipt issued")
		}
		for _, v := range []any{c, SudoProfileReference{}, SudoEvidenceSource{}} {
			if _, err := json.Marshal(v); err == nil {
				t.Fatal("opaque value serialized")
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-84
func TestSudoReceiptContext(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		sf := newSudoFixture(t)
		c := sf.begin(t)
		raw := sf.artifact(c)
		ref, err := sf.issuer.Commit(context.Background(), c, raw)
		if err != nil {
			t.Fatal(err)
		}
		sf.f.clock.Advance(2 * time.Minute)
		again, err := sf.issuer.Commit(context.Background(), c, raw)
		if err != nil || again != ref {
			t.Fatalf("duplicate renewed or refused: %v", err)
		}
		late := sf.begin(t)
		sf.f.clock.Advance(time.Minute)
		if _, err := sf.issuer.Commit(context.Background(), late, sf.artifact(late)); !errors.Is(err, ErrSudoEvidenceInvalid) {
			t.Fatalf("late first issuance admitted: %v", err)
		}
		if sudoCount(t, sf.f, "credprotect_sudo_evidence") != 1 {
			t.Fatal("late issuance left partial evidence")
		}
	})
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoBindingSubstitutions(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		ctx := context.Background()
		for _, change := range []func(*SudoAdmission){func(b *SudoAdmission) { b.Reference = SudoProfileReference{} }, func(b *SudoAdmission) { b.Reference.store = New(sf.f.pool) }, func(b *SudoAdmission) { b.Descriptor.Digest[0] ^= 1 }, func(b *SudoAdmission) { b.Descriptor.Username = "other" }, func(b *SudoAdmission) { b.Descriptor.Purpose = SudoCommand }, func(b *SudoAdmission) { b.Descriptor.Mode = "cached" }, func(b *SudoAdmission) { b.Descriptor.Target = "other" }, func(b *SudoAdmission) { b.Descriptor.FormatVersion = "v2" }} {
			b := SudoAdmission{ref, sf.descriptor}
			change(&b)
			if _, err := sf.f.StoreBase().Reserve(ctx, Request{Authentication: sf.auth, Kind: KindVerification, Stage: "sudo", Owner: owner, TTL: time.Minute, Sudo: &b}); err == nil {
				t.Fatal("substitution admitted")
			}
		}
		sub := sf.reserve(t, ref)
		if err := sf.f.StoreBase().Fence(ctx, sub.ID, FenceSSHPassword, sf.auth); err == nil {
			t.Fatal("sudo spent at SSH fence")
		}
		if _, err := sf.f.pool.Exec(ctx, `UPDATE credprotect_submissions SET stage='ssh' WHERE id=$1`, sub.ID); err == nil {
			t.Fatal("stage rewrite allowed")
		}
	})
}

// @spec system-credential-protection
// @ac AC-86
func TestSudoFinalExpiry(t *testing.T) {
	t.Run("system-credential-protection/AC-86", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		sf.f.clock.Advance(2 * time.Minute)
		ctx := context.Background()
		if _, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); err != nil {
			t.Fatalf("challenge window incorrectly applied to admission: %v", err)
		}
		sub := sf.reserve(t, ref)
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); err != nil {
				t.Fatal(err)
			}
		}
		sf.f.clock.Advance(58 * time.Minute)
		if err := sf.f.StoreBase().Fence(ctx, sub.ID, FenceSudoPrompt, sf.auth); !errors.Is(err, ErrSudoProfileStale) {
			t.Fatalf("expiry equality admitted: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-87
func TestSudoSourceWriterMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-87", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := context.Background()
		hints := connprofile.NewStore(sf.f.pool)
		if err := hints.RecordSudoMode(ctx, sf.host, connprofile.SudoPassword); err != nil {
			t.Fatal(err)
		}
		start := sudoEpoch(t, sf)
		if err := hints.RecordSudoMode(ctx, sf.host, connprofile.SudoPassword); err != nil {
			t.Fatal(err)
		}
		if err := hints.RecordSSHAuth(ctx, sf.host, connprofile.AuthKey); err != nil {
			t.Fatal(err)
		}
		if sudoEpoch(t, sf) != start {
			t.Fatal("no-op hint advanced epoch")
		}
		if err := hints.RecordSudoMode(ctx, sf.host, connprofile.SudoNopasswd); err != nil {
			t.Fatal(err)
		}
		if sudoEpoch(t, sf) != start+1 {
			t.Fatal("mode change not atomic")
		}
	})
}

// @spec system-credential-protection
// @ac AC-88
func TestSudoObservationContinuity(t *testing.T) {
	t.Run("system-credential-protection/AC-88", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		ctx := context.Background()
		hints := connprofile.NewStore(sf.f.pool)
		for _, mode := range []connprofile.SudoMode{connprofile.SudoPassword, connprofile.SudoNopasswd, connprofile.SudoPassword} {
			if err := hints.RecordSudoMode(ctx, sf.host, mode); err != nil {
				t.Fatal(err)
			}
		}
		if sudoEpoch(t, sf) != 4 {
			t.Fatal("A-B-A lost events")
		}
		if _, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); err == nil {
			t.Fatal("old evidence revived")
		}
		if _, err := sf.f.StoreBase().Reserve(ctx, Request{Authentication: sf.auth, Kind: KindVerification, Stage: "sudo", Owner: owner, TTL: time.Minute, Sudo: &SudoAdmission{ref, sf.descriptor}}); err == nil {
			t.Fatal("stale reference admitted")
		}
	})
}

// @spec system-credential-protection
// @ac AC-89
func TestSudoAccountWideRevocation(t *testing.T) {
	t.Run("system-credential-protection/AC-89", func(t *testing.T) {
		sf := newSudoFixture(t)
		first := sf.issue(t)
		sf.descriptor.Digest[0] ^= 1
		other := sf.issue(t)
		ctx := context.Background()
		if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, first.id, SudoEvidenceActor{sf.f.user, newID(), "operator revoke"}); err != nil {
			t.Fatal(err)
		}
		if _, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); err == nil {
			t.Fatal("other command kept old epoch")
		}
		if sudoCount(t, sf.f, "credprotect_sudo_evidence") != 2 || other.id == first.id {
			t.Fatal("proof not preserved")
		}
	})
}

// @spec system-credential-protection
// @ac AC-90
func TestSudoSettlementAtomicity(t *testing.T) {
	t.Run("system-credential-protection/AC-90", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		sub := sf.reserve(t, ref)
		ctx := context.Background()
		_, err := sf.f.pool.Exec(ctx, `CREATE FUNCTION reject_sudo_event() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''fault''; END'; CREATE TRIGGER fault_event BEFORE INSERT ON credprotect_sudo_revocations FOR EACH ROW EXECUTE FUNCTION reject_sudo_event()`)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err == nil {
			t.Fatal("faulted settle succeeded")
		}
		var held bool
		var outcome *string
		if err = sf.f.pool.QueryRow(ctx, `SELECT slot_held,outcome FROM credprotect_submissions WHERE id=$1`, sub.ID).Scan(&held, &outcome); err != nil {
			t.Fatal(err)
		}
		if !held || outcome != nil || sudoCount(t, sf.f, "credprotect_sudo_revocations") != 0 {
			t.Fatal("partial settlement")
		}
		if _, err = sf.f.pool.Exec(ctx, `DROP TRIGGER fault_event ON credprotect_sudo_revocations`); err != nil {
			t.Fatal(err)
		}
		if _, err = sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err != nil {
			t.Fatal(err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-91
func TestSudoLateDuplicateReports(t *testing.T) {
	t.Run("system-credential-protection/AC-91", func(t *testing.T) {
		sf := newSudoFixture(t)
		sub := sf.reserve(t, sf.issue(t))
		sf.f.clock.Advance(3 * time.Hour)
		ctx := context.Background()
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for n := 0; n < 8; n++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if sudoCount(t, sf.f, "credprotect_sudo_revocations") != 1 {
			t.Fatal("duplicate revocation")
		}
	})
}

// @spec system-credential-protection
// @ac AC-92
func TestSudoRecordedTargetSurvival(t *testing.T) {
	t.Run("system-credential-protection/AC-92", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		sub := sf.reserve(t, ref)
		ctx := context.Background()
		err := sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `DELETE FROM hosts WHERE id=$1`, sf.host)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		sf.f.StoreBase().sudoSources = nil
		if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err != nil {
			t.Fatal(err)
		}
		if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, ref.id, SudoEvidenceActor{sf.f.user, newID(), "after deletion"}); err != nil {
			t.Fatal(err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoDatabaseRetention(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		sf.reserve(t, ref)
		ctx := context.Background()
		for _, table := range []string{"host_policy", "account_gates", "challenges", "evidence", "profiles", "submission_bindings", "revocations", "policy_events"} {
			for _, op := range []string{"DELETE FROM ", "TRUNCATE "} {
				if _, err := sf.f.pool.Exec(ctx, op+pgx.Identifier{"credprotect_sudo_" + table}.Sanitize()); err == nil {
					t.Fatalf("%s%s allowed", op, table)
				}
			}
		}
		if _, err := sf.f.pool.Exec(ctx, `UPDATE credprotect_sudo_host_policy SET epoch=1 WHERE host_id=$1`, sf.host); err == nil {
			t.Fatal("manual epoch reset allowed")
		}
		for _, v := range []SudoProfileReference{{}, ref} {
			var b SudoProfileReference
			if json.Unmarshal([]byte(`{}`), &b) == nil || b != (SudoProfileReference{}) {
				t.Fatal("decode forged authority")
			}
			if !bytes.Contains([]byte(fmt.Sprintf("%v", v)), []byte("sudo profile reference")) {
				t.Fatal("unredacted reference")
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-94
func TestSudoLockProtocol(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		ctx := context.Background()
		tx, err := sf.f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host); err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		_, err = sf.f.StoreBase().ResolveSudoProfile(wait, sf.auth.Account(), sf.descriptor)
		if err == nil {
			t.Fatal("shared reader bypassed exclusive writer")
		}
		if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_policy_guard($1,false)`, sf.host); err != nil {
			t.Fatal(err)
		}
		_ = tx.Rollback(ctx)
		if _, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); err != nil {
			t.Fatal(err)
		}
		if ref.id == uuid.Nil {
			t.Fatal("missing reference")
		}
	})
}

// @spec system-credential-protection
// @ac AC-96
func TestSudoClosedSourceBoundary(t *testing.T) {
	t.Run("system-credential-protection/AC-96", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		ctx := context.Background()
		production := New(sf.f.pool, WithClock(sf.f.clock))
		if _, err := production.ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); !errors.Is(err, ErrSudoEvidenceUnavailable) {
			t.Fatalf("fixture evidence admitted by production: %v", err)
		}
		sf.f.StoreBase().sudoSources = nil
		if _, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); !errors.Is(err, ErrSudoEvidenceUnavailable) {
			t.Fatal(err)
		}
		if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, ref.id, SudoEvidenceActor{sf.f.user, newID(), "withdrawn source"}); err != nil {
			t.Fatal(err)
		}
	})
}
