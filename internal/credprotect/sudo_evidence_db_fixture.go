//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func newSudoFixture(t *testing.T) *sudoFixture {
	t.Helper()
	f, h, a := accountFixture(t)
	return sudoFixtureFor(t, f, h, a)
}

type sudoFixture struct {
	f          *fixture
	host       uuid.UUID
	auth       PreparedAuthentication
	issuer     *SudoEvidenceIssuer
	descriptor SudoDescriptor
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

func (sf *sudoFixture) artifact(c SudoValidationChallenge) []byte {
	return fixtureShortReceipt(sf, c, time.Hour)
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

func (sf *sudoFixture) begin(t *testing.T) SudoValidationChallenge {
	t.Helper()
	c, err := sf.issuer.Begin(context.Background(), SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor, Actor: SudoEvidenceActor{sf.f.user, newID(), "fixture validation"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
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
