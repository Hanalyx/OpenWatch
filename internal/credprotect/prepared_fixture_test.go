package credprotect

import (
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// fixtureRequest retains the old policy-case notation. The adapter prepares
// real stored material through Store before exercising the accepted API.
type fixtureRequest struct {
	CredentialID, HostID uuid.UUID
	Secret               Secret
	Kind                 Kind
	Stage                string
	Owner                Owner
	TTL                  time.Duration
}
type fixtureStore struct {
	*Store
	f *fixture
}
type fixtureMaterial struct{ password, key string }

var fixtureMaterials sync.Map

func rememberMaterial(s Secret, m fixtureMaterial) Secret {
	for _, a := range s.Aliases {
		fixtureMaterials.Store(a.ID, m)
	}
	return s
}
func materialFor(s Secret) (fixtureMaterial, bool) {
	for _, a := range s.Aliases {
		if m, ok := fixtureMaterials.Load(a.ID); ok {
			return m.(fixtureMaterial), true
		}
	}
	return fixtureMaterial{}, false
}
func fixtureKey(n byte) (string, Secret) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = n
	key := ed25519.NewKeyFromSeed(seed)
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		panic(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		panic(err)
	}
	text := string(pem.EncodeToMemory(block))
	s := KeySecret(signer.PublicKey().Marshal())
	return text, rememberMaterial(s, fixtureMaterial{key: text})
}
func fixturePassword(n byte) Secret {
	password := fmt.Sprintf("fixture-password-%d", n)
	return rememberMaterial(PasswordSecret(fixtureKeyring.keyring, "ops", password), fixtureMaterial{password: password})
}
func (f *fixture) prepareSecret(ctx context.Context, c, h uuid.UUID, s Secret) (PreparedAuthentication, error) {
	if s.valid() != nil {
		return PreparedAuthentication{}, ErrInvalid
	}
	m, ok := materialFor(s)
	if !ok {
		return PreparedAuthentication{}, ErrInvalid
	}
	f.prepareMu.Lock()
	defer f.prepareMu.Unlock()
	key := fmt.Sprintf("%s/%s/%s/%x", c, h, s.Kind, s.Aliases[0].ID)
	if p, ok := f.prepared[key]; ok {
		current, err := readAccount(ctx, f.pool, h, c, "", "")
		if err == nil && current == p.Account() {
			return p, nil
		}
	}
	current, err := credential.GetByIDWith(ctx, f.pool, c)
	if errors.Is(err, credential.ErrNotFound) {
		return PreparedAuthentication{}, ErrAccountSnapshotChanged
	}
	if err != nil {
		return PreparedAuthentication{}, err
	}
	change := credential.UpdateParams{ID: c}
	if s.Kind == SecretPassword && current.Password != m.password {
		method := credential.AuthPassword
		change.Password = &m.password
		change.AuthMethod = &method
	} else if s.Kind == SecretKey && current.PrivateKey != m.key {
		method := credential.AuthSSHKey
		change.PrivateKey = &m.key
		change.AuthMethod = &method
	}
	if change.Password != nil || change.PrivateKey != nil {
		if _, err := credential.NewService(f.pool).Update(ctx, change); err != nil {
			return PreparedAuthentication{}, err
		}
	}
	a, err := f.StoreBase().PrepareAccount(ctx, h, c)
	if err != nil {
		return PreparedAuthentication{}, err
	}
	var p PreparedAuthentication
	if s.Kind == SecretPassword {
		p, err = f.StoreBase().PrepareAuthentication(ctx, a, s.Kind, &fixtureKeyring.keyring)
	} else {
		p, err = f.StoreBase().PrepareAuthentication(ctx, a, s.Kind, nil)
	}
	if err == nil {
		f.prepared[key] = p
	}
	return p, err
}
func (f *fixture) StoreBase() *Store { return f.store.Store }
func (s *fixtureStore) Reserve(ctx context.Context, r fixtureRequest) (Submission, error) {
	p, err := s.f.prepareSecret(ctx, r.CredentialID, r.HostID, r.Secret)
	if err != nil {
		return Submission{}, err
	}
	request := Request{Authentication: p, Kind: r.Kind, Stage: r.Stage, Owner: r.Owner, TTL: r.TTL}
	if r.Stage == "sudo" {
		sf := sudoFixtureFor(s.f.t, s.f, r.HostID, p)
		sf.descriptor.Purpose = SudoCommand
		if r.Kind == KindVerification {
			sf.descriptor.Purpose = SudoVerify
		}
		ref := sf.issue(s.f.t)
		request.Sudo = &SudoAdmission{ref, sf.descriptor}
	}
	sub, err := s.Store.Reserve(ctx, request)
	if err == nil {
		s.f.prepareMu.Lock()
		s.f.subAuth[sub.ID] = p
		s.f.prepareMu.Unlock()
	}
	return sub, err
}
func (s *fixtureStore) Status(ctx context.Context, c, h uuid.UUID, secret Secret) (Status, error) {
	p, err := s.f.prepareSecret(ctx, c, h, secret)
	if err != nil {
		return Status{}, err
	}
	return s.Store.Status(ctx, p)
}
func (s *fixtureStore) Resolve(ctx context.Context, c, h uuid.UUID) (uuid.UUID, error) {
	a, err := s.Store.PrepareAccount(ctx, h, c)
	if err != nil {
		return uuid.Nil, err
	}
	return s.Store.Resolve(ctx, a)
}
func (s *fixtureStore) RequestVerification(ctx context.Context, c, h uuid.UUID, secret Secret, actor uuid.UUID, opts ...RequestOption) (uuid.UUID, error) {
	p, err := s.f.prepareSecret(ctx, c, h, secret)
	if err != nil {
		return uuid.Nil, err
	}
	return s.Store.RequestVerification(ctx, p, actor, opts...)
}
func (s *fixtureStore) Classify(ctx context.Context, c uuid.UUID, to Target) error {
	a, err := s.Store.PrepareAccount(ctx, s.f.host(), c)
	if err != nil {
		return err
	}
	state, err := s.Store.Classification(ctx, a)
	if err != nil {
		return err
	}
	_, err = s.Store.Classify(ctx, ClassificationRequest{Account: a, To: to, ExpectedHead: state.HeadID, Actor: ClassificationActor{Type: "operator", ID: s.f.user}, Basis: "policy fixture classification"})
	return err
}
func (s *fixtureStore) Fence(ctx context.Context, id uuid.UUID, stage FenceStage, read func(context.Context, Reader) (Current, error)) error {
	s.f.prepareMu.Lock()
	p := s.f.subAuth[id]
	s.f.prepareMu.Unlock()
	return s.Store.fenceObserved(ctx, id, stage, p, func(ctx context.Context, q Reader) error { _, err := read(ctx, q); return err })
}
func fixtureView(s *Store, f *fixture) *fixtureStore { return &fixtureStore{Store: s, f: f} }

// Current is only the old exchange-case observation notation, never production authority.
type Current struct {
	Active bool
	Secret Secret
}
