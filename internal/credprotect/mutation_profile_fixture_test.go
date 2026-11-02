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
	"github.com/jackc/pgx/v5"
)

// IssueMutationProfileForAdapter uses an authenticated synthetic source in the
// real process Store. This helper exists only in the tagged package test binary.
// It cannot register a source or issue evidence in an application build.
func IssueMutationProfileForAdapter(t testing.TB, process *Process, account AccountSnapshot, d SudoDescriptor) SudoProfileReference {
	t.Helper()
	ctx := context.Background()
	store := process.Observations()
	if store == nil {
		t.Fatal("fixture process unavailable")
		return SudoProfileReference{}
	}
	const id = "mutation-adapter-fixture"
	const version = "1"
	key := []byte("synthetic-mutation-profile-authenticator")
	source := store.sudoSources[sudoSourceKey(id, version)]
	if source == nil {
		source = &sudoSource{id: id, version: version, manifest: sha256.Sum256([]byte("mutation-adapter-fixture/v1")), duration: time.Minute, lifetime: time.Hour, proofLimit: 4096}
		source.verify = func(_ context.Context, raw []byte, _ SudoValidationContext) (sudoReceipt, error) {
			var artifact struct {
				Receipt sudoReceipt
				MAC     []byte
			}
			if json.Unmarshal(raw, &artifact) != nil {
				return sudoReceipt{}, ErrSudoEvidenceInvalid
			}
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write(jsonBytes(artifact.Receipt))
			if !hmac.Equal(artifact.MAC, mac.Sum(nil)) {
				return sudoReceipt{}, ErrSudoEvidenceInvalid
			}
			return artifact.Receipt, nil
		}
		if store.sudoSources == nil {
			store.sudoSources = map[string]*sudoSource{}
		}
		store.sudoSources[sudoSourceKey(id, version)] = source
	}
	issuer, e := NewSudoEvidenceIssuer(store, SudoEvidenceSource{source})
	if e != nil {
		t.Fatal(e)
	}
	var actor uuid.UUID
	e = store.inTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT created_by FROM hosts WHERE id=$1", account.HostID()).Scan(&actor)
	})
	if e != nil {
		t.Fatal(e)
	}
	challenge, e := issuer.Begin(ctx, SudoValidationRequest{Account: account, Descriptor: d, Actor: SudoEvidenceActor{actor, newID(), "synthetic mutation profile fixture"}})
	if e != nil {
		t.Fatal(e)
	}
	receipt := sudoReceipt{challenge.context, challenge.context.StartedAt, challenge.context.StartedAt.Add(time.Hour), []byte("synthetic nonsecret policy proof"), "fixture policy coverage", true, 1, 1}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(jsonBytes(receipt))
	raw := jsonBytes(struct {
		Receipt sudoReceipt
		MAC     []byte
	}{receipt, mac.Sum(nil)})
	ref, e := issuer.Commit(ctx, challenge, raw)
	if e != nil {
		t.Fatal(e)
	}
	return ref
}
