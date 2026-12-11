//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/Hanalyx/openwatch/internal/sshkey"
)

// @spec system-credential-protection
// @ac AC-82
func TestPreparedOpaqueValues(t *testing.T) {
	t.Run("system-credential-protection/AC-82", func(t *testing.T) {
		_, _, p := accountFixture(t)
		for _, value := range []any{p, p.Account()} {
			for _, format := range []string{"%v", "%+v", "%#v"} {
				if strings.Contains(fmt.Sprintf(format, value), "account-test-password") {
					t.Fatal("opaque formatting leaked plaintext")
				}
			}
			if _, err := json.Marshal(value); err == nil {
				t.Error("opaque value exposed a marshal format")
			}
		}
		decoded := p
		if err := json.Unmarshal([]byte(`{}`), &decoded); err == nil || decoded.valid() {
			t.Error("decoded preparation was not rejected and cleared")
		}
		account := p.Account()
		if err := json.Unmarshal([]byte(`{}`), &account); err == nil || account.valid() {
			t.Error("decoded snapshot was not rejected and cleared")
		}
		copy, err := p.TransportCredential()
		if err != nil {
			t.Fatal(err)
		}
		copy.Password = "caller replacement"
		again, err := p.TransportCredential()
		if err != nil || again.Password != "account-test-password" {
			t.Fatal("caller mutated held material")
		}
	})
}

// @spec system-credential-protection
// @ac AC-82
func TestPreparedMethodEligibility(t *testing.T) {
	t.Run("system-credential-protection/AC-82", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		key, _ := fixtureKey(91)
		method := credential.AuthBoth
		if _, err := credential.NewService(f.pool).Update(ctx, credential.UpdateParams{ID: p.Account().credential, AuthMethod: &method, PrivateKey: &key}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `UPDATE credentials SET auth_method='ssh_key' WHERE id=$1`, p.Account().credential); err != nil {
			t.Fatal(err)
		}
		a, err := f.store.PrepareAccount(ctx, h, p.Account().credential)
		if err != nil {
			t.Fatal(err)
		}
		result, err := f.store.PrepareAuthentication(ctx, a, SecretPassword, &fixtureKeyring.keyring)
		if !errors.Is(err, ErrInvalid) || result.valid() {
			t.Fatal("password preparation ignored key-only method despite leftover ciphertext")
		}
	})
}

// @spec system-credential-protection
// @ac AC-82
func TestPreparedRejectsWeakStoredKey(t *testing.T) {
	t.Run("system-credential-protection/AC-82", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		key, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // Reject an intentionally weak stored test key.
		if err != nil {
			t.Fatal(err)
		}
		raw := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		dek, err := secretkey.Active()
		if err != nil {
			t.Fatal(err)
		}
		encrypted, err := dek.Encrypt(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `UPDATE credentials SET auth_method='ssh_key',encrypted_private_key=$2 WHERE id=$1`, p.Account().credential, encrypted); err != nil {
			t.Fatal(err)
		}
		account, err := f.store.PrepareAccount(ctx, h, p.Account().credential)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := f.store.PrepareAuthentication(ctx, account, SecretKey, nil)
		if !errors.Is(err, sshkey.ErrWeakKey) || auth.valid() {
			t.Fatalf("weak stored key produced usable preparation: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-82
func TestPreparedFailureReturnsNoUsableValue(t *testing.T) {
	t.Run("system-credential-protection/AC-82", func(t *testing.T) {
		for _, lost := range []bool{false, true} {
			for _, operation := range []string{"account", "authentication", "resolve", "status", "reserve", "classification"} {
				t.Run(fmt.Sprintf("%s-lost-%v", operation, lost), func(t *testing.T) {
					f, h, p := accountFixture(t)
					ctx := context.Background()
					broken := New(commitFault{pool: f.pool, afterCommit: lost}, WithClock(f.clock), WithProcesses(f.procs))
					var got, zero any
					var err error
					switch operation {
					case "account":
						got, err = broken.PrepareAccount(ctx, h, p.Account().credential)
						zero = AccountSnapshot{}
					case "authentication":
						got, err = broken.PrepareAuthentication(ctx, p.Account(), SecretPassword, &fixtureKeyring.keyring)
						zero = PreparedAuthentication{}
					case "resolve":
						got, err = broken.Resolve(ctx, p.Account())
						zero = uuid.Nil
					case "status":
						got, err = broken.Status(ctx, p)
						zero = Status{}
					case "reserve":
						got, err = broken.Reserve(ctx, Request{Authentication: p, Kind: KindVerification, Stage: "ssh", Owner: owner, TTL: time.Minute})
						zero = Submission{}
					case "classification":
						got, err = broken.Classification(ctx, p.Account())
						zero = ClassificationState{}
					}
					if err == nil || !reflect.DeepEqual(got, zero) {
						t.Fatalf("failure returned usable %s value: zero=%v error=%v", operation, reflect.DeepEqual(got, zero), err)
					}
				})
			}
		}
	})
}
