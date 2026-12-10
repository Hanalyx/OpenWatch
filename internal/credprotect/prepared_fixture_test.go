//go:build openwatch_adapter_fixture

package credprotect

import (
	"crypto/ed25519"
	"encoding/pem"
	"fmt"

	"golang.org/x/crypto/ssh"
)

func rememberMaterial(s Secret, m fixtureMaterial) Secret {
	for _, a := range s.Aliases {
		fixtureMaterials.Store(a.ID, m)
	}
	return s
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
