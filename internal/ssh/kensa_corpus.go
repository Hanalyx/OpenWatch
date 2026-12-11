package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// KensaPinnedCorpusSHA256 is the SHA-256 hex of the reviewed corpus's
// normalized rules. A scan compares its loaded rules with it as provenance
// only; it grants nothing.
func KensaPinnedCorpusSHA256() (string, error) {
	state := compiledKensaReads()
	if state.err != nil {
		return "", ErrManifest
	}
	return state.inventory.NormalizedSHA256, nil
}

// KensaReadVariant checks both exact installed artifacts and normalized inputs.
// It grants no authority to custom corpora or changed variable expansions.
func KensaReadVariant(ctx context.Context, dir string, normalized []byte) (string, error) {
	state := compiledKensaReads()
	if ctx == nil || state.err != nil {
		return "", ErrManifest
	}
	hash := sha256.Sum256(normalized)
	if hex.EncodeToString(hash[:]) != state.inventory.NormalizedSHA256 {
		return "", ErrUnsupportedInvocation
	}
	if dir == "" {
		dir = "/usr/share/kensa/rules"
	}
	lock, e := compiledSources()
	if e != nil {
		return "", e
	}
	expected := map[string]string{}
	for _, source := range lock.Sources {
		if source.Kind == "kensa" {
			for _, file := range source.Files {
				if strings.HasPrefix(file.Path, "rules/") {
					expected[strings.TrimPrefix(file.Path, "rules/")] = file.SHA256
				}
			}
		}
	}
	if len(expected) != state.inventory.Rules {
		return "", ErrManifest
	}
	count := 0
	e = filepath.WalkDir(dir, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if d.Type()&os.ModeSymlink != 0 {
			return ErrUnsupportedInvocation
		}
		if d.IsDir() || !strings.HasSuffix(path, ".yml") {
			return nil
		}
		relative, e := filepath.Rel(dir, path)
		if e != nil {
			return e
		}
		want, ok := expected[filepath.ToSlash(relative)]
		if !ok {
			return ErrUnsupportedInvocation
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != want {
			return ErrUnsupportedInvocation
		}
		count++
		return nil
	})
	if e != nil {
		return "", e
	}
	if count != len(expected) {
		return "", ErrUnsupportedInvocation
	}
	return state.variant, nil
}
