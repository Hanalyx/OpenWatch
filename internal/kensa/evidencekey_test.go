// @spec system-kensa-evidence-key

package kensa

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// testKey is an Ed25519 key pair written the way packaging provisions it.
type testKey struct {
	path   string // PKCS#8 PEM private key, mode 0600
	id     string // lowercase hex SHA-256 of the raw public key
	pubPEM []byte // canonical PKIX PEM of the public key
}

func newTestKey(t *testing.T, dir, name string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	pder, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	return testKey{path: path, id: hex.EncodeToString(sum[:]), pubPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder})}
}

// keep writes k's public key as <id>.pub into dir.
func (k testKey) keep(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, k.id+".pub")
	if err := os.WriteFile(p, k.pubPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func wantRefusal(t *testing.T, err error, code, message string) {
	t.Helper()
	var kerr *EvidenceKeyError
	if !errors.As(err, &kerr) {
		t.Fatalf("err = %v, want *EvidenceKeyError with code %s", err, code)
	}
	if kerr.Code != code {
		t.Errorf("code = %q, want %q (message %q)", kerr.Code, code, kerr.Message())
	}
	if message != "" && kerr.Message() != message {
		t.Errorf("message = %q, want %q", kerr.Message(), message)
	}
}

// @ac AC-01
func TestResolveEvidenceKey_ConfiguredKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-01", func(t *testing.T) {
		dir := t.TempDir()
		pubDir := filepath.Join(dir, "public")
		k := newTestKey(t, dir, "configured.key")
		kept := k.keep(t, pubDir)

		got, err := ResolveEvidenceKey(env(nil), k.path, pubDir)
		if err != nil {
			t.Fatal(err)
		}
		if got.Path != k.path || got.Source != EvidenceKeySourceConfig || got.KeyID != k.id || got.RetainedPublicKey != kept {
			t.Fatalf("got path %s source %s key %s public %s; want %s config %s %s",
				got.Path, got.Source, got.KeyID, got.RetainedPublicKey, k.path, k.id, kept)
		}
	})
}

// @ac AC-02
func TestResolveEvidenceKey_KensaSigningKeyWins(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-02", func(t *testing.T) {
		dir := t.TempDir()
		pubDir := filepath.Join(dir, "public")
		cfg := newTestKey(t, dir, "configured.key")
		op := newTestKey(t, dir, "operator.key")
		cfg.keep(t, pubDir)
		op.keep(t, pubDir)

		got, err := ResolveEvidenceKey(env(map[string]string{KensaSigningKeyEnv: op.path}), cfg.path, pubDir)
		if err != nil {
			t.Fatal(err)
		}
		if got.Path != op.path || got.Source != EvidenceKeySourceKensaEnv || got.KeyID != op.id {
			t.Fatalf("got path %s source %s key %s; want the operator key %s from KENSA_SIGNING_KEY",
				got.Path, got.Source, got.KeyID, op.id)
		}
	})
}

// @ac AC-03
func TestResolveEvidenceKey_UnusablePrivateKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-03", func(t *testing.T) {
		dir := t.TempDir()
		pubDir := filepath.Join(dir, "public")
		good := newTestKey(t, dir, "good.key")
		good.keep(t, pubDir)
		data, err := os.ReadFile(good.path)
		if err != nil {
			t.Fatal(err)
		}
		write := func(name string, b []byte, mode os.FileMode) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			return p
		}
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)

		absent := filepath.Join(dir, "absent.key")
		unreadable := write("unreadable.key", data, 0o000)
		group := write("group.key", data, 0o640)
		empty := write("empty.key", nil, 0o600)
		pubAsPriv := write("pub-as-priv.key", good.pubPEM, 0o600)
		twoBlocks := write("two-blocks.key", append(append([]byte{}, data...), good.pubPEM...), 0o600)
		rsaFile := write("rsa.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}), 0o600)
		link := filepath.Join(dir, "link.key")
		if err := os.Symlink(good.path, link); err != nil {
			t.Fatal(err)
		}
		// An operator note above or below the key: C-02 allows only
		// whitespace around the one block.
		noteBefore := write("note-before.key", append([]byte("operator note: issued 2026-12-05\n"), data...), 0o600)
		noteAfter := write("note-after.key", append(append([]byte{}, data...), "operator note\n"...), 0o600)
		block, _ := pem.Decode(data)
		headers := write("headers.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Comment": "x"}, Bytes: block.Bytes}), 0o600)
		// A malformed block ahead of the real one: pem.Decode alone would
		// skip it and return the key. Its BEGIN line comes from encoding/pem
		// rather than a literal, so the file holds no key-shaped text.
		beginLine, _, _ := strings.Cut(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY"})), "\n")
		brokenFirst := write("broken-first.key", append([]byte(beginLine+"\nnot base64\n"), data...), 0o600)
		fifo := filepath.Join(dir, "fifo.key")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		newlinePath := filepath.Join(dir, "key\nwith-newline.key")
		// A BEGIN line that does not start a line: Kensa's pem.Decode on
		// the raw bytes cannot find the block, so Kensa could not sign.
		spaceBefore := write("space-before.key", append([]byte(" "), data...), 0o600)
		tabAfterNewline := write("tab-before.key", append([]byte("\n\t"), data...), 0o600)
		crBefore := write("cr-before.key", append([]byte("\r"), data...), 0o600)
		// Control: the same key with whitespace around its block is usable.
		spaced := write("spaced.key", append(append([]byte("\n \t\r\n"), data...), "\n\n "...), 0o600)
		if _, err := ResolveEvidenceKey(env(nil), spaced, pubDir); err != nil {
			t.Fatalf("control: a key with surrounding whitespace was refused: %v", err)
		}

		cases := []struct {
			name, configured, code, message string
			nonRoot                         bool
		}{
			{"not_configured", "", EvidenceKeyNotConfigured, "no Kensa evidence signing key is configured", false},
			{"missing", absent, EvidenceKeyMissing, "the Kensa evidence signing key " + absent + " does not exist", false},
			{"unreadable", unreadable, EvidenceKeyUnreadable, "the Kensa evidence signing key " + unreadable + " cannot be read", true},
			{"group_readable", group, EvidenceKeyInsecureMode, "the Kensa evidence signing key " + group + " is readable by group or others; it must be mode 0600", false},
			{"empty", empty, EvidenceKeyInvalid, "the Kensa evidence signing key " + empty + " is not an Ed25519 private key", false},
			{"public_key_in_private_file", pubAsPriv, EvidenceKeyInvalid, "", false},
			{"rsa_key", rsaFile, EvidenceKeyInvalid, "", false},
			{"second_pem_block", twoBlocks, EvidenceKeyInvalid, "the Kensa evidence signing key " + twoBlocks + " is not an Ed25519 private key", false},
			{"symlink", link, EvidenceKeyInsecureMode, "the Kensa evidence signing key " + link + " is a symlink; it must be the key file itself", false},
			{"note_before_block", noteBefore, EvidenceKeyInvalid, "the Kensa evidence signing key " + noteBefore + " is not an Ed25519 private key", false},
			{"note_after_block", noteAfter, EvidenceKeyInvalid, "the Kensa evidence signing key " + noteAfter + " is not an Ed25519 private key", false},
			{"pem_headers", headers, EvidenceKeyInvalid, "", false},
			{"malformed_block_first", brokenFirst, EvidenceKeyInvalid, "", false},
			{"fifo", fifo, EvidenceKeyInvalid, "the Kensa evidence signing key " + fifo + " is not an Ed25519 private key", false},
			{"space_before_begin", spaceBefore, EvidenceKeyInvalid, "the Kensa evidence signing key " + spaceBefore + " is not an Ed25519 private key", false},
			{"tab_before_begin", tabAfterNewline, EvidenceKeyInvalid, "", false},
			{"cr_before_begin", crBefore, EvidenceKeyInvalid, "", false},
			{"control_character_in_path", newlinePath, EvidenceKeyUnsupportedPath, "the Kensa evidence signing key path \"" + strings.ReplaceAll(newlinePath, "\n", `\n`) + "\" contains a control character; use a path without one", false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				if c.nonRoot && os.Geteuid() == 0 {
					t.Skip("root ignores file permissions")
				}
				_, err := ResolveEvidenceKey(env(nil), c.configured, pubDir)
				wantRefusal(t, err, c.code, c.message)
			})
		}
		// A clean relative path takes on a control character from the
		// working directory; the effective path is refused.
		t.Run("control_character_from_working_directory", func(t *testing.T) {
			wd := filepath.Join(t.TempDir(), "svc\ndir")
			if err := os.Mkdir(wd, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(wd, "ev.key"), data, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Chdir(wd)
			_, err := ResolveEvidenceKey(env(nil), "ev.key", pubDir)
			wantRefusal(t, err, EvidenceKeyUnsupportedPath, "the Kensa evidence signing key path "+strconv.Quote(wd+"/ev.key")+" contains a control character; use a path without one")
		})
	})
}

// @ac AC-04
func TestResolveEvidenceKey_KeptPublicKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-04", func(t *testing.T) {
		dir := t.TempDir()
		good := newTestKey(t, dir, "good.key")
		other := newTestKey(t, dir, "other.key")
		privPEM, err := os.ReadFile(good.path)
		if err != nil {
			t.Fatal(err)
		}
		withFile := func(name string, b []byte) string {
			d := filepath.Join(dir, name)
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if b != nil {
				if err := os.WriteFile(filepath.Join(d, good.id+".pub"), b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			return d
		}
		absentDir := withFile("absent", nil)
		emptyDir := withFile("empty", []byte{})
		otherDir := withFile("other", other.pubPEM)
		appendedDir := withFile("appended", append(append([]byte{}, good.pubPEM...), privPEM...))
		noteDir := withFile("note", append([]byte("auditor copy\n"), good.pubPEM...))
		noteAfterDir := withFile("note_after", append(append([]byte{}, good.pubPEM...), "auditor copy\n"...))
		privFirstDir := withFile("private_first", append(append([]byte{}, privPEM...), good.pubPEM...))
		// kensa verify reads the kept file with pem.Decode on the raw
		// bytes: an indented BEGIN line makes it unusable to an auditor.
		spaceDir := withFile("space_before", append([]byte(" "), good.pubPEM...))
		tabDir := withFile("tab_before", append([]byte("\n\t"), good.pubPEM...))
		// Control: a blank line before the block is fine for both readers.
		blankDir := withFile("blank_before", append([]byte("\n"), good.pubPEM...))
		if _, err := ResolveEvidenceKey(env(nil), good.path, blankDir); err != nil {
			t.Fatalf("control: a kept public key after a blank line was refused: %v", err)
		}
		controlDir := filepath.Join(dir, "public\x1b[2J")
		linkDir := withFile("link", nil)
		real := filepath.Join(dir, "real.pub")
		if err := os.WriteFile(real, good.pubPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(linkDir, good.id+".pub")); err != nil {
			t.Fatal(err)
		}

		cases := []struct{ name, dir, code, message string }{
			{"absent", absentDir, EvidencePublicKeyMissing, "the public key for the Kensa evidence signing key " + good.path + " (key ID " + good.id + ") is not in " + absentDir},
			{"no_directory_configured", "", EvidencePublicKeyMissing, ""},
			{"empty_file", emptyDir, EvidencePublicKeyInvalid, ""},
			{"other_key", otherDir, EvidencePublicKeyInvalid, ""},
			{"private_block_appended", appendedDir, EvidencePublicKeyInvalid, ""},
			{"symlink", linkDir, EvidencePublicKeyInvalid, ""},
			{"note_before_block", noteDir, EvidencePublicKeyInvalid, ""},
			{"note_after_block", noteAfterDir, EvidencePublicKeyInvalid, ""},
			{"private_block_first", privFirstDir, EvidencePublicKeyInvalid, ""},
			{"space_before_begin", spaceDir, EvidencePublicKeyInvalid, ""},
			{"tab_before_begin", tabDir, EvidencePublicKeyInvalid, ""},
			{"control_character_in_directory", controlDir, EvidenceKeyUnsupportedPath, "the Kensa evidence public key directory \"" + strings.ReplaceAll(controlDir, "\x1b", `\x1b`) + "\" contains a control character; use a path without one"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				_, err := ResolveEvidenceKey(env(nil), good.path, c.dir)
				wantRefusal(t, err, c.code, c.message)
				if c.code == EvidencePublicKeyInvalid {
					if msg := err.(*EvidenceKeyError).Message(); !strings.Contains(msg, good.id) {
						t.Errorf("message %q does not name the key ID", msg)
					}
				}
			})
		}
		t.Run("control_character_from_working_directory", func(t *testing.T) {
			wd := filepath.Join(t.TempDir(), "svc\tdir")
			if err := os.MkdirAll(filepath.Join(wd, "public"), 0o755); err != nil {
				t.Fatal(err)
			}
			good.keep(t, filepath.Join(wd, "public"))
			t.Chdir(wd)
			_, err := ResolveEvidenceKey(env(nil), good.path, "public")
			wantRefusal(t, err, EvidenceKeyUnsupportedPath, "the Kensa evidence public key directory "+strconv.Quote(wd+"/public")+" contains a control character; use a path without one")
		})
	})
}

// @ac AC-20
// Formatting a checked key, as a log line or a failed assertion would, shows
// its public metadata and none of the private key's bytes, under every verb.
func TestEvidenceKey_FormatShowsPublicMetadataOnly(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-20", func(t *testing.T) {
		dir := t.TempDir()
		pubDir := filepath.Join(dir, "public")
		k := newTestKey(t, dir, "k.key")
		k.keep(t, pubDir)
		priv, _ := os.ReadFile(k.path)
		block, _ := pem.Decode(priv)
		var composed EvidenceKey
		composed, err := ComposeWithEvidenceKey(k.path, pubDir, func() error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := ResolveEvidenceKey(env(nil), k.path, pubDir)
		if err != nil {
			t.Fatal(err)
		}
		// The value holds public strings only: nothing private to print.
		typ := reflect.TypeOf(EvidenceKey{})
		for i := 0; i < typ.NumField(); i++ {
			if f := typ.Field(i); f.Type.Kind() != reflect.String {
				t.Errorf("EvidenceKey field %s has kind %s; it must carry public strings only", f.Name, f.Type.Kind())
			}
		}
		verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%o", "%O", "%b", "%x", "%X", "%U", "%c"}
		for name, key := range map[string]EvidenceKey{"resolved": resolved, "composed": composed} {
			for _, verb := range verbs {
				out := fmt.Sprintf(verb, key)
				for _, material := range [][]byte{priv, block.Bytes} {
					for _, leakVerb := range verbs {
						if leak := strings.Trim(fmt.Sprintf(leakVerb, material), "[]{}\""); len(leak) > 16 && strings.Contains(out, leak) {
							t.Errorf("%s key under %s shows private bytes as %s would", name, verb, leakVerb)
						}
					}
				}
				if strings.Contains(out, "PRIVATE KEY") {
					t.Errorf("%s key under %s shows a PEM private key header", name, verb)
				}
			}
			out := fmt.Sprintf("%v", key)
			for _, want := range []string{k.path, k.id, filepath.Join(pubDir, k.id+".pub"), EvidenceKeySourceConfig} {
				if !strings.Contains(out, want) {
					t.Errorf("%s key %q lacks %q", name, out, want)
				}
			}
		}
	})
}
