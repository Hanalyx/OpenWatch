// @spec system-kensa-evidence-key

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runCLI runs the openwatch CLI in-process and returns stdout and the exit
// status.
func runCLI(t *testing.T, args ...string) (string, int) {
	t.Helper()
	dir := t.TempDir()
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	errf, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	code := run(args, out, errf)
	_ = out.Close()
	_ = errf.Close()
	b, _ := os.ReadFile(filepath.Join(dir, "stdout"))
	return string(b), code
}

// evidenceKeyEnv clears the settings the command reads and returns the
// packaged config path.
func evidenceKeyEnv(t *testing.T) string {
	t.Helper()
	for _, k := range []string{"KENSA_SIGNING_KEY", "OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE", "OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	return filepath.Join("..", "..", "packaging", "common", "openwatch.toml")
}

// keptKey writes a usable key and its kept public key, and points the
// configuration at them.
func keptKey(t *testing.T) (key, id string) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	key = filepath.Join(dir, "ev.key")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	id = hex.EncodeToString(sum[:])
	pubDir := filepath.Join(dir, "public")
	_ = os.MkdirAll(pubDir, 0o755)
	pder, _ := x509.MarshalPKIXPublicKey(pub)
	if err := os.WriteFile(filepath.Join(pubDir, id+".pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder}), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR", pubDir)
	return key, id
}

// @ac AC-17
// openwatch evidence-key paths prints the effective key file, its source
// and the public key directory.
func TestEvidenceKeyCommand_Paths(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-17", func(t *testing.T) {
		toml := evidenceKeyEnv(t)
		t.Run("defaults", func(t *testing.T) {
			out, code := runCLI(t, "--config", toml, "evidence-key", "paths")
			want := "key_file=/etc/openwatch/keys/kensa-evidence.key\nkey_source=config\npublic_key_dir=/etc/openwatch/keys/kensa-evidence-public\n"
			if code != 0 || out != want {
				t.Errorf("exit %d stdout %q, want 0 and %q", code, out, want)
			}
		})
		t.Run("kensa_signing_key", func(t *testing.T) {
			op := filepath.Join(t.TempDir(), "op.key")
			t.Setenv("KENSA_SIGNING_KEY", op)
			out, code := runCLI(t, "--config", toml, "evidence-key", "paths")
			want := "key_file=" + op + "\nkey_source=KENSA_SIGNING_KEY\npublic_key_dir=/etc/openwatch/keys/kensa-evidence-public\n"
			if code != 0 || out != want {
				t.Errorf("exit %d stdout %q, want 0 and %q", code, out, want)
			}
		})
		t.Run("env_file", func(t *testing.T) {
			envf := filepath.Join(t.TempDir(), "secrets.env")
			if err := os.WriteFile(envf, []byte("KENSA_SIGNING_KEY=/srv/op/k$HOME.key\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, code := runCLI(t, "--config", toml, "--env-file", envf, "evidence-key", "paths")
			want := "key_file=/srv/op/k$HOME.key\nkey_source=KENSA_SIGNING_KEY\npublic_key_dir=/etc/openwatch/keys/kensa-evidence-public\n"
			if code != 0 || out != want {
				t.Errorf("exit %d stdout %q, want 0 and %q", code, out, want)
			}
		})
	})
}

// @ac AC-22
// openwatch evidence-key check reports a usable key's ID and paths.
func TestEvidenceKeyCommand_CheckUsable(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-22", func(t *testing.T) {
		toml := evidenceKeyEnv(t)
		key, id := keptKey(t)
		t.Setenv("OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE", key)
		out, code := runCLI(t, "--config", toml, "evidence-key", "check")
		want := "key_id=" + id + "\nkey_file=" + key + "\nkey_source=config\npublic_key=" +
			filepath.Join(os.Getenv("OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR"), id+".pub") + "\n"
		if code != 0 || out != want {
			t.Errorf("exit %d stdout %q, want 0 and %q", code, out, want)
		}
	})
}

// @ac AC-23
// openwatch evidence-key check refuses an unusable key with its stable code
// and reason and exits 1.
func TestEvidenceKeyCommand_CheckRefused(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-23", func(t *testing.T) {
		toml := evidenceKeyEnv(t)
		key, _ := keptKey(t)
		dir := filepath.Dir(key)
		absent := filepath.Join(dir, "absent.key")
		t.Run("missing", func(t *testing.T) {
			t.Setenv("OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE", absent)
			out, code := runCLI(t, "--config", toml, "evidence-key", "check")
			want := "code=evidence_key_missing\nreason=the Kensa evidence signing key " + absent + " does not exist\n"
			if code != 1 || out != want {
				t.Errorf("exit %d stdout %q, want 1 and %q", code, out, want)
			}
		})
		// An operator note above the PEM block, in the private file and then
		// in the kept public file: C-02 allows only surrounding whitespace.
		t.Run("note_before_private_block", func(t *testing.T) {
			data, _ := os.ReadFile(key)
			noted := filepath.Join(dir, "noted.key")
			if err := os.WriteFile(noted, append([]byte("operator note: issued 2026-12-05\n"), data...), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE", noted)
			out, code := runCLI(t, "--config", toml, "evidence-key", "check")
			want := "code=evidence_key_invalid\nreason=the Kensa evidence signing key " + noted + " is not an Ed25519 private key\n"
			if code != 1 || out != want {
				t.Errorf("exit %d stdout %q, want 1 and %q", code, out, want)
			}
		})
		t.Run("note_before_public_block", func(t *testing.T) {
			k2, id2 := keptKey(t)
			pubDir := os.Getenv("OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR")
			pubFile := filepath.Join(pubDir, id2+".pub")
			data, _ := os.ReadFile(pubFile)
			if err := os.WriteFile(pubFile, append([]byte("auditor copy\n"), data...), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Setenv("OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE", k2)
			out, code := runCLI(t, "--config", toml, "evidence-key", "check")
			want := "code=evidence_public_key_invalid\nreason=the kept public key " + pubFile + " is not the public key of the Kensa evidence signing key " + k2 + " (key ID " + id2 + ")\n"
			if code != 1 || out != want {
				t.Errorf("exit %d stdout %q, want 1 and %q", code, out, want)
			}
		})
	})
}

// @ac AC-25
// evidence-key paths and check refuse a key path or public key directory
// holding a control character, with the stable code, and print no path line.
func TestEvidenceKeyCommand_UnsupportedPath(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-25", func(t *testing.T) {
		toml := evidenceKeyEnv(t)
		dir := t.TempDir()
		multiline := "/srv/op/first\nsecond.key"
		envf := filepath.Join(dir, "secrets.env")
		if err := os.WriteFile(envf, []byte("KENSA_SIGNING_KEY=\"/srv/op/first\nsecond.key\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		keyReason := "the Kensa evidence signing key path \"/srv/op/first\\nsecond.key\" contains a control character; use a path without one"
		dirReason := "the Kensa evidence public key directory \"/srv/op/pub\\tkeys\" contains a control character; use a path without one"
		cases := []struct {
			name, sub, reason string
			env               map[string]string
			envFile           bool
		}{
			{"env_file_multiline/paths", "paths", keyReason, nil, true},
			{"env_file_multiline/check", "check", keyReason, nil, true},
			{"configured_file/paths", "paths", keyReason, map[string]string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE": multiline}, false},
			{"public_dir/paths", "paths", dirReason, map[string]string{"OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR": "/srv/op/pub\tkeys"}, false},
			{"public_dir/check", "check", dirReason, map[string]string{"OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR": "/srv/op/pub\tkeys"}, false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				for k, v := range c.env {
					t.Setenv(k, v)
				}
				args := []string{"--config", toml}
				if c.envFile {
					args = append(args, "--env-file", envf)
				}
				out, code := runCLI(t, append(args, "evidence-key", c.sub)...)
				want := "code=evidence_key_unsupported_path\nreason=" + c.reason + "\n"
				if code != 1 || out != want {
					t.Errorf("exit %d stdout %q, want 1 and %q", code, out, want)
				}
				os.Unsetenv("KENSA_SIGNING_KEY")
			})
		}
	})
}

// @ac AC-28
// A relative key path and public key directory resolve against the working
// directory, as serve opens them. evidence-key paths and check print them
// absolute, so provisioning, run in the service's working directory, acts
// on the files the service will use wherever the installer started.
func TestEvidenceKeyCommand_RelativePaths(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-28", func(t *testing.T) {
		toml, err := filepath.Abs(evidenceKeyEnv(t))
		if err != nil {
			t.Fatal(err)
		}
		key, id := keptKey(t)
		service := filepath.Dir(key)
		cases := []struct {
			name, source string
			env          map[string]string
		}{
			{"operator_key", "KENSA_SIGNING_KEY", map[string]string{"KENSA_SIGNING_KEY": "ev.key", "OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR": "public"}},
			{"configured_key_file", "config", map[string]string{"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE": "./ev.key", "OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR": "./public/"}},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				for k, v := range c.env {
					t.Setenv(k, v)
				}
				t.Chdir(service)
				out, code := runCLI(t, "--config", toml, "evidence-key", "paths")
				want := "key_file=" + key + "\nkey_source=" + c.source + "\npublic_key_dir=" + filepath.Join(service, "public") + "\n"
				if code != 0 || out != want {
					t.Errorf("paths in the service directory: exit %d\n%s\nwant\n%s", code, out, want)
				}
				out, code = runCLI(t, "--config", toml, "evidence-key", "check")
				want = "key_id=" + id + "\nkey_file=" + key + "\nkey_source=" + c.source + "\npublic_key=" + filepath.Join(service, "public", id+".pub") + "\n"
				if code != 0 || out != want {
					t.Errorf("check in the service directory: exit %d\n%s\nwant\n%s", code, out, want)
				}
				// From another directory the same settings name other
				// files, which is why provisioning runs where the service does.
				t.Chdir(t.TempDir())
				out, code = runCLI(t, "--config", toml, "evidence-key", "check")
				if code != 1 || !strings.Contains(out, "code=evidence_key_missing\n") {
					t.Errorf("check elsewhere: exit %d\n%s\nwant 1 and evidence_key_missing", code, out)
				}
			})
		}
	})
}
