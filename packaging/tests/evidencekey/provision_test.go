// @spec system-kensa-evidence-key

package evidencekey_test

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var provisionCache = struct {
	sync.Mutex
	byImage map[string]map[string]map[string]string
}{byImage: map[string]map[string]map[string]string{}}

// provisionResults runs kensa-evidence-key-container.sh in image once per
// test binary and returns its RESULT lines as case -> field -> value.
func provisionResults(t *testing.T, app, image, bin string) map[string]map[string]string {
	t.Helper()
	provisionCache.Lock()
	defer provisionCache.Unlock()
	if r, ok := provisionCache.byImage[image]; ok {
		return r
	}
	r := runProvisionContainer(t, app, image, bin)
	provisionCache.byImage[image] = r
	return r
}

func runProvisionContainer(t *testing.T, app, image, bin string) map[string]map[string]string {
	t.Helper()
	// A key and its public file made on the host, for the read-only case.
	ro := t.TempDir()
	keys, pub := filepath.Join(ro, "keys"), filepath.Join(ro, "pub")
	for _, d := range []string{keys, pub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pk, sk, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(sk)
	if err := os.WriteFile(filepath.Join(keys, "ev.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	pder, _ := x509.MarshalPKIXPublicKey(pk)
	sum := sha256.Sum256(pk)
	if err := os.WriteFile(filepath.Join(pub, hex.EncodeToString(sum[:])+".pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder}), 0o644); err != nil {
		t.Fatal(err)
	}

	common := filepath.Join(app, "packaging", "common")
	script := filepath.Join(app, "packaging", "tests", "kensa-evidence-key-container.sh")
	cmd := exec.Command("docker", "run", "--rm", "--network", "none",
		"-v", common+":/src:ro",
		"-v", bin+":/usr/bin/openwatch:ro",
		"-v", script+":/t/run.sh:ro",
		"-v", keys+":/srv/ro/keys",
		"-v", pub+":/srv/ro/pub:ro",
		provisionImage(t, image), "bash", "/t/run.sh")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil || !strings.Contains(out.String(), "\nDONE") {
		t.Fatalf("container run in %s: %v\n%s", image, err, redact(string(tail(out.Bytes()))))
	}
	res := map[string]map[string]string{}
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || f[0] != "RESULT" {
			continue
		}
		kv := strings.SplitN(f[2], "=", 2)
		if res[f[1]] == nil {
			res[f[1]] = map[string]string{}
		}
		res[f[1]][kv[0]] = kv[1]
	}
	t.Logf("%s results: %v", image, res)
	return res
}

func expectFields(t *testing.T, res map[string]map[string]string, cas string, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got, ok := res[cas][k]; !ok || got != v {
			t.Errorf("%s: %s = %q, want %q", cas, k, got, v)
		}
	}
}

var provisionImages = []string{"rockylinux:9", "ubuntu:24.04"}

// provisionDockerfiles add openssl, which provisioning needs, to each base
// in provisionImages. ubuntu:24.04 ships without it, and installing it in
// the test container reached a package mirror on every run.
var provisionDockerfiles = map[string]string{
	"rockylinux:9": "FROM rockylinux:9\nRUN dnf -y -q install openssl && dnf clean all\n",
	"ubuntu:24.04": "FROM ubuntu:24.04\nENV DEBIAN_FRONTEND=noninteractive\n" +
		"RUN apt-get -qq update && apt-get -qq install -y openssl && rm -rf /var/lib/apt/lists/*\n",
}

// provisionImage prepares base with openssl, so the provisioning container
// runs without a network.
func provisionImage(t *testing.T, base string) string {
	t.Helper()
	df, ok := provisionDockerfiles[base]
	if !ok {
		t.Fatalf("image preparation: no Dockerfile for provisioning base %s", base)
	}
	name := "ow106-provision-" + strings.NewReplacer(":", "-", ".", "-").Replace(base)
	return preparedImage(t, name, df, "openssl", "version")
}

// @ac AC-15
func TestKensaEvidenceKey_Provisioning(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-15", func(t *testing.T) {
		requireContainerTests(t)
		app := appDir(t)
		bin := buildStaticOpenwatch(t, app)
		for _, image := range provisionImages {
			t.Run(image, func(t *testing.T) {
				res := provisionResults(t, app, image, bin)
				expectFields(t, res, "fresh_default_paths", map[string]string{
					"exit": "0", "key_mode_owner": "600_openwatch:openwatch",
					"public_dir_mode_owner": "750_root:openwatch", "public_file_mode_owner": "644_root:openwatch",
					"public_file_ok": "1",
				})
				if n := strings.Count(res["fresh_default_paths"]["public_files"], ".pub"); n != 1 {
					t.Errorf("fresh_default_paths: %d public files, want 1", n)
				}
				expectFields(t, res, "rerun", map[string]string{
					"exit": "0", "key_unchanged": "1", "public_file_unchanged": "1",
					"public_files": res["fresh_default_paths"]["public_files"],
				})
				expectFields(t, res, "effective_paths_from_config", map[string]string{
					"exit": "0", "key_mode_owner": "600_openwatch:openwatch", "public_file_ok": "1", "default_key_created": "0",
				})
				expectFields(t, res, "operator_key", map[string]string{
					"exit": "0", "generated_key": "0", "operator_key_unchanged": "1", "public_file_ok": "1",
				})
				expectFields(t, res, "operator_key_missing", map[string]string{
					"exit": "0", "generated_key": "0", "stderr_names_path": "1",
				})
				// An existing parent keeps its owner and mode; a new one is
				// created 0750 root:openwatch.
				expectFields(t, res, "existing_service_parent", map[string]string{
					"exit": "0", "parent_mode_owner": "770_openwatch:openwatch",
					"key_mode_owner": "600_openwatch:openwatch", "public_file_ok": "1",
				})
				expectFields(t, res, "existing_operator_parent", map[string]string{
					"exit": "0", "parent_mode_owner": "2711_root:root", "key_mode_owner": "600_openwatch:openwatch",
				})
				expectFields(t, res, "new_parent", map[string]string{
					"exit": "0", "parent_mode_owner": "750_root:openwatch", "key_mode_owner": "600_openwatch:openwatch",
				})
				// Relative paths resolve in /var/lib/openwatch, the unit's
				// WorkingDirectory, though the helper starts elsewhere.
				expectFields(t, res, "relative_config_elsewhere", map[string]string{
					"exit": "0", "key_mode_owner": "600_openwatch:openwatch", "public_file_ok": "1",
					"created_elsewhere": "0", "service_check_exit": "0",
				})
				expectFields(t, res, "relative_operator_key_elsewhere", map[string]string{
					"exit": "0", "generated_key": "0", "public_file_ok": "1", "service_check_exit": "0",
				})
				// Through a symlinked directory and "..", the key the
				// kernel opens is used and its public key alone is kept.
				for _, cas := range []string{"symlinked_dir_absolute", "symlinked_dir_relative"} {
					expectFields(t, res, cas, map[string]string{
						"exit": "0", "archived_only_configured": "1", "service_check_exit": "0", "service_key_is_configured": "1",
					})
				}
				expectFields(t, res, "symlinked_dir_generated", map[string]string{
					"exit": "0", "generated_at_kernel_path": "1", "generated_at_cleaned_path": "0",
					"public_file_ok": "1", "service_check_exit": "0",
				})
				expectFields(t, res, "relative_helper_settings", map[string]string{
					"exit": "0", "generated_key": "0", "public_file_ok": "1",
				})
				expectFields(t, res, "service_dir_missing", map[string]string{
					"exit": "1", "jwt_created": "0", "stderr_names_dir": "1",
				})
			})
		}
	})
}

// @ac AC-16
// Rotation with both archive files correct replaces K1 with K2 and keeps
// K1's public file.
func TestKensaEvidenceKey_Rotation(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-16", func(t *testing.T) {
		requireContainerTests(t)
		app := appDir(t)
		bin := buildStaticOpenwatch(t, app)
		for _, image := range provisionImages {
			t.Run(image, func(t *testing.T) {
				res := provisionResults(t, app, image, bin)
				expectFields(t, res, "success", map[string]string{
					"exit": "0", "active_is_k1": "0", "k1_public_file_unchanged": "1",
					"public_file_count": "2", "new_key_file_left": "0", "refused_for_outgoing": "0",
					"active_mode_owner": "600_openwatch:openwatch", "k2_public_file_ok": "1",
				})
			})
		}
	})
}

// @ac AC-21
// Rotation refuses when either archive file is not exactly right, leaves K1
// active and names the file.
func TestKensaEvidenceKey_RotationRefused(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-21", func(t *testing.T) {
		requireContainerTests(t)
		app := appDir(t)
		bin := buildStaticOpenwatch(t, app)
		for _, image := range provisionImages {
			t.Run(image, func(t *testing.T) {
				res := provisionResults(t, app, image, bin)
				for _, c := range []string{"k1_archive_damaged", "k1_archive_other_key", "k1_archive_private_appended", "k1_archive_extra_newline"} {
					expectFields(t, res, c, map[string]string{
						"exit": "1", "active_is_k1": "1", "k1_public_file_unchanged": "1",
						"stderr_names_k1_public_file": "1", "new_key_file_left": "0", "public_file_count": "1",
						"refused_for_outgoing": "1",
					})
				}
				expectFields(t, res, "k2_archive_unwritable", map[string]string{
					"exit": "1", "active_is_k1": "1", "new_key_file_left": "0", "public_files_unchanged": "1",
					"refused_for_new": "1",
				})
				expectFields(t, res, "operator_key_set", map[string]string{
					"exit": "1", "operator_key_unchanged": "1", "generated_key": "0",
				})
			})
		}
	})
}
