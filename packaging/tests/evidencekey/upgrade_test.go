// @spec system-kensa-evidence-key

package evidencekey_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/Hanalyx/openwatch/internal/remediation"
)

const pkgKeyFile = "/etc/openwatch/keys/kensa-evidence.key"
const pkgPubDir = "/etc/openwatch/keys/kensa-evidence-public"

// The published v0.8.6 packages, pinned by SHA-256 as well as checked
// against the release's SHA256SUMS.
var gaPackages = map[string]struct{ name, sha256 string }{
	"rpm": {"openwatch-0.8.6-1.x86_64.rpm", "38e878a4c701ff75b1223b53ceb3a4502ecde5165118bcb4f7e6a80b70567388"}, // pragma: allowlist secret (published package hash)
	"deb": {"openwatch_0.8.6_amd64.deb", "7b351b1fb7b3c94a112a545551bbf358528952ec3378bba262899ce45dfa9c06"},    // pragma: allowlist secret (published package hash)
}

// pkgBox is one distribution container running the packaged product.
type pkgBox struct {
	l      *lab
	id     string
	kind   string // rpm or deb
	pgPort int
}

// pkgStepTimeout bounds one in-container step, so a stalled step fails
// with its name well inside the package's 900 s test timeout.
const pkgStepTimeout = 4 * time.Minute

// step runs one in-container step. On failure it reports the step's name
// and redacted output, never its arguments, which can carry a DSN.
func (b *pkgBox) step(args ...string) string {
	b.l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), pkgStepTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", b.id, "bash", "/t/up.sh"}, args...)...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		b.l.t.Fatalf("container step %s did not finish within %s\n%s", args[0], pkgStepTimeout, redact(string(tail(out)), b.dsn()))
	}
	if err != nil {
		b.l.t.Fatalf("container step %s: %v\n%s", args[0], err, redact(string(tail(out)), b.dsn()))
	}
	return strings.TrimSpace(string(out))
}

// pkgBoxDockerfiles add each package box's prerequisites to its base image.
// The container script installs the same set only when it is missing.
var pkgBoxDockerfiles = map[string]string{
	"rpm": "FROM rockylinux:9\n" +
		"RUN dnf install -y -q postgresql-server postgresql openssl findutils procps-ng util-linux && dnf clean all\n",
	"deb": "FROM ubuntu:24.04\nENV DEBIAN_FRONTEND=noninteractive\n" +
		"RUN apt-get -qq update && apt-get -qq install -y postgresql openssl procps passwd && rm -rf /var/lib/apt/lists/*\n",
}

// pkgBoxImage prepares the image for kind once per test binary. The four
// package boxes share it, so mirror time is paid once per kind, under
// imagePrepLimit, and a later run on the same machine reuses it.
func pkgBoxImage(t *testing.T, kind string) string {
	t.Helper()
	return preparedImage(t, "ow106-pkgbox-"+kind, pkgBoxDockerfiles[kind])
}

// buildPackages builds this tree's packages at the given RPM releases or DEB
// versions and copies them into dir, keyed by label.
func buildPackages(t *testing.T, app, dir string, kind string, labels map[string]string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for label, v := range labels {
		var cmd *exec.Cmd
		if kind == "rpm" {
			cmd = exec.Command("bash", "packaging/rpm/build-rpm.sh")
			cmd.Env = append(os.Environ(), "RPM_RELEASE="+v)
		} else {
			cmd = exec.Command("bash", "packaging/deb/build-deb.sh")
			cmd.Env = append(os.Environ(), "VERSION="+v)
		}
		cmd.Dir = app
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s %s: %v\n%s", kind, v, err, tail(b))
		}
		pattern := filepath.Join(app, "dist", "openwatch-*-"+v+".x86_64.rpm")
		if kind == "deb" {
			pattern = filepath.Join(app, "dist", "openwatch_"+v+"_amd64.deb")
		}
		m, _ := filepath.Glob(pattern)
		if len(m) != 1 {
			t.Fatalf("built package %s not found (%d matches)", pattern, len(m))
		}
		b, err := os.ReadFile(m[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(m[0])), b, 0o644); err != nil {
			t.Fatal(err)
		}
		out[label] = "/pkgs/" + filepath.Base(m[0])
	}
	return out
}

// newPkgBox starts the distribution container with the packages and rules
// mounted, a local PostgreSQL, and the shared SSH fixture.
func newPkgBox(t *testing.T, kind, pkgDir string) *pkgBox {
	t.Helper()
	requirePackagingBuild(t)
	requireContainerTests(t)
	app := appDir(t)
	l := &lab{t: t, app: app, work: t.TempDir()}
	l.kensaVerify = kensaVerifyBin(t, app)
	l.rulesDir = filepath.Join(l.work, "rules")
	_ = os.MkdirAll(l.rulesDir, 0o755)
	rule, err := os.ReadFile(filepath.Join(app, "internal", "kensa", "testdata", "evidencekey", labRule+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.rulesDir, labRule+".yml"), rule, 0o644); err != nil {
		t.Fatal(err)
	}
	l.startSSHFixture()
	l.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: insecureTLS()}}

	image := pkgBoxImage(t, kind)
	id := dockerRunDetached(t, "--network", "host",
		"-v", pkgDir+":/pkgs:ro", "-v", l.rulesDir+":/rules:ro",
		"-v", filepath.Join(app, "packaging", "tests", "kensa-evidence-key-upgrade-container.sh")+":/t/up.sh:ro",
		image, "sleep", "infinity")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	b := &pkgBox{l: l, id: id, kind: kind, pgPort: freePort(t)}
	b.step("setup", kind, strconv.Itoa(b.pgPort))
	l.pool, err = pgxpool.New(context.Background(), b.dsn())
	if err != nil {
		t.Fatal("open container database")
	}
	t.Cleanup(l.pool.Close)
	return b
}

func (b *pkgBox) dsn() string {
	return "postgres://ow:ow@127.0.0.1:" + strconv.Itoa(b.pgPort) + "/owdb?sslmode=disable" // pragma: allowlist secret (throwaway container database)
}

// serve starts serve in the container and logs in.
func (b *pkgBox) serve() {
	l := b.l
	port := freePort(l.t)
	l.serveBase = "https://127.0.0.1:" + strconv.Itoa(port)
	b.step("serve-start", strconv.Itoa(port))
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := l.client.Get(l.serveBase + "/api/v1/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				l.login()
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	l.t.Fatalf("packaged serve never healthy; log tail:\n%s", redact(b.step("cat", "/tmp/serve.log"), b.dsn()))
}

// trustDirFrom copies the named files out of the container, as an operator
// hands public keys to an auditor, and fails if one holds a private key.
func (b *pkgBox) trustDirFrom(files map[string]string) string {
	dir := b.l.t.TempDir()
	for name, path := range files {
		body := b.step("cat", path) + "\n"
		if strings.Contains(body, "PRIVATE KEY") {
			b.l.t.Fatalf("%s holds a private key", path)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			b.l.t.Fatal(err)
		}
	}
	return dir
}

// keptPublicKeys is the package's installed public key archive.
func (b *pkgBox) keptPublicKeys(except ...string) map[string]string {
	out := map[string]string{}
	for _, n := range strings.Fields(b.step("ls", pkgPubDir)) {
		if !inList(except, strings.TrimSuffix(n, ".pub")) {
			out[n] = pkgPubDir + "/" + n
		}
	}
	return out
}

// startup is the packaged serve's startup line about the evidence key.
func (b *pkgBox) startup() map[string]any {
	for _, line := range strings.Split(b.step("cat", "/tmp/serve.log"), "\n") {
		if strings.Contains(line, "kensa evidence signing key loaded") || strings.Contains(line, "remediation unavailable") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				return m
			}
		}
	}
	return nil
}

// latestMigration is the highest migration version this tree embeds.
func latestMigration(t *testing.T) string {
	t.Helper()
	entries, err := fs.ReadDir(migrations.FS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	latest := 0
	for _, e := range entries {
		if n, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0]); err == nil && n > latest {
			latest = n
		}
	}
	return strconv.Itoa(latest)
}

// remediate runs one remediation through the packaged serve and returns its
// request id; the record is read separately, because the reader needs the
// schema of this tree.
func (b *pkgBox) remediate() uuid.UUID {
	b.l.resetHostMode()
	id := b.l.newRequest()
	if st := b.l.execute(id); st != "executed" {
		b.l.t.Fatalf("remediation %s; note %q; log tail:\n%s", st, b.l.note(id), redact(b.step("cat", "/tmp/serve.log"), b.dsn()))
	}
	return id
}

// @ac AC-18
// An RPM and a DEB upgrade from a signing-key package keep K1 and its public
// key, and the upgraded serve reports K1 and refuses apply. Restated from
// 1.0.0 (OW-106), "a record from before the upgrade verifies after it":
// packages built from this tree write no record, because no reviewed mutation
// catalog is admitted. OW-123 AC-1 restores the record proof.
func TestKensaEvidenceKey_PackageUpgradeKeepsKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-18", func(t *testing.T) {
		requirePackagingBuild(t)
		requireContainerTests(t)
		app := appDir(t)
		for _, kind := range []string{"rpm", "deb"} {
			t.Run(kind, func(t *testing.T) {
				pkgDir := t.TempDir()
				labels := map[string]string{"old": "2", "new": "3"}
				if kind == "deb" {
					labels = map[string]string{"old": "0.8.6+ow106.1", "new": "0.8.6+ow106.2"}
				}
				pkgs := buildPackages(t, app, pkgDir, kind, labels)
				b := newPkgBox(t, kind, pkgDir)
				l := b.l

				b.step("install", pkgs["old"])
				b.step("secrets", b.dsn())
				b.step("migrate")
				b.step("admin", labAdminUser, labAdminPass)
				k1 := strings.TrimSuffix(strings.Join(strings.Fields(b.step("ls", pkgPubDir)), ""), ".pub")
				keyBefore := b.step("file-facts", pkgKeyFile)
				pubsBefore := b.step("ls", pkgPubDir)
				b.serve()
				l.createFixtureHost()
				if st := b.startup(); st["key_id"] != k1 {
					t.Errorf("older package startup key %v, want %s", st["key_id"], k1)
				}
				b.step("serve-stop")

				b.step("upgrade", pkgs["new"])
				keyAfter := b.step("file-facts", pkgKeyFile)
				if keyAfter != keyBefore || !strings.HasPrefix(keyAfter, "600 openwatch:openwatch ") {
					t.Errorf("key file facts %q after upgrade, want unchanged %q at 600 openwatch:openwatch", keyAfter, keyBefore)
				}
				if p := b.step("ls", pkgPubDir); p != pubsBefore {
					t.Errorf("public key files %q after upgrade, want %q", p, pubsBefore)
				}
				b.serve()
				if st := b.startup(); st["level"] != "INFO" || st["key_id"] != k1 {
					t.Errorf("upgraded serve startup level %v key %v, want INFO with %s", st["level"], st["key_id"], k1)
				}
				l.resetHostMode()
				l.refusedApply(l.newRequest())
			})
		}
	})
}

// downloadGA fetches the v0.8.6 package of kind and checks it against the
// pinned SHA-256 and the release's SHA256SUMS.
func downloadGA(t *testing.T, kind, dir string) string {
	t.Helper()
	requireTool(t, "gh")
	ga := gaPackages[kind]
	runOut(t, "gh", "release", "download", "v0.8.6", "--repo", "Hanalyx/OpenWatch",
		"--pattern", ga.name, "--pattern", "SHA256SUMS", "--dir", dir, "--clobber")
	body, err := os.ReadFile(filepath.Join(dir, ga.name))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	if got != ga.sha256 {
		t.Fatalf("%s sha256 %s, want the pinned %s", ga.name, got, ga.sha256)
	}
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sums), got+"  "+ga.name) {
		t.Fatalf("%s sha256 %s is not in the release SHA256SUMS", ga.name, got)
	}
	return "/pkgs/" + ga.name
}

// @ac AC-19
// An RPM and a DEB upgrade from v0.8.6 with an operator key keep that key.
// The key is named by a relative KENSA_SIGNING_KEY, which the service
// resolves in its working directory, /var/lib/openwatch, and the upgrade is
// started from another directory. Using only the package's installed public
// key archive, an auditor verifies the historical v1 projection; without the
// operator key's file in that trust directory, verification fails even though
// the operator's my.pub still exists on the host. The candidate reports the
// operator key and refuses apply (restated from 1.0.0; see the comment at
// record B's former place below).
func TestKensaEvidenceKey_UpgradeFromV086WithOperatorKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-19", func(t *testing.T) {
		requirePackagingBuild(t)
		requireContainerTests(t)
		app := appDir(t)
		for _, kind := range []string{"rpm", "deb"} {
			t.Run(kind, func(t *testing.T) {
				pkgDir := t.TempDir()
				ga := downloadGA(t, kind, pkgDir)
				label := map[string]string{"rpm": "2", "deb": "0.8.6+ow106.1"}[kind]
				cand := buildPackages(t, app, pkgDir, kind, map[string]string{"new": label})["new"]
				b := newPkgBox(t, kind, pkgDir)
				l := b.l

				b.step("install", ga)
				// op/my.key, relative: v0.8.6's serve runs in
				// /var/lib/openwatch and signs record A with this key.
				opDir := "/var/lib/openwatch/op"
				opKey := opDir + "/my.key"
				opID := b.step("operator-key", opDir)
				b.step("secrets", b.dsn(), "op/my.key")
				if v := b.step("migrate"); v != "68" {
					t.Fatalf("v0.8.6 schema version %s, want 68", v)
				}
				b.step("admin", labAdminUser, labAdminPass)
				opBefore := b.step("file-facts", opKey)
				b.serve()
				l.createFixtureHost()
				a := b.remediate()
				b.step("serve-stop")

				// The installer starts outside the service's directory.
				b.step("upgrade", cand, "/root/elsewhere")
				if v, want := b.step("version"), latestMigration(t); v != want {
					t.Errorf("schema version after upgrade %s, want this tree's latest, %s", v, want)
				}
				if f := b.step("file-facts", pkgKeyFile); f != "absent" {
					t.Errorf("a second key was generated at %s", pkgKeyFile)
				}
				if f := b.step("file-facts", opKey); f != opBefore {
					t.Errorf("operator key facts %q after upgrade, want %q", f, opBefore)
				}
				archive := b.keptPublicKeys()
				if _, ok := archive[opID+".pub"]; !ok || len(archive) != 1 {
					t.Fatalf("installed public key archive %v, want exactly %s.pub", keysOf(archive), opID)
				}
				trust := b.trustDirFrom(archive)

				aAfter := l.record(a)
				if aAfter.form != remediation.EvidenceLegacyV1Projection {
					t.Errorf("record A form %q, want legacy_v1_projection", aAfter.form)
				}
				if aAfter.keyID != opID {
					t.Errorf("record A key %s, want the operator key %s", aAfter.keyID, opID)
				}
				if code, out := l.verify(aAfter, trust); code != 0 || !strings.Contains(out, `"valid":true`) {
					t.Errorf("record A with the installed archive: kensa verify exit %d: %s", code, out)
				}
				// Restated from 1.0.0 (OW-106), where the candidate also wrote
				// record B, a signed original that verified with the archive:
				// the candidate reports the operator key and refuses apply,
				// because no reviewed mutation catalog is admitted. OW-123 AC-1
				// restores record B.
				b.serve()
				if st := b.startup(); st["level"] != "INFO" || st["key_id"] != opID {
					t.Errorf("candidate startup level %v key %v, want INFO with the operator key %s", st["level"], st["key_id"], opID)
				}
				l.resetHostMode()
				l.refusedApply(l.newRequest())

				// Control: the operator's own copy is still on the host, but a
				// trust directory built from the archive without the operator
				// key cannot verify either record.
				if f := b.step("file-facts", opDir+"/my.pub"); f == "absent" {
					t.Fatal("control needs the operator's my.pub to still exist")
				}
				without := b.trustDirFrom(b.keptPublicKeys(opID))
				if code, out := l.verify(aAfter, without); code != 1 || !strings.Contains(out, "not found in trust dir") {
					t.Errorf("record A without the operator key's archive file: exit %d %s, want 1 and not found in trust dir", code, out)
				}
			})
		}
	})
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
