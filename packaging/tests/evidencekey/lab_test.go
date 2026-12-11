// Harness for the system-kensa-evidence-key process tests: the real
// openwatch binary (serve and worker) against PostgreSQL and the local SSH
// fixture (internal/ssh/testdata/sshd-faillock, with sysctl added; see
// startSSHFixture), with keys provisioned by the
// real provision-identity-keys.sh and records checked by the released kensa
// verify.
//
// Diagnostics never carry a credential or a response body: failures report
// status codes, error codes and redacted text only (see redact).

package evidencekey_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	cryptossh "golang.org/x/crypto/ssh"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
)

const (
	labRule      = "etc-group-backup-permissions"
	labSSHImage  = "openwatch-test/evidencekey-host"
	labProvImage = "openwatch-test/provision"
)

// Synthetic credentials, generated per process so no fixed secret exists,
// and redacted from every diagnostic.
var (
	labSSHPass   = "ow106-ssh-" + randHex(12)
	labAdminUser = "ow106-admin"
	labAdminPass = "ow106-admin-" + randHex(12) + "-Zz1"
)

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// redact removes every secret the harness knows from text bound for a
// failure message: the fixture and admin passwords and any DSN password.
func redact(s string, extra ...string) string {
	for _, secret := range append([]string{labSSHPass, labAdminPass}, extra...) { // pragma: allowlist secret (the redaction list, no value)
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	for _, field := range strings.Fields(s) {
		if u, err := url.Parse(strings.Trim(field, `"',`)); err == nil && u.User != nil {
			if p, ok := u.User.Password(); ok && p != "" {
				s = strings.ReplaceAll(s, p, "[redacted]")
			}
		}
	}
	return s
}

// lab is one isolated installation: its own database, keys, SSH fixture and
// processes.
type lab struct {
	t                *testing.T
	app, bin, static string
	kensaVerify      string
	work, keys       string
	keyFile, pubDir  string
	dsn              string
	pool             *pgxpool.Pool
	sshPort          int
	sshID            string
	rulesDir, tlsDir string
	client           *http.Client
	session          *http.Cookie
	serveBase        string
	hostID           string
	queueKey         []byte
	baseEnv          []string
	evidenceEnv      []string // overrides for the key settings
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// runOut runs a command and fails with its redacted output. Arguments are
// not echoed: they can carry a DSN or a password.
func runOut(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, firstArg(args), err, redact(string(tail(out))))
	}
	return strings.TrimSpace(string(out))
}

// imageIDPattern is the image ID docker build -q prints.
var imageIDPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// labHostPackages is what the lab host adds to the SSH fixture: procps-ng
// gives it sysctl, which every real host has and AC-08's sysctl rule reads.
const labHostPackages = "\nRUN dnf -y -q install procps-ng && dnf clean all\n"

// dockerBuildHost builds the SSH fixture's Dockerfile with labHostPackages
// appended, in the fixture's directory, under the lab's own tag, and returns
// the image ID from stdout alone. The fixture's Dockerfile and its tags are
// shared with other packages and with other checkouts on the same docker
// host, so the lab neither changes that file nor runs a shared tag.
func dockerBuildHost(t *testing.T, dir string) string {
	t.Helper()
	base, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if err != nil {
		t.Fatalf("read the SSH fixture's Dockerfile: %v", err)
	}
	var stderr bytes.Buffer
	cmd := exec.Command("docker", "build", "-q", "-t", labSSHImage, "-f", "-", dir)
	cmd.Stdin = strings.NewReader(string(base) + labHostPackages)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker build: %v\n%s", err, redact(string(tail(stderr.Bytes()))))
	}
	id := strings.TrimSpace(string(out))
	if !imageIDPattern.MatchString(id) {
		t.Fatalf("docker build printed %q on stdout, not an image ID", redact(string(tail([]byte(id)))))
	}
	return id
}

// containerIDPattern is the full container ID docker run -d prints.
var containerIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// dockerRunDetached runs docker run -d with args and returns the new
// container's ID, read from stdout alone. docker writes image pull progress
// and warnings to stderr, so on a host without the image cached runOut's
// combined output puts that text before the ID. Anything but a full ID on
// stdout fails at once with docker's redacted stderr. Arguments are not
// echoed.
func dockerRunDetached(t *testing.T, args ...string) string {
	t.Helper()
	var stderr bytes.Buffer
	cmd := exec.Command("docker", append([]string{"run", "-d"}, args...)...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, redact(string(tail(stderr.Bytes()))))
	}
	id := strings.TrimSpace(string(out))
	if !containerIDPattern.MatchString(id) {
		t.Fatalf("docker run printed %q on stdout, not a container ID\n--- stderr\n%s",
			redact(string(tail([]byte(id)))), redact(string(tail(stderr.Bytes()))))
	}
	return id
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

var kensaVerifyOnce struct {
	sync.Mutex
	bin string
}

// kensaVerifyBin returns the released kensa CLI used to verify records: the
// one named by KENSA_VERIFY_BIN, or cmd/kensa built once from the pinned
// module in a throwaway module, so the repository's go.sum is not touched.
func kensaVerifyBin(t *testing.T, app string) string {
	t.Helper()
	if b := os.Getenv("KENSA_VERIFY_BIN"); b != "" {
		return b
	}
	kensaVerifyOnce.Lock()
	defer kensaVerifyOnce.Unlock()
	if kensaVerifyOnce.bin != "" {
		return kensaVerifyOnce.bin
	}
	ver := runOut(t, "go", "-C", app, "list", "-m", "-f", "{{.Version}}", "github.com/Hanalyx/kensa")
	dir, err := os.MkdirTemp("", "ow106-kensa-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module kensaverify\n\ngo 1.25\n\nrequire github.com/Hanalyx/kensa "+ver+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-mod=mod", "-o", filepath.Join(dir, "kensa"), "github.com/Hanalyx/kensa/cmd/kensa")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build kensa %s: %v\n%s", ver, err, tail(out))
	}
	kensaVerifyOnce.bin = filepath.Join(dir, "kensa")
	return kensaVerifyOnce.bin
}

// newLab builds everything, provisions K1 with the packaging helper, starts
// the SSH fixture and an owned, migrated database with an admin, and
// registers the fixture host through a serve process with the key in place.
func newLab(t *testing.T) *lab {
	t.Helper()
	return buildLab(t, false)
}

// newPinnedCorpusLab is newLab with the whole pinned Kensa rules tree as the
// rules directory, copied from the module directory the source lock pins.
// Preview needs it: a one-rule directory is not the pinned corpus, so a
// preview of it refuses before any command.
func newPinnedCorpusLab(t *testing.T) *lab {
	t.Helper()
	return buildLab(t, true)
}

func buildLab(t *testing.T, pinnedCorpus bool) *lab {
	t.Helper()
	parent := testDSN(t)
	requireContainerTests(t)
	app := appDir(t)
	l := &lab{t: t, app: app, work: t.TempDir()}
	// OPENWATCH_EVIDENCE_TEST_BIN runs serve and worker from another build,
	// for example main before this change, to show what these tests catch.
	// Provisioning always uses this tree's helper and binary.
	if b := os.Getenv("OPENWATCH_EVIDENCE_TEST_BIN"); b != "" {
		l.bin = b
	} else {
		l.bin = distBinary(t, app)
	}
	l.static = buildStaticOpenwatch(t, app)
	l.kensaVerify = kensaVerifyBin(t, app)

	l.rulesDir = filepath.Join(l.work, "rules")
	_ = os.MkdirAll(l.rulesDir, 0o755)
	if pinnedCorpus {
		copyPinnedRules(t, app, l.rulesDir)
	} else {
		rule, err := os.ReadFile(filepath.Join(app, "internal", "kensa", "testdata", "evidencekey", labRule+".yml"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(l.rulesDir, labRule+".yml"), rule, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var err error

	l.keys = filepath.Join(l.work, "keys")
	l.keyFile = filepath.Join(l.keys, "kensa-evidence.key")
	l.pubDir = filepath.Join(l.keys, "kensa-evidence-public")
	l.provision()
	// The helper makes root-owned directories; hand them back so the
	// temporary directory can be removed.
	u, _ := user.Current()
	t.Cleanup(func() {
		_ = exec.Command("docker", "run", "--rm", "-v", l.keys+":"+l.keys, labProvImage,
			"chown", "-R", u.Uid+":"+u.Gid, l.keys).Run()
	})
	l.tlsDir = filepath.Join(l.work, "tls")
	genTLS(t, app, l.tlsDir)

	l.dsn = ownedDB(t, parent)
	l.pool, err = pgxpool.New(context.Background(), l.dsn)
	if err != nil {
		t.Fatalf("open lab database: %v", err)
	}
	t.Cleanup(l.pool.Close)
	l.baseEnv = append(os.Environ(),
		"OPENWATCH_DATABASE_DSN="+l.dsn,
		"OPENWATCH_SERVER_TLS_CERT="+filepath.Join(l.tlsDir, "cert.pem"),
		"OPENWATCH_SERVER_TLS_KEY="+filepath.Join(l.tlsDir, "key.pem"),
		"OPENWATCH_IDENTITY_JWT_PRIVATE_KEY="+filepath.Join(l.keys, "jwt_private.pem"),
		"OPENWATCH_IDENTITY_CREDENTIAL_KEY_FILE="+filepath.Join(l.keys, "credential.key"),
		"OPENWATCH_KENSA_RULES_DIR="+l.rulesDir,
		"OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE="+l.keyFile,
		"OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR="+l.pubDir,
		"KENSA_SIGNING_KEY=",
	)
	for _, args := range [][]string{
		{"migrate"},
		{"create-admin", "--username", labAdminUser, "--email", labAdminUser + "@example.com", "--password", labAdminPass},
	} {
		cmd := exec.Command(l.bin, args...)
		cmd.Env = l.baseEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openwatch %s: %v\n%s", args[0], err, redact(string(tail(out)), l.dsn))
		}
	}
	dek, err := os.ReadFile(filepath.Join(l.keys, "credential.key"))
	if err != nil {
		t.Fatal(err)
	}
	if l.queueKey, err = scheduler.DeriveQueueKey(dek); err != nil {
		t.Fatal(err)
	}

	l.startSSHFixture()
	l.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: insecureTLS()}}
	s := l.startServe()
	l.login()
	l.createFixtureHost()
	s.stop()
	return l
}

// ownedDB creates a database only this test uses, with a random name, and
// drops it when the test ends. Concurrent runs on one server never touch
// each other's databases.
func ownedDB(t *testing.T, parentDSN string) string {
	t.Helper()
	u, err := url.Parse(parentDSN)
	if err != nil {
		t.Fatal("parse OPENWATCH_TEST_DSN")
	}
	name := "ow106_" + randHex(8) + "_test"
	maint := *u
	maint.Path = "/postgres"
	exec := func(stmt string) {
		conn, err := pgx.Connect(context.Background(), maint.String())
		if err != nil {
			t.Fatalf("connect maintenance database: %v", redact(err.Error(), parentDSN))
		}
		defer conn.Close(context.Background())
		if _, err := conn.Exec(context.Background(), stmt); err != nil {
			t.Fatalf("%s: %v", strings.Fields(stmt)[0], err)
		}
	}
	exec("CREATE DATABASE " + name)
	t.Cleanup(func() { exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)") })
	db := *u
	db.Path = "/" + name
	return db.String()
}

// provision runs provision-identity-keys.sh as root in a container, with the
// service user mapped to this test's uid and gid so the host processes can
// read what it writes, exactly as the service account reads it in production.
func (l *lab) provision(args ...string) (string, int) {
	t := l.t
	t.Helper()
	runOut(t, "bash", "-c", "printf 'FROM rockylinux:9\\nRUN dnf -y -q install openssl && dnf clean all\\n' | docker build -q -t "+labProvImage+" - >/dev/null")
	u, _ := user.Current()
	_ = os.MkdirAll(l.keys, 0o755)
	// /var/lib/openwatch stands in for the packaged service's working
	// directory, which the helper requires.
	script := "groupadd -g " + u.Gid + " owtest && useradd -u " + u.Uid + " -g owtest owtest && mkdir -p /var/lib/openwatch && " +
		"bash /src/provision-identity-keys.sh " + strings.Join(args, " ")
	cmd := exec.Command("docker", "run", "--rm",
		"-v", filepath.Join(l.app, "packaging", "common")+":/src:ro",
		"-v", l.static+":/usr/bin/openwatch:ro",
		"-v", l.keys+":"+l.keys,
		"-e", "OPENWATCH_GROUP=owtest",
		"-e", "OPENWATCH_KEYS_DIR="+l.keys,
		"-e", "OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE="+l.keyFile,
		"-e", "OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR="+l.pubDir,
		labProvImage, "bash", "-c", script)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if len(args) == 0 && code != 0 {
		t.Fatalf("provision: exit %d\n%s", code, redact(string(tail(out))))
	}
	return string(out), code
}

// keyIDOf returns the key ID of the private key file at path.
func keyIDOf(t *testing.T, path string) string {
	t.Helper()
	return runOut(t, "bash", "-c", "openssl pkey -in '"+path+"' -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1")
}

func (l *lab) startSSHFixture() {
	t := l.t
	// Run by ID: a concurrent build that retags labSSHImage cannot change
	// the image this lab starts.
	image := dockerBuildHost(t, filepath.Join(l.app, "internal", "ssh", "testdata", "sshd-faillock"))
	l.sshID = dockerRunDetached(t, "--rm", "-p", "127.0.0.1::22", image)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", l.sshID).Run() })
	port := runOut(t, "docker", "port", l.sshID, "22/tcp")
	p, err := strconv.Atoi(port[strings.LastIndex(port, ":")+1:])
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	l.sshPort = p
	l.sshExec("bash", "-c", "echo 'ops:"+labSSHPass+"' | chpasswd && echo 'ops ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ops && chmod 0440 /etc/sudoers.d/ops && test -e /etc/group- && chmod 0600 /etc/group-")
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(p), time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("ssh fixture never accepted connections")
}

func (l *lab) sshExec(args ...string) string {
	return runOut(l.t, "docker", append([]string{"exec", l.sshID}, args...)...)
}

// countConnections counts the TCP connections the SSH fixture container's
// sshd has accepted so far, from its "Connection from" lines (LogLevel
// VERBOSE). sshd logs one for every connection, including one closed before
// the SSH handshake and a session that runs no command, so it counts contact
// of any kind. A failed log read is an error, never a count: two failed
// reads must not look like no contact. The error never carries the log.
func countConnections(container string) (int, error) {
	out, err := exec.Command("docker", "logs", container).CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("reading the SSH fixture's log failed: %w", err)
	}
	return strings.Count(string(out), "Connection from "), nil
}

// sshConnections is countConnections for the lab's fixture; a failed read
// fails t.
func (l *lab) sshConnections(t *testing.T) int {
	t.Helper()
	n, err := countConnections(l.sshID)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// settledConnections waits for sshd's log to catch up, then counts.
func (l *lab) settledConnections(t *testing.T) int {
	t.Helper()
	time.Sleep(2 * time.Second)
	return l.sshConnections(t)
}

// waitConnections waits up to 10 s for the connection count to reach want.
func (l *lab) waitConnections(t *testing.T, want int) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	n := l.sshConnections(t)
	for n < want && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		n = l.sshConnections(t)
	}
	return n
}

// connectionControls shows the connection count sees contact that runs no
// command: a TCP connection closed before the SSH handshake, then an
// authenticated SSH session closed without running anything.
func (l *lab) connectionControls(t *testing.T) {
	t.Helper()
	addr := "127.0.0.1:" + strconv.Itoa(l.sshPort)
	before := l.sshConnections(t)
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("control: dial the fixture: %v", err)
	}
	_ = c.Close()
	if n := l.waitConnections(t, before+1); n != before+1 {
		t.Fatalf("control: a TCP connect and close moved the count from %d to %d, want %d", before, n, before+1)
	}
	cl, err := cryptossh.Dial("tcp", addr, &cryptossh.ClientConfig{
		User: "ops", Auth: []cryptossh.AuthMethod{cryptossh.Password(labSSHPass)},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(), //nolint:gosec // throwaway test fixture
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatal("control: SSH login to the fixture failed")
	}
	_ = cl.Close()
	if n := l.waitConnections(t, before+2); n != before+2 {
		t.Fatalf("control: an SSH session with no command moved the count from %d to %d, want %d", before+1, n, before+2)
	}
}

// pauseBackgroundContact sets global maintenance on every loop that reaches
// hosts on its own (liveness probes, OS discovery, intelligence collection,
// scheduled scans), turns off discovery on first contact, and removes the
// jobs lab setup left queued (creating the host queues a host.discovery job
// that setup stops serve before running). No process is running when it is
// called. Remediation does not read maintenance, so afterwards it is the
// only path that can reach the fixture.
func (l *lab) pauseBackgroundContact() {
	t := l.t
	t.Helper()
	ctx := context.Background()
	st := systemconfig.NewStore(l.pool, func(context.Context, audit.Code, audit.Event) {})
	const by = "ow106-test"
	conn, err := st.LoadConnectivity(ctx)
	if err == nil {
		conn.MaintenanceGlobal = true
		err = st.SetConnectivity(ctx, conn, by)
	}
	if err == nil {
		var intel systemconfig.IntelligenceConfig
		if intel, err = st.LoadIntelligence(ctx); err == nil {
			intel.MaintenanceGlobal = true
			err = st.SetIntelligence(ctx, intel, by)
		}
	}
	if err == nil {
		var disc systemconfig.DiscoveryConfig
		if disc, err = st.LoadDiscovery(ctx); err == nil {
			disc.MaintenanceGlobal = true
			disc.DetectOnFirstContact = false
			err = st.SetDiscovery(ctx, disc, by)
		}
	}
	if err == nil {
		var scan systemconfig.ScanConfig
		if scan, err = st.LoadScan(ctx); err == nil {
			scan.MaintenanceGlobal = true
			_, err = st.SetScan(ctx, scan, by)
		}
	}
	if err != nil {
		t.Fatalf("set maintenance: %s", redact(err.Error(), l.dsn))
	}
	if _, err := l.pool.Exec(ctx, `DELETE FROM job_queue WHERE status IN ('pending', 'processing')`); err != nil {
		t.Fatalf("clear setup jobs: %s", redact(err.Error(), l.dsn))
	}
	var left int
	if err := l.pool.QueryRow(ctx, `SELECT count(*) FROM job_queue WHERE status IN ('pending', 'processing')`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d unfinished jobs remain queued after setup", left)
	}
}

// enableCommandLog makes the fixture's sshd run every SSH command through a
// wrapper that appends it to /var/log/ow106-ssh-commands.log, then runs it
// unchanged, so AC-10 can show a real apply's commands on the rule's file.
func (l *lab) enableCommandLog() {
	l.sshExec("bash", "-c", `cat > /usr/local/bin/ow106-log <<'EOS'
#!/bin/sh
printf '%s\n' "${SSH_ORIGINAL_COMMAND:-<interactive>}" >> /var/log/ow106-ssh-commands.log
if [ -n "$SSH_ORIGINAL_COMMAND" ]; then exec /bin/sh -c "$SSH_ORIGINAL_COMMAND"; else exec /bin/sh; fi
EOS
chmod 0755 /usr/local/bin/ow106-log
: > /var/log/ow106-ssh-commands.log && chmod 0666 /var/log/ow106-ssh-commands.log
grep -q '^ForceCommand' /etc/ssh/sshd_config || echo 'ForceCommand /usr/local/bin/ow106-log' >> /etc/ssh/sshd_config
kill -HUP 1`)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(l.sshPort), time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	l.t.Fatal("ssh fixture did not come back after enabling the command log")
}

// sshCommands returns the commands the fixture has run over SSH so far.
func (l *lab) sshCommands() []string {
	out := l.sshExec("cat", "/var/log/ow106-ssh-commands.log")
	if out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

// hostMode is the octal mode of /etc/group- on the fixture.
func (l *lab) hostMode() string { return l.sshExec("stat", "-c", "%a", "/etc/group-") }

func (l *lab) resetHostMode() { l.sshExec("chmod", "0600", "/etc/group-") }

// syncBuffer is a bytes.Buffer safe to read while a child process writes it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// proc is a running openwatch process.
type proc struct {
	name     string
	cmd      *exec.Cmd
	out      *syncBuffer
	waitOnce sync.Once
}

// stop ends the process group and waits for the process and its output
// copying exactly once.
func (p *proc) stop() {
	p.waitOnce.Do(func() {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGCONT)
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
		_ = p.cmd.Wait()
	})
}

// logTail is the redacted end of the process log, for a failure message.
func (p *proc) logTail(secrets ...string) string {
	s := p.out.String()
	if len(s) > 3000 {
		s = s[len(s)-3000:]
	}
	return redact(s, secrets...)
}

// startup returns the first startup log line about the evidence key.
func (p *proc) startup() map[string]any {
	for _, line := range strings.Split(p.out.String(), "\n") {
		if strings.Contains(line, "kensa evidence signing key loaded") || strings.Contains(line, "remediation unavailable") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				return m
			}
		}
	}
	return nil
}

func (l *lab) start(sub string, extra ...string) *proc {
	t := l.t
	t.Helper()
	env := append(append(append([]string{}, l.baseEnv...), l.evidenceEnv...), extra...)
	env = append(env, "OPENWATCH_KENSA_STORE_PATH="+filepath.Join(l.work, sub+"-"+uuid.NewString()[:8]+".db"))
	p := &proc{name: sub, out: &syncBuffer{}}
	p.cmd = exec.Command(l.bin, sub)
	p.cmd.Env = env
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.stop)
	// Wait for the evidence key startup line. Its absence is for the test
	// to judge (a build without this change never logs it).
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && p.startup() == nil {
		time.Sleep(100 * time.Millisecond)
	}
	return p
}

func (l *lab) startServe(extra ...string) *proc {
	port := freePort(l.t)
	l.serveBase = "https://127.0.0.1:" + strconv.Itoa(port)
	p := l.start("serve", append(extra, "OPENWATCH_SERVER_LISTEN=127.0.0.1:"+strconv.Itoa(port))...)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := l.client.Get(l.serveBase + "/api/v1/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return p
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	l.t.Fatalf("serve never healthy; log tail:\n%s", p.logTail(l.dsn))
	return nil
}

// apiResult is what the harness keeps of a response: the status, the error
// code if any, and the decoded body for the test to read fields from. The
// body is never printed.
type apiResult struct {
	status int
	code   string
	body   map[string]any
}

// String names the status and whether the server sent an error, and no
// text the server chose: an error code is arbitrary server text too.
func (r apiResult) String() string {
	if r.code != "" {
		return "status " + strconv.Itoa(r.status) + " with an error body"
	}
	return "status " + strconv.Itoa(r.status)
}

func (l *lab) api(method, path string, body any) apiResult {
	t := l.t
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, l.serveBase+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if method != "GET" {
		req.Header.Set("Idempotency-Key", uuid.NewString())
	}
	if l.session != nil {
		req.AddCookie(l.session)
	}
	req.AddCookie(&http.Cookie{Name: "XSRF-TOKEN", Value: "ow106-csrf"})
	req.Header.Set("X-CSRF-Token", "ow106-csrf")
	resp, err := l.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: request failed", method, path)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := apiResult{status: resp.StatusCode}
	_ = json.Unmarshal(raw, &r.body)
	if e, ok := r.body["error"].(map[string]any); ok {
		r.code, _ = e["code"].(string)
	}
	if path == "/api/v1/auth/login" {
		for _, c := range resp.Cookies() {
			if c.Name == "openwatch_session" {
				l.session = c
			}
		}
	}
	return r
}

func (l *lab) login() {
	l.session = nil
	if r := l.api("POST", "/api/v1/auth/login", map[string]string{"username": labAdminUser, "password": labAdminPass}); r.status != 200 || l.session == nil {
		l.t.Fatalf("login: %s", r)
	}
}

func (l *lab) createFixtureHost() {
	t := l.t
	if r := l.api("POST", "/api/v1/credentials", map[string]any{
		"scope": "system", "name": "ow106-fixture", "username": "ops",
		"auth_method": "password", "password": labSSHPass, "is_default": true,
	}); r.status != 201 {
		t.Fatalf("create credential: %s", r)
	}
	r := l.api("POST", "/api/v1/hosts", map[string]any{
		"hostname": "ow106-fixture", "ip_address": "127.0.0.1", "port": l.sshPort,
	})
	if r.status != 201 {
		t.Fatalf("create host: %s", r)
	}
	l.hostID, _ = r.body["id"].(string)
}

// newRequest creates an approved remediation request through the API.
func (l *lab) newRequest() uuid.UUID { return l.newRequestFor(labRule) }

// newRequestFor creates a remediation request for rule on the lab host.
func (l *lab) newRequestFor(rule string) uuid.UUID {
	r := l.api("POST", "/api/v1/remediation/requests", map[string]any{"host_id": l.hostID, "rule_id": rule})
	if r.status != 201 {
		l.t.Fatalf("create remediation request: %s", r)
	}
	id, _ := r.body["id"].(string)
	return uuid.MustParse(id)
}

// execute asks serve to execute the request and waits for its outcome.
func (l *lab) execute(id uuid.UUID) string {
	if r := l.api("POST", "/api/v1/remediation/requests/"+id.String()+":execute", map[string]any{}); r.status != 202 {
		l.t.Fatalf("execute: %s", r)
	}
	return l.waitTerminal(id)
}

func (l *lab) waitTerminal(id uuid.UUID) string {
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		var st string
		if err := l.pool.QueryRow(context.Background(), `SELECT status FROM remediation_requests WHERE id = $1`, id).Scan(&st); err != nil {
			l.t.Fatalf("read request status: %v", err)
		}
		switch st {
		case "approved", "pending_approval", "executing":
		default:
			return st
		}
		time.Sleep(250 * time.Millisecond)
	}
	l.t.Fatalf("request %s never finished", id)
	return ""
}

func (l *lab) note(id uuid.UUID) string {
	var n string
	_ = l.pool.QueryRow(context.Background(), `SELECT COALESCE(review_note,'') FROM remediation_requests WHERE id = $1`, id).Scan(&n)
	return n
}

func (l *lab) journalRows(id uuid.UUID) int {
	var n int
	_ = l.pool.QueryRow(context.Background(), `SELECT count(*) FROM remediation_transactions WHERE request_id = $1`, id).Scan(&n)
	return n
}

// record is one stored evidence record as the OW-97 reader returns it.
type record struct {
	form    remediation.EvidenceForm
	bytes   []byte
	keyID   string
	kensaID string
}

func (l *lab) record(id uuid.UUID) record {
	t := l.t
	evs, err := remediation.NewService(l.pool, nil).TransactionEvidence(context.Background(), id)
	if err != nil || len(evs) != 1 {
		t.Fatalf("evidence for %s: %v (%d rows)", id, err, len(evs))
	}
	var env struct {
		SigningKeyID string `json:"signing_key_id"`
	}
	_ = json.Unmarshal(evs[0].Bytes, &env)
	return record{form: evs[0].Form, bytes: evs[0].Bytes, keyID: env.SigningKeyID, kensaID: evs[0].KensaTxnID}
}

func inList(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// verify runs the released kensa verify on rec against trust and returns
// the exit status and its output, which holds no secret: a signature, a key
// ID and a verdict.
func (l *lab) verify(rec record, trust string) (int, string) {
	f := filepath.Join(l.t.TempDir(), "evidence.json")
	if err := os.WriteFile(f, rec.bytes, 0o644); err != nil {
		l.t.Fatal(err)
	}
	cmd := exec.Command(l.kensaVerify, "verify", f, "--trust-dir", trust, "--format", "json")
	out, _ := cmd.CombinedOutput()
	return cmd.ProcessState.ExitCode(), string(out)
}

// copyPinnedRules copies the rules tree of the Kensa module the source lock
// pins into dir. The module directory is read only; the copy is checked
// against every rules/ digest in the lock, so it follows a version bump and
// fails rather than run a lab on a corpus the lock does not name.
func copyPinnedRules(t *testing.T, app, dir string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(app, "internal", "ssh", "sudo_sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Sources []struct {
			Kind, Version string
			Files         []struct{ Path, SHA256 string }
		}
	}
	if err = json.Unmarshal(raw, &lock); err != nil {
		t.Fatal(err)
	}
	version, want := "", map[string]string{}
	for _, src := range lock.Sources {
		if src.Kind == "kensa" {
			version = src.Version
			for _, f := range src.Files {
				if rel, ok := strings.CutPrefix(f.Path, "rules/"); ok {
					want[rel] = f.SHA256
				}
			}
		}
	}
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Dir}} {{.Version}}", "github.com/Hanalyx/kensa")
	cmd.Dir = app
	out, err := cmd.Output()
	fields := strings.Fields(string(out))
	if err != nil || len(fields) != 2 || fields[1] != version || len(want) == 0 {
		t.Fatalf("pinned Kensa module: %v %q, lock version %s with %d rule files", err, fields, version, len(want))
	}
	src := filepath.Join(fields[0], "rules")
	for rel, digest := range want {
		b, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != digest {
			t.Fatalf("rules/%s differs from the source lock", rel)
		}
		target := filepath.Join(dir, filepath.FromSlash(rel))
		if err = os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(target, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
