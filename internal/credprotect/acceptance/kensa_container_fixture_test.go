//go:build openwatch_adapter_fixture

package acceptance

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// This test-only fixture uses the existing PAM image and stdin-owned lifetime.
const kensaSSHDImage = "ow-sshd-faillock:test"

var buildKensaSSHDImage = sync.OnceValue(func() error {
	out, err := exec.Command("docker", "build", "-q", "-t", kensaSSHDImage, "../../ssh/testdata/sshd-faillock").CombinedOutput()
	if err != nil {
		return errors.New(string(out))
	}
	return nil
})

// kensaSSHDContainer is one running test server.
type kensaSSHDContainer struct {
	t    *testing.T
	id   string
	port int
}

func startKensaSSHD(t *testing.T, sshdArgs ...string) *kensaSSHDContainer {
	t.Helper()
	if os.Getenv("OPENWATCH_SSH_CONTAINER_TESTS") != "1" {
		t.Skip("set OPENWATCH_SSH_CONTAINER_TESTS=1 to run the sshd container tests")
	}
	if err := buildKensaSSHDImage(); err != nil {
		t.Fatalf("build %s: %v", kensaSSHDImage, err)
	}
	// The container lives only while this process holds its stdin open.
	// Its main process starts sshd, waits for stdin to close, then stops
	// sshd; --rm then removes the container. The pipe's only writer is this
	// process, so the kernel closes it however the process ends, by
	// SIGTERM or SIGKILL included, which t.Cleanup cannot cover.
	cidfile := filepath.Join(t.TempDir(), "cid")
	args := append([]string{"run", "-i", "--rm", "--cidfile", cidfile, "-p", "127.0.0.1::22", kensaSSHDImage,
		"/bin/sh", "-c", `/usr/sbin/sshd -D -e "$@" & cat >/dev/null; kill $!; wait`, "sh"}, sshdArgs...)
	run := exec.Command("docker", args...)
	stdin, err := run.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Start(); err != nil {
		t.Fatalf("docker run: %v", err)
	}
	c := &kensaSSHDContainer{t: t}
	t.Cleanup(func() {
		_ = stdin.Close()
		if c.id != "" {
			_ = exec.Command("docker", "rm", "-f", c.id).Run()
		}
		_ = run.Wait()
	})
	for deadline := time.Now().Add(30 * time.Second); ; {
		if b, err := os.ReadFile(cidfile); err == nil && len(strings.TrimSpace(string(b))) > 0 {
			c.id = strings.TrimSpace(string(b))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("docker run wrote no container id")
		}
		time.Sleep(50 * time.Millisecond)
	}
	var out []byte
	out, err = exec.Command("docker", "port", c.id, "22/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	_, p, err := net.SplitHostPort(strings.TrimSpace(strings.Split(string(out), "\n")[0]))
	if err != nil {
		t.Fatalf("docker port %q: %v", out, err)
	}
	if c.port, err = strconv.Atoi(p); err != nil {
		t.Fatal(err)
	}
	// Wait for the banner, not just the published port.
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", p), time.Second)
		if err == nil {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4)
			n, _ := conn.Read(buf)
			_ = conn.Close()
			if n == 4 && string(buf) == "SSH-" {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("sshd did not start")
		}
		time.Sleep(200 * time.Millisecond)
	}
	return c
}

func (c *kensaSSHDContainer) exec(args ...string) string {
	c.t.Helper()
	out, err := exec.Command("docker", append([]string{"exec", c.id}, args...)...).CombinedOutput()
	if err != nil {
		c.t.Fatalf("docker exec %v: %v: %s", args, err, out)
	}
	return string(out)
}

func (c *kensaSSHDContainer) setPassword(pw string) {
	c.t.Helper()
	c.exec("sh", "-c", "echo 'ops:"+pw+"' | chpasswd")
}

// failures is the account's pam_faillock tally: one line per failure
// recorded after the header.
func (c *kensaSSHDContainer) failures() int {
	c.t.Helper()
	n := 0
	for _, line := range strings.Split(c.exec("faillock", "--user", "ops"), "\n") {
		if f := strings.Fields(line); len(f) >= 4 && f[len(f)-1] == "V" {
			n++
		}
	}
	return n
}
