package evidencekey_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// Prepared images: a base image with the packages a test needs installed by
// docker build, once per test binary, before any timed step starts.
//
// Why. AC-24 used to boot plain rockylinux:9 with boot-systemd.sh, which had
// to install systemd from a package mirror first. That install ran inside
// systemdBootLimit, so a slow mirror alone used up the limit, and the
// failure said systemd did not come up while dnf was still downloading
// (CP bugs/OW-OW-204). A docker build moves the mirror out of every timed
// boot, gives it a limit of its own, and names it when it fails.
//
// The tag carries a hash of the Dockerfile, so a changed recipe gets a new
// image. An image already present under its tag is reused without running
// docker build, so a later package run on the same machine reaches no
// package mirror for it. Images are never removed: they are shared with
// other runs on the machine.

// imagePrepLimit bounds one image build. A cold build on a slow mirror is
// the expected worst case, so it is far longer than any boot limit.
const imagePrepLimit = 10 * time.Minute

// imagePrepLogLines is how much of a failed build's log a failure shows.
const imagePrepLogLines = 40

var preparedImages = struct {
	sync.Mutex
	byTag map[string]bool
}{byTag: map[string]bool{}}

// preparedImageTag is the tag for name built from dockerfile.
func preparedImageTag(name, dockerfile string) string {
	sum := sha256.Sum256([]byte(dockerfile))
	return "openwatch-test/" + name + ":" + hex.EncodeToString(sum[:8])
}

// preparedImage returns the tag of name built from dockerfile, building it
// at most once per test binary. check, when given, is a command run in the
// image without a network that must exit 0: it proves the image holds what
// the caller is about to rely on. Every failure says "image preparation"
// and shows the last lines of the build log.
func preparedImage(t *testing.T, name, dockerfile string, check ...string) string {
	t.Helper()
	tag := preparedImageTag(name, dockerfile)
	preparedImages.Lock()
	defer preparedImages.Unlock()
	if preparedImages.byTag[tag] {
		return tag
	}
	if _, err := boundedExec(time.Minute, "docker", "image", "inspect", "-f", "{{.Id}}", tag); err == nil {
		t.Logf("image preparation: %s is present, reused without a build", tag)
	} else {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), imagePrepLimit)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", "build", "--progress=plain", "-t", tag, "-")
		cmd.Stdin = strings.NewReader(dockerfile)
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			err = fmt.Errorf("did not finish within %s", imagePrepLimit)
		}
		if err != nil {
			t.Fatalf("image preparation: docker build of %s failed: %v\n--- last %d lines of the build log\n%s",
				tag, err, imagePrepLogLines, redact(lastLines(out, imagePrepLogLines)))
		}
		t.Logf("image preparation: built %s in %s", tag, time.Since(start).Round(time.Second))
	}
	if len(check) > 0 {
		args := append([]string{"run", "--rm", "--network", "none", tag}, check...)
		if out, err := boundedExec(time.Minute, "docker", args...); err != nil {
			t.Fatalf("image preparation: %s fails its check %q: %v\n%s",
				tag, strings.Join(check, " "), err, redact(lastLines(out, imagePrepLogLines)))
		}
	}
	preparedImages.byTag[tag] = true
	return tag
}

// lastLines keeps the last n lines of command output.
func lastLines(b []byte, n int) string {
	lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return string(tail(bytes.Join(lines, []byte("\n"))))
}
