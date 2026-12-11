// Shared helpers for the system-kensa-evidence-key process, container and
// package tests. They live in their own package so hosted Go CI runs them
// under their own per-package timeout. Opt-in: OPENWATCH_PACKAGING_BUILD=1,
// OPENWATCH_TEST_DSN and OPENWATCH_CONTAINER_TESTS=1. With the container
// opt-in set, a missing docker or gh is a failure, not a skip, so a CI run
// that claims these tests cannot pass without running them.

package evidencekey_test

import (
	"crypto/tls"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/Hanalyx/openwatch/packaging/tests/internal/makelock"
)

// appDir is the repository root.
func appDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("native packaging tests run on linux only")
	}
	_, here, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(here), "..", "..", ".."))
}

func requirePackagingBuild(t *testing.T) {
	t.Helper()
	if os.Getenv("OPENWATCH_PACKAGING_BUILD") == "" {
		t.Skip("set OPENWATCH_PACKAGING_BUILD=1 to run native package build tests (full make rpm/deb)")
	}
}

// requireContainerTests gates tests that start containers. Once opted in,
// a missing tool fails the test.
func requireContainerTests(t *testing.T) {
	t.Helper()
	if os.Getenv("OPENWATCH_CONTAINER_TESTS") == "" {
		t.Skip("set OPENWATCH_CONTAINER_TESTS=1 to run the Kensa evidence key container tests (needs docker)")
	}
	requireTool(t, "docker")
}

// requireTool fails the test when name is not on PATH.
func requireTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Fatalf("%s is required for this opted-in test: %v", name, err)
	}
}

func testDSN(t *testing.T) string {
	t.Helper()
	requirePackagingBuild(t)
	dsn := os.Getenv("OPENWATCH_TEST_DSN")
	if dsn == "" {
		t.Skip("set OPENWATCH_TEST_DSN to run runtime boot tests")
	}
	return dsn
}

func insecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //nolint:gosec // self-signed test cert
}

func genTLS(t *testing.T, app, outDir string) {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(app, "packaging", "common", "gen-demo-cert.sh"), outDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gen-demo-cert.sh: %v: %s", err, out)
	}
}

// once-per-package builds, shared by every test in this package.
var (
	buildMu   sync.Mutex
	builtDist string
	builtStat string
)

// distBinary runs `make build` once and returns dist/openwatch.
func distBinary(t *testing.T, app string) string {
	t.Helper()
	buildMu.Lock()
	defer buildMu.Unlock()
	if builtDist == "" {
		unlock, err := makelock.Lock(app)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("make", "build")
		cmd.Dir = app
		out, err := cmd.CombinedOutput()
		unlock()
		if err != nil {
			t.Fatalf("make build: %v\n%s", err, tail(out))
		}
		builtDist = filepath.Join(app, "dist", "openwatch")
	}
	return builtDist
}

// buildStaticOpenwatch builds cmd/openwatch without cgo, once, so it runs in
// any distribution container.
func buildStaticOpenwatch(t *testing.T, app string) string {
	t.Helper()
	buildMu.Lock()
	defer buildMu.Unlock()
	if builtStat == "" {
		dir, err := os.MkdirTemp("", "ow106-static-")
		if err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(dir, "openwatch")
		cmd := exec.Command("go", "build", "-o", bin, "./cmd/openwatch")
		cmd.Dir = app
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build openwatch: %v\n%s", err, tail(out))
		}
		builtStat = bin
	}
	return builtStat
}

// tail keeps the last part of command output for a failure message.
func tail(b []byte) []byte {
	if len(b) > 4000 {
		return b[len(b)-4000:]
	}
	return b
}
