//go:build openwatch_adapter_fixture

package credprotect

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// slowDocker installs a docker stand-in that runs the real docker, but for
// `docker run` first executes delay (a shell fragment). It restores the
// package's docker command and budgets when the test ends.
func slowDocker(t *testing.T, delay string) {
	t.Helper()
	real, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("the visibility helper needs docker:", err)
	}
	script := filepath.Join(t.TempDir(), "docker")
	body := "#!/bin/sh\nif [ \"$1\" = run ]; then " + delay + "; fi\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	docker, startup, budget := visibilityDocker, visibilityStartupBudget, visibilityBodyBudget
	t.Cleanup(func() { visibilityDocker, visibilityStartupBudget, visibilityBodyBudget = docker, startup, budget })
	visibilityDocker = script
}

// A container that starts slowly still gets the whole body budget once it is
// ready: the start is charged to the startup budget only.
func TestVisibilityHelperSlowStartKeepsBodyBudget(t *testing.T) {
	slowDocker(t, "sleep 3")
	visibilityBodyBudget = 2 * time.Second
	started := time.Now()
	k, err := startVisibilityKernelE(t, "2")
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took < 3*time.Second {
		t.Fatalf("the stand-in did not delay the start: ready after %v", took)
	}
	if _, err := k.Self(); err != nil {
		t.Fatal("body call after a slow start:", err)
	}
}

// A container that never becomes ready fails at the startup budget, and the
// failure says how long it waited and whether docker created the container.
func TestVisibilityHelperStartupFailureIsDiagnosed(t *testing.T) {
	slowDocker(t, "exec sleep 30")
	visibilityStartupBudget = time.Second
	started := time.Now()
	_, err := startVisibilityKernelE(t, "2")
	if err == nil {
		t.Fatal("a helper that never started was accepted")
	}
	if took := time.Since(started); took > 15*time.Second {
		t.Fatalf("startup budget not enforced: failed after %v", took)
	}
	for _, want := range []string{"visibility helper startup:", " after ", "startup budget 1s", "cidfile absent"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("startup failure lacks %q: %v", want, err)
		}
	}
}
