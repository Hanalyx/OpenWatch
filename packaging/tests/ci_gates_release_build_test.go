// @spec release-ci-gates
//
// How release.yml builds a candidate once (AC-18, AC-22, AC-73 to AC-75), and
// the runbook's signing-key export block (AC-24, AC-76).
//
// release.yml is parsed as YAML, so a comment that names the guard script
// cannot stand in for the step that runs it. The guard script and the export
// block are executed with `gh` and `gpg` replaced.

package packaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type releaseWorkflow struct {
	Concurrency struct {
		Group  string `yaml:"group"`
		Cancel *bool  `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		Steps []shapeStep `yaml:"steps"`
	} `yaml:"jobs"`
}

const (
	rebuildGuard  = "bash packaging/check-no-existing-release.sh"
	releaseTagRef = "${{ github.event.inputs.version || github.ref_name }}"
)

// releaseSteps returns the steps of release.yml's one job, and the indexes
// of the guard steps, the package build and the publish action.
func releaseSteps(t *testing.T) (wf releaseWorkflow, steps []shapeStep, guards []int, build, publish int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(appDir(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	job, ok := wf.Jobs["release"]
	if !ok || len(wf.Jobs) != 1 {
		t.Fatalf("release.yml has jobs %v, want the one job `release`; the step order below is checked within it", sortedKeys(wf.Jobs))
	}
	build, publish = -1, -1
	for i, s := range job.Steps {
		code := codeLines(s.Run)
		switch {
		case len(code) == 1 && strings.TrimSpace(code[0]) == rebuildGuard:
			guards = append(guards, i)
		case len(code) == 1 && strings.TrimSpace(code[0]) == "make packages":
			build = i
		case strings.HasPrefix(s.Uses, "softprops/action-gh-release@"):
			publish = i
		}
	}
	if build < 0 || publish < 0 {
		t.Fatalf("release.yml has no `make packages` step (index %d) or no publish action (index %d); the order checks are stale", build, publish)
	}
	return wf, job.Steps, guards, build, publish
}

// @ac AC-18
// AC-18: a tag with no hyphen is published as a draft, a tag with one as a
// pre-release, and the rebuild guard runs before the package build. GitHub
// evaluates the two expressions, so the test reads them from the parsed
// publish step.
func TestCIGates_ReleaseDraftsGAAndGuardsBeforeTheBuild(t *testing.T) {
	t.Run("release-ci-gates/AC-18", func(t *testing.T) {
		_, steps, guards, build, publish := releaseSteps(t)
		with := steps[publish].With
		if with["tag_name"] != releaseTagRef {
			t.Errorf("publish tag_name = %q, want %q", with["tag_name"], releaseTagRef)
		}
		tag := strings.TrimSuffix(strings.TrimPrefix(releaseTagRef, "${{ "), " }}")
		if want := "${{ !contains(" + tag + ", '-') }}"; with["draft"] != want {
			t.Errorf("publish draft = %q, want %q: a GA candidate must land in a draft", with["draft"], want)
		}
		if want := "${{ contains(" + tag + ", '-') }}"; with["prerelease"] != want {
			t.Errorf("publish prerelease = %q, want %q", with["prerelease"], want)
		}
		if len(guards) == 0 || guards[0] > build {
			t.Fatalf("no step runs %q before the package build (guard steps %v, build step %d)", rebuildGuard, guards, build)
		}
		if got := steps[guards[0]].Env["RELEASE_REF"]; got != releaseTagRef {
			t.Errorf("the guard's RELEASE_REF = %q, want %q, the tag being published", got, releaseTagRef)
		}
	})
}

// @ac AC-22
// AC-22: two builds of one tag cannot race. Runs for one tag share a
// concurrency group and are never canceled, and the guard runs a second time
// between the package build and the upload.
func TestCIGates_BuildsOfOneTagAreSerialized(t *testing.T) {
	t.Run("release-ci-gates/AC-22", func(t *testing.T) {
		wf, steps, guards, build, publish := releaseSteps(t)
		if want := "release-" + releaseTagRef; wf.Concurrency.Group != want {
			t.Errorf("concurrency group = %q, want %q: two builds of one tag must share a group", wf.Concurrency.Group, want)
		}
		if wf.Concurrency.Cancel == nil || *wf.Concurrency.Cancel {
			t.Error("concurrency must set cancel-in-progress: false; a canceled build can leave a half-uploaded draft")
		}
		if len(guards) != 2 {
			t.Fatalf("%d steps run %q, want 2: one before the build, one before the upload", len(guards), rebuildGuard)
		}
		if !(guards[0] < build && build < guards[1] && guards[1] < publish) {
			t.Errorf("step order: guards %v, build %d, publish %d; want guard, build, guard, publish", guards, build, publish)
		}
		if got := steps[guards[1]].Env["RELEASE_REF"]; got != releaseTagRef {
			t.Errorf("the second guard's RELEASE_REF = %q, want %q", got, releaseTagRef)
		}
	})
}

// runRebuildGuard runs packaging/check-no-existing-release.sh for tag v0.8.0
// with gh replaced. listing is what the release listing returns for that
// tag, as "id<TAB>draft<TAB>asset count" lines; fail makes the listing fail.
func runRebuildGuard(t *testing.T, listing string, fail bool) (int, string) {
	t.Helper()
	haveTool(t, "bash")
	stub := t.TempDir()
	ghStub := "#!/bin/sh\n" +
		"[ -n \"${GH_FAIL:-}\" ] && exit 1\n" +
		"case \"$*\" in\n" +
		"  *releases*) printf '%s' \"${GH_RELEASES:-}\"; exit 0;;\n" +
		"esac\n" +
		"exit 1\n"
	if err := os.WriteFile(filepath.Join(stub, "gh"), []byte(ghStub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(appDir(t), "packaging", "check-no-existing-release.sh"))
	cmd.Env = append(os.Environ(),
		"PATH="+stub+string(os.PathListSeparator)+os.Getenv("PATH"),
		"RELEASE_REF=v0.8.0", "GITHUB_REPOSITORY=Hanalyx/OpenWatch", "GH_RELEASES="+listing) // pragma: allowlist secret
	if fail {
		cmd.Env = append(cmd.Env, "GH_FAIL=1")
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run the guard: %v", err)
	}
	return exit.ExitCode(), string(out)
}

type guardCase struct {
	name, listing string
	fail          bool
	wantExit      int
	wantOut       string
}

func checkRebuildGuard(t *testing.T, cases ...guardCase) {
	t.Helper()
	for _, c := range cases {
		exit, out := runRebuildGuard(t, c.listing, c.fail)
		if exit != c.wantExit {
			t.Errorf("%s: exit %d, want %d:\n%s", c.name, exit, c.wantExit, out)
		}
		if !strings.Contains(out, c.wantOut) {
			t.Errorf("%s: output lacks %q:\n%s", c.name, c.wantOut, out)
		}
	}
}

// @ac AC-73
// AC-73: the guard lets the build go ahead when no release names the tag, or
// the release that does carries no assets.
func TestCIGates_RebuildGuardAllowsAFirstBuild(t *testing.T) {
	t.Run("release-ci-gates/AC-73", func(t *testing.T) {
		checkRebuildGuard(t,
			guardCase{"no release", "", false, 0, "OK, no release exists for v0.8.0"},
			guardCase{"release without assets", "7\tfalse\t0\n", false, 0, "OK, release 7 for v0.8.0 carries no assets"},
			guardCase{"draft without assets", "7\ttrue\t0\n", false, 0, "OK, release 7 for v0.8.0 carries no assets"})
	})
}

// @ac AC-74
// AC-74: the guard refuses to build a tag whose release already carries
// assets, draft or published.
func TestCIGates_RebuildGuardRefusesASecondBuild(t *testing.T) {
	t.Run("release-ci-gates/AC-74", func(t *testing.T) {
		checkRebuildGuard(t,
			guardCase{"draft with assets", "7\ttrue\t9\n", false, 1, "v0.8.0 already has a draft release (id 7) carrying 9 assets"},
			guardCase{"published with assets", "7\tfalse\t9\n", false, 1, "v0.8.0 already has a published release (id 7) carrying 9 assets"},
			guardCase{"an empty release and one with assets", "6\tfalse\t0\n7\ttrue\t9\n", false, 1, "REFUSING TO BUILD"})
	})
}

// @ac AC-75
// AC-75: the guard refuses to build when it cannot read the release list. A
// list it could not read is not an empty list.
func TestCIGates_RebuildGuardRefusesToBuildBlind(t *testing.T) {
	t.Run("release-ci-gates/AC-75", func(t *testing.T) {
		checkRebuildGuard(t, guardCase{"listing unreadable", "", true, 2, "refusing to build blind"})
	})
}

// exportRun is one run of the runbook's signing-key export block.
type exportRun struct {
	exit        int
	out         string
	ghCalls     []string
	exportsLeft int
}

// runSigningExport extracts the "Export the signing subkey" block from
// docs/runbooks/RELEASING.md and runs it with gpg and gh replaced. gpg
// reports a stubbed master key (gnu-dummy) or a real one. gh records every
// call.
func runSigningExport(t *testing.T, stubbedMaster bool) exportRun {
	t.Helper()
	haveTool(t, "bash")
	book, err := os.ReadFile(filepath.Join(appDir(t), "docs", "runbooks", "RELEASING.md"))
	if err != nil {
		t.Fatalf("read RELEASING.md: %v", err)
	}
	m := regexp.MustCompile("(?s)\\*\\*Export the signing subkey.*?```bash\\n(.*?)```").FindSubmatch(book)
	if m == nil {
		t.Fatal("docs/runbooks/RELEASING.md has no signing-key export block")
	}
	script := string(m[1])

	stub := t.TempDir()
	gpgStub := "#!/bin/sh\n" +
		"case \"$*\" in\n" +
		"  *--import*) exit 0;;\n" +
		"  *--list-secret-keys*) printf 'fpr:::::::::AAAA:\\nfpr:::::::::BBBB:\\n'; exit 0;;\n" +
		"  *--export-secret-subkeys*) echo 'exported-subkey-material'; exit 0;;\n" +
		"  *--list-packets*) if [ \"${GPG_STUBBED:-0}\" = 1 ]; then echo ':secret sub key packet: gnu-dummy S2K'; else echo ':secret key packet: real'; fi; exit 0;;\n" +
		"esac\nexit 1\n"
	ghStub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$GH_LOG\"\ncat >/dev/null 2>&1 || true\nexit 0\n"
	for name, body := range map[string]string{"gpg": gpgStub, "gh": ghStub} {
		if err := os.WriteFile(filepath.Join(stub, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	work := t.TempDir()
	log := filepath.Join(work, "gh.log")
	flag := "0"
	if stubbedMaster {
		flag = "1"
	}
	cmd := exec.Command("bash", "-c", script) // plain bash: the block brings its own -e
	cmd.Dir = work
	cmd.Env = append(os.Environ(),
		"PATH="+stub+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GH_LOG="+log, "GPG_STUBBED="+flag, "VAULT="+work, "TMPDIR="+work,
		"HOME="+work, "GNUPGHOME="+filepath.Join(work, "gnupg"))
	raw, err := cmd.CombinedOutput()
	res := exportRun{out: string(raw), ghCalls: linesOf(t, log)}
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run the block: %v", err)
		}
		res.exit = exit.ExitCode()
	}
	left, _ := filepath.Glob(filepath.Join(work, "ow-subkey.*"))
	res.exportsLeft = len(left)
	return res
}

// @ac AC-24
// AC-24: with a stubbed master key the export block completes, uploads the
// two GPG secrets in order, and leaves no export on disk.
func TestCIGates_SigningExportUploadsASubkeyOnlyExport(t *testing.T) {
	t.Run("release-ci-gates/AC-24", func(t *testing.T) {
		r := runSigningExport(t, true)
		if r.exit != 0 {
			t.Errorf("exit %d, want 0:\n%s", r.exit, r.out)
		}
		if len(r.ghCalls) != 2 || !strings.HasPrefix(r.ghCalls[0], "secret set GPG_PRIVATE_KEY") ||
			!strings.HasPrefix(r.ghCalls[1], "secret set GPG_PASSPHRASE") {
			t.Errorf("gh calls = %q, want `secret set GPG_PRIVATE_KEY` then `secret set GPG_PASSPHRASE`", r.ghCalls)
		}
		if r.exportsLeft != 0 {
			t.Errorf("%d export file(s) left on disk after the block", r.exportsLeft)
		}
	})
}

// @ac AC-76
// AC-76: with a real master key in the export, the gate ends the block.
// Nothing is uploaded and no export is left on disk. The block once printed
// ABORT and carried on to the upload (OW-047).
func TestCIGates_SigningExportGateStopsTheUpload(t *testing.T) {
	t.Run("release-ci-gates/AC-76", func(t *testing.T) {
		r := runSigningExport(t, false)
		if r.exit != 1 {
			t.Errorf("exit %d, want 1: the gate must end the block\n%s", r.exit, r.out)
		}
		if !strings.Contains(r.out, "ABORT") {
			t.Errorf("the block did not report ABORT:\n%s", r.out)
		}
		if len(r.ghCalls) != 0 {
			t.Errorf("gh was invoked %q; a failed gate must prevent every upload", r.ghCalls)
		}
		if r.exportsLeft != 0 {
			t.Errorf("%d export file(s) left on disk after the failed gate", r.exportsLeft)
		}
	})
}
