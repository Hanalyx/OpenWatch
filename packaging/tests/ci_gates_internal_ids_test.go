// @spec release-ci-gates

package packaging_test

import (
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/specfixture"
)

// No internal tracker ids (release-ci-gates C-29). The internal-ids gate
// lives in scripts/ci-strict.py and its tests drive it with a fake machine
// and with real git; these criteria run those tests and count the cases by
// name, as the spec lists them, so a deleted case is noticed.

// strictEval prints a Python expression over scripts/ci-strict.py, loaded
// as the module cs.
func strictEval(t *testing.T, expr string) string {
	t.Helper()
	haveTool(t, "python3")
	const read = `import importlib.util, sys
spec = importlib.util.spec_from_file_location("cs", "scripts/ci-strict.py")
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)
print(eval(sys.argv[1]))`
	cmd := exec.Command("python3", "-S", "-c", read, expr)
	cmd.Dir = appDir(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("evaluate %s over scripts/ci-strict.py: %v\n%s", expr, err, out)
	}
	return strings.TrimSpace(string(out))
}

// internalIdsCriterion runs every case the criterion lists and checks the
// verdict and exit code it names against the script's own.
func internalIdsCriterion(t *testing.T, id string) *specfixture.Fields {
	t.Helper()
	all := specfixture.Load(t, filepath.Join(appDir(t), "specs/release/ci-gates.spec.yaml"), "release-ci-gates")
	ac := specfixture.Get(t, all, id)
	in := specfixture.InputsOf(t, ac)
	exp := specfixture.ExpectedOf(t, ac)
	suite := in.Str("suite")
	cases := in.Map("cases")
	classes := make([]string, 0)
	for class := range cases.Raw() {
		classes = append(classes, class)
	}
	sort.Strings(classes)
	if len(classes) == 0 {
		t.Fatalf("%s lists no cases", id)
	}
	for _, class := range classes {
		requireCases(t, suite, class, cases.StrList(class)...)
	}
	in.AllConsumed()
	exit := exp.Int("exit")
	if got := strictEval(t, "[k for k, v in cs.VERDICTS.items() if v == '"+exp.Str("verdict")+"']"); got != "["+strconv.Itoa(exit)+"]" {
		t.Errorf("%s: verdict %q has exit codes %s in scripts/ci-strict.py, want [%d]", id, exp.Str("verdict"), got, exit)
	}
	return exp
}

// @ac AC-210
// AC-210: internal-ids is the first gate and needs nothing. An id in the
// branch name (supplied, else the current branch), a commit not on
// origin/main, or the title or body file fails the run, and so do a detached
// HEAD with no branch supplied, a missing origin/main and an unreadable file;
// only the token and its place are printed.
func TestCIGates_InternalIdsGateFailsStrict(t *testing.T) {
	t.Run("release-ci-gates/AC-210", func(t *testing.T) {
		exp := internalIdsCriterion(t, "AC-210")
		first := exp.Str("first_gate")
		if got := strictEval(t, "cs.GATES[0]"); got != "('"+first+"', ())" {
			t.Errorf("scripts/ci-strict.py GATES[0] = %s, want (%q, ()) with no prerequisite", got, first)
		}
		reason := exp.Str("missing_branch_reason")
		if src := readAppFile(t, "scripts/ci-strict.py"); !strings.Contains(src, `"`+reason+`: `) {
			t.Errorf("scripts/ci-strict.py does not fail an unsupplied branch with %q", reason)
		}
		exp.AllConsumed()
	})
}

// @ac AC-211
// AC-211: spec criteria, CVE ids, Go versions, NIST SP 800 controls and
// pull request numbers pass the gate everywhere it looks, and a clean run is
// COMPLETE.
func TestCIGates_InternalIdsGatePassesLookalikes(t *testing.T) {
	t.Run("release-ci-gates/AC-211", func(t *testing.T) {
		exp := internalIdsCriterion(t, "AC-211")
		exp.AllConsumed()
	})
}
