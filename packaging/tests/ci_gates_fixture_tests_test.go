// @spec release-ci-gates
//
// Most of credprotect's tests, and every test in its acceptance package, build
// only with -tags=openwatch_adapter_fixture. This guard compiles both test
// binaries with the tag that make test-race and CI pass, and fails if either
// lists no tests, so a lost build tag cannot drop them without notice.

package packaging_test

import (
	"os/exec"
	"strings"
	"testing"
)

// @ac AC-04
func TestCIGates_FixtureTaggedCredprotectTestsCompile(t *testing.T) {
	t.Run("release-ci-gates/AC-04", func(t *testing.T) {
		// Each package must list tests, and one named database test that
		// builds only with the tag, so a partly lost tag also fails.
		packages := map[string]string{
			"./internal/credprotect/":            "TestLifecycleSweepHiddenOwner",
			"./internal/credprotect/acceptance/": "TestRealWriterAdmissionOrders",
		}
		for pkg, want := range packages {
			cmd := exec.Command("go", "test", "-tags=openwatch_adapter_fixture", "-count=1", "-list", ".", pkg)
			cmd.Dir = "../.."
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("go test -list %s: %v\n%s", pkg, err, out)
			}
			tests, found := 0, false
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "Test") {
					tests++
					found = found || line == want
				}
			}
			if tests == 0 || !found {
				t.Fatalf("%s lists %d tests with the fixture tag, want more than 0 including %s\n%s", pkg, tests, want, out)
			}
			t.Logf("%s: %d tests", pkg, tests)
		}
	})
}
