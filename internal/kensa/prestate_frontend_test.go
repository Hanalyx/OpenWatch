// @spec api-remediation
//
//	AC-15  TestKensa_FrontendDecodesNoPreStateData
package kensa

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// keyedData matches property access into a captured pre-state's data, e.g.
// `e.data.prior_line`, `e.data?.mode` or `e.data["path"]`. Using the object
// whole (`e.data ?`, `JSON.stringify(e.data)`) is not decoding and does not
// match.
var keyedData = regexp.MustCompile(`\bdata(\?\.|\.)[A-Za-z_$]|\bdata(\?\.)?\[`)

// @ac AC-15
// AC-15: the browser decodes no Data key either. Every frontend source file
// that touches a remediation pre-state uses its data only whole, as raw
// evidence; Kensa's summary is the only rendering.
func TestKensa_FrontendDecodesNoPreStateData(t *testing.T) {
	t.Run("api-remediation/AC-15", func(t *testing.T) {
		src := filepath.Join("..", "..", "frontend", "src")
		var touched, decoding []string
		err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if name == "api" { // generated schema types, not rendering code
					return filepath.SkipDir
				}
				return nil
			}
			if !(strings.HasSuffix(name, ".ts") || strings.HasSuffix(name, ".tsx")) ||
				strings.Contains(name, ".test.") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			s := string(b)
			if !strings.Contains(s, "RemediationPreState") && !strings.Contains(s, "pre_state") {
				return nil
			}
			touched = append(touched, p)
			if keyedData.MatchString(s) {
				decoding = append(decoding, p)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", src, err)
		}
		if len(touched) == 0 {
			t.Fatal("no frontend file renders a remediation pre-state; this check is stale")
		}
		if len(decoding) > 0 {
			t.Errorf("frontend files decode pre-state data keys: %v", decoding)
		}
	})
}
