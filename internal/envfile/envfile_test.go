package envfile

import (
	"os"
	"path/filepath"
	"testing"
)

// The expected values were confirmed against systemd 252's EnvironmentFile=
// on rockylinux:9 by packaging/tests/evidencekey (system-kensa-evidence-key
// AC-24); this test keeps the parser honest without a container.
func TestParse_SystemdRules(t *testing.T) {
	in := "T_PLAIN=value\n" +
		"T_SPACES=   padded value   \n" +
		"T_DOLLAR=/srv/op/k$HOME.key\n" +
		"T_SUBST=$(touch /tmp/x)\n" +
		"T_SQ='single $HOME quoted'\n" +
		"T_DQ=\"double \\$HOME and \\\"quote\\\" and \\\\ back\"\n" +
		"T_DQ_OTHER=\"keep \\n backslash\"\n" +
		"T_MIXED='a'b\"c\"\n" +
		"T_ESC=back\\ slash\n" +
		"T_CONT=first\\\nsecond\n" +
		"# comment\n; comment\n" +
		"T_EMPTY=\n" +
		"T_LAST=one\nT_LAST=two\n" +
		"export T_EXPORT=x\n1BAD=x\n" +
		"T_TRAIL=value   # not a comment\n"
	want := map[string]string{
		"T_PLAIN":    "value",
		"T_SPACES":   "padded value",
		"T_DOLLAR":   "/srv/op/k$HOME.key",
		"T_SUBST":    "$(touch /tmp/x)",
		"T_SQ":       "single $HOME quoted",
		"T_DQ":       `double $HOME and "quote" and \ back`,
		"T_DQ_OTHER": `keep \n backslash`,
		"T_MIXED":    `ab"c"`,
		"T_ESC":      "back slash",
		"T_CONT":     "firstsecond",
		"T_EMPTY":    "",
		"T_LAST":     "two",
		"T_TRAIL":    "value   # not a comment",
	}
	got := map[string]string{}
	for _, a := range Parse([]byte(in)) {
		got[a.Key] = a.Value
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %q (set %v), want %q", k, g, ok, v)
		}
	}
	for _, k := range []string{"export T_EXPORT", "T_EXPORT", "1BAD"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s was set; systemd ignores that line", k)
		}
	}
}

func TestLoad_SetsEnvironment(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(p, []byte("OW_ENVFILE_TEST=/srv/k$1.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OW_ENVFILE_TEST", "before")
	if err := Load(p); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("OW_ENVFILE_TEST"); got != "/srv/k$1.key" {
		t.Errorf("OW_ENVFILE_TEST = %q", got)
	}
	if err := Load(filepath.Join(t.TempDir(), "absent.env")); err == nil {
		t.Error("Load of a missing file returned no error")
	}
}
