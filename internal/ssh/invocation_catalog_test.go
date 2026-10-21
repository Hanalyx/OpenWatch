package ssh

import (
	"errors"
	"testing"
)

func catalogFixture(t *testing.T, entries ...catalogEntry) *commandCatalog {
	t.Helper()
	lock, err := compiledSources()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		entries = []catalogEntry{fixtureCatalogEntry(t)}
	}
	c, err := validateCatalog(lock, entries)
	if err != nil {
		t.Fatalf("valid pinned catalog refused: %v", err)
	}
	return c
}
func fixtureCatalogEntry(t *testing.T) catalogEntry {
	t.Helper()
	l, err := compiledSources()
	if err != nil {
		t.Fatal(err)
	}
	return catalogEntry{manifest: "fixture", version: "1", id: "read", pin: l.Sources[0].Pin, consumer: "discovery", operation: "read", input: "cat /etc/os-release", source: l.Sources[0].Files[0].Path, form: "direct", exit: "zero_or_error", executable: "/usr/bin/cat", args: []string{"/etc/os-release"}, modes: []CommandMode{CommandCached, CommandPassword}, max: ExecutionLimits{TimeoutMillis: 60000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}}
}
func selectionOf(e catalogEntry) ManifestSelection {
	return ManifestSelection{ManifestID: e.manifest, ManifestVersion: e.version, EntryID: e.id, SourcePin: e.pin, Consumer: e.consumer, Operation: e.operation, InputCommand: []byte(e.input)}
}

// @spec system-ssh-connectivity
// @ac AC-47
func TestInvocationCatalogLookup(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-47", func(t *testing.T) {
		e := fixtureCatalogEntry(t)
		c := catalogFixture(t, e)
		selection := selectionOf(e)
		if _, err := c.lookup(selection); err != nil {
			t.Fatal(err)
		}
		for _, edit := range []func(*ManifestSelection){func(s *ManifestSelection) { s.SourcePin += "stale" }, func(s *ManifestSelection) { s.EntryID = "unknown" }, func(s *ManifestSelection) { s.Operation = "apply" }, func(s *ManifestSelection) { s.InputCommand = []byte("different") }, func(s *ManifestSelection) { s.Consumer = "kensa" }} {
			bad := selection
			edit(&bad)
			if _, err := c.lookup(bad); !errors.Is(err, ErrManifest) {
				t.Fatal("forged selection admitted")
			}
		}
		// Caller-owned entry slices cannot mutate the checked catalog.
		e.args[0] = "caller change"
		e.modes[0] = CommandMode("evil")
		got, err := c.lookup(selection)
		if err != nil || got.args[0] != "/etc/os-release" || got.modes[0] != CommandCached {
			t.Fatal("catalog aliases caller slices")
		}
		got.args[0] = "returned change"
		again, err := c.lookup(selection)
		if err != nil || again.args[0] != "/etc/os-release" {
			t.Fatal("lookup exposes catalog slices")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-49
func TestInvocationCatalogExclusions(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-49", func(t *testing.T) { catalogExclusions(t) })
}

// @spec system-kensa-executor
// @ac AC-24
func TestInvocationKensaManifestBoundary(t *testing.T) {
	t.Run("system-kensa-executor/AC-24", func(t *testing.T) { catalogExclusions(t) })
}
func catalogExclusions(t *testing.T) {
	t.Helper()
	e := fixtureCatalogEntry(t)
	c := catalogFixture(t, e)
	if _, err := c.lookup(selectionOf(e)); err != nil {
		t.Fatal("positive lookup control", err)
	}
	l, err := compiledSources()
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*catalogEntry){func(e *catalogEntry) { e.consumer = "kensa"; e.operation = "scan" }, func(e *catalogEntry) { e.exit = "negative_as_data" }, func(e *catalogEntry) { e.form = "guessed" }, func(e *catalogEntry) { e.source = "missing" }, func(e *catalogEntry) { e.pin = "unknown" }, func(e *catalogEntry) { e.executable = "relative" }, func(e *catalogEntry) { e.args = []string{"nul\x00"} }} {
		bad := fixtureCatalogEntry(t)
		change(&bad)
		if _, err := validateCatalog(l, []catalogEntry{bad}); err == nil {
			t.Fatal("invalid or excluded catalog admitted")
		}
	}
	if _, err := validateCatalog(l, []catalogEntry{e, e}); err == nil {
		t.Fatal("duplicate entries admitted")
	}
	if _, err := c.lookup(ManifestSelection{ManifestID: e.manifest, ManifestVersion: e.version, EntryID: e.id, SourcePin: e.pin, Consumer: "kensa", Operation: "apply", InputCommand: []byte(e.input)}); !errors.Is(err, ErrManifest) {
		t.Fatal("forged operation gained eligibility")
	}
}
