package ssh

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
)

type sourceArtifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type pinnedSource struct {
	Kind     string           `json:"kind"`
	Version  string           `json:"version"`
	ModuleH1 string           `json:"module_h1"`
	Commit   string           `json:"commit"`
	Pin      string           `json:"pin"`
	Files    []sourceArtifact `json:"files"`
}
type sourceLock struct {
	Sources []pinnedSource `json:"sources"`
}
type catalogEntry struct {
	manifest, version, id, pin, consumer, operation, input, source string
	form, exit, executable, script                                 string
	args                                                           []string
	modes                                                          []CommandMode
	max                                                            ExecutionLimits
	verification                                                   bool
}
type commandCatalog struct {
	lock    sourceLock
	entries map[[4]string]catalogEntry
}

//go:embed sudo_sources.json
var compiledSourceBytes []byte

func compiledSources() (sourceLock, error) {
	var l sourceLock
	err := json.Unmarshal(compiledSourceBytes, &l)
	return l, err
}

func sourcePin(s pinnedSource) (string, error) {
	files := slices.Clone(s.Files)
	slices.SortFunc(files, func(a, b sourceArtifact) int { return strings.Compare(a.Path, b.Path) })
	count, countErr := wireLength(len(files))
	if len(files) == 0 || countErr != nil {
		return "", ErrManifest
	}
	b := append([]byte("OWSUDO-SOURCES/v1\x00"), binary.BigEndian.AppendUint32(nil, count)...)
	previous := ""
	for _, f := range files {
		digest, err := hex.DecodeString(f.SHA256)
		if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != f.SHA256 || !sourcePath(f.Path) || f.Path == previous || uint64(len(f.Path)) > 1<<32-1 {
			return "", ErrManifest
		}
		length, err := wireLength(len(f.Path))
		if err != nil {
			return "", err
		}
		b = binary.BigEndian.AppendUint32(b, length)
		b = append(b, f.Path...)
		b = append(b, digest...)
		previous = f.Path
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(b))
	switch s.Kind {
	case "openwatch":
		commit, err := hex.DecodeString(s.Commit)
		if err != nil || len(commit) != 20 || hex.EncodeToString(commit) != s.Commit {
			return "", ErrManifest
		}
		return "openwatch:" + s.Commit + ":commands-sha256:" + hash, nil
	case "kensa":
		sum, err := base64.StdEncoding.DecodeString(s.ModuleH1)
		if err != nil || len(sum) != 32 || base64.StdEncoding.EncodeToString(sum) != s.ModuleH1 || !strings.HasPrefix(s.Version, "v") || strings.ContainsAny(s.Version, "\x00:") {
			return "", ErrManifest
		}
		return "kensa:" + s.Version + ":module-h1:" + s.ModuleH1 + ":corpus-sha256:" + hash, nil
	}
	return "", ErrManifest
}
func sourcePath(s string) bool {
	return s != "" && s != "." && !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "../") && path.Clean(s) == s && !strings.ContainsAny(s, "\\\x00")
}
func cloneEntry(e catalogEntry) catalogEntry {
	e.args = slices.Clone(e.args)
	e.modes = slices.Clone(e.modes)
	return e
}
func entryKey(e catalogEntry) [4]string { return [4]string{e.manifest, e.version, e.id, e.pin} }
func validateCatalog(lock sourceLock, entries []catalogEntry) (*commandCatalog, error) {
	sources := make(map[string]map[string]bool)
	for _, s := range lock.Sources {
		pin, err := sourcePin(s)
		if err != nil || pin != s.Pin || sources[pin] != nil {
			return nil, ErrManifest
		}
		sources[pin] = make(map[string]bool)
		for _, f := range s.Files {
			sources[pin][f.Path] = true
		}
	}
	if len(sources) == 0 {
		return nil, ErrManifest
	}
	c := &commandCatalog{entries: make(map[[4]string]catalogEntry)}
	// The catalog owns an independent lock snapshot as well as entry slices.
	raw, err := json.Marshal(lock)
	if err != nil {
		return nil, ErrManifest
	}
	if err = json.Unmarshal(raw, &c.lock); err != nil {
		return nil, ErrManifest
	}
	for _, e := range entries {
		if sources[e.pin] == nil || !sources[e.pin][e.source] || e.manifest == "" || e.version == "" || e.id == "" || e.consumer == "" || e.operation == "" || !validExecutionLimits(e.max) || e.max.TimeoutMillis > 3600000 || e.max.StdoutBytes > 16<<20 || e.max.StderrBytes > 16<<20 {
			return nil, ErrManifest
		}
		for _, s := range append([]string{e.manifest, e.version, e.id, e.pin, e.consumer, e.operation, e.input, e.script, e.executable}, e.args...) {
			if strings.ContainsRune(s, 0) {
				return nil, ErrManifest
			}
		}
		if e.verification {
			if e.form != "none" || e.exit != "auth_only" || e.consumer != "credential-protection" || e.operation != "verify" || e.input != "" || e.executable != "" || e.script != "" || len(e.args) != 0 || len(e.modes) != 0 {
				return nil, ErrManifest
			}
		} else {
			if e.input == "" || (e.exit != "zero_or_error" && e.exit != "negative_as_data") || len(e.modes) == 0 {
				return nil, ErrManifest
			}
			switch e.form {
			case "direct":
				if !path.IsAbs(e.executable) || e.script != "" {
					return nil, ErrManifest
				}
			case "shell":
				if e.executable != "" || e.script == "" {
					return nil, ErrManifest
				}
			default:
				return nil, ErrManifest
			}
			used := make(map[CommandMode]bool)
			for _, mode := range e.modes {
				if used[mode] || (mode != CommandCached && mode != CommandPassword) {
					return nil, ErrManifest
				}
				used[mode] = true
				if mode == CommandPassword && e.form == "direct" && (e.exit != "zero_or_error" || e.consumer == "kensa" && (e.operation == "scan" || e.operation == "probe")) {
					return nil, ErrUnsupportedInvocation
				}
				if mode == CommandPassword && e.consumer == "liveness" {
					return nil, ErrUnsupportedInvocation
				}
			}
		}
		key := entryKey(e)
		if _, exists := c.entries[key]; exists {
			return nil, ErrManifest
		}
		c.entries[key] = cloneEntry(e)
	}
	return c, nil
}
func (c *commandCatalog) lookup(s ManifestSelection) (catalogEntry, error) {
	if c == nil {
		return catalogEntry{}, ErrManifest
	}
	e, ok := c.entries[[4]string{s.ManifestID, s.ManifestVersion, s.EntryID, s.SourcePin}]
	if !ok || e.verification || e.consumer != s.Consumer || e.operation != s.Operation || e.input != string(s.InputCommand) {
		return catalogEntry{}, ErrManifest
	}
	return cloneEntry(e), nil
}
func productionCatalog() (*commandCatalog, error) {
	lock, err := compiledSources()
	if err != nil {
		return nil, ErrManifest
	}
	pin := ""
	for _, s := range lock.Sources {
		if s.Kind == "openwatch" {
			pin = s.Pin
		}
	}
	limits := ExecutionLimits{TimeoutMillis: 60000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}
	// This read-only cached sentinel grants no host permission or password mode.
	cached := catalogEntry{manifest: "openwatch/fixed", version: "1", id: "liveness-true", pin: pin, consumer: "liveness", operation: "probe", input: "true", source: "internal/sshprivilege/privilege.go", form: "direct", exit: "zero_or_error", executable: "/usr/bin/true", modes: []CommandMode{CommandCached}, max: limits}
	verify := catalogEntry{manifest: "openwatch/builtin", version: "1", id: "verify-password", pin: pin, consumer: "credential-protection", operation: "verify", source: "internal/ssh/protected_sudo.go", form: "none", exit: "auth_only", verification: true, max: limits}
	_, inventory := inventoryCatalogEntries(pin)
	_, kensa, err := kensaCatalogEntries()
	if err != nil {
		return nil, err
	}
	return validateCatalog(lock, append(append([]catalogEntry{cached, verify}, inventory...), kensa...))
}
