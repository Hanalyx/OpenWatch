package ssh

import (
	"bytes"
	"strings"
)

type plainEntry struct {
	selection       ManifestSelection
	source, command string
	max             ExecutionLimits
}
type plainCatalog struct{ entries map[[4]string]plainEntry }

func plainKey(s ManifestSelection) [4]string {
	return [4]string{s.ManifestID, s.ManifestVersion, s.EntryID, s.SourcePin}
}
func validatePlainCatalog(lock sourceLock, entries []plainEntry) (*plainCatalog, error) {
	sources := make(map[string]map[string]bool)
	for _, s := range lock.Sources {
		pin, e := sourcePin(s)
		if e != nil {
			return nil, e
		}
		files := make(map[string]bool)
		for _, f := range s.Files {
			files[f.Path] = true
		}
		sources[pin] = files
	}
	if len(sources) == 0 {
		return nil, ErrManifest
	}
	c := &plainCatalog{entries: make(map[[4]string]plainEntry)}
	for _, entry := range entries {
		s := entry.selection
		if s.ManifestID == "" || s.ManifestVersion == "" || s.EntryID == "" || s.Consumer == "" || s.Operation == "" || !sources[s.SourcePin][entry.source] || !sourcePath(entry.source) || entry.command == "" || strings.ContainsRune(entry.command, 0) || entry.command != string(s.InputCommand) || !validExecutionLimits(entry.max) {
			return nil, ErrManifest
		}
		key := plainKey(s)
		if _, ok := c.entries[key]; ok {
			return nil, ErrManifest
		}
		entry.selection.InputCommand = bytes.Clone(s.InputCommand)
		c.entries[key] = entry
	}
	return c, nil
}
func productionPlainCatalog() (*plainCatalog, error) {
	lock, e := compiledSources()
	if e != nil {
		return nil, e
	}
	pin := ""
	for _, source := range lock.Sources {
		if source.Kind == "openwatch" {
			pin = source.Pin
		}
	}
	entries, _ := inventoryCatalogEntries(pin)
	kensa, _, err := kensaCatalogEntries()
	if err != nil {
		return nil, err
	}
	return validatePlainCatalog(lock, append(entries, kensa...))
}
func (c *plainCatalog) lookup(s ManifestSelection, l ExecutionLimits) (plainEntry, error) {
	if c == nil {
		return plainEntry{}, ErrManifest
	}
	entry, ok := c.entries[plainKey(s)]
	if !ok || s.Consumer != entry.selection.Consumer || s.Operation != entry.selection.Operation || !bytes.Equal(s.InputCommand, entry.selection.InputCommand) {
		return plainEntry{}, ErrManifest
	}
	if !validExecutionLimits(l) || l.TimeoutMillis > entry.max.TimeoutMillis || l.StdoutBytes > entry.max.StdoutBytes || l.StderrBytes > entry.max.StderrBytes {
		return plainEntry{}, ErrInvalidInvocation
	}
	return entry, nil
}
