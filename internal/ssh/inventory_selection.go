package ssh

// SelectInventoryCommand returns a copy of a closed consumer entry. It cannot
// register commands or select password verification or another consumer's work.
func SelectInventoryCommand(consumer, id string) (ManifestSelection, ExecutionLimits, bool, error) {
	if consumer != "discovery" && consumer != "collector" && consumer != "liveness" {
		return ManifestSelection{}, ExecutionLimits{}, false, ErrManifest
	}
	sudo, err := productionCatalog()
	if err != nil {
		return ManifestSelection{}, ExecutionLimits{}, false, err
	}
	for _, entry := range sudo.entries {
		if entry.consumer == consumer && entry.id == id && !entry.verification {
			return ManifestSelection{ManifestID: entry.manifest, ManifestVersion: entry.version, EntryID: entry.id, SourcePin: entry.pin, Consumer: entry.consumer, Operation: entry.operation, InputCommand: []byte(entry.input)}, entry.max, true, nil
		}
	}
	plain, err := productionPlainCatalog()
	if err != nil {
		return ManifestSelection{}, ExecutionLimits{}, false, err
	}
	for _, entry := range plain.entries {
		if entry.selection.Consumer == consumer && entry.selection.EntryID == id {
			s := entry.selection
			s.InputCommand = append([]byte(nil), s.InputCommand...)
			return s, entry.max, false, nil
		}
	}
	return ManifestSelection{}, ExecutionLimits{}, false, ErrManifest
}
