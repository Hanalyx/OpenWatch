package ssh

// CommandSourceIdentity contains compiled provenance only, without authority.
type CommandSourceIdentity struct{ Kind, Version, ModuleH1, Commit, Pin string }

func CommandSources() ([]CommandSourceIdentity, error) {
	lock, e := compiledSources()
	if e != nil {
		return nil, e
	}
	out := make([]CommandSourceIdentity, 0, len(lock.Sources))
	for _, s := range lock.Sources {
		pin, e := sourcePin(s)
		if e != nil || pin != s.Pin {
			return nil, ErrManifest
		}
		out = append(out, CommandSourceIdentity{s.Kind, s.Version, s.ModuleH1, s.Commit, s.Pin})
	}
	return out, nil
}
