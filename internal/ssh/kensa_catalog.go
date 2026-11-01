package ssh

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"sort"
	"sync"
)

type KensaReadKind uint8

const (
	KensaScan KensaReadKind = iota + 1
	KensaPreview
)

// KensaReadIntent names the frozen purpose and optional single preview rule.
// Root selects plain execution only after the owner has established UID zero.
type KensaReadIntent struct {
	Kind   KensaReadKind
	RuleID string
	Root   bool
}
type kensaReadOccurrence struct {
	ID, Rule, Kind, Source, Mechanism string
	Supported                         bool
	Commands                          []string
}
type kensaProbe struct{ Name, Command string }
type kensaReadInventory struct {
	Version, Rules   int
	NormalizedSHA256 string
	Probes           []kensaProbe
	Occurrences      []kensaReadOccurrence
}

//go:embed kensa_read_catalog.json
var kensaReadInventoryBytes []byte

type kensaCommandEntry struct {
	intent            KensaReadIntent
	source, input, id string
	occurrences       []string
}
type kensaCatalogState struct {
	inventory kensaReadInventory
	variant   string
	commands  []kensaCommandEntry
	plain     []plainEntry
	sudo      []catalogEntry
	err       error
}

var kensaCatalogOnce sync.Once
var kensaCompiled kensaCatalogState

func compiledKensaReads() *kensaCatalogState {
	kensaCatalogOnce.Do(func() {
		state := &kensaCompiled
		if e := json.Unmarshal(kensaReadInventoryBytes, &state.inventory); e != nil {
			state.err = ErrManifest
			return
		}
		d := state.inventory
		hash, e := hex.DecodeString(d.NormalizedSHA256)
		if e != nil || len(hash) != 32 || d.Version != 1 || d.Rules < 1 {
			state.err = ErrManifest
			return
		}
		state.variant = "kensa-read/v1:" + d.NormalizedSHA256
		lock, e := compiledSources()
		if e != nil {
			state.err = e
			return
		}
		pin, own := "", ""
		for _, source := range lock.Sources {
			switch source.Kind {
			case "kensa":
				pin = source.Pin
			case "openwatch":
				own = source.Pin
			}
		}
		if pin == "" || own == "" {
			state.err = ErrManifest
			return
		}
		commands := map[string]*kensaCommandEntry{}
		add := func(kind KensaReadKind, rule, source, input, occurrence string) {
			key := string(rune(kind)) + "\x00" + rule + "\x00" + input
			if previous := commands[key]; previous != nil {
				previous.occurrences = append(previous.occurrences, occurrence)
				return
			}
			sum := sha256.Sum256([]byte(key))
			commands[key] = &kensaCommandEntry{intent: KensaReadIntent{Kind: kind, RuleID: rule}, source: source, input: input, id: hex.EncodeToString(sum[:]), occurrences: []string{occurrence}}
		}
		for _, probe := range d.Probes {
			add(KensaScan, "", "internal/detect/detect.go", probe.Command, "detect/"+probe.Name)
		}
		add(KensaScan, "", "internal/detect/osinfo.go", "cat /etc/os-release 2>/dev/null", "detect/os-release")
		for _, o := range d.Occurrences {
			if !o.Supported {
				continue
			}
			kind, rule := KensaScan, ""
			if o.Kind == "preview" {
				kind = KensaPreview
				rule = o.Rule
			}
			if o.Kind != "scan" && o.Kind != "preview" || o.Kind == "scan" && o.Mechanism != "sysctl_value" || o.Kind == "preview" && o.Mechanism != "sysctl_set" {
				state.err = ErrManifest
				return
			}
			for _, input := range o.Commands {
				add(kind, rule, o.Source, input, o.ID)
			}
		}
		keys := make([]string, 0, len(commands))
		for key := range commands {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		limits := ExecutionLimits{TimeoutMillis: 30000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}
		for _, key := range keys {
			c := *commands[key]
			sort.Strings(c.occurrences)
			state.commands = append(state.commands, c)
			operation := "scan"
			if c.intent.Kind == KensaPreview {
				operation = "preview"
			}
			selection := ManifestSelection{ManifestID: "openwatch/kensa-read", ManifestVersion: "1", EntryID: c.id + "-root", SourcePin: pin, Consumer: "kensa", Operation: operation, InputCommand: []byte(c.input)}
			state.plain = append(state.plain, plainEntry{selection: selection, source: c.source, command: c.input, max: limits})
			state.sudo = append(state.sudo, catalogEntry{manifest: selection.ManifestID, version: selection.ManifestVersion, id: c.id, pin: pin, consumer: "kensa", operation: operation, input: c.input, source: c.source, form: "shell", exit: "negative_as_data", script: c.input, modes: []CommandMode{CommandCached, CommandPassword}, max: limits})
		}
		// This exact identity probe already exists in the pinned inventory source.
		identity := sudoArgv("/usr/bin/id", "-u")
		state.plain = append(state.plain, plainEntry{selection: ManifestSelection{ManifestID: "openwatch/kensa-read", ManifestVersion: "1", EntryID: "effective-uid", SourcePin: own, Consumer: "kensa", Operation: "identity", InputCommand: []byte(identity)}, source: "internal/ssh/protected_sudo.go", command: identity, max: limits})
	})
	return &kensaCompiled
}
func kensaCatalogEntries() ([]plainEntry, []catalogEntry, error) {
	s := compiledKensaReads()
	return s.plain, s.sudo, s.err
}

// KensaReadSelection resolves only compiled exact inputs for the frozen variant.
// It cannot register text, grant verification or change execution limits.
func KensaReadSelection(intent KensaReadIntent, variant string, input []byte) (ManifestSelection, ExecutionLimits, error) {
	s := compiledKensaReads()
	if s.err != nil {
		return ManifestSelection{}, ExecutionLimits{}, s.err
	}
	if variant != s.variant || intent.Kind != KensaScan && intent.Kind != KensaPreview || intent.Kind == KensaScan && intent.RuleID != "" || intent.Kind == KensaPreview && intent.RuleID == "" {
		return ManifestSelection{}, ExecutionLimits{}, ErrManifest
	}
	for _, command := range s.commands {
		if command.intent.Kind != intent.Kind || command.intent.RuleID != intent.RuleID || command.input != string(input) {
			continue
		}
		if intent.Root {
			for _, e := range s.plain {
				if e.selection.EntryID == command.id+"-root" {
					v := e.selection
					v.InputCommand = bytes.Clone(v.InputCommand)
					return v, e.max, nil
				}
			}
		}
		for _, e := range s.sudo {
			if e.id == command.id {
				return ManifestSelection{ManifestID: e.manifest, ManifestVersion: e.version, EntryID: e.id, SourcePin: e.pin, Consumer: e.consumer, Operation: e.operation, InputCommand: []byte(e.input)}, e.max, nil
			}
		}
	}
	return ManifestSelection{}, ExecutionLimits{}, ErrUnsupportedInvocation
}

// KensaIdentitySelection grants only the fixed, nonprivileged UID observation.
func KensaIdentitySelection() (ManifestSelection, ExecutionLimits, error) {
	s := compiledKensaReads()
	if s.err != nil {
		return ManifestSelection{}, ExecutionLimits{}, s.err
	}
	for _, e := range s.plain {
		if e.selection.EntryID == "effective-uid" {
			v := e.selection
			v.InputCommand = bytes.Clone(v.InputCommand)
			return v, e.max, nil
		}
	}
	return ManifestSelection{}, ExecutionLimits{}, ErrManifest
}

// KensaCatalogCoverage describes declared sites, not observed rule outcomes.
// RuntimeVariantsComplete stays false while any branch or input is unmapped.
type KensaCatalogCoverage struct {
	SourcePin               string `json:"source_pin"`
	InputVariant            string `json:"input_variant"`
	Rules                   int    `json:"rules"`
	DeclaredSites           int    `json:"declared_sites"`
	AdmittedSites           int    `json:"admitted_sites"`
	UnmappedSites           int    `json:"unmapped_sites"`
	RuntimeVariantsComplete bool   `json:"runtime_variants_complete"`
}

// KensaReadCoverage returns copied metadata from the closed compiled catalog.
func KensaReadCoverage() (KensaCatalogCoverage, error) {
	s := compiledKensaReads()
	if s.err != nil {
		return KensaCatalogCoverage{}, s.err
	}
	if len(s.sudo) == 0 {
		return KensaCatalogCoverage{}, ErrManifest
	}
	v := KensaCatalogCoverage{SourcePin: s.sudo[0].pin, InputVariant: s.variant, Rules: s.inventory.Rules, DeclaredSites: len(s.inventory.Occurrences) + len(s.inventory.Probes) + 1, AdmittedSites: len(s.inventory.Probes) + 1}
	for _, o := range s.inventory.Occurrences {
		if o.Supported {
			v.AdmittedSites++
		}
	}
	v.UnmappedSites = v.DeclaredSites - v.AdmittedSites
	return v, nil
}
