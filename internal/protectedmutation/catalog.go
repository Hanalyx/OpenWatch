package protectedmutation

import (
	"crypto/sha256"
	"encoding/hex"

	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// MutationCoverage leaves the runtime command denominator unknown until complete
// apply, compensation, recapture and rollback variants have been reviewed.
type MutationCoverage struct {
	AdmittedVariants                                                     int
	RuntimeVariantsComplete, DependencyAccepted, CommandDenominatorKnown bool
}

const emptyMutationCatalog = `{"version":1,"admitted_variants":[]}`

// ProductionCatalog returns unavailable provenance. No caller can add a variant.
func ProductionCatalog() (CatalogBinding, MutationCoverage, error) {
	var binding CatalogBinding
	sources, e := owssh.CommandSources()
	if e != nil {
		return binding, MutationCoverage{}, e
	}
	for _, s := range sources {
		switch s.Kind {
		case "openwatch":
			binding.SourceCommit = s.Commit
			binding.SourcePin = s.Pin
		case "kensa":
			binding.EnginePin = s.Pin
			binding.EngineVersion = s.Version
			binding.EngineModuleSum = s.ModuleH1
		}
	}
	binding.SHA256 = sha256.Sum256([]byte(emptyMutationCatalog))
	binding.Variant = "kensa-mutation/unavailable/v1:" + hex.EncodeToString(binding.SHA256[:])
	if !binding.valid() {
		return CatalogBinding{}, MutationCoverage{}, ErrCatalogUnavailable
	}
	return binding, MutationCoverage{}, nil
}
func selectMutationCommand(bool, []byte) (owssh.ManifestSelection, owssh.ExecutionLimits, error) {
	return owssh.ManifestSelection{}, owssh.ExecutionLimits{}, ErrCatalogUnavailable
}
