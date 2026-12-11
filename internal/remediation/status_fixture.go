//go:build openwatch_adapter_fixture

package remediation

// KensaStatusRefused exposes OutcomeOf's refused status to fixture-built tests
// in other packages, so they build engine results from the constant OutcomeOf
// switches on rather than a copy of its spelling. Production builds do not
// export it.
const KensaStatusRefused = kensaRefused
