package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// CommandMode selects one method before command execution.
type CommandMode string

const (
	// CommandCached never supplies a password.
	CommandCached CommandMode = "cached"
	// CommandPassword requires ordinary password admission.
	CommandPassword CommandMode = "password"
)

// Invocation and manifest refusals are stable errors.Is identities.
var (
	ErrManifest                = errors.New("ssh: command manifest refused")
	ErrInvalidInvocation       = errors.New("ssh: invalid invocation")
	ErrUnsupportedInvocation   = errors.New("ssh: unsupported invocation")
	ErrExecutionNotEstablished = errors.New("ssh: execution not established")
	// ErrSudoPasswordRequired and ErrSudoRefused name a cached sudo refusal
	// before the command ran. Both always join ErrExecutionNotEstablished.
	ErrSudoPasswordRequired = errors.New("ssh: sudo requires a password")
	ErrSudoRefused          = errors.New("ssh: sudo refused without a password")
)

// ManifestSelection asserts the exact compiled entry and original input.
type ManifestSelection struct {
	ManifestID, ManifestVersion, EntryID, SourcePin string
	Consumer, Operation                             string
	InputCommand                                    []byte
}

// ExecutionLimits are explicit reviewed bounds, without defaults.
type ExecutionLimits struct {
	TimeoutMillis            uint64
	StdoutBytes, StderrBytes uint32
}

// SudoSessionDependencies are trusted application composition.
type SudoSessionDependencies struct {
	Protection Protection
	Owner      credprotect.Owner
	Profiles   TrustedSudoProfiles
}

// SudoCommandSession owns an account and an exclusively used protected connection.
type SudoCommandSession struct {
	client  *cryptossh.Client
	account credprotect.AccountSnapshot
	deps    SudoSessionDependencies
	catalog *commandCatalog
	busy    atomic.Bool
}

// SudoInvocation is a process-local checked command, bound to one session.
type SudoInvocation struct {
	data    *invocationData
	session *SudoCommandSession
	catalog *commandCatalog
	seal    [32]byte
}

// SudoVerification is a dedicated fresh check, never an arbitrary command.
type SudoVerification struct{ invocation SudoInvocation }

// SudoProfileBinding is legacy claim metadata. It grants no durable authority.
type SudoProfileBinding struct {
	FormatVersion                 string
	Digest                        [32]byte
	HostID                        uuid.UUID
	Username, Target, EvidenceID  string
	ExpiresAt                     time.Time
	PasswordTries, MaxPAMFailures int
	InvokingUser                  bool
}

// CommandProfileEvidence cannot implicitly satisfy verification.
type CommandProfileEvidence struct {
	Reference credprotect.SudoProfileReference
}

// VerificationProfileEvidence belongs only to the built-in check.
type VerificationProfileEvidence struct {
	Reference credprotect.SudoProfileReference
}

// TrustedSudoProfiles supplies evidence; it never overrides catalog policy.
type TrustedSudoProfiles interface {
	Command(context.Context, SudoInvocation) (CommandProfileEvidence, error)
	Verification(context.Context, SudoVerification) (VerificationProfileEvidence, error)
}

// ExecutionEvidence separates command start from a raw exit status.
type ExecutionEvidence string

const (
	// ExecutionNotStarted is an established pre-launch refusal.
	ExecutionNotStarted ExecutionEvidence = "not_started"
	// ExecutionNotEstablished retains uncertainty after launch.
	ExecutionNotEstablished ExecutionEvidence = "not_established"
	// ExecutionEstablished needs complete trusted evidence.
	ExecutionEstablished ExecutionEvidence = "established"
)

// SudoExecutionResult retains evidence without a compliance inference.
type SudoExecutionResult struct {
	InvocationDigest         [32]byte
	Stdout, Stderr           []byte
	ExitStatus               *int
	Complete                 bool
	Execution                ExecutionEvidence
	PromptSeen, PasswordSent bool
	Attempt                  ProtectedResult
}

// SudoVerificationResult reports password evidence and actual settlement.
type SudoVerificationResult struct {
	InvocationDigest                   [32]byte
	Execution                          ExecutionEvidence
	Stdout, Stderr                     []byte
	ExitStatus                         *int
	Complete, PromptSeen, PasswordSent bool
	Attempt                            ProtectedResult
}

type invocationData struct {
	text        [29]string
	flags, args []string
	port        uint32
	limits      ExecutionLimits
}

// Format hides process-local command and session metadata.
func (i SudoInvocation) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "sudo invocation") }

// Format hides process-local verification metadata.
func (v SudoVerification) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "sudo verification") }

// MarshalJSON refuses persistence of checked process-local values.
func (i SudoInvocation) MarshalJSON() ([]byte, error) { return nil, ErrInvalidInvocation }

// MarshalJSON refuses persistence of checked process-local values.
func (v SudoVerification) MarshalJSON() ([]byte, error) { return nil, ErrInvalidInvocation }

// UnmarshalJSON clears and refuses caller-created descriptors.
func (i *SudoInvocation) UnmarshalJSON([]byte) error {
	*i = SudoInvocation{}
	return ErrInvalidInvocation
}

// UnmarshalJSON clears and refuses caller-created verification.
func (v *SudoVerification) UnmarshalJSON([]byte) error {
	*v = SudoVerification{}
	return ErrInvalidInvocation
}
