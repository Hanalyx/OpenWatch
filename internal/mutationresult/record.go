package mutationresult

import (
	"time"

	"github.com/google/uuid"
)

type ErrorFacts struct {
	EngineCaptured  bool     `json:"engine_captured"`
	EnginePresent   bool     `json:"engine_present"`
	OuterPresent    bool     `json:"outer_present"`
	ProtocolFailure bool     `json:"protocol_failure"`
	NotRecorded     bool     `json:"not_recorded"`
	Canceled        bool     `json:"canceled"`
	TimedOut        bool     `json:"timed_out"`
	PrimaryReason   string   `json:"primary_reason"`
	Codes           []string `json:"codes"`
	// Refusal is the stable code and message of a refusal before host
	// contact. Terminal documents carry it from version 2.
	Refusal *Refusal `json:"refusal,omitempty"`
}
type CommandEvidence struct {
	Ordinal          int       `json:"ordinal"`
	InputSHA256      string    `json:"input_sha256"`
	InvocationSHA256 string    `json:"invocation_sha256"`
	Mode             string    `json:"mode"`
	Execution        string    `json:"execution"`
	Reason           string    `json:"reason"`
	ExitStatus       *int      `json:"exit_status"`
	Complete         bool      `json:"complete"`
	StartedAt        time.Time `json:"started_at"`
	EndedAt          time.Time `json:"ended_at"`
}
type SettlementEvidence struct {
	Ordinal      int        `json:"ordinal"`
	SubmissionID uuid.UUID  `json:"submission_id"`
	ProfileID    *uuid.UUID `json:"profile_id,omitempty"`
	EvidenceID   *uuid.UUID `json:"evidence_id,omitempty"`
	Outcome      string     `json:"outcome"`
	Recorded     bool       `json:"recorded"`
	Late         bool       `json:"late"`
	Released     bool       `json:"released"`
	Overridden   bool       `json:"overridden"`
}
type ExecutionRecord struct {
	ResultState  string          `json:"result_state"`
	Apply        *ApplyResult    `json:"apply,omitempty"`
	Rollback     *RollbackResult `json:"rollback,omitempty"`
	NativeBytes  []byte          `json:"native_bytes"`
	NativeSHA256 string          `json:"native_sha256"`
	Failure      ErrorFacts      `json:"failure"`
	CompletedAt  time.Time       `json:"completed_at"`
}
