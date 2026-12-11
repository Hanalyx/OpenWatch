package protectedmutation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

const inputPrefix = "OW-MUTATION-INPUT/v1\x00"
const decisionPrefix = "OW-MUTATION-DECISION/v1\x00"

func (b CatalogBinding) MarshalJSON() ([]byte, error) {
	type value struct {
		SourceCommit    string `json:"source_commit"`
		SourcePin       string `json:"source_pin"`
		EnginePin       string `json:"engine_pin"`
		EngineVersion   string `json:"engine_version"`
		EngineModuleSum string `json:"engine_module_sum"`
		Variant         string `json:"variant"`
		Hash            string `json:"catalog_sha256"`
	}
	return json.Marshal(value{b.SourceCommit, b.SourcePin, b.EnginePin, b.EngineVersion, b.EngineModuleSum, b.Variant, hex.EncodeToString(b.SHA256[:])})
}

type canonicalBounds struct {
	Start    int64 `json:"start_ns"`
	PreEntry int64 `json:"preentry_ns"`
	Work     int64 `json:"work_ns"`
	End      int64 `json:"end_ns"`
}
type terminalInput struct {
	Version     int                                `json:"version"`
	ActionID    uuid.UUID                          `json:"action_id"`
	OperationID *uuid.UUID                         `json:"operation_id"`
	RequestID   uuid.UUID                          `json:"request_id"`
	HostID      uuid.UUID                          `json:"host_id"`
	JobID       uuid.UUID                          `json:"job_id"`
	ClaimID     uuid.UUID                          `json:"claim_id"`
	LeaseToken  uuid.UUID                          `json:"lease_token"`
	EntryID     *uuid.UUID                         `json:"entry_id"`
	Kind        string                             `json:"kind"`
	RuleID      string                             `json:"rule_id"`
	TargetTxnID *uuid.UUID                         `json:"target_txn_id"`
	Source      CatalogBinding                     `json:"source"`
	Bounds      canonicalBounds                    `json:"bounds"`
	Origin      *credprotect.ObservationProvenance `json:"origin"`
	Execution   mutationresult.ExecutionRecord     `json:"execution"`
	Report      sealedReport                       `json:"report"`
	Completed   int64                              `json:"completed_ns"`
}
type frozenState struct {
	store    *storeState
	claim    *claimState
	input    terminalInput
	raw      []byte
	digest   [32]byte
	origin   credprotect.ObservationOrigin
	cause    error
	recovery bool
}
type FrozenTerminal struct{ state *frozenState }

func (FrozenTerminal) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (f *FrozenTerminal) UnmarshalJSON([]byte) error { *f = FrozenTerminal{}; return ErrInvalid }
func (s *Store) FreezeTerminal(c Claim, o Outcome) (FrozenTerminal, error) {
	if !s.validClaim(c) || o.state == nil || o.state.store != s.state || o.state.claim != c.state {
		return FrozenTerminal{}, ErrResultBinding
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if !c.state.registered || c.state.operationID != o.state.operationID || o.state.entryState == "unknown" {
		return FrozenTerminal{}, ErrResultBinding
	}
	return s.freeze(c, o.state)
}
func (s *Store) freeze(c Claim, o *outcomeState) (FrozenTerminal, error) {
	b := c.state.budget.Bounds()
	p := c.state.payload
	record, e := ownedCopy(o.execution)
	if e != nil {
		return FrozenTerminal{}, e
	}
	report, e := ownedCopy(o.report)
	if e != nil {
		return FrozenTerminal{}, e
	}
	in := terminalInput{Version: s.state.documentVersion, ActionID: p.ActionID, RequestID: p.RequestID, HostID: p.HostID, JobID: c.state.lease.JobID, ClaimID: c.state.id, LeaseToken: c.state.lease.Token, Kind: p.Kind.String(), RuleID: p.RuleID, Source: s.state.deps.Catalog, Bounds: canonicalBounds{b.Start.UnixNano(), b.PreEntry.UnixNano(), b.Work.UnixNano(), b.End.UnixNano()}, Execution: record, Report: report, Completed: o.completed.UnixNano()}
	if o.operationID != uuid.Nil {
		id := o.operationID
		in.OperationID = &id
	}
	if o.entryState == "committed" {
		id := o.entryID
		in.EntryID = &id
		provenance := o.origin.Provenance()
		in.Origin = &provenance
	}
	if p.TargetTxnID != uuid.Nil {
		id := p.TargetTxnID
		in.TargetTxnID = &id
	}
	body, e := json.Marshal(in)
	if e != nil {
		return FrozenTerminal{}, e
	}
	raw := append([]byte(inputPrefix), body...)
	if len(raw) > 16<<20 {
		return FrozenTerminal{}, ErrEvidenceUnavailable
	}
	if c.state.frozen != nil {
		if !bytes.Equal(raw, c.state.frozen.raw) {
			return FrozenTerminal{}, ErrTerminalConflict
		}
		return FrozenTerminal{c.state.frozen}, nil
	}
	st := &frozenState{store: s.state, claim: c.state, input: in, raw: raw, digest: sha256.Sum256(raw), origin: o.origin, cause: o.cause}
	c.state.frozen = st
	return FrozenTerminal{st}, nil
}
func (s *Store) FreezeUnstarted(c Claim, b *credprotect.MutationBudget, cause error) (FrozenTerminal, error) {
	if !s.validClaim(c) || b == nil || b != c.state.budget || cause == nil {
		return FrozenTerminal{}, ErrInvalid
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.registered || c.state.attempted {
		return FrozenTerminal{}, ErrResultBinding
	}
	b.FinishWork()
	combined, facts := joinFailure(cause)
	facts.OuterPresent = true
	now := time.Now().UTC()
	return s.freeze(c, &outcomeState{store: s.state, claim: c.state, entryState: "not_attempted", execution: mutationresult.ExecutionRecord{ResultState: "not_invoked", Failure: facts, CompletedAt: now}, cause: combined, completed: now})
}

// ResolveEntry can recover only entry metadata. It cannot mint execution authority.
func (s *Store) ResolveEntry(ctx context.Context, c Claim, o Outcome) (Outcome, error) {
	if !s.validClaim(c) || o.state == nil || o.state.claim != c.state || o.state.store != s.state {
		return Outcome{}, ErrResultBinding
	}
	if o.state.entryState != "unknown" {
		return o, nil
	}
	if deadline, ok := ctx.Deadline(); !ok || deadline.After(c.state.budget.Bounds().End) {
		return Outcome{}, ErrInvalid
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return Outcome{}, errors.Join(ErrRecordingUnknown, e)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var token *uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT lease_token FROM job_queue WHERE id=$1 FOR UPDATE", c.state.lease.JobID).Scan(&token); e != nil {
		return Outcome{}, errors.Join(ErrRecordingUnknown, e)
	}
	var found bool
	e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM mutation_entries WHERE id=$1 AND action_id=$2 AND claim_id=$3 AND lease_token=$4)", o.state.entryID, c.state.payload.ActionID, c.state.id, c.state.lease.Token).Scan(&found)
	if e != nil {
		return Outcome{}, errors.Join(ErrRecordingUnknown, e)
	}
	if token != nil && *token != c.state.lease.Token {
		return Outcome{}, queue.ErrLeaseLost
	}
	if e = tx.Commit(ctx); e != nil {
		return Outcome{}, errors.Join(ErrRecordingUnknown, e)
	}
	copy := *o.state
	copy.entryState = "not_committed"
	if found {
		copy.entryState = "committed"
	}
	return Outcome{&copy}, nil
}
