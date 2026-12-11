package protectedmutation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

// selectNativeVariant is deliberately closed. A reviewed whole-operation
// artifact and independent dependency acceptance are required to add a branch.
// Read-command coverage cannot authorize apply, recapture or compensation.
func selectNativeVariant(*Operation) (*kensaapi.Rule, error) { return nil, ErrCatalogUnavailable }
func prepareNative(o *Operation) error {
	if o == nil || o.state == nil {
		return ErrInvalid
	}
	s := o.state
	signing := s.owner.deps.Signing
	if signing.Compose == nil || signing.KeyID == "" {
		return ErrSigningUnavailable
	}
	if !s.owner.deps.Store.state.dependencyReady {
		return ErrDependencyUnavailable
	}
	rule, e := s.owner.selectVariant(o)
	if e != nil {
		return e
	}
	if s.claim.state.payload.Kind == mutationjob.Apply {
		if rule == nil || rule.ID != s.claim.state.payload.RuleID {
			return ErrCatalogUnavailable
		}
		s.rule, e = ownedCopy(rule)
		if e != nil {
			return e
		}
	}
	var originalFile os.FileInfo
	if s.claim.state.payload.Kind == mutationjob.Rollback {
		originalFile, e = os.Stat(s.owner.deps.NativeStorePath)
		if e != nil || !originalFile.Mode().IsRegular() {
			return errors.Join(ErrResultBinding, e)
		}
	}
	// This per-operation service has only an owned factory. It has no default
	// SSH fallback and no disabled deadman, progress factory or agent option.
	// Kensa reads KENSA_SIGNING_KEY while it composes, so the composition runs
	// inside Signing.Compose, which loads only the checked key (C-03).
	var composeErr error
	keyID, e := signing.Compose(func() error {
		s.service, composeErr = pkgkensa.DefaultWithTransportFactory(s.work, s.owner.deps.NativeStorePath, s.owner.nativeFactory(o))
		return composeErr
	})
	if e == nil && keyID != signing.KeyID {
		e = ErrSigningKeyChanged
	}
	if e != nil {
		if s.service != nil {
			_ = s.service.Close()
			s.service = nil
		}
		var refused *mutationresult.Refusal
		switch {
		case composeErr != nil:
			// Kensa's own text stays in the error chain for the operation log
			// only; the recorded refusal is the fixed code and message.
			return errors.Join(mutationresult.CompositionRefusal(composeErr), composeErr)
		case errors.Is(e, ErrSigningKeyChanged):
			return errors.Join(&mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyChanged, Message: mutationresult.RefusalEvidenceKeyChangedMessage}, e)
		case errors.As(e, &refused) && refused.Valid():
			return refused
		}
		return errors.Join(ErrSigningUnavailable, e)
	}
	file, e := os.Stat(s.owner.deps.NativeStorePath)
	if e != nil || !file.Mode().IsRegular() {
		return errors.Join(ErrResultBinding, e)
	}
	if originalFile != nil && !os.SameFile(originalFile, file) {
		return ErrResultBinding
	}
	s.nativeFile = file
	if s.claim.state.payload.Kind == mutationjob.Rollback {
		record, e := s.service.TransactionLog().Get(s.work, s.claim.state.payload.TargetTxnID)
		if e != nil {
			return e
		}
		if e = validateRollbackRecord(o, record); e != nil {
			return e
		}
		raw, e := encodeNativeReturn(record)
		if e != nil {
			return e
		}
		s.rollbackRecord = bytesCopy(raw)
		s.rollbackHash = sha256.Sum256(raw)
	}
	return nil
}
func validateRollbackRecord(o *Operation, r *kensaapi.TransactionRecord) error {
	if o == nil || o.state == nil || r == nil {
		return ErrInvalid
	}
	s := o.state
	p := s.claim.state.payload
	want := o.hostConfig()
	if r.ID != p.TargetTxnID || r.RuleID != p.RuleID || r.HostID != want.Hostname || r.FleetID != p.HostID.String() || (r.Status != kensaapi.StatusCommitted && string(r.Status) != "staged") {
		return ErrResultBinding
	}
	reversible := false
	for _, step := range r.Steps {
		if step.Success && step.Capturable {
			for _, pre := range r.PreStates {
				if pre.StepIndex == step.StepIndex && pre.Mechanism == step.Mechanism && pre.Capturable && len(pre.Data) > 0 {
					reversible = true
				}
			}
		}
	}
	if !reversible {
		return ErrResultBinding
	}
	var bound bool
	e := s.owner.deps.Store.state.deps.Pool.QueryRow(s.work, `SELECT EXISTS(SELECT 1 FROM mutation_actions a JOIN remediation_transactions j ON j.id=a.source_journal_id JOIN mutation_actions original ON original.id=j.mutation_action_id JOIN mutation_entries e ON e.action_id=original.id WHERE a.id=$1 AND j.request_id=a.request_id AND j.rule_id=a.rule_id AND j.kensa_txn_id=$2 AND original.host_record_id=a.host_record_id AND original.engine_pin=a.engine_pin AND original.engine_version=a.engine_version AND convert_from(e.origin_bytes,'UTF8')::jsonb->'origin'->>'endpoint'=$3 AND (convert_from(e.origin_bytes,'UTF8')::jsonb->'origin'->>'port')::int=$4 AND (convert_from(e.origin_bytes,'UTF8')::jsonb->'origin'->>'host_revision')::bigint=$5)`, p.ActionID, p.TargetTxnID.String(), want.Hostname, want.Port, s.origin.Provenance().HostRevision).Scan(&bound)
	if e != nil {
		return e
	}
	if !bound {
		return ErrResultBinding
	}
	var evidence, steps, prestates []byte
	if e = s.owner.deps.Store.state.deps.Pool.QueryRow(s.work, "SELECT j.evidence,j.steps,j.pre_state FROM mutation_actions a JOIN remediation_transactions j ON j.id=a.source_journal_id WHERE a.id=$1", p.ActionID).Scan(&evidence, &steps, &prestates); e != nil {
		return e
	}
	nativeEvidence, e := json.Marshal(r.Envelope)
	if e != nil {
		return e
	}
	mappedSteps := make([]mutationresult.Step, 0, len(r.Steps))
	for _, v := range r.Steps {
		mappedSteps = append(mappedSteps, mutationresult.Step{Index: v.StepIndex, Mechanism: v.Mechanism, Detail: v.Detail, Success: v.Success, Capturable: v.Capturable, Staged: v.Staged, Stranded: v.Stranded})
	}
	nativeSteps, e := json.Marshal(mappedSteps)
	if e != nil {
		return e
	}
	var retainedPre []mutationresult.PreState
	decoder := json.NewDecoder(bytes.NewReader(prestates))
	decoder.UseNumber()
	if e = decoder.Decode(&retainedPre); e != nil {
		return e
	}
	// Summary is a display hint. Original index, mechanism, capture flag and
	// opaque pre-state data must still match the retained apply evidence.
	for i := range retainedPre {
		retainedPre[i].Summary = ""
	}
	nativePre := make([]mutationresult.PreState, 0, len(r.PreStates))
	for _, v := range r.PreStates {
		nativePre = append(nativePre, mutationresult.PreState{Index: v.StepIndex, Mechanism: v.Mechanism, Capturable: v.Capturable, Data: v.Data})
	}
	left, e := json.Marshal(retainedPre)
	if e != nil {
		return e
	}
	right, e := json.Marshal(nativePre)
	if e != nil {
		return e
	}
	if !equalJSON(evidence, nativeEvidence) || !equalJSON(steps, nativeSteps) || !equalJSON(left, right) {
		return ErrResultBinding
	}
	return nil
}
func (o *Operation) recheckNative(ctx context.Context) error {
	s := o.state
	if s.claim.state.payload.Kind != mutationjob.Rollback {
		return nil
	}
	if s.service == nil || s.rollbackHash == ([32]byte{}) {
		return ErrResultBinding
	}
	file, e := os.Stat(s.owner.deps.NativeStorePath)
	if e != nil || s.nativeFile == nil || !file.Mode().IsRegular() || !os.SameFile(file, s.nativeFile) {
		return errors.Join(ErrResultBinding, e)
	}
	record, e := s.service.TransactionLog().Get(ctx, s.claim.state.payload.TargetTxnID)
	if e != nil {
		return e
	}
	if e = validateRollbackRecord(o, record); e != nil {
		return e
	}
	raw, e := encodeNativeReturn(record)
	if e != nil {
		return e
	}
	if sha256.Sum256(raw) != s.rollbackHash {
		return ErrResultBinding
	}
	return nil
}
func runNative(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
	s := o.state
	if s.service == nil {
		return nil, nil, ErrInvalid
	}
	if s.claim.state.payload.Kind == mutationjob.Apply {
		started := time.Now().UTC()
		raw, e := s.service.Remediate(ctx, o.hostConfig(), []*kensaapi.Rule{s.rule})
		encoded, ce := encodeNativeReturn(raw)
		s.mu.Lock()
		s.nativeReturn = bytesCopy(encoded)
		s.mu.Unlock()
		e = errors.Join(e, ce)
		if raw == nil {
			return nil, nil, e
		}
		result := &mutationresult.ApplyResult{HostID: o.HostID(), RuleID: s.claim.state.payload.RuleID, StartedAt: started, CompletedAt: time.Now().UTC()}
		for _, t := range raw.Transactions {
			txn, ee := nativeApplyTransaction(t)
			e = errors.Join(e, ee)
			result.Transactions = append(result.Transactions, txn)
		}
		return result, nil, e
	}
	if e := o.recheckNative(ctx); e != nil {
		return nil, nil, e
	}
	raw, e := s.service.Rollback(ctx, o.hostConfig(), s.claim.state.payload.TargetTxnID)
	encoded, ce := encodeNativeReturn(raw)
	s.mu.Lock()
	s.nativeReturn = bytesCopy(encoded)
	s.mu.Unlock()
	e = errors.Join(e, ce)
	if raw == nil {
		return nil, nil, e
	}
	result, ce := mapNativeRollbackReturn(raw)
	return nil, result, errors.Join(e, ce)
}

func mapNativeRollbackReturn(raw *kensaapi.RollbackResult) (*mutationresult.RollbackResult, error) {
	if raw == nil {
		return nil, nil
	}
	evidence, e := json.Marshal(raw)
	if e != nil {
		return nil, e
	}
	result := &mutationresult.RollbackResult{Status: mutationresult.RollbackDisposition(raw.Success, raw.PartialRestore), Evidence: evidence}
	if !raw.Success {
		result.Err = raw.Detail
	}
	return result, nil
}

func (s *operationState) closeNative() error {
	s.nativeCloseOnce.Do(func() {
		if s.service != nil {
			s.nativeCloseErr = s.service.Close()
		}
	})
	return s.nativeCloseErr
}

func equalJSON(a, b []byte) bool {
	var left, right any
	decode := func(raw []byte, target *any) error {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		return d.Decode(target)
	}
	if decode(a, &left) != nil || decode(b, &right) != nil {
		return false
	}
	x, e := json.Marshal(left)
	if e != nil {
		return false
	}
	y, e := json.Marshal(right)
	return e == nil && bytes.Equal(x, y)
}

// nativeApplyTransaction copies one engine transaction into the mutation
// result. Evidence is the envelope's JSON, or {} when the engine returned none.
// EnvelopeRaw holds the same serialized envelope bytes, the ones the journal
// stores unchanged, as the legacy adapter does (system-remediation-evidence
// C-01); it is nil without an envelope.
func nativeApplyTransaction(t kensaapi.TransactionResult) (mutationresult.Transaction, error) {
	evidence, e := json.Marshal(t.Envelope)
	var envelope []byte
	if t.Envelope == nil {
		evidence = []byte(`{}`)
	} else if e == nil {
		envelope = bytes.Clone(evidence)
	}
	txn := mutationresult.Transaction{TxnID: t.TransactionID, Status: string(t.Status), Evidence: evidence, EnvelopeRaw: envelope, HostUnchanged: t.HostUnchanged, AlreadyCompliant: t.AlreadyCompliant, StartedAt: t.StartedAt, FinishedAt: t.FinishedAt}
	if t.CommittedAt != nil {
		txn.CommittedAt = *t.CommittedAt
	}
	if t.Error != nil {
		txn.Err = t.Error.Error()
	}
	for _, step := range t.Steps {
		txn.Steps = append(txn.Steps, mutationresult.Step{Index: step.StepIndex, Mechanism: step.Mechanism, Detail: step.Detail, Success: step.Success, Capturable: step.Capturable, Staged: step.Staged, Stranded: step.Stranded})
	}
	for _, pre := range t.PreStates {
		txn.PreStates = append(txn.PreStates, mutationresult.PreState{Index: pre.StepIndex, Mechanism: pre.Mechanism, Capturable: pre.Capturable, Data: pre.Data, Summary: pkgkensa.DescribePreState(pre)})
	}
	return txn, e
}
