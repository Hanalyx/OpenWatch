package protectedmutation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

type ReconcileResult struct{ Recorded, Busy int }

// ReconcileUnknown can retain an expired action's uncertainty. It has no engine,
// resolver, keyring, replacement claim, transport or execution-permit path.
func (s *Store) ReconcileUnknown(parent context.Context, limit int) (ReconcileResult, error) {
	var result ReconcileResult
	if s == nil || s.state == nil || parent == nil || limit < 1 || limit > 100 {
		return result, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	rows, e := s.state.deps.Pool.Query(ctx, `SELECT a.id FROM mutation_actions a JOIN job_queue q ON q.id=a.job_id WHERE q.status='processing' AND (a.end_ns<=(extract(epoch FROM clock_timestamp())*1000000000)::bigint OR a.end_ns IS NULL AND q.locked_at<=clock_timestamp()-interval '5 minutes') AND NOT EXISTS(SELECT 1 FROM mutation_receipts WHERE action_id=a.id) ORDER BY a.created_at,a.id LIMIT $1`, limit)
	if e != nil {
		return result, e
	}
	var actions []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return result, e
		}
		actions = append(actions, id)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return result, e
	}
	for _, id := range actions {
		var unbound bool
		if e = s.state.deps.Pool.QueryRow(ctx, "SELECT start_ns IS NULL FROM mutation_actions WHERE id=$1", id).Scan(&unbound); e != nil {
			return result, e
		}
		if unbound {
			job := &queue.Job{}
			e = s.state.deps.Pool.QueryRow(ctx, "SELECT q.id,q.lease_token,q.job_type,q.correlation_id FROM mutation_actions a JOIN job_queue q ON q.id=a.job_id WHERE a.id=$1 AND q.status='processing'", id).Scan(&job.ID, &job.LeaseToken, &job.JobType, &job.CorrelationID)
			if e != nil {
				return result, e
			}
			var host uuid.UUID
			if e = s.state.deps.Pool.QueryRow(ctx, "SELECT host_record_id FROM mutation_actions WHERE id=$1", id).Scan(&host); e != nil {
				return result, e
			}
			claim := Claim{&claimState{verifiedState: verifiedState{store: s.state}, host: host}}
			guard, held, guardErr := s.TryGuard(ctx, claim)
			if guardErr != nil {
				return result, guardErr
			}
			if !held {
				result.Busy++
				continue
			}
			e = s.rejectJob(ctx, job, "recording_unknown", nil)
			closeErr := guard.Close()
			if e != nil || closeErr != nil {
				return result, errors.Join(e, closeErr)
			}
			result.Recorded++
			continue
		}
		c, f, e := s.freezeUnknown(ctx, id)
		if e != nil {
			return result, e
		}
		g, held, e := s.TryGuard(ctx, c)
		if e != nil {
			return result, e
		}
		if !held {
			result.Busy++
			continue
		}
		c.state.guard = g
		_, e = s.Finalize(ctx, c, f)
		closeErr := g.Close()
		if e != nil {
			return result, errors.Join(e, closeErr)
		}
		if closeErr != nil {
			return result, closeErr
		}
		result.Recorded++
	}
	return result, nil
}
func (s *Store) freezeUnknown(ctx context.Context, id uuid.UUID) (Claim, FrozenTerminal, error) {
	var p mutationjob.Payload
	var kind string
	var target *uuid.UUID
	var actorID *uuid.UUID
	var in terminalInput
	var hash, sourceHash []byte
	var correlation string
	var originRaw []byte
	e := s.state.deps.Pool.QueryRow(ctx, `SELECT a.id,a.request_id,a.host_record_id,a.rule_id,a.kind,a.target_txn_id,a.actor_type,a.actor_id,a.job_id,a.source_commit,a.source_pin,a.engine_pin,a.engine_version,a.engine_module_sum,a.variant_id,a.catalog_sha256,a.start_ns,a.preentry_ns,a.work_ns,a.end_ns,c.id,c.lease_token,c.correlation_id,c.payload_sha256,e.id,e.origin_bytes FROM mutation_actions a JOIN LATERAL(SELECT c.* FROM mutation_claims c LEFT JOIN mutation_entries e ON e.claim_id=c.id WHERE c.action_id=a.id ORDER BY (e.id IS NOT NULL) DESC,c.claimed_at DESC,c.id DESC LIMIT 1)c ON true LEFT JOIN mutation_entries e ON e.action_id=a.id WHERE a.id=$1`, id).Scan(&p.ActionID, &p.RequestID, &p.HostID, &p.RuleID, &kind, &target, &p.Actor.Type, &actorID, &in.JobID, &in.Source.SourceCommit, &in.Source.SourcePin, &in.Source.EnginePin, &in.Source.EngineVersion, &in.Source.EngineModuleSum, &in.Source.Variant, &sourceHash, &in.Bounds.Start, &in.Bounds.PreEntry, &in.Bounds.Work, &in.Bounds.End, &in.ClaimID, &in.LeaseToken, &correlation, &hash, &in.EntryID, &originRaw)
	if e != nil {
		return Claim{}, FrozenTerminal{}, e
	}
	if len(hash) != 32 || len(sourceHash) != 32 || time.Now().UnixNano() < in.Bounds.End {
		return Claim{}, FrozenTerminal{}, ErrInvalid
	}
	p.Kind = mutationjob.Apply
	if kind == "rollback" {
		p.Kind = mutationjob.Rollback
	}
	if actorID != nil {
		p.Actor.ID = actorID.String()
	}
	if target != nil {
		p.TargetTxnID = *target
	}
	copy(in.Source.SHA256[:], sourceHash)
	if p.Actor.Type == "" {
		p.Actor = audit.SystemActor()
	}
	st := &claimState{verifiedState: verifiedState{store: s.state, payload: p, lease: queue.Lease{JobID: in.JobID, Token: in.LeaseToken}, correlation: correlation}, id: in.ClaimID, host: p.HostID}
	copy(st.hash[:], hash)
	c := Claim{st}
	in.Version = s.state.documentVersion
	in.ActionID = p.ActionID
	in.RequestID = p.RequestID
	in.HostID = p.HostID
	in.RuleID = p.RuleID
	in.Kind = kind
	in.TargetTxnID = target
	in.Completed = in.Bounds.End
	in.Execution = mutationresult.ExecutionRecord{ResultState: "unavailable", Failure: mutationresult.ErrorFacts{OuterPresent: true, PrimaryReason: "recording_unknown", Codes: []string{"recording_unknown"}}, CompletedAt: time.Unix(0, in.Completed).UTC()}
	if in.EntryID != nil {
		var stored entryOrigin
		if json.Unmarshal(originRaw, &stored) != nil {
			return Claim{}, FrozenTerminal{}, ErrTerminalConflict
		}
		in.OperationID = &stored.OperationID
		in.Origin = &stored.Origin
	}
	body, e := json.Marshal(in)
	if e != nil {
		return Claim{}, FrozenTerminal{}, e
	}
	raw := append([]byte(inputPrefix), body...)
	f := FrozenTerminal{&frozenState{store: s.state, claim: st, input: in, raw: raw, digest: sha256.Sum256(raw), recovery: true}}
	return c, f, nil
}
