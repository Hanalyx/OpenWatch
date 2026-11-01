package scanterminal

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RetireOne records one abandoned scan without granting a new execution budget.
// The maximum scan ceiling includes recording. An active advisory guard wins
// even after that ceiling, since its owner must join before resources close.
func (s *Store) RetireOne(ctx context.Context) (bool, error) {
	if s == nil || s.state == nil || ctx == nil {
		return false, ErrInvalid
	}
	if !s.state.retirementMu.TryLock() {
		return false, nil
	}
	defer s.state.retirementMu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	type candidate struct {
		job queue.Job
		now time.Time
	}
	load := func() ([]candidate, error) {
		rows, e := s.state.deps.Pool.Query(bounded, `SELECT id,job_type,payload,correlation_id,lease_token,locked_at,clock_timestamp() FROM job_queue WHERE job_type='scan' AND status='processing' AND lease_token IS NOT NULL AND locked_at<clock_timestamp()-interval '600 seconds' AND ($1::uuid='00000000-0000-0000-0000-000000000000' OR (locked_at,id)>($2,$1)) ORDER BY locked_at,id LIMIT 32`, s.state.retirementID, s.state.retirementAfter)
		if e != nil {
			return nil, e
		}
		var candidates []candidate
		for rows.Next() {
			var v candidate
			if e = rows.Scan(&v.job.ID, &v.job.JobType, &v.job.Payload, &v.job.CorrelationID, &v.job.LeaseToken, &v.job.LockedAt, &v.now); e != nil {
				rows.Close()
				return nil, e
			}
			candidates = append(candidates, v)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
		return candidates, nil
	}
	candidates, e := load()
	if e != nil {
		return false, e
	}
	if len(candidates) == 0 && s.state.retirementID != uuid.Nil {
		s.state.retirementAfter = time.Time{}
		s.state.retirementID = uuid.Nil
		candidates, e = load()
		if e != nil {
			return false, e
		}
	}
	for _, v := range candidates {
		s.state.retirementAfter = *v.job.LockedAt
		s.state.retirementID = v.job.ID
		retired, e := s.retireCandidate(bounded, v.job, v.now)
		if e != nil || retired {
			return retired, e
		}
	}
	if len(candidates) < 32 {
		s.state.retirementAfter = time.Time{}
		s.state.retirementID = uuid.Nil
	}
	return false, nil
}

func (s *Store) retireCandidate(bounded context.Context, j queue.Job, now time.Time) (bool, error) {
	verified, e := s.VerifyJob(&j)
	if e != nil {
		e = s.RejectJob(bounded, &j)
		return e == nil, e
	}
	claim, e := s.BindClaim(bounded, &j, verified)
	if errors.Is(e, queue.ErrLeaseLost) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if _, ok, e := s.Lookup(bounded, claim); e != nil || ok {
		return false, e
	}
	guard, e := s.acquireGuard(bounded, claim, true)
	if e != nil {
		return false, e
	}
	if guard == nil {
		return false, nil
	}
	defer guard.Close()
	work, stop := context.WithCancel(bounded)
	defer stop()
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		select {
		case <-guard.Done():
			stop()
		case <-work.Done():
		}
	}()
	defer func() { stop(); <-joined }()
	frozen, e := s.freezeRetirement(work, claim, j, now)
	if e != nil {
		return false, e
	}
	result, e := s.Finalize(work, claim, frozen)
	if errors.Is(e, queue.ErrLeaseLost) {
		return false, nil
	}
	return e == nil && !result.Replayed, e
}

func (s *Store) freezeRetirement(ctx context.Context, c ScanClaim, j queue.Job, now time.Time) (FrozenTerminal, error) {
	if !s.validClaim(c) || j.LockedAt == nil || now.IsZero() || j.Lease() != c.Lease() {
		return FrozenTerminal{}, ErrInvalid
	}
	var ticket ScanTicket
	state := &ticketState{claim: c.state}
	e := s.state.deps.Pool.QueryRow(ctx, "SELECT id,sequence FROM scan_read_claims WHERE scan_id=$1 AND lease_token=$2 AND host_record_id=$3", j.ID, j.LeaseToken, c.HostID()).Scan(&state.id, &state.sequence)
	if e == nil {
		ticket.state = state
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return FrozenTerminal{}, e
	}
	r := canonicalRequest{ScanID: j.ID, HostID: c.HostID(), LeaseToken: j.LeaseToken, PayloadSHA256: c.state.payloadHash, Correlation: c.CorrelationID(), Policy: c.PolicyVersion(), Completed: now.UnixNano(), Reason: "recording_unknown", RetiredLock: j.LockedAt.UnixNano()}
	if ticket.state != nil {
		r.ClaimID = state.id
		r.Sequence = state.sequence
	}
	// Unknown means unknown: do not invent an original read deadline, captured
	// account, command count or proof of no transmission for an abandoned process.
	diagnostic, e := json.Marshal(struct {
		Version     int       `json:"version"`
		Reason      string    `json:"reason"`
		RequestID   string    `json:"request_id"`
		CompletedAt time.Time `json:"completed_at"`
	}{1, "recording_unknown", j.ID.String(), now})
	if e != nil {
		return FrozenTerminal{}, e
	}
	return freezeBytes(&terminalState{claim: c.state, ticket: ticket.state, request: r, diagnostic: diagnostic, completed: now})
}
