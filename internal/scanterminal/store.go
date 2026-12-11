// Package scanterminal owns protected scan claims and atomic publication.
// Network execution and process lifecycle belong to its callers.
package scanterminal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid          = errors.New("scanterminal: invalid capability or request")
	ErrGuardLost        = errors.New("scanterminal: scan guard lost")
	ErrTerminalConflict = errors.New("scanterminal: terminal conflict")
)

// Dependencies are fixed by trusted composition. Writers receive only a
// supplied transaction when used by this store.
type Dependencies struct {
	Pool         *pgxpool.Pool
	QueueKey     []byte
	Observations *credprotect.Store
	History      *scanresult.Writer
	Current      *transactionlog.Writer
	Schedule     *scheduler.Service
	Drift        *drift.Service
	Feed         *notifyfeed.Projector
}
type storeState struct {
	deps            Dependencies
	retirementMu    sync.Mutex
	retirementAfter time.Time
	retirementID    uuid.UUID
}
type Store struct{ state *storeState }

func New(d Dependencies) (*Store, error) {
	if d.Pool == nil || len(d.QueueKey) != 32 || d.Observations == nil || d.History == nil || d.Current == nil || d.Schedule == nil || d.Drift == nil || d.Feed == nil {
		return nil, ErrInvalid
	}
	d.QueueKey = bytes.Clone(d.QueueKey)
	return &Store{state: &storeState{deps: d}}, nil
}

type verifiedPayloadState struct {
	store               *storeState
	lease               queue.Lease
	host                uuid.UUID
	policy, correlation string
	payloadHash         [32]byte
}
type VerifiedScanPayload struct{ state *verifiedPayloadState }
type claimState struct {
	verifiedPayloadState
	schedule   scheduler.LoadResult
	thresholds drift.Thresholds
}
type ScanClaim struct{ state *claimState }
type ticketState struct {
	claim    *claimState
	id       uuid.UUID
	sequence int64
}
type ScanTicket struct{ state *ticketState }

func (VerifiedScanPayload) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }
func (p *VerifiedScanPayload) UnmarshalJSON([]byte) error {
	*p = VerifiedScanPayload{}
	return ErrInvalid
}
func (ScanClaim) MarshalJSON() ([]byte, error)   { return nil, ErrInvalid }
func (p *ScanClaim) UnmarshalJSON([]byte) error  { *p = ScanClaim{}; return ErrInvalid }
func (ScanTicket) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (p *ScanTicket) UnmarshalJSON([]byte) error { *p = ScanTicket{}; return ErrInvalid }
func (p ScanClaim) HostID() uuid.UUID {
	if p.state == nil {
		return uuid.Nil
	}
	return p.state.host
}
func (p ScanClaim) Lease() queue.Lease {
	if p.state == nil {
		return queue.Lease{}
	}
	return p.state.lease
}
func (p ScanClaim) PolicyVersion() string {
	if p.state == nil {
		return ""
	}
	return p.state.policy
}
func (p ScanClaim) CorrelationID() string {
	if p.state == nil {
		return ""
	}
	return p.state.correlation
}
func (s *Store) validClaim(c ScanClaim) bool {
	return s != nil && s.state != nil && c.state != nil && c.state.store == s.state
}

// VerifyJob authenticates the existing signed payload before any database write.
func (s *Store) VerifyJob(j *queue.Job) (VerifiedScanPayload, error) {
	if s == nil || s.state == nil || j == nil || j.JobType != "scan" || !j.Lease().Valid() || j.CorrelationID == "" || len(j.Payload) > 65536 || !utf8.Valid(j.Payload) {
		return VerifiedScanPayload{}, ErrInvalid
	}
	var body struct {
		HostID        uuid.UUID `json:"host_id"`
		PolicyVersion string    `json:"policy_version"`
		EnqueuedAt    time.Time `json:"enqueued_at"`
		HMAC          string    `json:"hmac"`
	}
	if err := json.Unmarshal(j.Payload, &body); err != nil || body.HostID == uuid.Nil || body.EnqueuedAt.IsZero() {
		return VerifiedScanPayload{}, ErrInvalid
	}
	tag, err := hex.DecodeString(body.HMAC)
	if err != nil || len(tag) != scheduler.QueueHMACSize {
		return VerifiedScanPayload{}, ErrInvalid
	}
	var mac [scheduler.QueueHMACSize]byte
	copy(mac[:], tag)
	payload := scheduler.JobPayload{HostID: body.HostID, PolicyVersion: body.PolicyVersion, EnqueuedAt: body.EnqueuedAt}
	if !scheduler.Verify(s.state.deps.QueueKey, payload, mac) {
		return VerifiedScanPayload{}, ErrInvalid
	}
	return VerifiedScanPayload{state: &verifiedPayloadState{store: s.state, lease: j.Lease(), host: body.HostID, policy: body.PolicyVersion, correlation: j.CorrelationID, payloadHash: sha256.Sum256(j.Payload)}}, nil
}

// BindClaim checks that the verified payload still names the live queue claim.
func (s *Store) BindClaim(ctx context.Context, j *queue.Job, v VerifiedScanPayload) (ScanClaim, error) {
	if s == nil || s.state == nil || v.state == nil || v.state.store != s.state || j == nil || j.JobType != "scan" || j.Lease() != v.state.lease || j.CorrelationID != v.state.correlation || sha256.Sum256(j.Payload) != v.state.payloadHash {
		return ScanClaim{}, ErrInvalid
	}
	c := ScanClaim{state: &claimState{verifiedPayloadState: *v.state, schedule: s.state.deps.Schedule.TerminalPolicy(), thresholds: s.state.deps.Drift.Thresholds()}}
	// A restarted process can recover a retained receipt using its original
	// signed job and lease. This grants no new execution authority: every
	// running/ticket/finalization write still validates the live queue lease.
	if _, found, err := s.Lookup(ctx, c); err != nil {
		return ScanClaim{}, err
	} else if found {
		return c, nil
	}
	if err := s.checkClaim(ctx, s.state.deps.Pool, c, false); err != nil {
		return ScanClaim{}, err
	}
	return c, nil
}

type rowReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *Store) checkClaim(ctx context.Context, db rowReader, c ScanClaim, lock bool) error {
	if !s.validClaim(c) {
		return ErrInvalid
	}
	q := "SELECT job_type,payload,correlation_id,status,lease_token FROM job_queue WHERE id=$1"
	if lock {
		q += " FOR UPDATE"
	}
	var kind, corr, status string
	var raw []byte
	var token *uuid.UUID
	if err := db.QueryRow(ctx, q, c.state.lease.JobID).Scan(&kind, &raw, &corr, &status, &token); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return queue.ErrLeaseLost
		}
		return err
	}
	if token == nil || *token != c.state.lease.Token || status != "processing" {
		return queue.ErrLeaseLost
	}
	if kind != "scan" || corr != c.state.correlation || sha256.Sum256(raw) != c.state.payloadHash {
		return ErrInvalid
	}
	return nil
}

// IssueTicket allocates one scan sequence while holding the existing host guard.
// Repeating the same current claim returns its original ticket.
func (s *Store) IssueTicket(ctx context.Context, g *ScanGuard, c ScanClaim) (ScanTicket, error) {
	if !s.validClaim(c) || g == nil || g.state == nil {
		return ScanTicket{}, ErrInvalid
	}
	gs := g.state
	gs.mu.Lock()
	err := gs.check(ctx, s.state, c.state.host)
	gs.mu.Unlock()
	if err != nil {
		return ScanTicket{}, err
	}
	tx, err := s.state.deps.Pool.Begin(ctx)
	if err != nil {
		return ScanTicket{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = s.checkClaim(ctx, tx, c, true); err != nil {
		return ScanTicket{}, err
	}
	var runHost uuid.UUID
	var status string
	err = tx.QueryRow(ctx, "SELECT host_id,status FROM scan_runs WHERE id=$1 FOR UPDATE", c.state.lease.JobID).Scan(&runHost, &status)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ScanTicket{}, err
	}
	if err == nil && (runHost != c.state.host || status == "completed" || status == "failed") {
		return ScanTicket{}, ErrTerminalConflict
	}
	// Creating a missing run is deferred until finalization has parent locks.
	var id, ticketHost uuid.UUID
	var seq int64
	err = tx.QueryRow(ctx, "SELECT id,sequence,host_record_id FROM scan_read_claims WHERE scan_id=$1 AND lease_token=$2", c.state.lease.JobID, c.state.lease.Token).Scan(&id, &seq, &ticketHost)
	if err == nil {
		if ticketHost != c.state.host {
			return ScanTicket{}, ErrInvalid
		}
		if err = gs.commitTicket(ctx, tx, s.state, c.state.host); err != nil {
			return ScanTicket{}, err
		}
		return ScanTicket{state: &ticketState{claim: c.state, id: id, sequence: seq}}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ScanTicket{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO scan_read_heads(host_record_id,last_published_scan_id)
  SELECT $1,scan_id FROM corpus_current_scan($1) ON CONFLICT(host_record_id) DO NOTHING`, c.state.host); err != nil {
		return ScanTicket{}, err
	}
	if err = tx.QueryRow(ctx, "UPDATE scan_read_heads SET issued_seq=issued_seq+1 WHERE host_record_id=$1 RETURNING issued_seq", c.state.host).Scan(&seq); err != nil {
		return ScanTicket{}, err
	}
	id = uuid.New()
	if _, err = tx.Exec(ctx, `INSERT INTO scan_read_claims(id,scan_id,lease_token,host_record_id,sequence) VALUES($1,$2,$3,$4,$5)`, id, c.state.lease.JobID, c.state.lease.Token, c.state.host, seq); err != nil {
		return ScanTicket{}, err
	}
	if err = gs.commitTicket(ctx, tx, s.state, c.state.host); err != nil {
		return ScanTicket{}, err
	}
	return ScanTicket{state: &ticketState{claim: c.state, id: id, sequence: seq}}, nil
}
