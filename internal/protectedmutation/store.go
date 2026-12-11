// Package protectedmutation owns durable mutation entry and record-only recovery.
package protectedmutation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid               = errors.New("mutation: invalid capability or input")
	ErrCatalogUnavailable    = errors.New("mutation: reviewed operation catalog unavailable")
	ErrDependencyUnavailable = errors.New("mutation: reviewed Kensa dependency unavailable")
	ErrTerminalConflict      = errors.New("mutation: conflicting durable identity")
	ErrHostHeld              = errors.New("mutation: host has unresolved entry")
	ErrGuardLost             = errors.New("mutation: host guard lost")
	ErrRecordingUnknown      = errors.New("mutation: terminal recording unknown")
	ErrEntryCommitUnknown    = errors.New("mutation: entry commit status unknown")
	ErrResultBinding         = errors.New("mutation: result belongs to another operation")
	ErrOutcomeSealed         = errors.New("mutation: outcome already sealed")
	// ErrRollbackUnavailable refuses a rollback of a rollback-eligible request
	// that holds no protected rollback target (remediation.ProtectedRollbackTargetRow),
	// such as a change applied before protected remediation. It is permanent:
	// no catalog, retry or restart makes the rollback possible.
	ErrRollbackUnavailable = errors.New("mutation: no protected rollback target")
	// ErrSigningUnavailable refuses an operation that has no checked evidence
	// signing key to compose with.
	ErrSigningUnavailable = errors.New("mutation: evidence signing key unavailable")
	// ErrSigningKeyChanged refuses an operation whose composition loaded a key
	// other than the one this process reported at startup.
	ErrSigningKeyChanged = errors.New("mutation: evidence signing key changed since startup")
)

type CatalogBinding struct {
	SourceCommit    string   `json:"source_commit"`
	SourcePin       string   `json:"source_pin"`
	EnginePin       string   `json:"engine_pin"`
	EngineVersion   string   `json:"engine_version"`
	EngineModuleSum string   `json:"engine_module_sum"`
	Variant         string   `json:"variant"`
	SHA256          [32]byte `json:"-"`
}

func (b CatalogBinding) valid() bool {
	return regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(b.SourceCommit) && b.SourcePin != "" && b.EnginePin != "" && b.EngineVersion != "" && b.EngineModuleSum != "" && b.Variant != "" && b.SHA256 != ([32]byte{})
}

type Dependencies struct {
	Pool         *pgxpool.Pool
	QueueKey     []byte
	Observations *credprotect.Store
	Journal      *remediation.Service
	Current      *transactionlog.Writer
	Feed         *notifyfeed.GovernanceProjector
	Catalog      CatalogBinding
}
type storeState struct {
	deps Dependencies
	// No production mutation artifact or accepted dependency exists at this pin.
	// These private gates cannot be enabled through configuration or a job payload.
	catalogReady    bool
	dependencyReady bool
	// documentVersion is the terminal document version this store writes.
	// Production always writes the current version; package tests set 1 to
	// produce the receipts the previous recorder stored.
	documentVersion int
}
type Store struct{ state *storeState }

func New(d Dependencies) (*Store, error) {
	if d.Pool == nil || len(d.QueueKey) != 32 || d.Observations == nil || !d.Observations.UsesPool(d.Pool) || d.Journal == nil || d.Current == nil || d.Feed == nil || !d.Catalog.valid() {
		return nil, ErrInvalid
	}
	d.QueueKey = bytes.Clone(d.QueueKey)
	return &Store{&storeState{deps: d, catalogReady: false, documentVersion: documentVersion}}, nil
}

type EnqueueRequest struct {
	RequestID, TargetTxnID uuid.UUID
	Kind                   mutationjob.Kind
	Actor                  audit.Actor
}
type EnqueueResult struct {
	ActionID, JobID uuid.UUID
	Existing        bool
	// Finished is the terminal decision of an existing action that already
	// recorded its receipt and may not be attempted again; empty while it is
	// queued or running. A caller must not report a finished action as newly
	// accepted.
	Finished string
	// Attempt is the action's attempt number for its handle: always 1 for an
	// apply, and more than 1 for a rollback repeated after attempts that did
	// not start.
	Attempt int
}
type verifiedState struct {
	store       *storeState
	payload     mutationjob.Payload
	lease       queue.Lease
	hash        [32]byte
	correlation string
}
type VerifiedJob struct{ state *verifiedState }
type claimState struct {
	verifiedState
	id, host                        uuid.UUID
	budget                          *credprotect.MutationBudget
	mu                              sync.Mutex
	eligible, registered, attempted bool
	operationClosed                 bool
	operationID                     uuid.UUID
	frozen                          *frozenState
	guard                           *HostGuard
}
type Claim struct{ state *claimState }
type BeginResult struct {
	Claim      Claim
	Budget     *credprotect.MutationBudget
	RecordOnly bool
}

func (Claim) MarshalJSON() ([]byte, error)        { return nil, ErrInvalid }
func (c *Claim) UnmarshalJSON([]byte) error       { *c = Claim{}; return ErrInvalid }
func (VerifiedJob) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (v *VerifiedJob) UnmarshalJSON([]byte) error { *v = VerifiedJob{}; return ErrInvalid }
func (c Claim) HostID() uuid.UUID {
	if c.state == nil {
		return uuid.Nil
	}
	return c.state.host
}
func (c Claim) Lease() queue.Lease {
	if c.state == nil {
		return queue.Lease{}
	}
	return c.state.lease
}
func (s *Store) validClaim(c Claim) bool {
	return s != nil && s.state != nil && c.state != nil && c.state.store == s.state
}

func (s *Store) VerifyJob(j *queue.Job) (VerifiedJob, error) {
	if s == nil || s.state == nil || j == nil || j.JobType != "remediation" || !j.Lease().Valid() || j.CorrelationID == "" {
		return VerifiedJob{}, ErrInvalid
	}
	p, e := mutationjob.Verify(s.state.deps.QueueKey, j.Payload)
	if e != nil {
		return VerifiedJob{}, e
	}
	return VerifiedJob{&verifiedState{s.state, p, j.Lease(), sha256.Sum256(j.Payload), j.CorrelationID}}, nil
}

// Enqueue commits one immutable action, signed queue row and prepared intent audit.
func (s *Store) Enqueue(ctx context.Context, r EnqueueRequest) (EnqueueResult, error) {
	if s == nil || s.state == nil || ctx == nil || r.RequestID == uuid.Nil || (r.Kind != mutationjob.Apply && r.Kind != mutationjob.Rollback) {
		return EnqueueResult{}, ErrInvalid
	}
	if r.Kind == mutationjob.Rollback {
		// A permanent refusal answers before the catalog's retryable one.
		if e := s.checkRollbackTarget(ctx, r.RequestID); e != nil {
			return EnqueueResult{}, e
		}
	}
	var unavailable []error
	if !s.state.catalogReady {
		unavailable = append(unavailable, ErrCatalogUnavailable)
	}
	if !s.state.dependencyReady {
		unavailable = append(unavailable, ErrDependencyUnavailable)
	}
	if len(unavailable) > 0 {
		return EnqueueResult{}, errors.Join(unavailable...)
	}
	for attempt := 0; attempt < 8; attempt++ {
		result, retry, e := s.enqueue(ctx, r)
		if !retry {
			return result, e
		}
		if e = ctx.Err(); e != nil {
			return EnqueueResult{}, e
		}
	}
	return EnqueueResult{}, ErrTerminalConflict
}

// resolveRollbackTarget applies the same retained-journal selection before and
// after the request lock. It grants no execution authority and takes no locks.
// checkRollbackTarget returns ErrRollbackUnavailable when the request is
// rollback-eligible and holds no protected rollback target, by the same
// expression the API reports as rollback_available. A missing request, or one
// that is not rollback-eligible, is left to the checks that follow.
func (s *Store) checkRollbackTarget(ctx context.Context, request uuid.UUID) error {
	var status string
	var available bool
	e := s.state.deps.Pool.QueryRow(ctx, `SELECT r.status,`+remediation.RollbackAvailableSQL("r")+` FROM remediation_requests r WHERE r.id=$1`, request).Scan(&status, &available)
	switch {
	case errors.Is(e, pgx.ErrNoRows):
		return nil
	case e != nil:
		return e
	case remediation.Status(status).RollbackEligible() && !available:
		return ErrRollbackUnavailable
	}
	return nil
}

func resolveRollbackTarget(ctx context.Context, db rowReader, request, explicit uuid.UUID) (uuid.UUID, uuid.UUID, error) {
	query := `SELECT j.id,j.kensa_txn_id::uuid FROM remediation_transactions j JOIN remediation_requests r ON ` + remediation.ProtectedRollbackTargetRow("r") + ` WHERE r.id=$1`
	args := []any{request}
	if explicit != uuid.Nil {
		query += " AND j.kensa_txn_id=$2"
		args = append(args, explicit.String())
	}
	query += " ORDER BY j.ordinal,j.created_at,j.id LIMIT 1"
	var journal, target uuid.UUID
	e := db.QueryRow(ctx, query, args...).Scan(&journal, &target)
	return journal, target, e
}
func (s *Store) enqueue(ctx context.Context, r EnqueueRequest) (EnqueueResult, bool, error) {
	// Resolve an implicit target before finding its existing queue prefix. The
	// original selection is repeated under the request lock before using it.
	candidateTarget := r.TargetTxnID
	var candidateJournal uuid.UUID
	if r.Kind == mutationjob.Rollback {
		var e error
		candidateJournal, candidateTarget, e = resolveRollbackTarget(ctx, s.state.deps.Pool, r.RequestID, r.TargetTxnID)
		if e != nil {
			return EnqueueResult{}, false, e
		}
	}
	// A nonlocking lookup determines the existing queue prefix. Recheck under locks.
	var existingAction, existingJob uuid.UUID
	lookup := s.state.deps.Pool.QueryRow(ctx, `SELECT id,job_id FROM mutation_actions WHERE request_id=$1 AND kind=$2 AND ($2='apply' OR target_txn_id=$3) ORDER BY attempt DESC LIMIT 1`, r.RequestID, r.Kind.String(), candidateTarget).Scan(&existingAction, &existingJob)
	if lookup != nil && !errors.Is(lookup, pgx.ErrNoRows) {
		return EnqueueResult{}, false, lookup
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return EnqueueResult{}, false, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if existingJob != uuid.Nil {
		var id uuid.UUID
		if e = tx.QueryRow(ctx, "SELECT id FROM job_queue WHERE id=$1 FOR UPDATE", existingJob).Scan(&id); e != nil {
			return EnqueueResult{}, false, e
		}
	}
	var host uuid.UUID
	var rule, status string
	if e = tx.QueryRow(ctx, "SELECT host_id,rule_id,status FROM remediation_requests WHERE id=$1 FOR UPDATE", r.RequestID).Scan(&host, &rule, &status); e != nil {
		return EnqueueResult{}, false, e
	}
	var journal *uuid.UUID
	if r.Kind == mutationjob.Rollback {
		id, target, e := resolveRollbackTarget(ctx, tx, r.RequestID, r.TargetTxnID)
		if e != nil {
			return EnqueueResult{}, false, e
		}
		if id != candidateJournal || target != candidateTarget {
			return EnqueueResult{}, true, nil
		}
		journal = &id
		r.TargetTxnID = target
	}
	var id, job uuid.UUID
	var actorType string
	var actorID *uuid.UUID
	attempt := 1
	e = tx.QueryRow(ctx, `SELECT id,job_id,actor_type,actor_id,attempt FROM mutation_actions WHERE request_id=$1 AND kind=$2 AND ($2='apply' OR target_txn_id=$3) ORDER BY attempt DESC LIMIT 1 FOR UPDATE`, r.RequestID, r.Kind.String(), r.TargetTxnID).Scan(&id, &job, &actorType, &actorID, &attempt)
	if e == nil {
		if existingJob == uuid.Nil || job != existingJob {
			return EnqueueResult{}, true, nil
		}
		var decision string
		var entered bool
		e = tx.QueryRow(ctx, "SELECT decision,entry_id IS NOT NULL FROM mutation_receipts WHERE action_id=$1", id).Scan(&decision, &entered)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			// Still queued or running: the same action answers the request.
			expected := audit.Actor{Type: actorType}
			if actorID != nil {
				expected.ID = actorID.String()
			}
			if expected != r.Actor {
				return EnqueueResult{}, false, ErrTerminalConflict
			}
			if e = tx.Commit(ctx); e != nil {
				return EnqueueResult{}, false, e
			}
			return EnqueueResult{ActionID: id, JobID: job, Existing: true, Attempt: attempt}, false, nil
		case e != nil:
			return EnqueueResult{}, false, e
		case r.Kind == mutationjob.Rollback && decision == "not_started" && !entered:
			// The latest attempt refused before any host contact, and the
			// database admits a new attempt only when every earlier one did too
			// (system-kensa-evidence-key C-06). Fall through to a new action.
			attempt++
		default:
			if e = tx.Commit(ctx); e != nil {
				return EnqueueResult{}, false, e
			}
			return EnqueueResult{ActionID: id, JobID: job, Existing: true, Finished: decision, Attempt: attempt}, false, nil
		}
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return EnqueueResult{}, false, e
	}
	if r.Kind == mutationjob.Apply && status != "approved" || r.Kind == mutationjob.Rollback && status != "executed" && status != "staged" {
		return EnqueueResult{}, false, remediation.ErrWrongState
	}
	if _, e = tx.Exec(ctx, "INSERT INTO mutation_host_heads(host_record_id) VALUES($1) ON CONFLICT DO NOTHING", host); e != nil {
		return EnqueueResult{}, false, e
	}
	var held *uuid.UUID
	if e = tx.QueryRow(ctx, "SELECT active_entry_id FROM mutation_host_heads WHERE host_record_id=$1 FOR UPDATE", host).Scan(&held); e != nil {
		return EnqueueResult{}, false, e
	}
	if held != nil {
		return EnqueueResult{}, false, ErrHostHeld
	}
	id = uuid.New()
	payload := mutationjob.Payload{ActionID: id, RequestID: r.RequestID, HostID: host, TargetTxnID: r.TargetTxnID, Kind: r.Kind, RuleID: rule, Actor: r.Actor}
	body, e := mutationjob.Marshal(s.state.deps.QueueKey, payload)
	if e != nil {
		return EnqueueResult{}, false, e
	}
	job, e = queue.Enqueue(ctx, tx, "remediation", json.RawMessage(body))
	if e != nil {
		return EnqueueResult{}, false, e
	}
	var actor any
	if r.Actor.ID != "" {
		parsed, e := uuid.Parse(r.Actor.ID)
		if e != nil {
			return EnqueueResult{}, false, e
		}
		actor = parsed
	}
	var target any
	if r.Kind == mutationjob.Rollback {
		target = r.TargetTxnID
	}
	b := s.state.deps.Catalog
	_, e = tx.Exec(ctx, `INSERT INTO mutation_actions(id,request_id,host_record_id,rule_id,kind,target_txn_id,source_journal_id,job_id,actor_type,actor_id,source_commit,source_pin,engine_pin,engine_version,engine_module_sum,catalog_sha256,variant_id,created_at,attempt) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`, id, r.RequestID, host, rule, r.Kind.String(), target, journal, job, r.Actor.Type, actor, b.SourceCommit, b.SourcePin, b.EnginePin, b.EngineVersion, b.EngineModuleSum, b.SHA256[:], b.Variant, time.Now().UTC(), attempt)
	if e != nil {
		return EnqueueResult{}, false, e
	}
	detail, _ := json.Marshal(map[string]any{"request_id": r.RequestID, "host_id": host, "rule_id": rule, "action": r.Kind.String(), "outcome": "queued", "job_id": job})
	event := audit.Event{ResourceType: "remediation_request", ResourceID: r.RequestID.String(), Outcome: audit.OutcomeSuccess, ID: uuid.NewSHA1(id, []byte("intent")), Detail: detail}
	r.Actor.Set(&event)
	code := audit.RemediationExecuted
	if r.Kind == mutationjob.Rollback {
		code = audit.RemediationRolledBack
	}
	prepared, e := audit.Prepare(ctx, code, event)
	if e == nil {
		e = audit.InsertPreparedWith(ctx, tx, []audit.PreparedEvent{prepared})
	}
	if e != nil {
		return EnqueueResult{}, false, e
	}
	if e = tx.Commit(ctx); e != nil {
		return EnqueueResult{}, false, e
	}
	return EnqueueResult{ActionID: id, JobID: job, Attempt: attempt}, false, nil
}

func (s *Store) BindClaim(ctx context.Context, j *queue.Job, v VerifiedJob, b *credprotect.MutationBudget) (BeginResult, error) {
	if ctx == nil || s == nil || s.state == nil || j == nil || v.state == nil || v.state.store != s.state || b == nil || j.Lease() != v.state.lease || sha256.Sum256(j.Payload) != v.state.hash || j.CorrelationID != v.state.correlation {
		return BeginResult{}, ErrInvalid
	}
	bounds := b.Bounds()
	wait, cancel := context.WithDeadline(ctx, bounds.PreEntry)
	defer cancel()
	tx, e := s.state.deps.Pool.Begin(wait)
	if e != nil {
		return BeginResult{}, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var token *uuid.UUID
	var status, corr string
	var body []byte
	e = tx.QueryRow(wait, "SELECT status,lease_token,payload,correlation_id FROM job_queue WHERE id=$1 FOR UPDATE", j.ID).Scan(&status, &token, &body, &corr)
	if e != nil {
		return BeginResult{}, e
	}
	if status != "processing" || token == nil || *token != j.LeaseToken || sha256.Sum256(body) != v.state.hash || corr != j.CorrelationID {
		return BeginResult{}, queue.ErrLeaseLost
	}
	var request uuid.UUID
	if e = tx.QueryRow(wait, "SELECT id FROM remediation_requests WHERE id=$1 FOR UPDATE", v.state.payload.RequestID).Scan(&request); e != nil {
		return BeginResult{}, e
	}
	var start, pre, work, end *int64
	var hash []byte
	var pin, engine string
	e = tx.QueryRow(wait, "SELECT start_ns,preentry_ns,work_ns,end_ns,catalog_sha256,source_pin,engine_pin FROM mutation_actions WHERE id=$1 AND job_id=$2 FOR UPDATE", v.state.payload.ActionID, j.ID).Scan(&start, &pre, &work, &end, &hash, &pin, &engine)
	if e != nil {
		return BeginResult{}, e
	}
	if start != nil {
		if e = b.Narrow(credprotect.MutationBounds{Start: time.Unix(0, *start), PreEntry: time.Unix(0, *pre), Work: time.Unix(0, *work), End: time.Unix(0, *end)}); e != nil {
			return BeginResult{}, e
		}
		bounds = b.Bounds()
	}
	var claimID uuid.UUID
	e = tx.QueryRow(wait, "SELECT id FROM mutation_claims WHERE job_id=$1 AND lease_token=$2", j.ID, j.LeaseToken).Scan(&claimID)
	fresh := errors.Is(e, pgx.ErrNoRows)
	if e != nil && !fresh {
		return BeginResult{}, e
	}
	if fresh {
		claimID = uuid.New()
		_, e = tx.Exec(wait, "INSERT INTO mutation_claims(id,action_id,job_id,lease_token,correlation_id,verification,payload_sha256,claimed_at) VALUES($1,$2,$3,$4,$5,'verified',$6,$7)", claimID, v.state.payload.ActionID, j.ID, j.LeaseToken, corr, v.state.hash[:], time.Now().UTC())
		if e != nil {
			return BeginResult{}, e
		}
	}
	_, windowErr := b.PreEntryWindow()
	scopeLive := ctx.Err() == nil && windowErr == nil
	if scopeLive && start == nil && bounds.Start.Before(bounds.PreEntry) && bounds.PreEntry.Before(bounds.End) {
		limits := []byte(`{"timeout_millis":30000,"stdout_bytes":1048576,"stderr_bytes":1048576}`)
		_, e = tx.Exec(wait, "UPDATE mutation_actions SET start_ns=$2,preentry_ns=$3,work_ns=$4,end_ns=$5,ceiling_ns=$6,command_limits=$7 WHERE id=$1", v.state.payload.ActionID, bounds.Start.UnixNano(), bounds.PreEntry.UnixNano(), bounds.Work.UnixNano(), bounds.End.UnixNano(), bounds.End.Sub(bounds.Start).Nanoseconds(), limits)
		if e != nil {
			return BeginResult{}, e
		}
	}
	var entered, terminal bool
	if e = tx.QueryRow(wait, "SELECT EXISTS(SELECT 1 FROM mutation_entries WHERE action_id=$1),EXISTS(SELECT 1 FROM mutation_receipts WHERE action_id=$1)", v.state.payload.ActionID).Scan(&entered, &terminal); e != nil {
		return BeginResult{}, e
	}
	readonly := !scopeLive || !fresh || entered || terminal || !bytes.Equal(hash, s.state.deps.Catalog.SHA256[:]) || pin != s.state.deps.Catalog.SourcePin || engine != s.state.deps.Catalog.EnginePin || !time.Now().Before(bounds.PreEntry)
	st := &claimState{verifiedState: *v.state, id: claimID, host: v.state.payload.HostID, budget: b, eligible: !readonly}
	if e = tx.Commit(wait); e != nil {
		return BeginResult{}, e
	}
	return BeginResult{Claim{st}, b, readonly}, nil
}

func (s *Store) TryGuard(ctx context.Context, c Claim) (*HostGuard, bool, error) {
	g, e := s.acquireGuard(ctx, c, true)
	return g, g != nil, e
}

// CorrelationContext restores only the signed job's original trace identity.
func (c Claim) CorrelationContext(ctx context.Context) context.Context {
	if c.state == nil {
		return ctx
	}
	return correlation.Set(ctx, c.state.correlation)
}

// UsesPool verifies the transaction owner used by trusted process composition.
func (s *Store) UsesPool(p *pgxpool.Pool) bool {
	return s != nil && s.state != nil && p != nil && s.state.deps.Pool == p
}

// Kind is immutable signed metadata, not an execution permission.
func (c Claim) Kind() mutationjob.Kind {
	if c.state == nil {
		return 0
	}
	return c.state.payload.Kind
}
