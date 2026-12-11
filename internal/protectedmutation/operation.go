package protectedmutation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
)

type MutationDependencies struct {
	Store                     *Store
	Process                   *credprotect.Process
	KnownHosts                owssh.KnownHostsStore
	HostKeyMode               owssh.Mode
	Policy                    protectedread.PolicyReader
	RulesDir, NativeStorePath string
	Variables                 func(context.Context) (map[string]string, error)
	Ceiling                   time.Duration
	Signing                   Signing
}

// Signing is how each protected operation composes its Kensa engine with the
// evidence signing key checked at startup (system-kensa-evidence-key C-03).
type Signing struct {
	// Compose runs one engine composition so that Kensa loads only the checked
	// key, and returns the ID of the key Kensa loaded.
	Compose func(compose func() error) (keyID string, err error)
	// KeyID is the key reported at startup. Compose must return it.
	KeyID string
	// Refused is the startup refusal when the key is unusable. Every
	// operation then refuses with it before any host contact.
	Refused *mutationresult.Refusal
}
type coordinatorState struct {
	deps            MutationDependencies
	mu              sync.Mutex
	closed          bool
	operations      map[uuid.UUID]*operationState
	enter           func(context.Context, *Operation, *HostGuard) (entryPermit, string, error)
	prepare         func(*Operation) error
	selectVariant   func(*Operation) (*kensaapi.Rule, error)
	selectCommand   func(bool, []byte) (owssh.ManifestSelection, owssh.ExecutionLimits, error)
	configureClient func(*owssh.ProtectedClient) error
	run             func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error)
	nativeFactory   func(*Operation) kensaapi.TransportFactory
}
type Coordinator struct{ state *coordinatorState }
type operationState struct {
	mu                                         sync.Mutex
	owner                                      *coordinatorState
	claim                                      Claim
	id                                         uuid.UUID
	budget                                     *credprotect.MutationBudget
	origin                                     credprotect.ObservationOrigin
	work                                       context.Context
	engineWork                                 context.Context
	cancel                                     context.CancelFunc
	guard                                      *HostGuard
	client                                     *owssh.ProtectedClient
	connected, transportClosed, permitConsumed bool
	uidKnown, root                             bool
	rule                                       *kensaapi.Rule
	service                                    *pkgkensa.Service
	nativeReturn, rollbackRecord               []byte
	nativeFile                                 os.FileInfo
	rollbackHash                               [32]byte
	nativeCloseOnce                            sync.Once
	nativeCloseErr                             error
	commandGate                                chan struct{}
	entryID                                    uuid.UUID
	entryState                                 string
	cause                                      error
	started, finishing, finished, closed       bool
	tasks                                      sync.WaitGroup
	done                                       chan struct{}
	engine                                     mutationresult.ExecutionRecord
	engineCause                                error
	engineIdentities                           []error
	report                                     sealedReport
	outcome                                    Outcome
	finishExtra                                error
}
type Operation struct{ state *operationState }
type sealedReport struct {
	Commands          []mutationresult.CommandEvidence    `json:"commands"`
	Settlements       []mutationresult.SettlementEvidence `json:"settlements"`
	RemoteComplete    bool                                `json:"remote_complete"`
	RecordingComplete bool                                `json:"recording_complete"`
}
type outcomeState struct {
	store       *storeState
	claim       *claimState
	operationID uuid.UUID
	origin      credprotect.ObservationOrigin
	entryID     uuid.UUID
	entryState  string
	execution   mutationresult.ExecutionRecord
	report      sealedReport
	cause       error
	completed   time.Time
	deferrable  bool
}
type Outcome struct{ state *outcomeState }

func (Outcome) MarshalJSON() ([]byte, error)    { return nil, ErrInvalid }
func (o *Outcome) UnmarshalJSON([]byte) error   { *o = Outcome{}; return ErrInvalid }
func (Operation) MarshalJSON() ([]byte, error)  { return nil, ErrInvalid }
func (o *Operation) UnmarshalJSON([]byte) error { *o = Operation{}; return ErrInvalid }

// consistent reports whether at most one of Compose and Refused is set, a
// Compose comes with the key ID it must return, and a refusal can be
// recorded. The zero value is consistent and refuses every operation with
// ErrSigningUnavailable when it composes; production wiring always sets one
// of the two (cmd's source guard).
func (s Signing) consistent() bool {
	if s.Compose != nil && s.Refused != nil {
		return false
	}
	if (s.Compose != nil) != (s.KeyID != "") && s.Refused == nil {
		return false
	}
	if s.Refused != nil && (s.KeyID != "" || !s.Refused.Valid()) {
		return false
	}
	return true
}

func NewCoordinator(ctx context.Context, d MutationDependencies) (*Coordinator, error) {
	if ctx == nil || d.Store == nil || d.Store.state == nil || d.Process == nil || d.Store.state.deps.Observations != d.Process.Observations() || absent(d.KnownHosts) || absent(d.Policy) || (d.HostKeyMode != owssh.ModeTOFU && d.HostKeyMode != owssh.ModeStrict) || !filepath.IsAbs(d.NativeStorePath) || strings.ContainsAny(d.NativeStorePath, "?\x00") || d.NativeStorePath == ":memory:" {
		return nil, ErrInvalid
	}
	if !d.Signing.consistent() {
		return nil, ErrInvalid
	}
	if d.Ceiling == 0 {
		d.Ceiling = 5 * time.Minute
	}
	if d.Ceiling <= credprotect.RecordingReserve || d.Ceiling > 5*time.Minute {
		return nil, ErrInvalid
	}
	state := &coordinatorState{deps: d, operations: map[uuid.UUID]*operationState{}}
	state.run = runNative
	state.enter = d.Store.enter
	state.prepare = prepareNative
	state.selectVariant = selectNativeVariant
	state.selectCommand = selectMutationCommand
	state.nativeFactory = func(o *Operation) kensaapi.TransportFactory { return &mutationFactory{o} }
	return &Coordinator{state}, nil
}

func (c *Coordinator) Prepare(ctx context.Context, claim Claim, b *credprotect.MutationBudget) (*Operation, error) {
	if ctx == nil || c == nil || c.state == nil || !c.state.deps.Store.validClaim(claim) || b == nil || b != claim.state.budget {
		return nil, ErrInvalid
	}
	claim.state.mu.Lock()
	if claim.state.registered {
		claim.state.mu.Unlock()
		return nil, ErrResultBinding
	}
	claim.state.registered = true
	id := uuid.New()
	claim.state.operationID = id
	claim.state.mu.Unlock()
	work, cancelWork, stopPrepare := operationContext(b.WorkContext(), ctx)
	cancel := func() { stopPrepare(); cancelWork() }
	st := &operationState{owner: c.state, claim: claim, id: id, budget: b, work: work, cancel: cancel, entryState: "not_attempted", done: make(chan struct{}), engine: mutationresult.ExecutionRecord{ResultState: "not_invoked"}}
	st.commandGate = make(chan struct{}, 1)
	st.commandGate <- struct{}{}
	op := &Operation{st}
	c.state.mu.Lock()
	closed := c.state.closed
	if !closed {
		c.state.operations[id] = st
	}
	c.state.mu.Unlock()
	fail := func(e error) (*Operation, error) { st.latch(e); st.cancel(); return op, e }
	if closed || !claim.state.eligible {
		return fail(ErrInvalid)
	}
	if e := ctx.Err(); e != nil {
		return fail(e)
	}
	// An unusable evidence signing key refuses with its own stable code first,
	// before the catalog and dependency gates, so the operator sees the key's
	// reason (system-kensa-evidence-key C-04, C-05).
	if r := c.state.deps.Signing.Refused; r != nil {
		refusal := *r
		if !refusal.Valid() {
			refusal = mutationresult.Refusal{Code: mutationresult.RefusalEngineUnavailable, Message: mutationresult.RefusalEngineUnavailableMessage}
		}
		return fail(&refusal)
	}
	if !c.state.deps.Store.state.catalogReady || !c.state.deps.Store.state.dependencyReady {
		return fail(errors.Join(ErrCatalogUnavailable, ErrDependencyUnavailable))
	}
	if c.state.deps.Variables != nil {
		v, e := c.state.deps.Variables(work)
		if e != nil {
			return fail(e)
		}
		if len(v) != 0 {
			return fail(ErrCatalogUnavailable)
		}
	}
	consumer := credprotect.ObservationKensaApply
	if claim.state.payload.Kind == mutationjob.Rollback {
		consumer = credprotect.ObservationKensaRollback
	}
	origin, e := c.state.deps.Store.state.deps.Observations.CaptureObservation(work, credprotect.ObservationSelection{HostID: claim.HostID(), Consumer: consumer})
	if e != nil {
		return fail(e)
	}
	st.origin = origin
	if _, e = c.state.deps.Store.state.deps.Observations.ObservationAccount(origin); e != nil {
		return fail(e)
	}
	if e = c.state.prepare(op); e != nil {
		return fail(e)
	}
	return op, nil
}
func (o *Operation) HostID() uuid.UUID {
	if o == nil || o.state == nil {
		return uuid.Nil
	}
	return o.state.claim.HostID()
}
func (s *operationState) latch(e error) {
	if e == nil {
		return
	}
	s.mu.Lock()
	s.cause = errors.Join(s.cause, e)
	s.mu.Unlock()
}
func (c *Coordinator) Apply(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, error) {
	a, _, e := c.execute(ctx, o, mutationjob.Apply)
	return a, e
}
func (c *Coordinator) Rollback(ctx context.Context, o *Operation) (*mutationresult.RollbackResult, error) {
	_, r, e := c.execute(ctx, o, mutationjob.Rollback)
	return r, e
}
func (c *Coordinator) execute(ctx context.Context, o *Operation, kind mutationjob.Kind) (a *mutationresult.ApplyResult, r *mutationresult.RollbackResult, returned error) {
	if c == nil || c.state == nil || o == nil || o.state == nil || o.state.owner != c.state || o.state.claim.state.payload.Kind != kind || ctx == nil {
		return nil, nil, ErrInvalid
	}
	s := o.state
	engineOperation := &Operation{s}
	s.mu.Lock()
	if s.started || s.finishing || s.closed || s.cause != nil {
		e := errors.Join(ErrInvalid, s.cause)
		s.mu.Unlock()
		return nil, nil, e
	}
	s.started = true
	s.tasks.Add(1)
	s.mu.Unlock()
	defer s.tasks.Done()
	work, cancel, stop := operationContext(s.work, ctx)
	defer func() { stop(); cancel() }()
	s.mu.Lock()
	s.engineWork = work
	s.mu.Unlock()
	if e := ctx.Err(); e != nil {
		s.latch(e)
		return nil, nil, e
	}
	g, held, e := c.state.deps.Store.TryGuard(work, s.claim)
	if e != nil {
		s.latch(e)
		return nil, nil, e
	}
	if !held {
		s.latch(ErrPreEntryBusy)
		return nil, nil, ErrPreEntryBusy
	}
	s.mu.Lock()
	s.guard = g
	s.mu.Unlock()
	s.claim.state.mu.Lock()
	s.claim.state.guard = g
	s.claim.state.mu.Unlock()
	permit, resolution, e := c.state.enter(work, engineOperation, g)
	s.mu.Lock()
	s.entryID = permit.id
	s.entryState = resolution
	s.mu.Unlock()
	if resolution == "unknown" {
		e = errors.Join(ErrEntryCommitUnknown, e)
	}
	if e != nil {
		s.latch(e)
		return nil, nil, e
	}
	if e = ctx.Err(); e != nil {
		s.latch(e)
		return nil, nil, e
	}
	if e = permit.consume(s); e != nil {
		s.latch(e)
		return nil, nil, e
	}
	s.watchGuard()
	rawA, rawR, engineErr := func() (aa *mutationresult.ApplyResult, rr *mutationresult.RollbackResult, err error) {
		defer func() {
			if recover() != nil {
				aa = nil
				rr = nil
				err = ErrEnginePanic
			}
		}()
		return c.state.run(work, engineOperation)
	}()
	s.sealReport()
	// Capture is complete before a mutable display value or error leaves the owner.
	ownedA, copyA := ownedCopy(rawA)
	ownedR, copyR := ownedCopy(rawR)
	capturedErr := errors.Join(engineErr, copyA, copyR)
	if rawA == nil && rawR == nil && engineErr == nil {
		capturedErr = errors.Join(capturedErr, ErrInvalid)
	}
	resultState := "captured_present"
	if rawA == nil && rawR == nil {
		resultState = "captured_nil"
	}
	if errors.Is(engineErr, ErrEnginePanic) || copyA != nil || copyR != nil {
		resultState = "unavailable"
	}
	native, e := encodeNativeReturn(struct {
		Apply    *mutationresult.ApplyResult    `json:"apply,omitempty"`
		Rollback *mutationresult.RollbackResult `json:"rollback,omitempty"`
	}{ownedA, ownedR})
	capturedErr = errors.Join(capturedErr, e)
	if e != nil {
		resultState = "unavailable"
	}
	s.mu.Lock()
	if len(s.nativeReturn) > 0 {
		native = bytesCopy(s.nativeReturn)
	}
	s.mu.Unlock()
	if len(native) > 16<<20 {
		native = nil
		resultState = "unavailable"
		capturedErr = errors.Join(capturedErr, ErrEvidenceUnavailable)
	}
	if resultState == "unavailable" {
		ownedA = nil
		ownedR = nil
		native = nil
	}
	sealed, facts := joinFailure(capturedErr)
	facts.EngineCaptured = resultState != "unavailable"
	facts.EnginePresent = engineErr != nil
	facts.ProtocolFailure = rawA == nil && rawR == nil && engineErr == nil
	if work.Err() != nil {
		s.latch(work.Err())
	}
	s.mu.Lock()
	s.engine = mutationresult.ExecutionRecord{ResultState: resultState, Apply: ownedA, Rollback: ownedR, NativeBytes: bytesCopy(native), NativeSHA256: hashText(native), Failure: facts}
	s.engineCause = sealed
	s.engineIdentities = captureIdentities(capturedErr, 0)
	s.mu.Unlock()
	a, e = ownedCopy(ownedA)
	returned = errors.Join(sealed, e)
	r, e = ownedCopy(ownedR)
	returned = errors.Join(returned, e)
	return a, r, returned
}
func bytesCopy(v []byte) []byte { return append([]byte(nil), v...) }
func hashText(v []byte) string  { h := sha256.Sum256(v); return hex.EncodeToString(h[:]) }
func (o *Operation) Finish(additional error) (Outcome, error) {
	if o == nil || o.state == nil {
		return Outcome{}, ErrInvalid
	}
	s := o.state
	s.mu.Lock()
	if s.finishing {
		done := s.done
		s.mu.Unlock()
		<-done
		s.mu.Lock()
		out, original, prior := s.outcome, s.outcome.state.cause, s.finishExtra
		s.mu.Unlock()
		if additional != nil && !sameError(additional, prior) {
			return out, errors.Join(ErrOutcomeSealed, original)
		}
		return out, original
	}
	s.finishing = true
	s.finishExtra = additional
	s.mu.Unlock()
	s.cancel()
	closeErr := s.closeTransport()
	s.latch(closeErr)
	s.tasks.Wait()
	s.latch(s.closeNative())
	s.budget.FinishWork()
	s.mu.Lock()
	defer s.mu.Unlock()
	combined, facts := joinFailure(s.engineCause, s.cause, additional)
	facts.EngineCaptured = s.engine.Failure.EngineCaptured
	facts.EnginePresent = s.engine.Failure.EnginePresent
	facts.ProtocolFailure = s.engine.Failure.ProtocolFailure
	facts.OuterPresent = s.cause != nil || additional != nil
	record, e := ownedCopy(s.engine)
	if e != nil {
		combined, facts = joinFailure(combined, e)
		facts.NotRecorded = true
		facts.PrimaryReason = "not_recorded"
	}
	record.Failure = facts
	completed := time.Now().UTC()
	record.CompletedAt = completed
	report, _ := ownedCopy(s.report)
	s.claim.state.mu.Lock()
	attempted := s.claim.state.attempted
	s.claim.state.mu.Unlock()
	out := Outcome{&outcomeState{store: s.claim.state.store, claim: s.claim.state, operationID: s.id, origin: s.origin, entryID: s.entryID, entryState: s.entryState, execution: record, report: report, cause: combined, completed: completed, deferrable: !attempted && s.engine.ResultState == "not_invoked" && errors.Is(combined, ErrPreEntryBusy)}}
	s.outcome = out
	s.finished = true
	close(s.done)
	return out, combined
}
func (o *Operation) Close() error {
	if o == nil || o.state == nil {
		return nil
	}
	s := o.state
	_, e := o.Finish(nil)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return e
	}
	s.closed = true
	g := s.guard
	s.mu.Unlock()
	if g != nil {
		e = errors.Join(e, g.Close())
	}
	s.claim.state.mu.Lock()
	s.claim.state.operationClosed = true
	s.claim.state.mu.Unlock()
	s.owner.mu.Lock()
	delete(s.owner.operations, s.id)
	s.owner.mu.Unlock()
	return e
}
func (c *Coordinator) Close() error {
	if c == nil || c.state == nil {
		return nil
	}
	s := c.state
	s.mu.Lock()
	s.closed = true
	ops := make([]*Operation, 0, len(s.operations))
	for _, state := range s.operations {
		ops = append(ops, &Operation{state})
	}
	s.mu.Unlock()
	var all error
	for _, o := range ops {
		all = errors.Join(all, o.Close())
	}
	return all
}

func sameError(a, b error) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return reflect.TypeOf(a).Comparable() && reflect.TypeOf(b).Comparable() && a == b
}

func absent(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func:
		return r.IsNil()
	}
	return false
}

// UsesStore checks composition identity without exposing its execution bridge.
func (c *Coordinator) UsesStore(s *Store) bool {
	return c != nil && c.state != nil && s != nil && c.state.deps.Store.state == s.state
}
func (c *Coordinator) Ceiling() time.Duration {
	if c == nil || c.state == nil {
		return 0
	}
	return c.state.deps.Ceiling
}
