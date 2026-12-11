package kensa

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
)

var ErrReadCorpusUnavailable = errors.New("kensa: pinned read corpus unavailable")

// ReadKind is a closed scan or capture-only preview purpose.
type ReadKind uint8

const (
	ScanRead ReadKind = iota + 1
	PreviewRead
)

// ReadRequest binds the operation to a verified scan job or an HTTP preview.
type ReadRequest struct {
	ID, HostID            uuid.UUID
	Kind                  ReadKind
	Lease                 queue.Lease
	PolicyVersion, RuleID string
}

// ReadDependencies are supplied once by trusted composition, with no resolver.
type ReadDependencies struct {
	Process                     *credprotect.Process
	Store                       *credprotect.Store
	KnownHosts                  owssh.KnownHostsStore
	HostKeyMode                 owssh.Mode
	Policy                      protectedread.PolicyReader
	RulesDir                    string
	Variables                   func(context.Context) (map[string]string, error)
	ScanCeiling, PreviewCeiling time.Duration
}
type readCoordinatorState struct{ deps ReadDependencies }
type ReadCoordinator struct{ state *readCoordinatorState }

// ReadCatalogCoverage is static provenance metadata, not runtime proof.
type ReadCatalogCoverage = owssh.KensaCatalogCoverage

// ReadDiagnostics is a copy of evidence metadata, never execution authority.
type ReadDiagnostics struct {
	EngineStartedAt *time.Time                        `json:"engine_started_at,omitempty"`
	Catalog         *ReadCatalogCoverage              `json:"catalog,omitempty"`
	Ledger          []ReadCommandEvidence             `json:"ledger,omitempty"`
	Login           []ReadAttempt                     `json:"login,omitempty"`
	Reason          string                            `json:"reason,omitempty"`
	Version         int                               `json:"version"`
	RequestID       uuid.UUID                         `json:"request_id"`
	HostID          uuid.UUID                         `json:"host_id"`
	Origin          credprotect.ObservationProvenance `json:"origin"`
	Bounds          credprotect.ReadBounds            `json:"bounds"`
	CompletedAt     time.Time                         `json:"completed_at"`
	CorpusVariant   string                            `json:"corpus_variant,omitempty"`
	CorpusPinned    bool                              `json:"corpus_pinned"`
	// Scan ledger: packed records, base64, recomputable up to TruncatedAt
	// (or every command when TruncatedAt is zero).
	LedgerRecords      string `json:"ledger_records,omitempty"`
	LedgerPrefixSHA256 string `json:"ledger_prefix_sha256,omitempty"`
	LedgerSHA256       string `json:"ledger_sha256,omitempty"`
	LedgerRecomputable string `json:"ledger_recomputable,omitempty"`
	TotalCommands      int64  `json:"total_commands,omitempty"`
	TruncatedAt        int64  `json:"truncated_at,omitempty"`
	LedgerDropped      int64  `json:"ledger_dropped,omitempty"`
	Rules              int    `json:"rules"`
	Commands           int64  `json:"commands"`
	Attempts           int64  `json:"attempts"`
	PasswordWrites     int64  `json:"password_writes"`
	Supported          int64  `json:"supported"`
	Unsupported        int64  `json:"unsupported"`
	// RefusedInput names the reviewed input a read was refused for before any
	// command: "corpus" (the rules are not the reviewed corpus) or
	// "variables" (a variable snapshot other than the default).
	RefusedInput string `json:"refused_input,omitempty"`
}
type readOperationState struct {
	mu                          sync.Mutex
	owner                       *readCoordinatorState
	request                     ReadRequest
	budget                      *credprotect.ReadBudget
	origin                      credprotect.ObservationOrigin
	work                        context.Context
	caller                      context.Context
	cancel                      context.CancelFunc
	stopCaller                  func() bool
	rules                       []*kensaapi.Rule
	diagnostic                  ReadDiagnostics
	cause                       error
	client                      *owssh.ProtectedClient
	tasks                       sync.WaitGroup
	finishing, finished, closed bool
	finishOnce, closeOnce       sync.Once
	connected, transportClosed  bool
	transportOnce               sync.Once
	transportCloseErr           error
	commandGate                 chan struct{}
	uidKnown, root              bool
	engineStarted               bool
	ledgerBytes                 int
	// A scan's chained command records, and the SHA-256 hex of each input
	// whose output passed the scan cap.
	scanLedger scanLedger
	capped     map[string]bool
}

// ReadOperation owns setup, execution, cleanup and one original recording budget.
type ReadOperation struct{ state *readOperationState }

func (ReadOperation) MarshalJSON() ([]byte, error) { return nil, credprotect.ErrInvalid }
func (o *ReadOperation) UnmarshalJSON([]byte) error {
	*o = ReadOperation{}
	return credprotect.ErrInvalid
}

func nilReadDependency(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice:
		return r.IsNil()
	}
	return false
}
func NewReadCoordinator(d ReadDependencies) (*ReadCoordinator, error) {
	if d.Process == nil || d.Store == nil || d.Store != d.Process.Observations() || nilReadDependency(d.KnownHosts) || nilReadDependency(d.Policy) || d.HostKeyMode != owssh.ModeStrict && d.HostKeyMode != owssh.ModeTOFU {
		return nil, credprotect.ErrInvalid
	}
	if d.ScanCeiling == 0 {
		d.ScanCeiling = 600 * time.Second
	}
	if d.PreviewCeiling == 0 {
		d.PreviewCeiling = 60 * time.Second
	}
	if d.ScanCeiling < 0 || d.ScanCeiling > 600*time.Second || d.PreviewCeiling < 0 || d.PreviewCeiling > 60*time.Second {
		return nil, credprotect.ErrInvalid
	}
	return &ReadCoordinator{state: &readCoordinatorState{deps: d}}, nil
}

// Ceiling lets the entry owner create its budget before any setup or queue wait.
func (c *ReadCoordinator) Ceiling(kind ReadKind) time.Duration {
	if c == nil || c.state == nil {
		return 0
	}
	switch kind {
	case ScanRead:
		return c.state.deps.ScanCeiling
	case PreviewRead:
		return c.state.deps.PreviewCeiling
	}
	return 0
}

// BeginWithBudget never creates a deadline or substitutes a captured account.
// Errors after budget validation retain a record-only operation.
func (c *ReadCoordinator) BeginWithBudget(ctx context.Context, r ReadRequest, b *credprotect.ReadBudget) (*ReadOperation, error) {
	if c == nil || c.state == nil || ctx == nil || b == nil {
		return nil, credprotect.ErrInvalid
	}
	work, cancel, stopCaller := readContext(b.WorkContext(), ctx)
	st := &readOperationState{owner: c.state, request: r, budget: b, work: work, caller: ctx, cancel: cancel}
	st.commandGate = make(chan struct{}, 1)
	st.commandGate <- struct{}{}
	st.stopCaller = stopCaller
	st.diagnostic = ReadDiagnostics{Version: 1, RequestID: r.ID, HostID: r.HostID, Bounds: b.Bounds()}
	op := &ReadOperation{state: st}
	fail := func(err error) (*ReadOperation, error) { st.latch(err); b.FinishWork(); return op, err }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if r.ID == uuid.Nil || r.HostID == uuid.Nil || c.Ceiling(r.Kind) == 0 || b.Bounds().End.Sub(b.Bounds().Start) > c.Ceiling(r.Kind) {
		return fail(credprotect.ErrInvalid)
	}
	if r.Kind == ScanRead && (!r.Lease.Valid() || r.Lease.JobID != r.ID || r.RuleID != "") || r.Kind == PreviewRead && (r.Lease != (queue.Lease{}) || r.RuleID == "") {
		return fail(credprotect.ErrInvalid)
	}
	window, err := b.Window()
	if err != nil {
		return fail(err)
	}
	admission, err := c.state.deps.Process.Admission()
	if err != nil {
		return fail(err)
	}
	if admission.Store != c.state.deps.Store {
		return fail(credprotect.ErrInvalid)
	}
	consumer := credprotect.ObservationKensaScan
	if r.Kind == PreviewRead {
		consumer = credprotect.ObservationKensaPreview
	}
	setup, stop, err := window.AdmissionContext(work)
	if err != nil {
		return fail(err)
	}
	defer stop()
	st.origin, err = c.state.deps.Store.CaptureObservation(setup, credprotect.ObservationSelection{HostID: r.HostID, Consumer: consumer})
	if err != nil {
		return fail(err)
	}
	st.diagnostic.Origin = st.origin.Provenance()
	if _, ok := st.origin.Account(); !ok {
		err = st.origin.AccountFailure()
		if err == nil {
			err = credential.ErrNoCredential
		}
		return fail(err)
	}
	var variables map[string]string
	if c.state.deps.Variables != nil {
		variables, err = c.state.deps.Variables(setup)
		if err != nil {
			return fail(err)
		}
	}
	// Only the default variable snapshot has a reviewed preview variant. A scan
	// applies the override, as v0.8 did.
	if len(variables) != 0 && r.Kind == PreviewRead {
		st.diagnostic.RefusedInput = "variables"
		return fail(credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, owssh.ErrUnsupportedInvocation, nil))
	}
	// Each operation owns its loaded rules. There is no mutable last-good corpus
	// fallback after an input/configuration failure.
	st.rules, err = pkgkensa.LoadRules(c.state.deps.RulesDir, nil, variables)
	if err != nil {
		return fail(errors.Join(ErrReadCorpusUnavailable, err))
	}
	raw, err := json.Marshal(st.rules)
	if err != nil {
		return fail(err)
	}
	if r.Kind == ScanRead {
		// A scan accepts any corpus LoadRules accepts. The hash is provenance
		// only; corpus_pinned says whether it is the reviewed one.
		pinned, perr := owssh.KensaPinnedCorpusSHA256()
		if perr != nil {
			return fail(perr)
		}
		sum := sha256.Sum256(raw)
		st.diagnostic.CorpusVariant = "kensa-corpus/v1:" + hex.EncodeToString(sum[:])
		st.diagnostic.CorpusPinned = hex.EncodeToString(sum[:]) == pinned
	} else {
		st.diagnostic.CorpusVariant, err = owssh.KensaReadVariant(setup, c.state.deps.RulesDir, raw)
	}
	if errors.Is(err, owssh.ErrUnsupportedInvocation) {
		// The installed rules are not the reviewed corpus. This refuses the
		// read's input, before any command; it is not a protection outage.
		st.diagnostic.RefusedInput = "corpus"
		return fail(credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, err, nil))
	}
	if err != nil {
		return fail(err)
	}
	catalog, err := owssh.KensaReadCoverage()
	if err != nil {
		return fail(err)
	}
	st.diagnostic.Catalog = &catalog
	st.diagnostic.Rules = len(st.rules)
	if r.Kind == PreviewRead && findRule(st.rules, r.RuleID) == nil {
		return fail(fmt.Errorf("kensa: preview rule unavailable"))
	}
	if _, err = b.Window(); err != nil {
		return fail(err)
	}
	return op, nil
}
func (s *readOperationState) latch(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return
	}
	if s.cause == nil {
		// Closing the original admission window also cancels its wait contexts.
		// Preserve the owning work deadline when that closure wins propagation.
		var failure *credprotect.AttemptFailure
		if errors.Is(err, context.Canceled) && errors.Is(s.budget.WorkContext().Err(), context.DeadlineExceeded) && (!errors.As(err, &failure) || failure.Reason == credprotect.FailureCanceled || failure.Reason == credprotect.FailureTransport) {
			if failure != nil {
				err = credprotect.NewAttemptFailure(failure.Reason, context.DeadlineExceeded, failure.Recovery)
			} else {
				err = context.DeadlineExceeded
			}
		}
		s.cause = err
		s.diagnostic.Reason = readReason(err)
	}
	s.mu.Unlock()
	s.cancel()
	// Start the fixed recording tail before the engine can delay unwinding.
	s.budget.FinishWork()
}
func (o *ReadOperation) WorkContext() context.Context {
	if o == nil || o.state == nil {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	return o.state.work
}
func (o *ReadOperation) Origin() credprotect.ObservationOrigin {
	if o == nil || o.state == nil {
		return credprotect.ObservationOrigin{}
	}
	return o.state.origin
}

// Finish closes and joins transport before returning immutable diagnostic data.
func (o *ReadOperation) Finish() (ReadDiagnostics, error) {
	if o == nil || o.state == nil {
		return ReadDiagnostics{}, credprotect.ErrInvalid
	}
	s := o.state
	s.finishOnce.Do(func() {
		// Observe external cancellation before our own cleanup cancels work.
		if s.caller != nil {
			s.latch(s.caller.Err())
		}
		s.latch(s.budget.WorkContext().Err())
		s.mu.Lock()
		s.finishing = true
		s.mu.Unlock()
		s.budget.FinishWork()
		s.cancel()
		_ = s.closeTransport()
		s.tasks.Wait()
		s.mu.Lock()
		if s.request.Kind == ScanRead {
			s.scanLedger.fill(&s.diagnostic)
		}
		s.diagnostic.CompletedAt = time.Now().UTC()
		s.finished = true
		s.mu.Unlock()
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	return copyReadDiagnostics(s.diagnostic), s.cause
}

// Record consumes only the original remaining allowance after work has joined.
func (o *ReadOperation) Record(fn func(context.Context) error) error {
	if o == nil || o.state == nil {
		return credprotect.ErrInvalid
	}
	s := o.state
	s.mu.Lock()
	allowed := s.finished && !s.closed
	s.mu.Unlock()
	if !allowed {
		return credprotect.ErrInvalid
	}
	return s.budget.Record(fn)
}

// Close releases budget resources after final recording. It is idempotent.
func (o *ReadOperation) Close() error {
	if o == nil || o.state == nil {
		return nil
	}
	s := o.state
	_, err := o.Finish()
	s.closeOnce.Do(func() { s.mu.Lock(); s.closed = true; s.mu.Unlock(); s.stopCaller(); s.budget.Close() })
	return err
}

// Request returns identity metadata only, never execution or admission authority.
func (o *ReadOperation) Request() ReadRequest {
	if o == nil || o.state == nil {
		return ReadRequest{}
	}
	return o.state.request
}

// UsesObservationStore checks the trusted composition without exposing authority.
func (c *ReadCoordinator) UsesObservationStore(store *credprotect.Store) bool {
	return c != nil && c.state != nil && store != nil && c.state.deps.Store == store
}

// readContext joins caller cancellation while preserving the earlier deadline.
// A cancellation callback must not race a deadline and erase its identity.
func readContext(parent, caller context.Context) (context.Context, context.CancelFunc, func() bool) {
	var work context.Context
	var cancel context.CancelFunc
	if deadline, ok := caller.Deadline(); ok {
		work, cancel = context.WithDeadline(parent, deadline)
	} else {
		work, cancel = context.WithCancel(parent)
	}
	stop := context.AfterFunc(caller, func() {
		if caller.Err() != context.DeadlineExceeded {
			cancel()
		}
	})
	return work, cancel, stop
}
