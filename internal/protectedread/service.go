// Package protectedread composes sealed inventory origins with owned SSH reads.
// It exposes neither credentials nor caller-selected commands or transports.
package protectedread

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
)

// Consumer identifies a fixed inventory command family.
type Consumer uint8

const (
	Discovery Consumer = iota + 1
	Collector
	Liveness
)

func (c Consumer) name() string {
	switch c {
	case Discovery:
		return "discovery"
	case Collector:
		return "collector"
	case Liveness:
		return "liveness"
	}
	return ""
}
func (c Consumer) origin() credprotect.ObservationConsumer {
	switch c {
	case Discovery:
		return credprotect.ObservationDiscovery
	case Collector:
		return credprotect.ObservationCollector
	case Liveness:
		return credprotect.ObservationScheduled
	}
	return ""
}

// PolicyReader provides the existing password-sudo kill switch.
type PolicyReader interface {
	LoadSecurity(context.Context) (systemconfig.SecurityConfig, error)
}

// Dependencies are supplied once by trusted process composition.
type Dependencies struct {
	Process      *credprotect.Process
	Observations *credprotect.Store
	KnownHosts   owssh.KnownHostsStore
	HostKeyMode  owssh.Mode
	Policy       PolicyReader
}

// Request binds the coordinator's origin and budget to one consumer operation.
type Request struct {
	Origin         credprotect.ObservationOrigin
	Consumer       Consumer
	NetworkTimeout time.Duration
	Budget         *credprotect.ReadBudget
}

// Service retains process dependencies but no connection or per-host state.
type Service struct{ deps Dependencies }

// Operation owns a single protected connection and the original request.
type Operation struct {
	client         *owssh.ProtectedClient
	request        Request
	policy         PolicyReader
	gate           chan struct{}
	done           chan struct{}
	closeOnce      sync.Once
	closeErr       error
	uidKnown, root bool
	hintsMu        sync.Mutex
	hints          connprofile.Profile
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

// New validates composition even when the process's admission is degraded.
func New(d Dependencies) (*Service, error) {
	if d.Process == nil || d.Observations == nil || d.Observations != d.Process.Observations() || absent(d.KnownHosts) || absent(d.Policy) || (d.HostKeyMode != owssh.ModeStrict && d.HostKeyMode != owssh.ModeTOFU) {
		return nil, credprotect.ErrInvalid
	}
	return &Service{deps: d}, nil
}

// Begin preserves login evidence on every exit and never substitutes an origin.
func (s *Service) Begin(ctx context.Context, r Request) (*Operation, owssh.ConnectReport, error) {
	var report owssh.ConnectReport
	if s == nil || ctx == nil || r.Budget == nil || r.Consumer.name() == "" || r.Origin.Consumer() != r.Consumer.origin() || r.NetworkTimeout <= 0 || r.NetworkTimeout > 30*time.Second {
		return nil, report, credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, credprotect.ErrInvalid, nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, report, credprotect.NewAttemptFailure(credprotect.FailureCanceled, err, nil)
	}
	admission, err := s.deps.Process.Admission()
	if err != nil {
		return nil, report, credprotect.NewAttemptFailure(credprotect.FailureProtectionUnavailable, err, nil)
	}
	// Both the process and origin must refer to the exact issuing Store instance.
	if admission.Store != s.deps.Observations {
		return nil, report, credprotect.ErrInvalid
	}
	if _, err = admission.Store.ObservationAccount(r.Origin); err != nil {
		return nil, report, credprotect.NewAttemptFailure(credprotect.RefusalReason(err), err, nil)
	}
	work, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.Budget.WorkContext(), cancel)
	defer func() { stop(); cancel() }()
	connector, err := owssh.NewProtectedConnector(work, owssh.ProtectedDependencies{Store: admission.Store, Owner: admission.Owner, Keyrings: admission.Keyrings, KnownHosts: s.deps.KnownHosts, HostKeyMode: s.deps.HostKeyMode, Retry: admission.Retry})
	if err != nil {
		return nil, report, err
	}
	use := owssh.General
	if r.Consumer == Liveness {
		use = owssh.Liveness
	}
	client, report, err := connector.ConnectInventory(work, owssh.InventoryConnectRequest{Origin: r.Origin, Use: use, HandshakeTimeout: min(r.NetworkTimeout, 10*time.Second)}, r.Budget)
	if err != nil {
		return nil, report, err
	}
	op := &Operation{client: client, request: r, policy: s.deps.Policy, gate: make(chan struct{}, 1), done: make(chan struct{})}
	for _, attempt := range report.Attempts {
		r := attempt.Result
		if attempt.Failure != nil || r.Outcome != credprotect.OutcomeVerified || !r.Settled.Released || r.Settled.Late || r.Settled.Overridden {
			continue
		}
		switch attempt.SecretKind {
		case credprotect.SecretKey:
			op.hints.SSHAuthMethod = connprofile.AuthKey
		case credprotect.SecretPassword:
			op.hints.SSHAuthMethod = connprofile.AuthPassword
		}
	}
	op.gate <- struct{}{}
	return op, report, nil
}

// Close cancels transport use. Coordinators join reads before final recording.
func (o *Operation) Close() error {
	if o == nil || o.client == nil {
		return nil
	}
	o.closeOnce.Do(func() {
		if o.done != nil {
			close(o.done)
		}
		o.closeErr = o.client.Close()
	})
	return o.closeErr
}

// Reason exposes a stable safe category while callers retain the original error.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	var failure *credprotect.AttemptFailure
	if errors.As(err, &failure) {
		return string(failure.Reason)
	}
	switch {
	case errors.Is(err, owssh.ErrNotRecorded):
		return string(credprotect.FailureNotRecorded)
	case errors.Is(err, owssh.ErrSudoPasswordRequired):
		return string(credprotect.FailureSudoPasswordRequired)
	case errors.Is(err, owssh.ErrSudoRefused):
		return string(credprotect.FailureSudoRefused)
	case errors.Is(err, owssh.ErrExecutionNotEstablished):
		return string(credprotect.FailureExecutionNotEstablished)
	case errors.Is(err, owssh.ErrManifest), errors.Is(err, owssh.ErrInvalidInvocation), errors.Is(err, owssh.ErrUnsupportedInvocation):
		return string(credprotect.FailurePolicyRefused)
	}
	return string(credprotect.RefusalReason(err))
}

// Hints returns only established diagnostic observations from this operation.
// The coordinator must save them through the original observation transaction.
func (o *Operation) Hints() connprofile.Profile {
	if o == nil {
		return connprofile.Profile{}
	}
	o.hintsMu.Lock()
	defer o.hintsMu.Unlock()
	return o.hints
}
func (o *Operation) sudoHint(mode connprofile.SudoMode) {
	o.hintsMu.Lock()
	defer o.hintsMu.Unlock()
	o.hints.SudoMode = mode
}
