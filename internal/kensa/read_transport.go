package kensa

import (
	"context"
	"errors"
	"io/fs"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

type readFactory struct{ op *ReadOperation }
type readTransport struct{ op *ReadOperation }

func newReadFactory(o *ReadOperation) (*readFactory, error) {
	if o == nil || o.state == nil || o.state.owner == nil {
		return nil, credprotect.ErrInvalid
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.finishing || s.cause != nil || s.request.Kind != ScanRead && s.request.Kind != PreviewRead {
		return nil, credprotect.ErrInvalid
	}
	return &readFactory{op: o}, nil
}
func (o *ReadOperation) hostConfig() kensaapi.HostConfig {
	if o == nil || o.state == nil || o.state.owner == nil {
		return kensaapi.HostConfig{}
	}
	a, ok := o.state.origin.Account()
	if !ok {
		return kensaapi.HostConfig{}
	}
	ip, port := o.state.origin.Endpoint()
	return kensaapi.HostConfig{Hostname: ip.String(), Port: int(port), User: a.Username(), FleetID: o.state.request.HostID.String(), Sudo: true, StrictHostKeys: o.state.owner.deps.HostKeyMode == owssh.ModeStrict}
}
func (f *readFactory) Connect(ctx context.Context, h kensaapi.HostConfig) (kensaapi.Transport, error) {
	if f == nil || f.op == nil || f.op.state == nil || ctx == nil {
		return nil, credprotect.ErrInvalid
	}
	s := f.op.state
	refuse := func(e error) (kensaapi.Transport, error) { s.latch(e); return nil, e }
	want := f.op.hostConfig()
	if h.Hostname != want.Hostname || h.Port != want.Port || h.User != want.User || h.FleetID != want.FleetID || h.Sudo != want.Sudo || h.StrictHostKeys != want.StrictHostKeys || h.KeyPath != "" || h.Password != "" || h.SudoPassword != "" || len(h.Capabilities) != 0 {
		return refuse(credprotect.ErrInvalid)
	}
	s.mu.Lock()
	if s.connected || s.finishing || s.closed || s.transportClosed || s.cause != nil {
		s.mu.Unlock()
		return refuse(credprotect.ErrInvalid)
	}
	s.connected = true
	s.tasks.Add(1)
	s.mu.Unlock()
	defer s.tasks.Done()
	work, cancel, stop := readContext(s.work, ctx)
	defer func() { stop(); cancel() }()
	if e := ctx.Err(); e != nil {
		return refuse(e)
	}
	admission, e := s.owner.deps.Process.Admission()
	if e != nil {
		return refuse(e)
	}
	if admission.Store != s.owner.deps.Store {
		return refuse(credprotect.ErrInvalid)
	}
	connector, e := owssh.NewProtectedConnector(work, owssh.ProtectedDependencies{Store: admission.Store, Owner: admission.Owner, Keyrings: admission.Keyrings, KnownHosts: s.owner.deps.KnownHosts, HostKeyMode: s.owner.deps.HostKeyMode, Retry: admission.Retry})
	if e != nil {
		return refuse(e)
	}
	client, report, e := connector.ConnectInventory(work, owssh.InventoryConnectRequest{Origin: s.origin, Use: owssh.General, HandshakeTimeout: 10 * time.Second}, s.budget)
	s.mu.Lock()
	s.diagnostic.Attempts += int64(len(report.Attempts))
	for _, attempt := range report.Attempts {
		leg := readAttempt(attempt.Result, nil)
		if attempt.Failure != nil {
			leg.Reason = readReason(attempt.Failure)
		}
		s.diagnostic.Login = append(s.diagnostic.Login, leg)
		if attempt.SecretKind == credprotect.SecretPassword && attempt.Result.Method != "" {
			s.diagnostic.PasswordWrites++
		}
	}
	reject := s.finishing || s.closed || s.transportClosed || s.cause != nil
	if e == nil && !reject {
		s.client = client
	}
	s.mu.Unlock()
	if e != nil {
		return refuse(e)
	}
	if reject {
		closeErr := client.Close()
		return refuse(errors.Join(credprotect.ErrInvalid, closeErr))
	}
	return &readTransport{op: f.op}, nil
}
func (s *readOperationState) closeTransport() error {
	s.transportOnce.Do(func() {
		s.mu.Lock()
		s.transportClosed = true
		client := s.client
		s.mu.Unlock()
		s.cancel()
		if client != nil {
			s.transportCloseErr = client.Close()
			s.latch(s.transportCloseErr)
		}
	})
	return s.transportCloseErr
}
func (t *readTransport) Close() error {
	if t == nil || t.op == nil || t.op.state == nil {
		return nil
	}
	return t.op.state.closeTransport()
}
func (*readTransport) ControlChannelSensitive() bool { return false }
func (t *readTransport) refuse() error {
	e := credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, owssh.ErrUnsupportedInvocation, nil)
	if t != nil && t.op != nil && t.op.state != nil {
		t.op.state.latch(e)
	}
	return e
}
func (t *readTransport) Put(context.Context, string, string, fs.FileMode) error { return t.refuse() }
func (t *readTransport) Get(context.Context, string, string) error              { return t.refuse() }
