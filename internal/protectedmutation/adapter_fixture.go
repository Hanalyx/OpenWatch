//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
)

// AdapterFixtureMutationMode selects a fixed synthetic engine return. These
// modes do not represent native Kensa evidence or production command coverage.
type AdapterFixtureMutationMode uint8

const (
	AdapterFixtureMutationComplete AdapterFixtureMutationMode = iota + 1
	AdapterFixtureMutationPartialError
	AdapterFixtureMutationWait
	AdapterFixtureMutationTwoCommands
	// AdapterFixtureMutationStaged completes like Complete, with the one
	// transaction staged instead of committed.
	AdapterFixtureMutationStaged
)

// AdapterFixtureMutationBarrier coordinates only the two fixed commands.
// It grants no command selection or execution callback.
type AdapterFixtureMutationBarrier struct {
	FirstCommandDone      chan<- struct{}
	Continue              <-chan struct{}
	SecondCommandStarting chan<- struct{}
}

// NewAdapterFixtureMutationStore is absent from production builds. Only its
// fixed fixture identity is accepted; caller-provided catalog data is ignored.
func NewAdapterFixtureMutationStore(t testing.TB, d Dependencies) (*Store, error) {
	t.Helper()
	binding, _, e := ProductionCatalog()
	if e != nil {
		return nil, e
	}
	binding.Variant = "adapter-fixture/mutation/v1"
	binding.SHA256 = sha256.Sum256([]byte(binding.Variant))
	d.Catalog = binding
	s, e := New(d)
	if e != nil {
		return nil, e
	}
	s.state.catalogReady = true
	s.state.dependencyReady = true
	return s, nil
}

// NewAdapterFixtureMutationCoordinator delegates entry, login, commands,
// settlement and capture to real owners. It offers no caller-selected command,
// result, backend callback or runtime catalog registration.
func NewAdapterFixtureMutationCoordinator(t testing.TB, ctx context.Context, d MutationDependencies, mode AdapterFixtureMutationMode, barriers ...AdapterFixtureMutationBarrier) (*Coordinator, error) {
	t.Helper()
	if mode < AdapterFixtureMutationComplete || mode > AdapterFixtureMutationStaged {
		return nil, ErrInvalid
	}
	var barrier AdapterFixtureMutationBarrier
	if mode == AdapterFixtureMutationTwoCommands {
		if len(barriers) != 1 || barriers[0].FirstCommandDone == nil || barriers[0].Continue == nil || barriers[0].SecondCommandStarting == nil {
			return nil, ErrInvalid
		}
		barrier = barriers[0]
	} else if len(barriers) != 0 {
		return nil, ErrInvalid
	}
	c, e := NewCoordinator(ctx, d)
	if e != nil {
		return nil, e
	}
	selection, e := owssh.AdapterFixtureMutationSelection(t)
	if e != nil {
		return nil, e
	}
	c.state.prepare = func(o *Operation) error {
		if o.state.claim.Kind() != mutationjob.Apply || o.state.claim.state.payload.RuleID != "mutation-fixture" {
			return ErrCatalogUnavailable
		}
		return nil
	}
	c.state.configureClient = func(client *owssh.ProtectedClient) error {
		_, e := owssh.ConfigureAdapterFixtureMutationClient(t, client)
		return e
	}
	c.state.selectCommand = func(_ bool, input []byte) (owssh.ManifestSelection, owssh.ExecutionLimits, error) {
		if string(input) != "cat /etc/os-release" {
			return owssh.ManifestSelection{}, owssh.ExecutionLimits{}, ErrCatalogUnavailable
		}
		selected := selection
		selected.InputCommand = bytesCopy(selection.InputCommand)
		return selected, owssh.ExecutionLimits{TimeoutMillis: 30000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}, nil
	}
	c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
		factory, e := newMutationFactory(o)
		if e != nil {
			return nil, nil, e
		}
		transport, e := factory.Connect(ctx, o.hostConfig())
		if e != nil {
			return nil, nil, e
		}
		defer transport.Close()
		if _, e = transport.Run(ctx, "cat /etc/os-release"); e != nil {
			return nil, nil, e
		}
		result := &mutationresult.ApplyResult{HostID: o.HostID(), RuleID: "mutation-fixture", StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC(), Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "committed", Evidence: []byte(`{"synthetic_fixture":true}`)}}}
		switch mode {
		case AdapterFixtureMutationStaged:
			result.Transactions[0].Status = "staged"
			return result, nil, nil
		case AdapterFixtureMutationPartialError:
			return result, nil, errors.New("synthetic engine validation failure")
		case AdapterFixtureMutationTwoCommands:
			select {
			case barrier.FirstCommandDone <- struct{}{}:
			case <-ctx.Done():
				return result, nil, ctx.Err()
			}
			select {
			case <-barrier.Continue:
			case <-ctx.Done():
				return result, nil, ctx.Err()
			}
			select {
			case barrier.SecondCommandStarting <- struct{}{}:
			case <-ctx.Done():
				return result, nil, ctx.Err()
			}
			_, e := transport.Run(ctx, "cat /etc/os-release")
			return result, nil, e
		case AdapterFixtureMutationWait:
			<-ctx.Done()
			return result, nil, ctx.Err()
		default:
			return result, nil, nil
		}
	}
	return c, nil
}
