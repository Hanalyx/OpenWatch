package ssh

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// scanReadLimits are within the scan ceiling for every case below.
var scanReadLimits = ExecutionLimits{TimeoutMillis: 30000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}

// @spec system-kensa-executor
// @ac AC-42
// Only a client connected through ConnectInventory with a kensa_scan origin,
// General use and a read budget may run a scan read. Every other client is
// refused before it takes the lease, and stays usable.
func TestRunScanReadRefusesNonScanClients(t *testing.T) {
	t.Run("system-kensa-executor/AC-42", func(t *testing.T) {
		type connect func(t *testing.T, f *protectedFixture, origin credprotect.ObservationOrigin) *ProtectedClient
		inventory := func(use ConnectionUse) connect {
			return func(t *testing.T, f *protectedFixture, origin credprotect.ObservationOrigin) *ProtectedClient {
				ctx := context.Background()
				c, e := NewProtectedConnector(ctx, connectorDeps(f))
				if e != nil {
					t.Fatal(e)
				}
				b, e := credprotect.NewReadBudget(ctx, time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(b.Close)
				client, _, e := c.ConnectInventory(ctx, InventoryConnectRequest{Origin: origin, Use: use, HandshakeTimeout: time.Second}, b)
				if e != nil {
					t.Fatal(e)
				}
				return client
			}
		}
		mutation := func(t *testing.T, f *protectedFixture, origin credprotect.ObservationOrigin) *ProtectedClient {
			ctx := context.Background()
			c, e := NewProtectedConnector(ctx, connectorDeps(f))
			if e != nil {
				t.Fatal(e)
			}
			b, e := credprotect.NewMutationBudget(ctx, 5*time.Minute)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(b.Close)
			client, _, e := c.ConnectMutation(ctx, MutationConnectRequest{Origin: origin, HandshakeTimeout: time.Second}, b)
			if e != nil {
				t.Fatal(e)
			}
			return client
		}
		for _, tc := range []struct {
			consumer credprotect.ObservationConsumer
			connect  connect
			scan     bool
		}{
			{credprotect.ObservationKensaScan, inventory(General), true},
			{credprotect.ObservationKensaPreview, inventory(General), false},
			{credprotect.ObservationCollector, inventory(General), false},
			{credprotect.ObservationDiscovery, inventory(General), false},
			{credprotect.ObservationScheduled, inventory(Liveness), false},
			{credprotect.ObservationKensaApply, mutation, false},
			{credprotect.ObservationKensaRollback, mutation, false},
		} {
			t.Run(string(tc.consumer), func(t *testing.T) {
				f, _, _, _ := attemptProbe(t)
				origin, e := f.store.CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: tc.consumer})
				if e != nil {
					t.Fatal(e)
				}
				client := tc.connect(t, f, origin)
				defer client.Close()
				if client.scanRead != tc.scan {
					t.Fatalf("scan admission on a %s client: %v", tc.consumer, client.scanRead)
				}
				if tc.scan {
					return
				}
				for _, mode := range []ScanReadMode{ScanReadRoot, ScanReadCachedSudo} {
					r, e := client.RunScanRead(context.Background(), mode, []byte("cat /etc/os-release"), scanReadLimits, credprotect.AdmissionWindow{})
					if !errors.Is(e, credprotect.ErrInvalid) || r.Execution != ExecutionNotStarted {
						t.Fatalf("%s client ran a scan read: %v %v", tc.consumer, r.Execution, e)
					}
				}
				if tc.consumer == credprotect.ObservationKensaApply || tc.consumer == credprotect.ObservationKensaRollback {
					// A forged grant on a mutation client still refuses: its
					// budget is a mutation budget, not a read budget.
					client.scanRead = true
					for _, mode := range []ScanReadMode{ScanReadRoot, ScanReadCachedSudo} {
						r, e := client.RunScanRead(context.Background(), mode, []byte("cat /etc/os-release"), scanReadLimits, credprotect.AdmissionWindow{})
						if !errors.Is(e, credprotect.ErrInvalid) || r.Execution != ExecutionNotStarted {
							t.Fatalf("%s client with a forged grant ran a scan read: %v %v", tc.consumer, r.Execution, e)
						}
					}
				}
			})
		}
	})
}

// @spec system-kensa-executor
// @ac AC-42
// A scan client still refuses inputs outside the scan shape before the lease.
func TestRunScanReadRefusesMalformedInput(t *testing.T) {
	t.Run("system-kensa-executor/AC-42", func(t *testing.T) {
		f, _, _, _ := attemptProbe(t)
		ctx := context.Background()
		origin, e := f.store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: credprotect.ObservationKensaScan})
		if e != nil {
			t.Fatal(e)
		}
		c, e := NewProtectedConnector(ctx, connectorDeps(f))
		if e != nil {
			t.Fatal(e)
		}
		b, e := credprotect.NewReadBudget(ctx, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		client, _, e := c.ConnectInventory(ctx, InventoryConnectRequest{Origin: origin, Use: General, HandshakeTimeout: time.Second}, b)
		if e != nil {
			t.Fatal(e)
		}
		defer client.Close()
		if !client.scanRead {
			t.Fatal("kensa_scan client lacks scan admission")
		}
		for name, tc := range map[string]struct {
			mode  ScanReadMode
			input []byte
		}{
			"empty":        {ScanReadRoot, nil},
			"nul":          {ScanReadRoot, []byte("cat\x00/etc/shadow")},
			"too long":     {ScanReadCachedSudo, []byte(strings.Repeat("a", 64<<10+1))},
			"invalid utf8": {ScanReadRoot, []byte{0xff, 0xfe}},
			"zero mode":    {0, []byte("true")},
			"unknown mode": {ScanReadCachedSudo + 1, []byte("true")},
		} {
			r, e := client.RunScanRead(ctx, tc.mode, tc.input, scanReadLimits, credprotect.AdmissionWindow{})
			if !errors.Is(e, credprotect.ErrInvalid) || r.Execution != ExecutionNotStarted {
				t.Fatalf("%s: malformed scan input accepted: %v %v", name, r.Execution, e)
			}
		}
	})
}
