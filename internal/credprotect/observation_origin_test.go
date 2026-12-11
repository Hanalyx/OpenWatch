//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-110
func TestObservationOriginRevisionBarrier(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		for _, change := range []string{"unchanged", "endpoint", "username", "credential", "aba", "deleted"} {
			t.Run(change, func(t *testing.T) {
				f := newFixture(t)
				ctx := context.Background()
				h, c := f.host(), f.cred("observer")
				o, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, CredentialID: c, Consumer: ObservationDiscovery})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = json.Marshal(o); err == nil {
					t.Fatal("origin serialized")
				}
				err = nil
				switch change {
				case "endpoint":
					_, err = f.pool.Exec(ctx, `UPDATE hosts SET ip_address='192.0.2.11' WHERE id=$1`, h)
				case "username":
					_, err = f.pool.Exec(ctx, `UPDATE hosts SET username='other' WHERE id=$1`, h)
				case "credential":
					_, err = f.pool.Exec(ctx, `UPDATE credentials SET username='other' WHERE id=$1`, c)
				case "aba":
					_, err = f.pool.Exec(ctx, `UPDATE hosts SET ip_address='192.0.2.11' WHERE id=$1`, h)
					if err == nil {
						_, err = f.pool.Exec(ctx, `UPDATE hosts SET ip_address='192.0.2.10' WHERE id=$1`, h)
					}
				case "deleted":
					_, err = f.pool.Exec(ctx, `UPDATE hosts SET deleted_at=now() WHERE id=$1`, h)
				}
				if err != nil {
					t.Fatal(err)
				}
				called := false
				err = f.store.WithObservationWrite(ctx, o, func(w ObservationWrite) error {
					called = true
					if w.AccountValid() != (change == "unchanged") {
						t.Fatalf("wrong account validity after %s", change)
					}
					if w.EndpointValid() != (change == "unchanged" || change == "credential") {
						t.Fatalf("wrong endpoint validity after %s", change)
					}
					return nil
				})
				if err != nil || !called {
					t.Fatal("save validation", err)
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-110
func TestObservationOriginGenerationAndGuards(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		h := f.host()
		var mu sync.Mutex
		seen := map[int64]bool{}
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				o, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, Consumer: ObservationBanner})
				if err != nil {
					t.Error(err)
					return
				}
				err = f.store.WithObservationWrite(ctx, o, func(w ObservationWrite) error {
					mu.Lock()
					defer mu.Unlock()
					if seen[w.Generation()] {
						t.Error("repeated generation")
					}
					seen[w.Generation()] = true
					return nil
				})
				if err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if len(seen) != 8 {
			t.Fatal(seen)
		}
		for _, stmt := range []string{`DELETE FROM host_observation_heads WHERE host_id=$1`, `UPDATE host_observation_heads SET generation=0 WHERE host_id=$1`, `UPDATE host_observation_heads SET host_id=$2 WHERE host_id=$1`} {
			var err error
			if stmt == `UPDATE host_observation_heads SET host_id=$2 WHERE host_id=$1` {
				_, err = f.pool.Exec(ctx, stmt, h, uuid.New())
			} else {
				_, err = f.pool.Exec(ctx, stmt, h)
			}
			if err == nil {
				t.Fatal("guard allowed", stmt)
			}
		}
		if _, err := f.pool.Exec(ctx, `TRUNCATE host_observation_heads`); err == nil {
			t.Fatal("truncate allowed")
		}
		if err := f.store.WithObservationWrite(ctx, ObservationOrigin{}, func(ObservationWrite) error { t.Fatal("invalid origin ran callback"); return nil }); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-110
func TestObservationOriginCapabilityAndPinnedSelection(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		h, a, b := f.host(), f.cred("captured"), f.cred("other")
		if _, err := f.pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, a); err != nil {
			t.Fatal(err)
		}
		origin, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, Consumer: ObservationCollector})
		if err != nil {
			t.Fatal(err)
		}
		if origin.Provenance().CredentialID != a {
			t.Fatal("wrong initial selection")
		}
		if _, err = f.pool.Exec(ctx, `UPDATE credentials SET is_default=false WHERE id=$1`, a); err != nil {
			t.Fatal(err)
		}
		if _, err = f.pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, b); err != nil {
			t.Fatal(err)
		}
		called := false
		if err = f.store.WithObservationWrite(ctx, origin, func(w ObservationWrite) error {
			called = true
			if !w.AccountValid() || w.Provenance().CredentialID != a {
				t.Fatal("default selection relabeled the captured account")
			}
			return nil
		}); err != nil || !called {
			t.Fatal(err)
		}
		foreign := New(f.pool)
		if err = foreign.WithObservationWrite(ctx, origin, func(ObservationWrite) error { t.Fatal("foreign store accepted the handle"); return nil }); !errors.Is(err, ErrInvalid) {
			t.Fatal("foreign authority", err)
		}
		raw, err := json.Marshal(origin.Provenance())
		if err != nil {
			t.Fatal(err)
		}
		decoded := origin
		if err = json.Unmarshal(raw, &decoded); !errors.Is(err, ErrInvalid) {
			t.Fatal("provenance decoded into authority", err)
		}
		if err = f.store.WithObservationWrite(ctx, decoded, func(ObservationWrite) error { t.Fatal("decoded handle accepted"); return nil }); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
		if _, err = f.pool.Exec(ctx, `UPDATE credentials SET encrypted_password=decode('02','hex') WHERE id=$1`, a); err != nil {
			t.Fatal(err)
		}
		if err = f.store.WithObservationWrite(ctx, origin, func(w ObservationWrite) error {
			if w.AccountValid() || !w.EndpointValid() {
				t.Fatal("captured secret edit was missed or invalidated the endpoint")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
