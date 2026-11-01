package ssh

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// pendingDeadline models the interval before a parent's deadline timer publishes
// Err. The dialer still has the deadline and can return its timeout first.
type pendingDeadline struct {
	context.Context
	end time.Time
}

func (c pendingDeadline) Deadline() (time.Time, bool) { return c.end, true }

// @spec system-credential-protection
// @ac AC-103
func TestOwnedTCPDeadlineBeforeContextError(t *testing.T) {
	t.Run("system-credential-protection/AC-103", func(t *testing.T) {
		for _, mode := range []string{"owner-deadline", "transport-deadline", "early-network-timeout", "legacy"} {
			t.Run(mode, func(t *testing.T) {
				ownerEnd := time.Now().Add(50 * time.Millisecond)
				dialLimit := 200 * time.Millisecond
				if mode == "transport-deadline" || mode == "early-network-timeout" {
					ownerEnd = time.Now().Add(time.Second)
				}
				if mode == "transport-deadline" {
					dialLimit = 20 * time.Millisecond
				}
				ctx := pendingDeadline{Context: context.Background(), end: ownerEnd}
				budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				defer budget.Close()
				window, err := budget.Window()
				if err != nil {
					t.Fatal(err)
				}
				g := &gate{cred: &credential.Credential{Username: "ops"}, opts: ProtectedOptions{Timeout: dialLimit}, window: &window}
				if mode == "legacy" {
					g.window = nil
				}
				saved := netDial
				t.Cleanup(func() { netDial = saved })
				netDial = func(dctx context.Context, _, _ string) (net.Conn, error) {
					if mode != "early-network-timeout" {
						end, _ := dctx.Deadline()
						time.Sleep(max(0, time.Until(end)) + 5*time.Millisecond)
					}
					return nil, os.ErrDeadlineExceeded
				}
				_, err = g.dial(ctx, "127.0.0.1", 22)
				if !errors.Is(err, ErrDialTimeout) {
					t.Fatalf("lost transport timeout: %v", err)
				}
				if ctx.Err() != nil {
					t.Fatal("fixture did not hold the parent error pending")
				}
				want := mode == "owner-deadline"
				if errors.Is(err, context.DeadlineExceeded) != want {
					t.Fatalf("owner deadline identity=%t want=%t error=%v", errors.Is(err, context.DeadlineExceeded), want, err)
				}
			})
		}
	})
}
