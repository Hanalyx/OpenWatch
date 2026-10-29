package ssh

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-host-discovery
// @ac AC-31
func TestDiscoveryTransportCauseClassification(t *testing.T) {
	t.Run("system-host-discovery/AC-31", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			cause error
			want  bool
		}{
			{"connect", ErrConnect, true}, {"dial-timeout", errors.Join(ErrDialTimeout, context.DeadlineExceeded), true},
			{"session-eof", errors.Join(ErrExecutionNotEstablished, io.EOF), true},
			{"missing-status", errors.Join(ErrExecutionNotEstablished, &cryptossh.ExitMissingError{}), true},
			{"command-timeout", errors.Join(ErrExecutionNotEstablished, context.DeadlineExceeded), true},
			{"closed-connection", errors.Join(ErrExecutionNotEstablished, net.ErrClosed), true},
			{"cached-denial", ErrExecutionNotEstablished, false}, {"missing-profile", ErrSudoProfile, false},
			{"prelaunch-deadline", context.DeadlineExceeded, false},
			{"slot-wait", credprotect.NewAttemptFailure(credprotect.FailureSlotBusy, errors.Join(credprotect.ErrSlotBusy, context.DeadlineExceeded), nil), false},
			{"prompt-fence-timeout", errors.Join(ErrExecutionNotEstablished, ErrProtected, context.DeadlineExceeded), false},
			{"message-is-not-evidence", errors.New("EOF: network timeout: context deadline exceeded"), false},
			{"local-output-text", errors.Join(ErrExecutionNotEstablished, errors.New("EOF")), false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := TransportFailure(tc.cause); got != tc.want {
					t.Fatalf("transport=%v want %v", got, tc.want)
				}
			})
		}
	})
}
