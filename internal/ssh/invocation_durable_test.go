package ssh

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-57
func TestLegacySudoRealStoreRefuses(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-57", func(t *testing.T) {
		var calls atomic.Int32
		s, f, p, _ := invocationSessionFixture(t, func(remote gossh.Session) { calls.Add(1); _ = remote.Exit(0) })
		c, err := p.TransportCredential()
		if err != nil {
			t.Fatal(err)
		}
		profile := &ValidatedSudoProfile{HostID: p.Account().HostID(), Username: p.Account().Username(), EvidenceID: "legacy assertion", ExpiresAt: time.Now().Add(time.Hour), PasswordTries: 1, MaxPAMFailures: 1, InvokingUser: true}
		r, err := ProtectedSudo(context.Background(), s.client, p.Account(), "", ProtectedSudoOptions{Mode: SudoVerifyPassword, Auth: ProtectedOptions{Protection: f.store, Kind: credprotect.KindVerification, Owner: f.owner}, PasswordAuthentication: p, Profile: profile})
		if !errors.Is(err, credprotect.ErrSudoProfileUnavailable) || r.Attempt.Reserved || r.Submitted || calls.Load() != 0 || c.Password == "" {
			t.Fatalf("legacy claims admitted: %v %+v", err, r)
		}
	})
}
