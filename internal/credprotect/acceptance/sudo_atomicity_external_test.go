//go:build openwatch_adapter_fixture

package acceptance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

type atomicRecordingProtection struct {
	*cp.Store
	settler  *cp.Store
	reserved chan uuid.UUID
	before   func()
	calls    int
}

func (p *atomicRecordingProtection) Reserve(ctx context.Context, request cp.Request) (cp.Submission, error) {
	sub, err := p.Store.Reserve(ctx, request)
	if err == nil {
		p.reserved <- sub.ID
	}
	return sub, err
}

func (p *atomicRecordingProtection) Settle(ctx context.Context, id uuid.UUID, outcome cp.Outcome) (cp.Result, error) {
	p.calls++
	p.before()
	return p.settler.Settle(ctx, id, outcome)
}

// @spec system-credential-protection
// @ac AC-90
func TestSudoAtomicRecordingFailureClosesTransport(t *testing.T) {
	t.Run("system-credential-protection/AC-90", func(t *testing.T) {
		for _, fault := range []string{"control", "write", "commit-rollback", "commit-lost-ack"} {
			t.Run(fault, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				host, portText, err := net.SplitHostPort(listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				port, err := strconv.Atoi(portText)
				if err != nil {
					t.Fatal(err)
				}
				f := cp.NewSudoTransportFixture(t, host, port)
				reserved := make(chan uuid.UUID, 1)
				var launches, writes atomic.Int32
				var submission uuid.UUID
				serverErrors := make(chan error, 1)
				_, key, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				signer, err := cryptossh.NewSignerFromKey(key)
				if err != nil {
					t.Fatal(err)
				}
				server := &gossh.Server{HostSigners: []gossh.Signer{signer}, PasswordHandler: func(gossh.Context, string) bool { return true },
					Handler: func(remote gossh.Session) {
						launches.Add(1)
						submission = <-reserved
						prompt := regexp.MustCompile(`OWPROMPT-[0-9a-f]{32}:`).FindString(remote.RawCommand())
						if prompt == "" {
							serverErrors <- errors.New("missing verification prompt")
							_ = remote.Exit(1)
							return
						}
						_, _ = io.WriteString(remote.Stderr(), prompt)
						data, err := io.ReadAll(remote)
						if err != nil || len(data) == 0 {
							serverErrors <- errors.New("verification did not receive one password")
							_ = remote.Exit(1)
							return
						}
						writes.Add(1)
						var identity uuid.UUID
						if err = f.Pool.QueryRow(ctx, `SELECT identity_id FROM credprotect_submissions WHERE id=$1`, submission).Scan(&identity); err == nil {
							_, err = f.Store.Pause(ctx, identity, "preserve protection on recording failure")
						}
						serverErrors <- err
						_ = remote.Exit(0)
					}}
				done := make(chan struct{})
				go func() { defer close(done); _ = server.Serve(listener) }()
				t.Cleanup(func() { _ = server.Close(); _ = listener.Close(); <-done })
				client, err := cryptossh.Dial("tcp", listener.Addr().String(), &cryptossh.ClientConfig{User: "ops",
					Auth: []cryptossh.AuthMethod{cryptossh.Password("ssh-fixture")}, HostKeyCallback: cryptossh.FixedHostKey(signer.PublicKey())})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = client.Close() }()
				protection := &atomicRecordingProtection{Store: f.Store, settler: f.Store, reserved: reserved}
				if fault == "commit-rollback" || fault == "commit-lost-ack" {
					protection.settler = f.CommitFault(fault == "commit-lost-ack")
				}
				var before map[string][32]byte
				protection.before = func() {
					// Prove the connection is healthy immediately before recording.
					// A protocol abort must not mask a missing close on Settle failure.
					if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
						t.Fatal("transport already closed before recording", err)
					}
					before = f.Snapshot()
				}
				session, err := owssh.NewSudoSession(ctx, client, f.Account, owssh.SudoSessionDependencies{
					Protection: protection, Owner: f.Owner, Profiles: owssh.NewStoredSudoProfiles(f.Store)})
				if err != nil {
					t.Fatal(err)
				}
				invocation, err := session.ResolveVerification(ctx, owssh.ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096})
				if err != nil {
					t.Fatal(err)
				}
				descriptor, err := owssh.DescribeSudoVerification(invocation)
				if err != nil {
					t.Fatal(err)
				}
				f.Issue(descriptor)
				if fault == "write" {
					if _, err := f.Pool.Exec(ctx, `CREATE FUNCTION ac90_transport_fault() RETURNS trigger LANGUAGE plpgsql AS
						'BEGIN RAISE EXCEPTION ''AC90 transport recording fault''; END'; CREATE TRIGGER aa_ac90_transport_fault
						BEFORE UPDATE ON credprotect_submissions FOR EACH ROW WHEN (NEW.outcome IS DISTINCT FROM OLD.outcome)
						EXECUTE FUNCTION ac90_transport_fault()`); err != nil {
						t.Fatal(err)
					}
				}
				result, err := session.Verify(ctx, invocation, f.Authentication)
				if serverErr := <-serverErrors; serverErr != nil {
					t.Fatal(serverErr)
				}
				if result.Attempt.Outcome != cp.OutcomeVerified || !result.PasswordSent || launches.Load() != 1 || writes.Load() != 1 || protection.calls != 1 {
					t.Fatal("recording test did not reach one complete verification and settlement")
				}
				if fault == "control" {
					if err != nil {
						t.Fatal("normal recording control", err)
					}
					if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
						t.Fatal("normal recording unnecessarily closed transport", err)
					}
				} else {
					if !errors.Is(err, owssh.ErrNotRecorded) || !reflect.DeepEqual(result.Attempt.Settled, cp.Result{}) {
						t.Fatalf("recording failure did not return ErrNotRecorded: %v", err)
					}
					closed := make(chan struct{})
					go func() { _ = client.Wait(); close(closed) }()
					select {
					case <-closed:
					case <-time.After(time.Second):
						t.Fatal("recording failure left owned connection reusable")
					}
					if remote, err := client.NewSession(); err == nil {
						_ = remote.Close()
						t.Fatal("recording failure allowed another command channel")
					}
				}
				committed := fault == "control" || fault == "commit-lost-ack"
				after := f.Snapshot()
				for table, digest := range before {
					if committed && table == "credprotect_submissions" {
						continue
					}
					if after[table] != digest {
						t.Fatalf("recording failure changed protection or partial state: %s", table)
					}
				}
				if fault == "write" {
					if _, err := f.Pool.Exec(ctx, `DROP TRIGGER aa_ac90_transport_fault ON credprotect_submissions`); err != nil {
						t.Fatal(err)
					}
				}
				retry, err := f.Store.Settle(ctx, submission, cp.OutcomeVerified)
				if err != nil || retry.Duplicate != committed {
					t.Fatalf("recording retry duplicate=%v committed=%v error=%v", retry.Duplicate, committed, err)
				}
				if launches.Load() != 1 || writes.Load() != 1 || protection.calls != 1 {
					t.Fatal("settlement retry repeated transport")
				}
			})
		}
	})
}
