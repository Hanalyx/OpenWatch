package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-60
func TestOwnedOverriddenKeyNoFallback(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-60", func(t *testing.T) {
		for _, override := range []bool{false, true} {
			t.Run("override-control", func(t *testing.T) {
				f := newProtectedFixture(t, "ops")
				listener, e := net.Listen("tcp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				host, portText, _ := net.SplitHostPort(listener.Addr().String())
				port, _ := strconv.Atoi(portText)
				_, password, e := f.stage(t, host, port, activePassword("ops", "right"), SecretKindPassword)
				if e != nil {
					t.Fatal(e)
				}
				attemptSeedActive(t, f, password)
				key, _ := keyCred(t, "")
				method := credential.AuthBoth
				if _, e = credential.NewService(f.pool).Update(context.Background(), credential.UpdateParams{ID: f.credID, AuthMethod: &method, PrivateKey: &key.PrivateKey}); e != nil {
					t.Fatal(e)
				}
				_, hostKey, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				signer, e := cryptossh.NewSignerFromKey(hostKey)
				if e != nil {
					t.Fatal(e)
				}
				var mu sync.Mutex
				var rawConnections []net.Conn
				tcp, writes, banners := 0, 0, 0
				cfg := &cryptossh.ServerConfig{PasswordCallback: func(_ cryptossh.ConnMetadata, p []byte) (*cryptossh.Permissions, error) {
					mu.Lock()
					writes++
					mu.Unlock()
					return &cryptossh.Permissions{}, nil
				}, BannerCallback: func(cryptossh.ConnMetadata) string {
					mu.Lock()
					banners++
					first := banners == 1
					mu.Unlock()
					if override && first {
						var id uuid.UUID
						if e := f.pool.QueryRow(context.Background(), `SELECT id FROM credprotect_submissions WHERE slot_held AND stage='ssh' AND secret_kind='key'`).Scan(&id); e != nil {
							t.Error(e)
						} else if e = f.store.Override(context.Background(), id, f.userID, "key completion risk override", true); e != nil {
							t.Error(e)
						}
					}
					return ""
				}}
				cfg.AddHostKey(signer)
				var handlers sync.WaitGroup
				acceptDone := make(chan struct{})
				go func() {
					defer close(acceptDone)
					for {
						raw, e := listener.Accept()
						if e != nil {
							return
						}
						mu.Lock()
						tcp++
						rawConnections = append(rawConnections, raw)
						mu.Unlock()
						handlers.Add(1)
						go func() {
							defer handlers.Done()
							defer raw.Close()
							conn, channels, requests, e := cryptossh.NewServerConn(raw, cfg)
							if e != nil {
								return
							}
							defer conn.Close()
							go cryptossh.DiscardRequests(requests)
							for ch := range channels {
								_ = ch.Reject(cryptossh.Prohibited, "no commands in key fixture")
							}
						}()
					}
				}()
				t.Cleanup(func() {
					_ = listener.Close()
					<-acceptDone
					mu.Lock()
					for _, raw := range rawConnections {
						_ = raw.Close()
					}
					mu.Unlock()
					handlers.Wait()
				})
				c, e := NewProtectedConnector(context.Background(), connectorDeps(f))
				if e != nil {
					t.Fatal(e)
				}
				w, _ := credprotect.NewReadWindow(context.Background())
				client, r, e := c.Connect(context.Background(), connectorRequest(f, KeyThenActivePassword), w)
				if client != nil {
					defer client.Close()
				}
				mu.Lock()
				calls, pw := tcp, writes
				mu.Unlock()
				if override {
					if e == nil || client != nil || calls != 1 || pw != 0 || len(r.Attempts) != 1 {
						t.Fatalf("overridden key fell back: tcp=%d passwords=%d legs=%d err=%v", calls, pw, len(r.Attempts), e)
					}
					a := r.Attempts[0].Result
					if !a.Settled.Overridden || !a.Settled.Released || a.Settled.Late || a.Outcome != credprotect.OutcomeNotSubmitted {
						t.Fatalf("key counterexample lost: %+v", a)
					}
				} else if e != nil || client == nil || calls != 2 || pw != 1 || len(r.Attempts) != 2 {
					t.Fatalf("non-overridden key control refused: tcp=%d passwords=%d legs=%d err=%v", calls, pw, len(r.Attempts), e)
				}
			})
		}
	})
}
