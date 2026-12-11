// @spec system-http-server

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/config"
)

// writeCert generates a self-signed cert+key for a given CN and writes
// them to certPath / keyPath. Used to construct test fixtures inline.
func writeCert(t *testing.T, certPath, keyPath, cn string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, priv.Public(), priv)
	if err != nil {
		t.Fatalf("createcert: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	keyBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

// @ac AC-04
// AC-04: the server's certificate cache window is 5 seconds (C-09), and
// two calls within it return the same cached cert with no second file
// read: the files change between the calls and the second call does not
// see it.
func TestCertManager_CachesWithinWindow(t *testing.T) {
	t.Run("system-http-server/AC-04", func(t *testing.T) {

		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		writeCert(t, certPath, keyPath, "test-1")

		cfg := config.Defaults()
		cfg.Server.TLSCert = certPath
		cfg.Server.TLSKey = keyPath
		cm := New(cfg, nil).cm
		if cm.cacheTTL != 5*time.Second {
			t.Fatalf("the server's certificate cache window = %v, want 5s (C-09)", cm.cacheTTL)
		}

		first, err := cm.getCertificate(nil)
		if err != nil {
			t.Fatalf("first load: %v", err)
		}
		// Overwrite the file with a different cert — should NOT be picked up
		// while cache is fresh.
		writeCert(t, certPath, keyPath, "test-2")

		second, err := cm.getCertificate(nil)
		if err != nil {
			t.Fatalf("second load: %v", err)
		}
		if first != second {
			t.Error("cache window did not return cached cert; new file was read prematurely")
		}
		if cn := commonName(t, second); cn != "test-1" {
			t.Error("the second call's certificate is not the first file's (CN test-1)")
		}
	})
}

// @ac AC-05
// AC-05: After the cache TTL expires, the next call re-reads from disk.
func TestCertManager_RefreshesAfterTTL(t *testing.T) {
	t.Run("system-http-server/AC-05", func(t *testing.T) {

		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		writeCert(t, certPath, keyPath, "test-1")

		cm := newCertManager(certPath, keyPath)
		cm.cacheTTL = 50 * time.Millisecond

		first, err := cm.getCertificate(nil)
		if err != nil {
			t.Fatalf("first load: %v", err)
		}
		writeCert(t, certPath, keyPath, "test-2")
		time.Sleep(80 * time.Millisecond)

		second, err := cm.getCertificate(nil)
		if err != nil {
			t.Fatalf("second load: %v", err)
		}
		if first == second {
			t.Error("expected fresh cert after TTL; got cached pointer")
		}
		// The new cert is for test-2 (the rewritten file).
		if cn := commonName(t, second); cn != "test-2" {
			t.Error("the certificate after the window is not the rewritten file's (CN test-2)")
		}
	})
}

// @ac AC-06
// AC-06: replacing the cert and key files on disk makes the next handshake
// after the cache window present the new certificate. The handshakes go
// through the TLS config New builds, as an operator's rotation would.
func TestCertManager_HotReloadOnFileChange(t *testing.T) {
	t.Run("system-http-server/AC-06", func(t *testing.T) {

		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		writeCert(t, certPath, keyPath, "original")

		cfg := config.Defaults()
		cfg.Server.TLSCert = certPath
		cfg.Server.TLSKey = keyPath
		s := New(cfg, nil)
		s.cm.cacheTTL = 50 * time.Millisecond

		ln, err := tls.Listen("tcp", "127.0.0.1:0", s.srv.TLSConfig)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					_ = c.(*tls.Conn).Handshake()
					_ = c.Close()
				}()
			}
		}()
		handshakeCN := func() string {
			t.Helper()
			conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test-only self-signed cert
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer conn.Close()
			peers := conn.ConnectionState().PeerCertificates
			if len(peers) == 0 {
				t.Fatal("the handshake presented no certificate")
			}
			return peers[0].Subject.CommonName
		}

		if handshakeCN() != "original" {
			t.Fatal("the first handshake did not present the original certificate")
		}

		// Operator rotates the cert.
		writeCert(t, certPath, keyPath, "rotated")
		time.Sleep(80 * time.Millisecond)

		if handshakeCN() != "rotated" {
			t.Error("after rotation and the cache window, the handshake did not present the rotated certificate")
		}
	})
}

// @ac AC-07
// AC-07: GetCertificate returns an error and no certificate when the cert
// or key file is missing or malformed, including after an earlier good
// load once the cache window has passed: no stale-cache fallback.
func TestCertManager_ErrorsOnMissingFile(t *testing.T) {
	t.Run("system-http-server/AC-07", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(t *testing.T, certPath, keyPath string, cm *certManager)
		}{
			{"cert_missing", func(t *testing.T, certPath, keyPath string, _ *certManager) {
				writeCert(t, certPath, keyPath, "ac07")
				mustRemove(t, certPath)
			}},
			{"key_missing", func(t *testing.T, certPath, keyPath string, _ *certManager) {
				writeCert(t, certPath, keyPath, "ac07")
				mustRemove(t, keyPath)
			}},
			{"cert_malformed", func(t *testing.T, certPath, keyPath string, _ *certManager) {
				writeCert(t, certPath, keyPath, "ac07")
				mustWrite(t, certPath, "not a certificate\n")
			}},
			{"key_malformed", func(t *testing.T, certPath, keyPath string, _ *certManager) {
				writeCert(t, certPath, keyPath, "ac07")
				mustWrite(t, keyPath, "not a key\n")
			}},
			{"removed_after_a_good_load", func(t *testing.T, certPath, keyPath string, cm *certManager) {
				writeCert(t, certPath, keyPath, "ac07")
				if c, err := cm.getCertificate(nil); err != nil || c == nil {
					t.Fatalf("the first load failed: %v", err)
				}
				mustRemove(t, certPath)
				mustRemove(t, keyPath)
				time.Sleep(80 * time.Millisecond)
			}},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				dir := t.TempDir()
				certPath := filepath.Join(dir, "cert.pem")
				keyPath := filepath.Join(dir, "key.pem")
				cm := newCertManager(certPath, keyPath)
				cm.cacheTTL = 50 * time.Millisecond
				c.setup(t, certPath, keyPath, cm)

				cert, err := cm.getCertificate(nil)
				if err == nil {
					t.Error("GetCertificate returned no error")
				}
				if cert != nil {
					t.Error("GetCertificate returned a certificate alongside the failure")
				}
			})
		}
	})
}

// commonName returns the subject CN of a loaded certificate's leaf.
func commonName(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	if c == nil || len(c.Certificate) == 0 {
		t.Fatal("no certificate loaded")
	}
	parsed, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return parsed.Subject.CommonName
}

func mustRemove(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatalf("remove: %v", err)
	}
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}
