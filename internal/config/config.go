// Package config loads OpenWatch runtime configuration.
//
// Layering order (highest precedence first):
//  1. Command-line flags (stdlib flag)
//  2. Environment variables (OPENWATCH_<SECTION>_<KEY>)
//  3. TOML file (--config, default /etc/openwatch/openwatch.toml)
//  4. Built-in defaults (Defaults())
//
// See (archived) docs/stage_0_walking_skeleton.md Day 2 for the spec; Day 2 ships
// the layering machinery + check-config subcommand. Day 4 wires Server, Day
// 3 wires Database, Day 4 wires Logging.
package config

import (
	"fmt"
	"net/url"
	"strings"
)

// Config is the resolved runtime configuration.
type Config struct {
	Server   ServerConfig   `toml:"server"`
	Database DatabaseConfig `toml:"database"`
	Logging  LoggingConfig  `toml:"logging"`
	Identity IdentityConfig `toml:"identity"`
	Reports  ReportsConfig  `toml:"reports"`
	Kensa    KensaConfig    `toml:"kensa"`
}

// KensaConfig governs the Kensa remediation engine's evidence signing key
// (OW-106, spec system-kensa-evidence-key).
type KensaConfig struct {
	// EvidenceSigningKeyFile points at a PEM PKCS#8 Ed25519 private key,
	// mode 0600, that Kensa signs every remediation evidence envelope with.
	// KENSA_SIGNING_KEY in the environment takes precedence, so a key an
	// operator configured before OpenWatch provisioned one keeps signing.
	// With neither set, remediation is not wired: there is no fallback to a
	// generated key, whose signatures nobody could verify.
	EvidenceSigningKeyFile string `toml:"evidence_signing_key_file"`
	// EvidencePublicKeyDir holds <key id>.pub for every key OpenWatch has
	// signed evidence with. Operators copy it to an auditor's kensa verify
	// trust directory. Remediation is not wired unless it holds the public
	// key of the signing key.
	EvidencePublicKeyDir string `toml:"evidence_public_key_dir"`
}

// ReportsConfig governs report-snapshot signing.
type ReportsConfig struct {
	// SigningKeyFile points at a 32-byte raw Ed25519 seed (mode 0600)
	// used to sign report snapshots over their content address. Optional:
	// when empty, `openwatch serve` runs with an EPHEMERAL per-boot key
	// (development) and logs a warning; production MUST set a durable key
	// so signatures verify across restarts. Never stored in the DB.
	SigningKeyFile string `toml:"signing_key_file"`
}

// IdentityConfig holds paths to the at-rest cryptographic material the
// auth + credential surfaces need at boot. Both fields are required for
// any endpoint that issues JWTs (POST /auth/login) or encrypts secrets
// (POST /auth/mfa:enroll, POST /admin/credentials). Empty paths cause
// `openwatch serve` to fail with an explicit error — there is no silent
// fallback to ephemeral keys in production.
type IdentityConfig struct {
	// JWTPrivateKey points at a PEM-encoded RSA private key (PKCS#1 or
	// PKCS#8), >= 2048 bits. Mode 0600. Used to sign access + refresh
	// tokens.
	JWTPrivateKey string `toml:"jwt_private_key"`
	// CredentialKeyFile points at a 32-byte raw-binary AES-256 key.
	// Mode 0600. Encrypts MFA secrets and stored SSH credentials.
	CredentialKeyFile string `toml:"credential_key_file"`
}

// ServerConfig governs the HTTPS listener.
type ServerConfig struct {
	Listen  string `toml:"listen"`
	TLSCert string `toml:"tls_cert"`
	TLSKey  string `toml:"tls_key"`
	// ScanConcurrency is how many scan/job loops the in-process worker runs
	// at once. The PostgreSQL queue (SKIP LOCKED) and the per-host advisory
	// lock make concurrent draining safe; this only bounds the fan-out. Set
	// to 1 to restore strictly-serial draining. Default 4.
	ScanConcurrency int `toml:"scan_concurrency"`
}

// DatabaseConfig governs the PostgreSQL connection.
type DatabaseConfig struct {
	DSN            string `toml:"dsn"`
	MaxConnections int    `toml:"max_connections"`
}

// LoggingConfig governs the structured logger.
type LoggingConfig struct {
	Level  string `toml:"level"`
	Format string `toml:"format"`
}

// Defaults returns the built-in default configuration. Defaults are the
// lowest layer; every other source overrides on top.
func Defaults() *Config {
	return &Config{
		Server: ServerConfig{
			Listen:          "0.0.0.0:8443",
			TLSCert:         "/etc/openwatch/tls/cert.pem",
			TLSKey:          "/etc/openwatch/tls/key.pem",
			ScanConcurrency: 4,
		},
		Database: DatabaseConfig{
			DSN:            "postgres://openwatch@localhost/openwatch?sslmode=disable",
			MaxConnections: 25,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		Identity: IdentityConfig{
			JWTPrivateKey:     "/etc/openwatch/keys/jwt_private.pem",
			CredentialKeyFile: "/etc/openwatch/keys/credential.key",
		},
		Kensa: KensaConfig{
			EvidenceSigningKeyFile: "/etc/openwatch/keys/kensa-evidence.key",
			EvidencePublicKeyDir:   "/etc/openwatch/keys/kensa-evidence-public",
		},
	}
}

// DefaultConfigPath is the production config file location.
const DefaultConfigPath = "/etc/openwatch/openwatch.toml"

// Summary returns a human-readable, secret-redacted single-block summary
// of the configuration. Used by `openwatch check-config`.
func (c *Config) Summary() string {
	var b strings.Builder
	b.WriteString("[server]\n")
	fmt.Fprintf(&b, "  listen   = %s\n", c.Server.Listen)
	fmt.Fprintf(&b, "  tls_cert = %s\n", c.Server.TLSCert)
	fmt.Fprintf(&b, "  tls_key  = %s\n", c.Server.TLSKey)
	b.WriteString("\n[database]\n")
	fmt.Fprintf(&b, "  dsn             = %s\n", RedactDSN(c.Database.DSN))
	fmt.Fprintf(&b, "  max_connections = %d\n", c.Database.MaxConnections)
	b.WriteString("\n[logging]\n")
	fmt.Fprintf(&b, "  level  = %s\n", c.Logging.Level)
	fmt.Fprintf(&b, "  format = %s\n", c.Logging.Format)
	b.WriteString("\n[identity]\n")
	fmt.Fprintf(&b, "  jwt_private_key     = %s\n", c.Identity.JWTPrivateKey)
	fmt.Fprintf(&b, "  credential_key_file = %s\n", c.Identity.CredentialKeyFile)
	b.WriteString("\n[kensa]\n")
	fmt.Fprintf(&b, "  evidence_signing_key_file = %s\n", c.Kensa.EvidenceSigningKeyFile)
	fmt.Fprintf(&b, "  evidence_public_key_dir   = %s\n", c.Kensa.EvidencePublicKeyDir)
	return b.String()
}

// RedactDSN strips userinfo's password from a postgres:// URL while keeping
// host, port, db, and query intact. Returns the input unchanged if it can't
// be parsed (which surfaces malformed DSNs to the operator).
//
// Uses string replacement rather than url.UserPassword + u.String() because
// the latter URL-encodes the redacted placeholder ('*' → '%2A'), which is
// noisy in human-facing output.
//
// Exported so cmd/openwatch can render redacted DSNs in its migrate/serve
// output without duplicating the logic.
func RedactDSN(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil {
		return dsn
	}
	if _, hasPassword := u.User.Password(); !hasPassword {
		return dsn
	}
	original := u.User.String() // "user:password" as the URL contained it
	redacted := u.User.Username() + ":***"
	return strings.Replace(dsn, original, redacted, 1)
}
