# Configuration and environment reference

**Last updated:** 2026-07-30 · **Applies to:** OpenWatch v0.8.6 (Eyrie)

This document is the field reference for how you configure the OpenWatch
binary: the TOML file, the environment-variable overrides, and the on-disk paths
that the service reads at boot.

OpenWatch is a single Go binary (`/usr/bin/openwatch`) that serves both the REST
API and the embedded React UI over HTTPS on port `8443`. It uses PostgreSQL only.
There is no container runtime, no Redis, no Celery, and no separate web tier to
configure. The compliance engine is Kensa (SSH-based, native
YAML rules).

For end-to-end install and first-run steps, see the
[install guide](INSTALLATION.md). This page
documents only the configuration surface and does not repeat the install flow.

## Configuration layering

The binary resolves configuration from four layers. Higher layers win:

| Precedence | Layer | Source |
|------------|-------|--------|
| 1 (highest) | CLI flags | `--listen`, `--log-level`, `--config` |
| 2 | Environment variables | `OPENWATCH_<SECTION>_<KEY>` (see below) |
| 3 | TOML file | `/etc/openwatch/openwatch.toml` (override with `--config`) |
| 4 (lowest) | Built-in defaults | compiled into the binary |

Only the environment variables listed below are recognized. There is no
reflection-based mapping, so an unrecognized `OPENWATCH_*` variable has no
effect.

Run `openwatch check-config` to print the resolved configuration (secrets redacted)
and validate it. Exit code `0` means valid, `1` means invalid.

## TOML configuration

The default file lives at `/etc/openwatch/openwatch.toml` (mode `0640`, owner
`root:openwatch`). The package ships it with `[server]`, `[database]`, and
`[logging]` populated. The `[identity]` section is optional in the file; when it
is absent the defaults below apply, and you can set the two key paths through the
TOML file or through the matching environment variables.

The full set of recognized keys, their sections, defaults, and the environment
variable that overrides each one:

| Section | Key | Default | Env override |
|---------|-----|---------|--------------|
| `server` | `listen` | `0.0.0.0:8443` | `OPENWATCH_SERVER_LISTEN` |
| `server` | `tls_cert` | `/etc/openwatch/tls/cert.pem` | `OPENWATCH_SERVER_TLS_CERT` |
| `server` | `tls_key` | `/etc/openwatch/tls/key.pem` | `OPENWATCH_SERVER_TLS_KEY` |
| `server` | `scan_concurrency` | `4` | none; TOML only. How many scan loops the in-process worker in `serve` runs at once. |
| `database` | `dsn` | `postgres://openwatch@localhost/openwatch?sslmode=disable` | `OPENWATCH_DATABASE_DSN` |
| `database` | `max_connections` | `25` | `OPENWATCH_DATABASE_MAX_CONNECTIONS` |
| `logging` | `level` | `info` | `OPENWATCH_LOGGING_LEVEL` |
| `logging` | `format` | `json` | `OPENWATCH_LOGGING_FORMAT` |
| `identity` | `jwt_private_key` | `/etc/openwatch/keys/jwt_private.pem` | `OPENWATCH_IDENTITY_JWT_PRIVATE_KEY` |
| `identity` | `credential_key_file` | `/etc/openwatch/keys/credential.key` | `OPENWATCH_IDENTITY_CREDENTIAL_KEY_FILE` |
| `reports` | `signing_key_file` | unset (ephemeral per-boot key; dev only) | `OPENWATCH_REPORTS_SIGNING_KEY_FILE` |
| `kensa` | `evidence_signing_key_file` | `/etc/openwatch/keys/kensa-evidence.key` | `OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE` |
| `kensa` | `evidence_public_key_dir` | `/etc/openwatch/keys/kensa-evidence-public` | `OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR` |

These are the TOML-mapped configuration keys the binary reads through the
layering above; the values are validated at load time. A handful of other
environment variables are read directly at startup outside this layering: see
[Other environment variables read at runtime](#other-environment-variables-read-at-runtime)
below.

Example `/etc/openwatch/openwatch.toml`:

```toml
[server]
listen   = "0.0.0.0:8443"
tls_cert = "/etc/openwatch/tls/cert.pem"
tls_key  = "/etc/openwatch/tls/key.pem"
scan_concurrency = 4

[database]
# Keep the password out of this file; set OPENWATCH_DATABASE_DSN in
# /etc/openwatch/secrets.env instead.
dsn             = "postgres://openwatch@localhost/openwatch?sslmode=disable"
max_connections = 25

[logging]
level  = "info"
format = "json"

[identity]
jwt_private_key     = "/etc/openwatch/keys/jwt_private.pem"
credential_key_file = "/etc/openwatch/keys/credential.key"
```

## Environment variables

### Configuration overrides

Each variable maps to exactly one TOML key (see the table above). The format is
`OPENWATCH_<SECTION>_<KEY>`, all uppercase. The recognized set is fixed:

| Variable | Overrides | Notes |
|----------|-----------|-------|
| `OPENWATCH_SERVER_LISTEN` | `[server].listen` | Must be `host:port`. |
| `OPENWATCH_SERVER_TLS_CERT` | `[server].tls_cert` | Path to the TLS certificate. |
| `OPENWATCH_SERVER_TLS_KEY` | `[server].tls_key` | Path to the TLS private key. |
| `OPENWATCH_DATABASE_DSN` | `[database].dsn` | Must parse as `postgres://` or `postgresql://`. |
| `OPENWATCH_DATABASE_MAX_CONNECTIONS` | `[database].max_connections` | Integer greater than `0`. |
| `OPENWATCH_LOGGING_LEVEL` | `[logging].level` | One of `debug`, `info`, `warn`, `error`. |
| `OPENWATCH_LOGGING_FORMAT` | `[logging].format` | One of `json`, `text`. |
| `OPENWATCH_IDENTITY_JWT_PRIVATE_KEY` | `[identity].jwt_private_key` | PEM RSA private key; ships mode `0640`, owner `root:openwatch` (not permission-checked at boot). Tightening to `0600` owned by `openwatch` is a valid hardening step. |
| `OPENWATCH_IDENTITY_CREDENTIAL_KEY_FILE` | `[identity].credential_key_file` | 32-byte AES-256 key, mode `0600`, owner `openwatch:openwatch`. Boot refuses to start if the mode has any group/other bits set. |
| `OPENWATCH_REPORTS_SIGNING_KEY_FILE` | `[reports].signing_key_file` | 32-byte raw Ed25519 seed, mode `0600`. Optional: when unset, `serve` runs with an ephemeral per-boot key (development only); production should set a durable key so report signatures verify across restarts. |
| `OPENWATCH_KENSA_EVIDENCE_SIGNING_KEY_FILE` | `[kensa].evidence_signing_key_file` | Packages that include OW-106; not v0.8.6. Ed25519 private key (PEM, PKCS#8, one block and nothing else but blank lines around it; the `-----BEGIN` line must start a line, as Kensa reads it), mode `0600`, owner `openwatch:openwatch`. A relative path resolves in the process's working directory, `/var/lib/openwatch` for the packaged service. Kensa signs the remediation evidence envelopes it produces with it; evidence Kensa does not sign stays unsigned. The path must not contain a control character. `KENSA_SIGNING_KEY`, if set, takes precedence. Without a usable key, remediation and rollback are refused with a stable reason; scans and plan previews keep working. |
| `OPENWATCH_KENSA_EVIDENCE_PUBLIC_KEY_DIR` | `[kensa].evidence_public_key_dir` | Packages that include OW-106. Directory of `<key id>.pub` files, one for every key OpenWatch has signed with; each holds one PEM block whose `-----BEGIN` line starts a line, as `kensa verify` reads it. A relative path resolves like the key file's. Remediation is refused unless it holds the public key of the active key. Give auditors the whole directory. |

The canonical place to set the database secret is `/etc/openwatch/secrets.env`,
which the systemd unit reads through `EnvironmentFile=-/etc/openwatch/secrets.env`.
Keeping the DSN there keeps the password out of the world-readable TOML file:

```bash
sudo tee /etc/openwatch/secrets.env >/dev/null <<'EOF'
OPENWATCH_DATABASE_DSN=postgres://openwatch:CHANGE_ME@localhost/openwatch?sslmode=require
EOF
sudo chown root:openwatch /etc/openwatch/secrets.env
sudo chmod 0640 /etc/openwatch/secrets.env
```

### Other environment variables read at runtime

| Variable | Default | Read by | Purpose |
|----------|---------|---------|---------|
| `OPENWATCH_LICENSE_FILE` | `/etc/openwatch/license.lic` | `serve`, `worker` | Path to the OpenWatch Enterprise license file. A missing file is not fatal; the service runs at the free tier. |
| `OPENWATCH_POLICIES_DIR` | `/etc/openwatch/policies` | `serve` | Directory scanned when an admin triggers a policy reload through the API. |
| `OPENWATCH_DEV_MODE` | unset | `serve` | When set to `true`, accepts unsigned policy envelopes. Development only; never set in production. |
| `OPENWATCH_KENSA_STORE_PATH` | `.kensa/remediation.db` under the working directory (dev only, logs a warning) | `serve` | Durable path for Kensa's remediation rollback pre-state store. The packaged systemd unit sets this to `/var/lib/openwatch/kensa/remediation.db`. Production installs must set it to a persistent path or remediation rollback does not survive a restart. |
| `OPENWATCH_KENSA_RULES_DIR` | unset | `serve`, `worker` | Development-only override for the Kensa rule corpus directory. When set, both processes log a startup warning. Production installs the signed `kensa-rules` package and must not set this; scans and remediation fail if no corpus is available. |

Standard PostgreSQL libpq environment variables (for example `PGSSLROOTCERT`) are
honored by the underlying driver when present, but OpenWatch itself only reads the
DSN. Prefer encoding connection options in the DSN query string
(`?sslmode=verify-full&...`) so the configuration stays in one place.

## On-disk paths

| Path | Owner / mode | Purpose |
|------|--------------|---------|
| `/usr/bin/openwatch` | `root`, `0755` | The single binary (API + UI + CLI). |
| `/etc/openwatch/openwatch.toml` | `root:openwatch`, `0640` | Main config file. |
| `/etc/openwatch/secrets.env` | `root:openwatch`, `0640` | `OPENWATCH_DATABASE_DSN` and other secrets; loaded by systemd. |
| `/etc/openwatch/tls/cert.pem` | readable by `openwatch` | TLS server certificate. |
| `/etc/openwatch/tls/key.pem` | `openwatch`, `0600` | TLS server private key. |
| `/etc/openwatch/keys/jwt_private.pem` | `root:openwatch`, `0640` (shipped; not permission-checked at boot) | RSA key that signs access and refresh JWTs. |
| `/etc/openwatch/keys/credential.key` | `openwatch:openwatch`, `0600` (enforced: boot refuses any other mode) | AES-256 key encrypting MFA secrets and stored SSH credentials. |
| `/etc/openwatch/license.lic` | readable by `openwatch` | Optional OpenWatch Enterprise license. |
| `/var/lib/openwatch` | `openwatch` | Service state directory (`ReadWritePaths` in the unit). |
| `/var/log/openwatch` | `openwatch` | Log directory; journald remains the primary log sink. |

The systemd unit runs the service as the
`openwatch` user with `ProtectSystem=strict` and writes only to
`/var/lib/openwatch` and `/var/log/openwatch`. Both `[server].tls_key`,
`[identity].jwt_private_key`, and `[identity].credential_key_file` must be present
and readable, or `openwatch serve` exits with an explicit error rather than falling
back to ephemeral keys.

## CLI subcommands

The binary's lifecycle is driven through these subcommands. All of them honor the
same configuration layering.

| Subcommand | Purpose |
|------------|---------|
| `setup` | Provision the database, write the configuration, and start the service. The documented install path; see the [installation guide](INSTALLATION.md). |
| `serve` | Run the HTTPS API + UI server. This is the default when no subcommand is given, which is what the systemd unit invokes. |
| `worker` | Run the scan-job claimer/dispatcher loop against the PostgreSQL-native queue. |
| `migrate` | Apply pending database migrations and print the resulting version. |
| `create-admin` | Create the first admin user. Requires `--username` and `--email`; reads the password from `--password` or stdin. |
| `check-config` | Print the resolved, secret-redacted config and validate it. |
| `credential-key` | Keep credential protection readable across a credential key rotation. `rewrap --previous-key-file <path>` re-wraps the fingerprint keys with the configured key; `verify` checks that every fingerprint key reads with it. Exit 0 means a sound keyring, 3 that none exists yet, 1 a failure, 2 a usage error. See [Rotate the credential DEK](../runbooks/SECRET_ROTATION.md#rotate-the-credential-dek). |

Global flags: `--config <path>`, `--listen <host:port>`, `--log-level <level>`,
`--version`, `-h`/`--help`.

### Running a subcommand with the service's environment

The service gets its secrets from `EnvironmentFile=/etc/openwatch/secrets.env`
in the systemd unit. A subcommand you run by hand does not: `migrate`,
`create-admin` and `check-config` read the TOML file and the environment of
the shell that starts them, and nothing loads `secrets.env` into that shell
for you. The same holds for `credential-key`. Two things follow.

The file is `root:openwatch 0640`, so only root and the `openwatch` user can
read it. An administrator account in `wheel` cannot, even though it can
`sudo`. So the file must be read **inside** the privileged shell, not in
yours: a pattern such as `sudo -u openwatch env $(cat secrets.env | xargs)`
runs the `cat` as you, gets "Permission denied", and hands the subcommand an
empty environment. `check-config` then exits 0 and prints the built-in
default DSN (`postgres://openwatch@localhost/openwatch`, no password), which
is how a wrong command can look right.

The pattern that works, for every subcommand:

```bash
sudo -u openwatch sh -c 'set -a; . /etc/openwatch/secrets.env; set +a; openwatch --config /etc/openwatch/openwatch.toml check-config'
```

`sh` runs as the service user, which can read the file; `set -a` exports
every assignment in it, so an override you added (the credential key path
after a rotation, a logging level) is loaded along with the DSN; the secret
never appears on a command line, and `check-config` prints the DSN with its
password redacted. Verified on a packaged install as a `wheel` administrator.

Validate configuration before starting the service:

```bash
sudo -u openwatch sh -c 'set -a; . /etc/openwatch/secrets.env; set +a; openwatch --config /etc/openwatch/openwatch.toml check-config'
```

## Service control and verification

OpenWatch runs under systemd as `openwatch.service`:

```bash
sudo systemctl enable --now openwatch
sudo systemctl status openwatch
sudo journalctl -u openwatch -f
```

Logs are structured JSON on stdout/stderr, captured by journald. Boot, shutdown,
and per-request events carry a correlation ID. Health check:

```bash
curl -k https://localhost:8443/api/v1/health
```

The API is served under `/api/v1/`. Each endpoint has a required permission and
audit events defined by the API contract.

## Operational runbooks

These are operational procedures for the single binary on systemd with PostgreSQL.
All commands assume the default paths above.

### Service down

The service is not responding on `8443`.

1. Check the unit state and recent logs:

   ```bash
   sudo systemctl status openwatch
   sudo journalctl -u openwatch -n 200 --no-pager
   ```

2. If the service failed to start, validate the config and confirm the key files
   exist and are readable by the `openwatch` user:

   ```bash
   sudo -u openwatch sh -c 'set -a; . /etc/openwatch/secrets.env; set +a; openwatch check-config'
   sudo ls -l /etc/openwatch/tls/ /etc/openwatch/keys/
   ```

   A missing or unreadable `tls_key`, `jwt_private_key`, or `credential_key_file`
   causes `serve` to exit immediately with an explicit error in the journal.

3. Confirm PostgreSQL is up and the DSN is reachable:

   ```bash
   sudo systemctl status postgresql
   sudo -u openwatch sh -c 'set -a; . /etc/openwatch/secrets.env; set +a; psql "$OPENWATCH_DATABASE_DSN" -c "SELECT 1;"'
   ```

4. Restart and watch the logs:

   ```bash
   sudo systemctl restart openwatch
   sudo journalctl -u openwatch -f
   ```

### Service down after an upgrade

If the service fails immediately after a package upgrade, a migration may be
pending. Run it as the service user, then restart:

```bash
sudo -u openwatch sh -c 'set -a; . /etc/openwatch/secrets.env; set +a; openwatch migrate'
sudo systemctl restart openwatch
```

### Disk full

A full disk most often manifests as failed writes to `/var/lib/openwatch`,
`/var/log/openwatch`, or the PostgreSQL data directory.

1. Find what filled up:

   ```bash
   df -h
   sudo du -xh /var/log/openwatch /var/lib/openwatch | sort -h | tail -20
   ```

2. journald is the primary log sink. If journald is the culprit, vacuum it:

   ```bash
   sudo journalctl --disk-usage
   sudo journalctl --vacuum-time=7d
   ```

3. If PostgreSQL's volume is full, free space there (archive or drop old data per
   your retention policy) before restarting the database and the service.

4. After freeing space, confirm recovery:

   ```bash
   sudo systemctl restart openwatch
   curl -k https://localhost:8443/api/v1/health
   ```

### High CPU

1. Identify the hot process:

   ```bash
   top -b -n1 | head -20
   sudo systemctl status openwatch
   ```

2. If the `openwatch` process is busy, check whether scan jobs are saturating the
   worker. Inspect the journal for scan and queue activity:

   ```bash
   sudo journalctl -u openwatch --since '15 min ago' | grep -i 'scan\|queue\|worker'
   ```

3. If PostgreSQL is the hot process, look for long-running or stuck queries:

   ```bash
   sudo -u openwatch sh -c 'set -a; . /etc/openwatch/secrets.env; set +a; psql "$OPENWATCH_DATABASE_DSN"' <<'SQL'
   SELECT pid, state, now() - query_start AS runtime, left(query, 80) AS query
     FROM pg_stat_activity
    WHERE state <> 'idle' ORDER BY runtime DESC LIMIT 10;
   SQL
   ```

4. Reduce database connection pressure with `OPENWATCH_DATABASE_MAX_CONNECTIONS`
   (or `[database].max_connections`) if the pool is oversized for the host, then
   restart the service.

### Security incident

1. Contain. Stop the service to halt all API, UI, and scan activity:

   ```bash
   sudo systemctl stop openwatch
   ```

2. Preserve evidence. Export the journal and protect the audit trail before any
   remediation:

   ```bash
   sudo journalctl -u openwatch --since '24 hours ago' > /var/tmp/openwatch-incident.log
   ```

   Authentication and authorization events are emitted to the audit log and the
   journal. Review them for the affected window.

3. Rotate credentials. If key material may be exposed, rotate the database
   password (update `OPENWATCH_DATABASE_DSN` in `/etc/openwatch/secrets.env`), and
   rotate the JWT signing key and credential key only with a planned
   procedure: replacing `credential.key` makes previously encrypted SSH
   credentials and MFA
   secrets unreadable, so re-enrollment is required.

4. Verify file ownership and modes have not drifted:

   ```bash
   sudo ls -l /etc/openwatch /etc/openwatch/keys /etc/openwatch/tls
   ```

   `secrets.env` and the key files must be owner-only or `root:openwatch` `0640`/`0600`.

5. Patch and restart only after the cause is understood:

   ```bash
   sudo systemctl start openwatch
   sudo journalctl -u openwatch -f
   ```

## Not yet implemented

The following capabilities existed in the archived Python/Docker stack but are not
present in the current Go binary. Do not configure them; they have no effect.

| Capability | Status |
|------------|--------|
| Prometheus `/metrics` endpoint | Not implemented. Audit counters exist internally but are not exposed over HTTP. Use journald metrics and `pg_stat_*` views for observability. |
| Redis / Celery configuration | Removed. Background jobs use a PostgreSQL-native queue (`SKIP LOCKED`); there is nothing to configure. |
| MongoDB configuration | Removed. OpenWatch is PostgreSQL-only. |
| Container-runtime / docker-compose variables | Removed. The service is a native binary under systemd. |
| SMTP / LDAP environment variables | Not read by the binary today. Notification channels and SSO are configured through the API and database, not environment variables. |
| Separate CORS / `ALLOWED_ORIGINS` variable | Not a recognized config key. The UI is served from the same origin as the API by the single binary. |
