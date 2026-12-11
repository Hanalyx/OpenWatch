# OpenWatch (Go rebuild): Changelog

Changelog for OpenWatch, which lives at the repo root. The
legacy Python project was archived out of the repo on 2026-06-05.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Changed

- When credential protection cannot start, or a worker cannot finish
  recording an abandoned mutation, the log line now names the cause: the
  PostgreSQL SQLSTATE and message, a fixed "database connection failed", or
  a known OpenWatch condition. It never carries the connection string. The
  reconcile warning repeats a cause at most once a minute and says how many
  repeats it held back.
- `GET /api/v1/health` answers `degraded` when Kensa's remediation store
  will not open. Shortly after it starts, `openwatch serve` checks a copy of
  the store in the background, so a large store does not delay startup;
  health reads `healthy` until the check finishes, and only two failed
  checks, 5 seconds apart, mark it `degraded`. The log line
  `kensa store check failed twice` carries the code
  `kensa_store_unavailable` and the reason. The check needs free space
  beside the store of twice its size plus 64 MiB; with less, it logs
  `kensa store check skipped` and health stays `healthy`. See
  docs/runbooks/KENSA_REMEDIATION_STORE.md.
- Protected scans run Kensa's commands without the reviewed-command list,
  as v0.8 did. Remediation previews and fixes still use only reviewed
  commands. A scan never sends a sudo password: on a host whose sudo asks
  for one, the scan fails with `sudo_password_required` and the host's
  earlier results stay current.
- Scans honor a custom rules directory and saved scan-variable overrides
  again. The scan detail page says when the rules were not the pinned Kensa
  corpus. A saved scan-variable override disables remediation previews and
  fixes in v0.9.0.
- A scan command whose output is larger than the scan limit no longer fails
  the scan: the rules that ran it are recorded as errors, which count
  neither for nor against the score. If no rule ran it, the scan fails with
  `output_cap`.
- A scan's command evidence is now a chained, recomputable record of every
  command. After 8000 commands, records are chained but no longer stored;
  the scan still completes, the scan detail page says the ledger was
  truncated, and the worker logs one warning.
- A protected scan that is refused now logs one warning naming the scan,
  the host, the rule when known, the refusal code, what kind of refusal it
  was, and how many commands were refused. It never logs a command or a
  variable's value.
- A rollback of a remediation applied before protected remediation now
  answers 409 `remediation.rollback_unavailable` with a fixed message, not a
  500. OpenWatch holds no protected record it could roll such a change back
  from. Remediation requests now carry a required `rollback_available` field,
  and the host page offers Roll back only when it is true.
- A rollback queued by the earlier version and left on the queue across the
  upgrade is still not run, and its request's review note now says so and
  names the change's Kensa transaction ID. The approver's note is kept.

Upgrade notes:

- **Changes applied before the upgrade** cannot be rolled back by OpenWatch.
  Keep the earlier version's Kensa store at `OPENWATCH_KENSA_STORE_PATH`
  (`/var/lib/openwatch/kensa/remediation.db` on a packaged install) and back
  it up with the database. To undo such a change by hand, run, as the
  `openwatch` user:
  `kensa rollback --txn <kensa-transaction-id> -H <host> -u <ssh-user> --sudo --db /var/lib/openwatch/kensa/remediation.db`.
  If kensa refuses, its message names the flag and value to re-run with; read
  it before accepting, since each one confirms a risk.
  <!-- TODO(OW-98): verify against the Kensa v0.14.0 CLI and CHANGELOG before release; written to v0.12.0. -->
  The upgrade procedure, "Changes applied before the upgrade", has the
  details.

- **Install `kensa-rules` only from the OpenWatch release that matches your
  `openwatch`.** Kensa also publishes a package named `kensa-rules` that
  installs to the same path, `/usr/share/kensa/rules`. It declares no
  dependency and runs no install script, so nothing checks it against the
  Kensa engine built into `openwatch`. This release does not change that
  (CP `bugs/OW-081`).
  - **0.8.0-rc.5 and earlier:** `openwatch` depends on `kensa-rules` with no
    version and declares no engine, so a `kensa-rules` package from either
    publisher satisfies it.
  - **0.8.0 and later:** OpenWatch's own `kensa-rules` is refused beside an
    `openwatch` whose engine is older than the corpus. Kensa's package still
    satisfies `openwatch`'s dependency, and it can replace OpenWatch's corpus
    with no check.
  - **What happens:** if the engine cannot load the corpus, every scan fails
    while `openwatch` keeps running and `GET /api/v1/health` still answers
    `healthy`. A corpus newer than the engine can cause this. Measured: the
    Kensa v0.9.0 engine, in 0.8.0-rc.5 and earlier, fails the whole 0.10.0
    corpus.
  - **How to detect it:** the journal says `kensa scan wiring unavailable`
    when the service starts, and every scan ends `failed` with the reason
    `kensa_error`. A separate `openwatch worker` does not start, and logs
    `kensa scan wiring failed`.
  - **How to recover:** reinstall `kensa-rules` from the OpenWatch release
    that matches your `openwatch`, then restart the service. Remove any Kensa
    package repository from OpenWatch hosts, so a routine upgrade cannot
    bring Kensa's package back. The upgrade procedure gives the commands and
    shows how to tell the two packages apart.

### Security

- **Built with Go 1.26.12 and `golang.org/x/net` v0.64.0** (was Go 1.26.11
  and v0.60.0). It fixes three advisories in `net/http` (CP `bugs/OW-OW-216`):
  - GO-2026-7049 (CVE-2026-97053): a client sending plain HTTP through an
    `https://` proxy could pool the proxy connection under the target's
    address.
  - GO-2026-7051 (CVE-2026-97044): long, invalid hostnames could use excessive
    CPU during IDNA conversion.
  - GO-2026-7052 (CVE-2026-97047): a backend returning many trailers could use
    excessive CPU in `ReverseProxy` and the HTTP/2 server.
- **Where OpenWatch is affected.** `govulncheck` reports all three reachable
  at symbol level, from the outbound HTTP client, the event stream and the
  generated API handlers. OpenWatch does not use `ReverseProxy`. We have not
  reproduced any of the three.
- The `x/net` update raises `golang.org/x/crypto` to v0.60.0, `x/sync` to
  v0.25.0, `x/sys` to v0.50.0 and `x/text` to v0.44.0. Their license texts are
  unchanged.

## [0.8.6] Eyrie (2026-11-13)

A patch release. It replaces 0.8.5, which was tagged and never published.
It builds OpenWatch with Go 1.26.11, which fixes GO-2026-6809 in certificate
verification and GO-2026-6859 in `net/http`. It moves the Kensa engine to
v0.12.0 with an unchanged rule corpus. It fixes six operator-facing defects,
most of them in host discovery, SSH and service shutdown. Three database
migrations run. Upgrade promptly for the Go fixes, and read the notes below
first. Each DEB is now GPG-signed, as each RPM already was.

It also carries groundwork for credential protection, which is not yet in
use. The notes below say what that means on an upgraded server.

Upgrade notes:

- **From 0.8.4:** upgrade `openwatch` and `kensa-rules` together, with the
  commands in the upgrade procedure. `kensa-rules` moves to 0.12.0 with the
  same 779 rules. Three migrations run, 0066 to 0068. They are forward-only:
  to go back, restore the pre-upgrade database backup.
- **Remediations recorded as Reverted, host unchanged before 0.8.6 may have
  left part of a change on the host.** Releases 0.7.0 to 0.8.4 recorded a
  remediation step that failed partway that way. 0.8.6 reports new runs
  correctly and does not relabel those records. Treat one as a candidate when
  its journal on the host page shows a failed step, or when it was written by
  0.7.0, which kept no journal. A failed step can also mean the engine
  changed nothing, and the record cannot tell which. A record whose steps all
  applied and then failed validation was reversed as it says. Re-check
  candidate hosts with a scan (CP `bugs/OW-OW-143`).
- **Migration 0066 (discovery job lease)** adds `job_queue.lease_token` and
  the `host_discovery_backoff` table. It retires duplicate active discovery
  jobs, as the Fixed entry describes. Then it builds a unique index on
  `job_queue` without `CONCURRENTLY`, which blocks writes to that table while
  it builds. The service is stopped during an upgrade, so nothing waits on
  it. We timed its `job_queue` statements on a copy of a development
  database with 1,552,335 rows and no duplicates to retire. Together they took
  about 0.4 seconds on PostgreSQL 16.12. Time them against a copy of your own
  database if `job_queue` is much larger.
- **Migrations 0067 and 0068 (credential protection)** create new tables
  only. They change no existing table.
- **Credential protection is present but not in use.** Its tables exist
  after the upgrade and hold no credential data. 0068 adds one keyring state
  row, marked not initialized, and no keys. No scan, discovery, remediation
  or monitoring path reads or writes them, and the protected SSH and sudo
  paths are not reachable from the server. The only part an operator can
  run is `openwatch credential-key`, which the secret rotation runbook now
  uses. Nothing in 0.8.6 creates a keyring, so both `credential-key rewrap`
  and `credential-key verify` report that none exists yet and exit 3.
- **From 0.8.3 or earlier:** apply the 0.8.4 notes first, then these.

### Added

- **`openwatch credential-key` keeps credential protection readable across a
  credential key rotation.** Credential protection, which is being built to
  stop OpenWatch reusing a password the hosts have rejected, identifies
  passwords with fingerprint keys wrapped by the credential encryption key.
  `credential-key rewrap --previous-key-file PATH` re-wraps those keys with
  the configured key, and `credential-key verify` checks that every key reads
  with it. Exit 0 means a sound keyring, 3 that none exists yet. The secret
  rotation runbook now backs up the new key, re-wraps before the restart, and
  verifies before the old key is deleted. Nothing uses credential protection
  yet, so this changes no scan, discovery or monitoring behavior.

### Changed

- **Kensa engine v0.12.0** (was v0.10.0). The rule corpus is identical: 779
  rules, no rule ids or variables changed. The `kensa-rules` package carries
  the new version with the same content. Two engine corrections from v0.11.0
  reach operators. A remediation step that fails partway now reports the host
  as unconfirmed. OpenWatch shows that as **Partially applied** with an
  inspection prompt, where it used to show **Reverted, host unchanged**.
  Expect more of those prompts: a handler that failed without changing
  anything reports the same way, because the engine has no evidence either
  way. Evidence signatures for partially applied transactions with stranded
  steps now verify. From v0.11.1 the engine refuses to recover an interrupted
  transaction whose journal and captured state disagree, and leaves it open.
  Evidence envelopes stay schema v1. The v0.13.0 v2 envelope needs a storage
  decision first and is deferred (CP `features/OW-OW-127`).
- **The `kensa-rules` package drops Go source from the staged corpus.** Kensa
  v0.12.0 placed the embedded-corpus package source beside the rule files.
  The staging script now removes `*.go` after copying. No shipped package was
  affected, because every release so far linked v0.10.0.

### Fixed

- **Stopping the service no longer waits 30 seconds and fails while a
  browser is open.** The web UI keeps a live event stream open, and a
  graceful shutdown waited for it to finish, which it never does. After the
  30-second grace the process exited 1, and systemd marked the unit
  `failed`, including during every package upgrade. Open event streams now
  end as soon as shutdown begins, so a stop exits 0 in a few seconds. Other
  requests in flight still get the full 30 seconds to finish. The browser
  reconnects its stream when the service is back.
- **The Reconnect button now says why it failed.** On a host's page, the
  Connectivity card showed "Reconnect failed (409)" when a discovery for that
  host was already running. It now shows the server's reason, "a discovery for
  this host is already queued or running", as the System card already did.
  Other failures show their reason too. A 502 still reads as an SSH or
  credential failure.
- **SSH key credentials now show the key's real fingerprint, type and
  size.** A credential created through the API stored no fingerprint, type
  or size, so the SSH keys list in Settings stayed empty, and replacing a
  key kept the old key's values. They are now worked out from the key
  itself on create, on key replacement and on clone. An existing credential
  gets them the next time it is edited. Two related changes:
  - a new private key now replaces the stored passphrase: send the new
    key's passphrase with it, or none for an unencrypted key;
  - a passphrase sent on its own is checked against the stored key, and a
    wrong one is refused with `400 credentials.invalid_key`, changing
    nothing.
- **Discovery no longer retries a failing host every minute.** When OS
  discovery failed on a host, for example because its SSH password had
  changed, the scheduler queued it again on every 60-second tick, and could
  queue a second job while the first was still waiting. With a stale
  password, that meant a failed login roughly every minute until someone
  updated the credential. Now:
  - a host has at most one discovery job queued or running;
  - a failed discovery backs the host off for 5 minutes, doubling with each
    further failure, up to 24 hours; a success clears it;
  - a job that has been running for more than 15 minutes is retired, and
    the run that held it can no longer write its results.

  This slows repeated failed logins. It does not stop them: a host is still
  retried after its backoff. `POST /api/v1/hosts/{id}/discovery:run` now
  returns `409 discovery.in_progress` while a discovery for that host is
  queued or running, and the manual sweep skips hosts that are backing off.
  On upgrade, migration 0066 keeps one active discovery job per host and
  marks any others failed. Their recorded reason is
  `host.discovery: retired as a duplicate by migration 0066`. It deletes
  nothing.
- **SSH connections now give up when their time limit passes, even in the
  handshake.** The 10-second SSH dial limit covered only the TCP connect. A
  host that accepted the connection and never sent an SSH banner could hold
  a scan, a remediation, a discovery or intelligence run, or the monitoring
  privilege check indefinitely. The limit now covers the handshake too, for
  each of them. A discovery run is also limited to 10 minutes in total, including
  each command it runs on the host.
- **A discovery run that has lost its job no longer records how it reached
  the host.** The SSH login method and sudo mode a discovery run learns are
  now saved with its results, so a run that was retired as stale cannot
  overwrite what a newer run recorded.

### Security

- **Each DEB now carries its own GPG signature.** Until 0.8.6 a DEB had no
  signature of its own: its only check was its entry in the signed
  `SHA256SUMS`. The release now has a detached, ASCII-armored signature
  beside each DEB, made by the same release key and signing subkey as the
  RPMs. The new assets are `openwatch_0.8.6_amd64.deb.asc`,
  `openwatch_0.8.6_arm64.deb.asc` and `kensa-rules_0.12.0_all.deb.asc`, and
  `SHA256SUMS` lists them. Verify a package with `gpg --import KEYS`, then
  `gpg --verify <deb>.asc <deb>`. The installation guide shows the commands.
  `apt` does not check these signatures itself; a signed apt repository is
  later work.
- **Built with Go 1.26.11** (0.8.4 used Go 1.26.9). It fixes two
  advisories in the Go standard library. We have reproduced neither.
- **GO-2026-6809 in `crypto/x509`** (CVE-2026-111943, CP `bugs/OW-OW-128`),
  published 2026-10-21. Certificate verification now refuses known
  intermediate certificates that are no longer trusted, through a denylist
  added in Go 1.26.10. Before it, a host whose system trust store was not
  updated could still accept them.
  - `govulncheck` reports it reachable from `notification.sendSMTP`, which
    sends report email over TLS. Every outbound TLS connection verifies the
    server's certificate the same way, so the fix also covers OIDC sign-in
    and webhook delivery.
  - One exception: an email channel with `smtp_insecure_skip_verify` on
    verifies no certificate at all, so this fix changes nothing for it.
  - It affects outbound connections only, and only when a server presents a
    chain through one of the distrusted intermediates.
- **GO-2026-6859 in `net/http`** (CVE-2026-97054, CP `bugs/OW-OW-132`),
  published 2026-11-11. On an HTTP/1 server, when a `MaxBytesReader` limit
  is exceeded, `net/http` set a response header without synchronization. A
  handler that read the request body while it wrote headers could crash the
  server.
  - `govulncheck` reports it reachable at symbol level from the HTTPS server
    and the outbound HTTP client.
  - No code linked into OpenWatch uses `MaxBytesReader` or
    `MaxBytesHandler`, so we read the crash path as unreachable in OpenWatch
    as built.

## [0.8.5] Eyrie (2026-11-12)

Tagged and never published. GO-2026-6859 was published after the tag, and
0.8.6 replaces this release. The 0.8.6 notes cover the whole upgrade from
0.8.4.

## [0.8.4] Eyrie (2026-10-10)

A security release. It changes no OpenWatch code. It rebuilds 0.8.3 with
Go 1.26.9 and `golang.org/x/net` v0.60.0, which fix twelve vulnerabilities
published on 2026-10-08. Upgrade promptly. Every earlier release was built
with an affected Go version; only 0.8.3 was assessed in detail.

### Security

- **Built with Go 1.26.9 and `golang.org/x/net` v0.60.0** (0.8.3 used Go
  1.26.6 and v0.57.0). The `x/net` update also raises `golang.org/x/crypto` to
  v0.57.0, `x/sync` to v0.23.0, `x/sys` to v0.48.0 and `x/text` to v0.42.0.
- **What was and was not shown.** `govulncheck` finds code affected by all
  twelve advisories reachable in 0.8.3. On a running 0.8.3 server we observed
  one thing: it negotiates HTTP/2 with a client that has not signed in. We
  have not reproduced any of the attacks. The impacts below come from the Go
  advisories.
- **Exposed in the default configuration.** Any client that can reach the
  HTTPS listener (port 8443 by default) can send the input these advisories
  describe, without signing in:
  - HTTP/2 server: a crash (GO-2026-6617), memory exhaustion through Trailer
    headers (GO-2026-6603), excessive CPU from repeated window-size changes
    (GO-2026-6611), and the connection flow-control limit bypassed by a
    double refund (GO-2026-6612).
  - A Range header with many small ranges can use excessive CPU
    (GO-2026-6609). OpenWatch reaches the affected function through the
    static files of the API documentation page under `/docs/`.
  - An HTTP/1 connection keeps being read as HTTP after a 2xx answer to
    CONNECT (GO-2026-6613). The API documentation page answers
    `CONNECT /docs/` with 200. The advisory says the harm is mostly request
    smuggling through a proxy in front of the server.
- **Depends on inputs or configuration.**
  - HTTP/2 client issues (GO-2026-6610, and the client side of 6611). They
    affect outbound HTTP, such as OIDC sign-in and webhook notifications, when
    the remote server is malicious or compromised. The response smuggling
    that 6610 describes also needs OpenWatch to forward responses to an HTTP/1
    client. We found no such forwarding path.
  - `html/template` escaping (GO-2026-6599, GO-2026-6600). The API
    documentation page runs `html/template` on every request, without sign-in.
    Whether anything is escaped wrongly depends on the template and its data.
    Here the data is set once at startup from fixed values, not taken from
    the request.
- **Not applicable, as far as we found.**
  - GO-2026-6605 needs OpenWatch to send a CONNECT request with a body. Its
    outbound requests are fixed GET and POST requests. The API documentation
    page has a proxy that would forward a client's method, and it is off.
  - GO-2026-6607 needs Encrypted Client Hello keys on the server. OpenWatch
    sets none, and Go reaches the affected code only after decrypting with
    such a key.
  - GO-2026-6608 is triggered by multipart form parsing, which `govulncheck`
    does not find reachable. It does reach the fixed header parser through
    HTTP trailer handling in outbound requests.
- **Until you upgrade,** limiting which clients can reach the listener lowers
  the risk. It does not remove it.

### Upgrade notes

- **From 0.8.3:** upgrade the `openwatch` package and restart the service, as
  the upgrade procedure describes. `kensa-rules` stays at 0.10.0, and no
  database migration runs.
- **From 0.7.1:** the 0.8.3 section below applies in full.

## [0.8.3] Eyrie (2026-10-06)

This is the first published release of the 0.8 line. If you run 0.7.1, this
section lists everything that changes for you. Versions 0.8.0, 0.8.1 and
0.8.2 were built and tested but never published, so there is nothing to
install between 0.7.1 and 0.8.3.

### Before you upgrade

- **Plan for everyone to sign in again.** The upgrade ends every browser
  session and refresh token once. API tokens (`owk_`) keep working.
- **Replace API tokens that have no owner.** They stop working after the
  upgrade. List them before you upgrade:
  `SELECT id, name, prefix FROM api_tokens WHERE created_by IS NULL AND revoked_at IS NULL;`
- **Upgrade `openwatch` and `kensa-rules` in one transaction.** The package
  manager now refuses a `kensa-rules` upgrade that the installed `openwatch`
  cannot load.
- **Restart the service after the upgrade, then compare its rules.** Follow
  the upgrade procedure through Step 8 before you run a scan. Until the
  restart, the service can keep serving rules the upgrade removed.
- **Send the CSRF token when an API client signs out with cookies.**
  `POST /api/v1/auth/logout` now answers `403 authz.csrf_invalid` without the
  `X-CSRF-Token` header that matches the `XSRF-TOKEN` cookie.
- **Use a signed-in session, not an API token, for self-service routes.**
  `GET` and `PATCH /api/v1/auth/me`, password change, MFA enrollment and
  verification, user preferences and the notification feed now answer
  `403 auth.api_token_not_allowed` to an API token.
- **Check scripts that read compliance scores.** The single-host score is now
  computed by the server, a group average is an object instead of a number,
  and any score can be empty (`null`) when no rule produced a verdict.
- **Check scripts that export the audit log.** An unknown query parameter
  now returns `400` instead of exporting everything, and downloading the log
  now requires the `audit:export` permission.
- **Expect some hosts to show "never scanned" until their next scan.** This
  affects hosts whose results predate scan history.
- **Read the full rollback steps before you start.** A rollback to 0.7.1
  restores the backup the upgrade takes. Reinstalling the old package alone is
  not enough.

0.7.1 stops being supported when this release is published. `SECURITY.md`
lists the tested upgrade path.

### Security

- **Access tokens are bound to the session that issued them.** Signing out,
  or an administrator ending a session, now also ends its access tokens.
- **Disabled and deleted accounts can't sign in through SSO.** Re-enabling an
  account also signs it out.
- **API tokens act only with their own role.** A token can no longer disable
  its own owner, and it can't review a request its owner opened.
- **Idempotent requests are cached per caller.** A replayed request can no
  longer return another user's response.
- **Two diagnostics routes now require a permission.** An anonymous caller can
  no longer read the license holder's name from `GET /api/v1/license`.

### Added

- **Packages install license files.** `/usr/share/licenses/openwatch/` holds
  OpenWatch's license, the third-party notices, the upstream license texts and
  a source manifest.
- **The SBOMs list the web interface's npm packages.** Each SBOM marks which
  packages come from the lockfile and which files were verified in the shipped
  interface.
- **Signed reports carry a `provenance` block.** It records the scoring
  formula, the engine versions and rule set behind the score, and how many
  hosts took part. Reports signed before this release keep verifying.
- **A report verification guide** in `docs/runbooks/REPORT_VERIFICATION.md`.

### Changed

- **Kensa 0.10.0** and its `kensa-rules` 0.10.0 rule set.
- **Only the latest published stable release is supported.**
- **SBOMs are CycloneDX 1.5**, made by a pinned version of syft.
- **A skipped rule shows as "No verdict"**, not as "not applicable".
- **The API returns a JSON error body for every error**, and each operation
  states the permission it requires.
- **A compliance change is not shown across a scoring-formula change.**

### Removed

- **Quotas**, which were never enforced.
- **The `license_gated` field** from `GET /api/v1/auth/permissions:registry`.

### Fixed

- **A browser left open across the upgrade reaches the sign-in page** instead
  of an error.
- **API tokens can create and change hosts, credentials, roles, exceptions,
  remediation requests, alerts and report schedules.** Most of these failed
  for tokens before.
- **The audit log names who acted.** Actions taken with an API token are
  recorded as that token, and changes to hosts, credentials and users name the
  caller, not the changed object. Rows written before this release are not
  corrected.
- **Creating or revoking an API token is audited**, and a license denial
  records who was denied.
- **Errors name the real cause.** Assigning a role, and creating an SSO
  provider or an API token, report "unknown role" or "invalid parameters" only
  when that is the cause.
- **If a signed report failed verification with the previous guide, verify it
  again.** The guide requested the PDF instead of the JSON face, so a genuine
  report could look altered.
- **Drift alerts fire, and custom roles grant their permissions.**
- **A rollback proves the rule library loaded** before it reports success.
- **If you recorded a report-signing trust anchor** with the command in the
  previous production deployment guide, derive it again with the corrected
  command. The old command could print `e3b0c442…b855`, which is not a key.
- **Run `openwatch worker` only on the `serve` host**, with the same Kensa
  store path. A worker on another host keeps remediation captures that a
  rollback can't read.
- **Operator runbooks were corrected.** Rotating the credential key now
  re-enters every secret it protects, including notification channels and SSO
  client secrets. Incident queries find OpenWatch account changes. The backup,
  restore, maintenance and database steps now run as written. A restore or
  rollback to 0.7.1 is checked by signing in, running one scan and signing out.
- **The guides describe what OpenWatch does today.** This covers host-key
  checks, FIPS builds, remediation approval, audit evidence, API routes and
  the Compliance tab.

### Known limitations

- **Changing your own password doesn't sign out your other sessions.** Ask an
  administrator to reset it to end them.
- **Settings shows only the current session.**
- **A Bearer-only sign-out doesn't revoke the access token.** It expires 30
  minutes after issue.
- **Install `kensa-rules` only from the OpenWatch release.** A package of the
  same name published by Kensa is not checked against your `openwatch`.
- **Drift doesn't tell a rule-set update from a host change.**
- **Scan variable values aren't type checked when saved.**
- **`ops_lead` can't act on alerts.** Assign `security_admin` instead.
- **`setup --listen-port` doesn't change the service port**, and
  `setup --db-mode existing` doesn't work with a remote database. The
  installation guide gives the supported steps.
- **A scan has no time limit.**
- **The SBOMs list the web interface's packages from the lockfile.** They
  don't prove which JavaScript ships. Only the two bundled fonts are verified
  file by file.
- **The Compliance tab doesn't show why a rule produced no verdict.** The scan
  records the reason. The API returns it as `skip_reason`.

## [0.8.0-rc.6] Eyrie (2026-09-27)

`v0.8.0-rc.5` built, passed every machine gate, and its assets were
published as a pre-release. Its fleet checks, documentation review and
release-captain signature were not attested: no human verdict was recorded
for it. Since rc.5, the credential and session fixes (#870 to #881), the
documentation corrections (#883) and the Kensa 0.10.0 integration (#882)
landed on `main`. Under the release policy the rc.5 tag and assets stay
where they are, and this candidate carries the changes. The sections for
rc.5 and earlier candidates below remain the record of what each changed;
everything in them is in this candidate as well. Nothing is inherited from
rc.5: every gate runs again against this candidate.

**Upgrade notes.** Read these before upgrading.

- **Upgrading signs everyone out.** Migration 0065 revokes every live session
  and refresh token. Access tokens issued before it carry no session binding
  and are refused afterwards. Every user signs in again. API tokens (`owk_`)
  are not affected. Plan the upgrade window for it.
- **API clients that log out with cookies must send the CSRF token.**
  `POST /api/v1/auth/logout` now requires the double-submit check whenever a
  session or refresh cookie selects what to revoke. A missing or mismatched
  token answers 403 `authz.csrf_invalid` and changes nothing. A client that
  holds a refresh cookie but no XSRF cookie, for example after a browser
  restart, cannot complete that request.
- **An export with an unknown query parameter is refused.**
  `GET /api/v1/audit/events/export` answers 400 `request.unknown_parameter`
  naming the parameter, where it used to ignore it and export the whole trail.
  The list endpoint is unchanged.
- **API tokens with no owner stop working.** List and replace them before
  upgrading; the query is under Security below. (#881)

**Known limitations.** These ship in this release.

- **Changing your own password does not sign out your other sessions.** They
  stay valid until their absolute limit, 12 hours by default. To end them, ask
  an administrator to reset your password. (CP `bugs/OW-072`)
- **Settings shows only the current session.** It cannot list or revoke other
  sessions.
- **A Bearer-only logout revokes nothing.** An access token presented alone
  stays valid until it expires, 30 minutes after issue, and a refresh token
  returned in the login body has no revoke route. (CP `bugs/OW-062`)
- **The Kensa-published `kensa-rules` package is not checked.** Kensa
  publishes a package of the same name and install path that does not
  declare the engine it needs, and `openwatch` accepts either package. On
  `openwatch` 0.8.0-rc.5 or earlier, a 0.10.0 or newer corpus from any source
  makes every scan fail, and no package prevents it. Install `kensa-rules`
  only from the OpenWatch release that matches your `openwatch`, and do not
  configure a Kensa package repository on an OpenWatch host. The upgrade
  runbook shows how to tell the packages apart and restore OpenWatch's.
  (CP `bugs/OW-081`)
- **Drift does not distinguish a corpus change from a host change.** A
  Kensa update can move scores on hosts that did not change, and when the
  movement crosses a drift threshold it alerts as ordinary drift. Nothing
  marks it as corpus-driven, and no alert is suppressed. Each scan records
  its Kensa engine version, so the upgrade is traceable by inspection.
  Accepted as a v0.8 limitation. (CP `shared/sprint/prd/D-2-feature`, S-3)
- **Scan variable values are not type checked when saved.** A value of the
  wrong type is stored and applied as entered. (CP `bugs/OW-080`)

### Security

- **Disabling, deleting, or resetting the password of a user ends every
  interactive credential they hold**: sessions, refresh tokens and access
  tokens. Before this, a disabled user's refresh token could mint a working
  session, and an access token outlived a password reset. (#875, #876)
- **Access tokens are bound to the session that issued them.** Revoking the
  session stops them at once, and logout ends the whole login family it
  names. A token whose session belongs to a different user is refused. (#876)
- **SSO refuses disabled and deleted accounts**, when it resolves the identity
  and again when it issues the session. The sign-in page shows the generic
  error; the audit record names the state (`sso_account_disabled`,
  `sso_account_deleted`). (#877)
- **Re-enabling an account signs it out.** A disabled-to-enabled change
  revokes every interactive credential, so the user signs in fresh. Enabling
  an account that is already enabled changes nothing. (#878)
- **An API token stops working while the user who created it is disabled or
  deleted.** Previously a disabled user's `owk_` token kept authenticating
  with its full role, so disabling a departing administrator did not stop
  their automation. The token is refused at sign-in, and works again if the
  user is re-enabled; a token revoked through `DELETE /api/v1/tokens/{id}`
  stays revoked. The refusal is recorded on `auth.login.failure` as
  `api_token_owner_disabled` or `api_token_owner_deleted`. (#881)
- **A token with no owner no longer authenticates.** A token whose
  `created_by` is empty, for example because its creator's user row was
  removed, is refused and recorded as `api_token_ownerless`. **Before
  upgrading, list any such tokens and replace them with tokens created by an
  active user:** `SELECT id, name, prefix FROM api_tokens WHERE created_by
  IS NULL AND revoked_at IS NULL;` (#881)

### Changed

- **Kensa 0.10.0.** The rule corpus grows from 769 to 779 rules and gains two
  framework keys, `nist_800_171` (NIST SP 800-171 Rev 2, cited at objective
  level such as `3.1.11[b]`) and `cmmc_l2`. Each is referenced by 324 rules.

  **Framework names now come from Kensa everywhere.** The lens chips, the
  rule library and scan detail, the report picker and every new report's
  scope label (cover, OSCAL title, file name) use one vocabulary. NIST
  800-53, "NIST SP 800-171 Rev 2" and "CMMC Level 2" are distinct wherever
  they appear; reports used to call both NIST frameworks "NIST" and CMMC
  "CMMC". Some familiar names change: "CIS RHEL 9" is now "CIS (RHEL 9)" and
  "PCI DSS 4" is "PCI DSS 4.0". Ubuntu benchmarks read "CIS (ubuntu22)" until
  Kensa formats Ubuntu versions (CP `features/KN-OW-023`). Reports generated before the upgrade keep the
  names they were generated with, and signed report content, which carries
  the exact framework key, is unchanged.

  **Upgrade `openwatch` and `kensa-rules` together.** An earlier `openwatch`
  cannot load the 0.10.0 corpus: the service starts and every scan fails.
  `openwatch` now declares the Kensa engine it links, and `kensa-rules`
  requires an engine at least as new as itself. With the `kensa-rules`
  package from an OpenWatch release, a rules-only upgrade onto an older
  `openwatch` is refused with nothing changed, by `dnf`, `rpm -U`, `apt` and
  a bare `dpkg -i`; both packages in one transaction are accepted. The
  `kensa-rules` package Kensa publishes does not carry this check (see Known
  limitations). Rolling `openwatch` back now means rolling `kensa-rules`
  back in the same command; the upgrade runbook shows how (CP
  `bugs/OW-081`).

  **Verdicts change on existing hosts, so scores can move after the first scan
  on this release.** The change comes from the rules, not the hosts:

  - `no-unauthorized-accounts` passed every host without comparing anything.
    It now reports skipped until `authorized_local_accounts` is declared.
  - `shell-timeout` fails RHEL hosts set between 601 and 900 seconds and
    requires `TMOUT` to be readonly on RHEL. It absorbs `shell-timeout-600`
    and `shell-idle-timeout-tmout`, whose old verdicts leave the current score
    after each host's next completed scan.
  - Rules that passed without checking now report a real verdict:
    `security-updates-installed`, `nftables-default-deny`,
    `journald-to-rsyslog`, `selinux-user-mapping` and
    `firewalld-loopback-source`.
  - Eight audit and session rules, and `no-unauthorized-accounts`, now run on
    RHEL 8 instead of reporting not applicable.

  Eight new scan variables ship with no default, and seven rules report
  skipped until theirs is declared. Settings marks them "Configure me",
  alongside the three placeholder defaults it already marked, and the
  scanning guide lists them under "Scan variables". Values are not type
  checked when saved (CP `bugs/OW-080`).

  The remediation "NIST" projected lift counts NIST SP 800-53 rules only.
  Matching every `nist` key would have folded in the new 800-171 mapping,
  quoting a NIST gain for 19 rules that are not in 800-53.

- **When an outcome cannot be confirmed, OpenWatch says so.** A sign-in,
  refresh, logout or administrative change whose commit result is unknown
  answers 503 `server.error`, not retryable, and claims neither success nor
  failure. SSO shows `sso_error=unconfirmed`; reload before signing in again.
  An administrative change reports that it may or may not have been applied;
  check the account before repeating it. (#879)
- **Credential operations are time-bounded.** A lock wait is limited to 5
  seconds and an operation to 15, plus up to 2 seconds of cleanup. When a
  limit is reached before anything changed, the request answers 503
  `server.error`, retryable. A cookie request whose session row stays locked
  gets the same answer instead of waiting without limit. A failed session or
  role lookup answers 503 rather than signing the user out. (#879)
- **Every error the service generates carries the JSON error envelope.** An
  unmatched `/api/` path (404), an unsupported method (405), and a parameter
  that fails to parse used to answer in plain text. A parameter message names
  the parameter and no longer echoes the rejected value. (#871)
- **The contract declares how every operation is authorized.** Each of the
  159 operations in `api/openapi.yaml` carries exactly one of
  `x-required-permission`, `x-requires-identity`, or an anonymous entry with
  its reason. No operation was found open. (#873)
- **The audit export accepts `correlation_id`**, the one list filter it
  lacked. (#872)
- **Audit vocabulary.** `admin.user.enabled` records `transition` and
  `revocation_scope`. `auth.login.failure` declares its full reason set; new
  reasons include `sid_absent`, `session_owner_mismatch`,
  `session_absolute_expired`, `account_disabled`, `account_deleted`,
  `role_lookup_unavailable`, `sso_account_disabled` and
  `sso_account_deleted`. The legacy reasons `invalid_credentials`,
  `account_locked`, `mfa_failed` and `sso_failed` are no longer recorded.

### Fixed

- **The API guide states what the API does today** for logout, anonymous
  reads, token scope, pagination, environment overrides, the audit export and
  plain-text errors. (#870)
- **Logout failure messages no longer send users to a Settings feature that
  does not exist.** When logout could not revoke a session, or could not
  confirm that it did, the message told the user to check or revoke their
  sessions in Settings. Settings shows only the current session and cannot
  list or end others. Each message now says the session may remain valid
  until it expires and names the remedy that works: an administrator can
  end it by resetting the user's password. (#880)

## [0.8.0-rc.5] Eyrie (2026-09-19)

`v0.8.0-rc.4` built, passed every machine gate, and its assets were
published as a pre-release. Its fleet checks and documentation review were
not attested: no human verdict was recorded for it. After the cut, three
defects were confirmed in its tracked documentation and corrected on
`main` (below). Under the release policy the rc.4 tag and assets stay
where they are, and this candidate carries the corrections. The sections
for rc.4 and rc.3 below remain the record of what each candidate changed;
everything in them is in this candidate as well. Nothing is inherited
from rc.4: every gate runs again against this candidate.

### Added

- **A tracked product introduction.** `docs/guides/INTRODUCTION.md` states
  the problem, what OpenWatch does, how it compares, the architecture and
  the security model, with every claim checked against the contract or
  code it describes. It exists in a clean clone and is part of the
  documentation set a release review covers. The README is now a landing
  page (install recipe, starting points, community, license) that links
  to it, so one document carries the product description. The
  documentation indexes and the writing skill point at it. An enhancement:
  rc.4 had no introduction, and its absence was not a defect. CP
  `features/OW-060`.

### Fixed

- **The writing skill's migration guardrail names the Kensa rollback
  store.** It said data lives in PostgreSQL only; Kensa remediation keeps
  rollback pre-state in a durable SQLite store that the backup runbook
  already tells operators to preserve. The retired-architecture warning
  (no Python-era layout, Docker Compose, Redis, Celery or MongoDB in
  current guidance) stays and is now explicit. CP `bugs/OW-059`.
- **The README and the scanning guide no longer claim what does not
  ship.** FedRAMP as a scan framework (the corpus has no such key; the
  guide's own framework table lists the keys it has), MFA "backup codes"
  (TOTP ships, recovery codes do not), and "saved queries" (nothing ships)
  are removed, and the README's contributor recipe says `make build`,
  since a bare `go build` fails on a fresh clone. The FedRAMP rows in the
  compliance-controls guide and two runbooks describe OpenWatch's own
  control mapping and an operator's regulatory context, and stay. CP
  `bugs/OW-061`.

## [0.8.0-rc.4] Eyrie (2026-09-19)

`v0.8.0-rc.3` built, passed every machine gate, and its fleet checks were
observed; its documentation review was not attested. The founder's review
of all 38 tracked documents found operational-safety defects in the secret
rotation, backup and recovery, upgrade and release runbooks, and factual
defects across the guides, the README and the contributor files. Under the
release policy the rc.3 tag and assets stay where they are, and the
corrections landed here, together with two product defects the corrections
uncovered and one authorization change. Nothing below is inherited from
rc.3; every gate runs again against this candidate.

### Fixed

- **The operator documentation says what ships.** The secret-rotation
  runbook backs the credential key up to a distinct path and switches by
  config instead of overwriting it, and says that rotating the JWT key
  invalidates access tokens only, with the session and refresh-token
  revocation that ends sessions. The backup runbook names the three-item
  recovery set (PostgreSQL, `/etc/openwatch`, the Kensa rollback store),
  restores with `pg_restore --dbname`, and verifies against tables that
  exist. The upgrade runbook states that installing the package is the
  migration and decides rollback from the observed schema version. The
  release runbook's signing-key export gate stops before any upload. Every
  documented command that needs `secrets.env` loads it inside the service
  user's shell. Runbooks pause a scheduler with a full-body `PUT`, say that
  `serve` runs scans, name the retention sweeper's tables, split `DELETE`
  and `VACUUM`, and read the health 503 as the error envelope it is. Guides
  state the PostgreSQL 15 floor, the score and coverage formulas with a
  worked example, the corpus framework keys and counts, the scheduler
  defaults, the `kensa-rules` package as the rule corpus, one-role binding,
  the five alert kinds and the two real threshold settings, and the host
  page as built. The README's install recipe uses `openwatch setup` with
  `kensa-rules`. Contributor files, the workflows README, the release
  runbook intro, the security policy's supported line, the report
  verification order, the changelog's own contradiction and the third-party
  notices are corrected. Every runbook procedure opens with what you need,
  who runs it, what it changes, how you verify it and how you recover, and
  the documentation index names three starting points. CP `bugs/OW-045` to
  `OW-053`, `features/OW-008`.

- **Drift alerts now fire.** The drift detector existed, was covered by its
  own tests and approved contract, and was never linked into the binary: no
  scan called it, so `drift_major`, `drift_minor` and `drift_improvement`
  could never be raised. `serve` and `openwatch worker` now run it after
  every completed scan with the built-in thresholds (10, 5 and 5 points).
  A scan completed by a separate `openwatch worker` process records
  `compliance.drift.detected` in the audit log but raises no alert and sends
  no notification, because the alert router runs inside `serve`; this is an
  approved v0.8 limitation, and the scaling guide says how to avoid it. A
  detector error is logged and never fails the scan. Contract `system-drift-detector` 1.3.0 (C-05
  rewritten, C-11 to C-13, AC-22 to AC-24). CP `bugs/OW-055`.
- **A custom role now grants its permissions.** A role created through
  `POST /api/v1/roles:create` could be assigned and bound, and conferred
  nothing: every request from a user whose only role was custom answered
  403, and `GET /api/v1/auth/me/permissions` listed an empty set. The
  identity binder now resolves a custom role's stored permission list on
  every binding path (session cookie, session JWT, API token). Which role
  binds when a user holds several is unchanged: the highest-precedence
  built-in role, or the custom role only when no built-in role is held.
  Contract `system-rbac` 2.3.0 (C-11, AC-27, AC-28). CP `bugs/OW-054`.

### Changed

- **Downloading the audit log now requires `audit:export`.** `GET
  /api/v1/audit/events/export` was gated on `audit:read`, so every role
  that could read the log could download it, while the permission registry
  declared `audit:export` for exactly that and granted it to `auditor`,
  `security_admin` and `admin` only. The route now enforces `audit:export`.
  `viewer` and `ops_lead` keep `GET /api/v1/audit/events` and lose the
  download; the Audit log page's Export buttons answer "Export failed
  (403)" for them. Contract `api-audit-events-query` 1.4.0 (C-08, AC-16).
  CP `bugs/OW-056`.

## [0.8.0-rc.3] Eyrie (2026-09-18)

Candidates before this one, both preserved and neither released:
`v0.8.0-rc.1` failed before any asset was built, refused by the tag-version
check; `v0.8.0-rc.2` built and passed every machine gate and the staged
remediation check, then failed the documentation review on guide passages
that described controls the product does not have. Under the release
policy a pushed tag is never moved, so both numbers are spent and the
corrections landed here.

### Added

- A GA release is now a distinct final-version commit built once into a draft
  release, verified in full against that exact build, and published by
  flipping the draft. The checker downloads every asset and hashes it against
  `SHA256SUMS` and verifies the manifest signature against `security/KEYS`
  (gates A1 and A2). `scripts/release-publish.py` publishes only on GO and
  changes nothing but the draft flag. `release.yml` refuses to rebuild a tag
  that already has assets. Nothing is inherited from a release candidate: a
  GA candidate gets fresh fleet, captain and documentation evidence.
- Release promotion now has a blocking documentation-review gate. A named human
  must verify every tracked Markdown file against the exact candidate commit
  and artifact before publication. Any document change invalidates that
  evidence. The release runbook documents how to prepare, check, and preserve
  the attestation without changing the reviewed commit.
- [The report-verification runbook](docs/runbooks/REPORT_VERIFICATION.md) documents how
  to check exported report content and signatures. Authenticity
  requires a separately trusted complete public key or the full SHA-256 digest
  of its decoded key bytes. The short signing-key identifier is only a
  correlation value and is not a trust anchor.

### Changed

- Incident response and other operational procedures previously filed under
  `docs/guides/` now live under `docs/runbooks/`. Update saved links that point
  at their former paths.
- Root scratch-file patterns in `.gitignore` are now anchored to the repository
  root, so similarly named documentation under nested tracked directories is
  visible to Git. Secret-like filenames remain ignored at any depth, including
  inside documentation example directories.

- **BREAKING: `GET /api/v1/fleet/compliance/trend` renames `avg_score_pct` to
  `score_pct`.** No alias, so a client reading the old name fails rather than
  silently receiving nothing. Every other surface already called this field
  `score_pct`, and the envelope's `aggregation_method` already says the value
  is an equal-host mean, so the `avg_` prefix carried no information the
  response did not otherwise state. The inconsistency was not cosmetic: it
  caused a real integration mistake during development, where a reader that
  looked for `score_pct` got null from this one endpoint and read it as a
  fleet with no score.

- **BREAKING: a newly generated executive or attestation report no longer
  carries `compliance_pct`.** It carries `score_pct` instead: the equal-host
  mean of the in-scope hosts' scores, to one decimal, and empty when no host
  produced a verdict. `compliance_pct` was a pooled whole percent, passing over
  every rule outcome in scope, so a host carrying 700 rules outvoted one
  carrying 50 and the number tracked the largest corpus rather than the fleet.
  Being a whole number, it also could never equal the one-decimal score every
  other surface reports, so a signed report disagreed with the app by
  construction. The two fields never appear together, and a report carrying
  both is rejected rather than published with two plausible scores.
- **Reports signed before this release keep working and are never rewritten.**
  Such a report is recognized by carrying no `artifact_class`. Nothing backfills
  one. It keeps its stored `compliance_pct`, its bytes, its content address and
  its signature, it still verifies and still exports, and both the PDF and the
  web page render it under a label saying the legacy formula is not comparable.
  **If you compare report numbers over time, do not plot a legacy value beside
  a current one.** They answer different questions.
- **Every signed report now carries a `provenance` block.** An executive or
  attestation report carries `artifact_class: score_bearing` plus the frozen
  envelope: formula version, aggregation method, lens, the engine versions
  behind the contributing scans with how many scored hosts each covers, corpus
  identity, and the participation counts. An exception register or remediation
  activity report carries `artifact_class: read_model`, because it aggregates no
  scan set: it has `corpus_identity_status: not_applicable`, empty
  `corpus_version` and `corpus_digest`, and no score or contributor count at
  all. The engine is copied from the scan runs that produced the outcomes, never
  from the process generating the report, so a rolling deployment cannot name an
  engine that never touched the host.
- The executive report now computes its score and its provenance from one
  database snapshot. Reading them in two statements let a signed report name an
  engine that did not produce the outcomes the score was taken over, and nobody
  can check a signed artifact after the fact.

- A host that a scan could not assess is now reported as unknown rather than as
  critically non-compliant. When a scan returns no pass or fail verdict, because
  every rule was skipped, OpenWatch used to record a compliance score of zero
  and place the host in the worst compliance band. That was a scanning problem
  wearing the appearance of a fleet emergency, and the two were indistinguishable
  on the dashboard. **`compliance_state` now reports `unknown` and
  `compliance_score` is empty for those hosts.** A host whose rules were all
  evaluated and all failed still scores zero and still reports critical, because
  that is a real result.
- **Upgrading repairs the hosts already recorded that way.** Migration 0061
  rewrites `host_compliance_schedule.compliance_state` to `unknown` and
  `compliance_score` to NULL for every host whose most recent completed scan
  produced no pass or fail verdict. It selects on that scan evidence and never
  on the stored zero, so a genuinely zero-percent host keeps its score and its
  critical state. It leaves `has_critical_findings`, `current_interval_minutes`
  and `next_scheduled_scan` untouched, so no scheduled scan is postponed. It is
  safe to re-run and changes nothing on a second pass. **If you read
  `compliance_score` from that table, it can now be empty.**
- Hosts that cannot be assessed are re-checked at least as often as hosts known
  to be failing. The default interval for the unknown state moves from 6 hours
  to 4, and a configured value slower than the critical interval is reduced to
  match it. Without this, correcting the fabricated score above would have made
  those hosts checked less often than before.
- **Daily posture snapshots can now hold an empty score, and the score column is
  no longer defaulted to zero.** Migration 0062 makes
  `posture_snapshots.score_pct` nullable. Empty means no rule produced a verdict
  that day. Zero means every evaluated rule failed. The old NOT NULL DEFAULT 0
  could not tell those apart, which is the same defect as the host state above,
  one layer down. **If you query that column, handle an empty value.** Existing
  rows keep the number they already held, and nothing is recalculated.
- **A scan that assesses nothing now clears the host's posture for that day
  instead of leaving the previous scan's score in place.** When a scan completed
  without producing a single pass or fail, it wrote no rule state, so the daily
  rollup had nothing to update and yesterday's number stayed in today's slot
  reading as current. The same held for a per-framework score after the host
  stopped carrying rules for that framework. **The day now reports no score with
  zero counts, and a framework series the current scan does not produce is
  removed for that day.** The evidence is the scan run's own outcome counts, all
  four of which must be recorded and zero. A host whose latest run recorded no
  counts, or recorded outcomes whose results are missing, is left exactly as it
  was rather than reported as unassessable. A host that has never completed a
  scan is untouched.
- **BREAKING: `GET /api/v1/fleet/score` no longer returns `passing_fraction` or
  `total_evaluations`.** Both are gone with no alias, so a client that reads
  them fails rather than silently receiving a different quantity.
  `passing_fraction` named a pooled ratio the product no longer computes and
  could not say "no score"; `total_evaluations` was its denominator. The
  response now carries `score_pct` (nullable, one decimal), the outcome counts
  behind it (`passing`, `failing`, `skipped`, `error`), `coverage_status` with
  its percentage, `hosts_scored`, `hosts_without_score`, `hosts_total`, and an
  `envelope` naming the lens, formula version, aggregation method, engine
  version and rule-corpus identity.
- **Every compliance score now names the scan engine that PRODUCED it**, not the
  version linked into whichever process answered the request. A completed scan
  records its worker's engine version, and the daily rollup, the fleet score,
  the group averages, the host detail page and the trends all copy that value.
  Before this, a rolling or split deployment could report an engine that never
  touched the host it was describing. **Scans completed before this release
  carry no engine version and report none**, which is a different fact from
  naming the current one.
- An aggregate reports engine identity the same way it reports the rule corpus:
  `engine_identity_status` (`unavailable`, `identified`, `mixed`,
  `partially_identified`), an `engines` list naming each version and how many
  scored hosts it covers, and `hosts_without_engine_identity`. `engine_version`
  carries a value only under `identified`. **A fleet where some hosts recorded
  an engine and some did not reports `partially_identified`, not a version**,
  which is what a fleet part way through an upgrade looks like.
- **BREAKING: the single-host compliance score is computed server side.** The
  host detail page and the scans list each derived a percentage in the browser
  from `passing / total`, so a host whose rules all skipped displayed 0% instead
  of no score. `score_pct` is now on the host compliance summary, the hosts
  list, and each category, alongside `coverage_status` and the envelope.
- **A soft-deleted host no longer counts toward the group it belonged to.**
  Manual group membership did not filter deleted hosts, so a deleted member
  still moved the group's average, its host and outcome counts, its online and
  down tallies, and its critical-host count, while the member list on the card
  correctly left it out. It also meant a bulk action scoped to a group resolved
  a host set that included deleted hosts.
- **BREAKING: group compliance averages are objects, not whole numbers.**
  `avg_compliance_pct` is replaced by a `score` object on both the per-group
  rollup and the Groups-page summary, in the same shape `GET /fleet/score`
  returns and sent through the same code. The integer rounded the one-decimal
  score a second time and could say nothing about which lens produced it or how
  many members it covered.
- Every score-bearing response now carries the envelope, not just the fleet
  endpoint: the host compliance summary, the per-framework chips, the hosts
  list, both group averages, and every trend point. Corpus identity reads `unavailable` on all of
  them until the scan engine can report it, but the field is there now, so
  adding that later does not reshape the API again.
- **Every compliance score on the API can now be empty.** `score_pct` on the
  host compliance summary, the per-framework chips, the daily trend, the hosts
  list and the fleet trend is nullable. Empty means no rule produced a verdict;
  0 means every evaluated rule failed. **If you read any of these, handle
  null.**
- Trend days now carry `formula_status` and `formula_version`, and **a day whose
  snapshot has no score is returned rather than omitted**, so an unassessable
  day is visible and explained instead of looking like a day with no data.
- The hosts list returns a server-computed `score_pct` per host. The web UI was
  deriving that percentage itself, with a formula that did not match the
  server's.
- **In the web UI, a compliance trend line now breaks at every formula
  boundary**, and a legacy segment is dashed and labeled as not comparable with
  current days. A day with no score is drawn as a hollow marker on the baseline,
  in a gutter below the chart, separated by a divider, so it cannot be read as
  zero percent. Hovering it says whether the day mixed formulas or could not be
  assessed. Averages and KPIs show a dash instead of 0% when nothing could be
  scored.
- **A missing compliance score is no longer colored as a failing one.** The
  Avg. compliance KPI on the Hosts page, the score on a group card and the
  Groups summary all painted an absent score in the same critical red as a
  fleet at 12%. Absence now reads as neutral. On the Hosts KPI, which also
  draws a bar, an absent score draws no bar at all, while a genuine zero keeps
  the critical color and draws a bar at zero, so the two are told apart at a
  glance.
- **The Hosts page no longer computes its own fleet average.** It showed a
  locally calculated mean while the server's answer was still loading, and kept
  showing it when the server answered that the fleet has no score. That was a
  second implementation of the compliance formula in the browser, and it could
  disagree with the dashboard. The page now shows no score until the server
  answers, then shows what the server sent.
- **Skipped rules are no longer described as "not applicable".** A skip means
  the scan did not evaluate the rule, which is not the same as the rule not
  applying to the host. The host compliance tab now says how many rules are in
  the view rather than how many were evaluated, states which of the two reasons
  made coverage unavailable, and shows "No score" rather than 0% when nothing
  was assessed. Group cards state participation and coverage next to the score,
  so a group average now says how many of its hosts it covers.
- **A compliance delta is not shown across a scoring-formula boundary.** The
  dashboard, the Hosts page and the host detail page compared two days whose
  scores came from different formulas, then drew an arrow and a color from the
  difference. Those numbers answer different questions, so subtracting them
  produced a movement that never happened. Each surface now shows no delta, no
  direction and no color in that case, and says why in plain words.
- **Report verification says what it actually proves.** The Verify control
  checks a report against the signing key this same server hands out, so a
  successful check shows that the content and the signature agree with that
  key. It is not offline verification and it does not establish authenticity.
  The result now says so, and points out that authenticity needs the key or its
  fingerprint compared against a copy you trust from somewhere other than this
  server. **The cryptography is unchanged. Only the claim is corrected.** The
  badge on a signed report now reads "Signature present" in a neutral color
  rather than "Signed by" in green, because no check has run when it appears. A
  browser that cannot verify Ed25519 is told the signature was not checked,
  which is separate from a signature that was checked and failed.
- **A daily fleet trend point reports no score when its snapshots were produced
  by more than one scoring formula.** This happens while a fleet is part way
  through the change: a host whose scans produce no usable evidence keeps its
  old-formula snapshot, and the two formulas measure different things, so their
  average answers no question. The counts are still reported, and each day now
  says which formula produced it: `identified` when every snapshot used the new
  formula, `legacy_unknown` when they all predate it, `mixed` when they
  disagree. **A legacy day and a new-formula day both carry a score, and those
  scores are not comparable**, which is why the status says which is which
  rather than only flagging the mixed case.
- **The compliance trend endpoints return a day with no score as `null`**,
  rather than drawing it as zero percent. The chart leaves a gap for it, the
  same gap it leaves for a day with no snapshot at all. The fleet trend also stops averaging an
  unassessable host in as zero: the daily average is the mean of the hosts that
  produced a score, and the hosts that produced none are counted separately.
- `posture_snapshots.score_pct` changes type from `REAL` to `numeric(4,1)`.
  A compliance score is shown to one decimal and `REAL` cannot hold one: it
  stored 66.7 as 66.69999694824219, so a score read back never equaled the score
  computed. **If you query the column directly, it now returns an exact
  one-decimal value.** Stored values keep the number they already meant.
  Changing the column type rewrites the table and locks it while the
  migration runs, so a large deployment should upgrade in a maintenance
  window. The upgrade guide explains how to estimate the time.
- Daily posture snapshots now record how the number was produced
  (`formula_version`, `aggregation_method`, `engine_version`) and the rule corpus
  it measured against (`corpus_identity_status`, `corpus_version`,
  `corpus_digest`). Rows written before the upgrade carry none of the six, and a
  later release will not fill them in. The arithmetic behind an old row is
  knowable, but the rule corpus it measured against is not, and labeling those
  rows would imply they compare with new ones on an axis they do not.
- **A completed scan now records the rule corpus as `unavailable` rather than
  naming the corpus installed at the time.** Until the Kensa scan engine can
  report which corpus it used, naming one would assert a measurement nobody
  made. This is not the same as empty: empty means the scan run predates the
  columns, while `unavailable` means the scan happened and its corpus cannot be
  identified.
- Downgrading past this release is refused while any snapshot holds an empty
  score. Rolling back restores the NOT NULL column, and the only way to do that
  is to write those rows to zero, which is the fabricated verdict this release
  exists to remove. Set an explicit value for those rows first.

- A drift alert is no longer raised for a host whose scan produced no verdict.
  A scan returning only skipped rules used to compare a fabricated zero against
  the host's real previous score and report a major compliance collapse, routed
  to Slack, email or a webhook. **Nothing to do:** such a scan now reports no
  drift at all. Genuine score movements alert exactly as before.

- Compliance scores now count only the rules a host's most recent completed
  scan actually evaluated. Before this, a rule that left the scan corpus, by
  being merged, renamed, or dropped, kept its last verdict forever and kept
  counting. A rule that was failing when it left stayed failing permanently:
  no scan could clear it and no remediation could fix it, because the scan
  engine no longer ships a handler for it. **Scores on affected hosts will
  move, and the direction depends on what those retired rules were last
  recorded as.** A retired rule that was failing was inflating the work
  remaining; one that was passing was inflating the score. Nothing is deleted;
  the historical rows stay on disk and scan history stays fully browsable and
  exportable.
- **Some hosts may show as "never scanned" until their next scan completes.**
  This affects hosts whose rule state was recorded before OpenWatch began
  keeping a scan logbook, so there is no completed scan to attribute those
  rows to. Showing no data is the honest answer, because we cannot prove which
  corpus those hosts were measured against. It corrects itself on the next
  scan, and you can trigger one rather than wait.
- A remediation no longer overwrites the severity and framework mapping that
  the scan recorded for the rule it fixed. A remediated rule used to lose
  both, which dropped it out of every framework-scoped score and, because the
  daily posture snapshot is computed for the whole fleet in one statement,
  **stopped posture snapshots for every host until that rule was rescanned.**
  Upgrading repairs the affected rows from stored scan results where they
  exist.
- OpenWatch deletes expired rows from three tables on a schedule:
  `idempotency_keys` after 24 hours, `sso_auth_states` after 1 hour, and
  `auth_mfa_otp_uses` after 24 hours. Nothing removed them before, so on a
  long-running install these tables can be large. **The first sweep after you
  upgrade may delete a big backlog.** It runs in bounded batches, oldest rows
  first, so it does not hold a long lock. Deleting rows frees space for
  PostgreSQL to reuse but does not return it to the filesystem. **If you
  upgraded to reclaim disk, run `VACUUM FULL` or `pg_repack` on those tables
  after the first sweep.** `VACUUM FULL` takes an exclusive lock.
- A used one-time MFA code is now rejected for 24 hours rather than
  indefinitely. **Nothing to do.** OpenWatch accepts a TOTP code only within 90
  seconds of its own time step, so this does not change which codes it accepts.
- A license carrying a feature id this build does not recognize now stays valid
  and enables the features it does recognize. It used to be rejected outright,
  so a license issued against a newer feature list disabled an entitled install
  completely.
- `openwatch --version` reports FIPS state measured from the running binary
  rather than from a build flag. A binary built with the flag set but without
  the FIPS module no longer claims to be in FIPS mode, and a mismatch between
  the two is reported.
- Running with `GODEBUG=fips140=only` now prints a warning. That mode refuses
  algorithms the SSH library needs, so every scan and remediation fails against
  every host. Use `fips140=on`.
- A release build fails when the git tag disagrees with `packaging/version.env`.
  Every v0.7.0 release candidate shipped as `openwatch-1:0.7.0-1`, so `dnf
  upgrade` between two candidates reported nothing to do and `rpm -q` could not
  tell them apart. **Release candidates now carry distinct package versions.**
- CI pins Specter to the version in `.specter-version` (0.15.1), and the spec gate now rejects annotation warnings
  as well as errors, rather than errors alone. **This is a
  contributor-facing change with no effect on a running install.** A test that
  claims an acceptance criterion must name that criterion in a way the test
  runner actually prints, so the evidence behind a criterion can be found. The
  repository had 232 annotations that named no visible test, all now repaired.
  The gate lives in one script that `make spec-check` and CI both run, so the
  local check and the CI check cannot drift apart. Severity is not the filter:
  `specter check --test` exits 0 with warnings present, and one diagnostic kind
  stays a warning even in strict mode, so the gate reads the reported counts
  instead of the exit status.
- The Specter manifest drops two settings that v0.15 no longer applies.
  `system.tier` is deprecated upstream and never set any spec's tier, and the
  `default` domain's `tier` is a checked assertion rather than something it
  hands down. That domain holds specs at three different tiers, so no single
  assertion was true for 45 of them. **Each spec's own declared tier is
  unchanged**; only the manifest stopped claiming otherwise.

### Removed

- Quotas, which were never enforced and never appeared in any response: the
  `quota.max_hosts_exceeded`, `quota.max_users_exceeded`,
  `quota.max_scans_per_day_exceeded` and `quota.concurrent_scan_limit` error
  codes, and the `license.quota_exceeded` audit event. **If you match on those
  codes, they will not appear again.** OpenWatch does not cap hosts, scans,
  users, or retention.
- The `license_gated` field from `GET /api/v1/auth/permissions:registry`.
  Entitlement is decided by the route, not the permission, because per-host and
  fleet-scale use the same permission. **If you read that field, drop it:** it
  was populated for one permission that no route required, so it never affected
  a request.

### Fixed

- The remediation guide described a rollback reason prompt and a confirmation
  dialog that do not exist; the shipped action is one click with immediate
  effect, recorded as `remediation.rolled_back` with the clicking user. The
  hosts, groups, discovery, remediation, drift and alert procedures in the
  guides now name the controls that ship, and bulk remediation is named as an
  OpenWatch Enterprise feature. The installation guide separates package
  dependency resolution from what `openwatch setup` validates and states the
  RHEL 8 PostgreSQL stream prerequisite. The backup runbook creates the backup
  directory it writes to.
- A staged remediation was audited as `"outcome":"failed"` beside
  `"status":"staged"`, and the worker's terminal audit events carried a nil
  actor as a user. The terminal outcome is now the request's six-outcome
  status, the user who invoked the fix or rollback rides in the signed job
  payload and is named on the terminal event, and work no user initiated is
  recorded as system with no invented actor (`api-remediation` 1.7.0, C-10).
- The release runbook had the operator set `VERSION` in one step and type the
  tag in another, so `v0.8.0-rc.1` was signed and pushed against
  `VERSION="0.8.0"` and refused by the hosted tag check before any asset was
  built. The candidate block now derives the tag from `packaging/version.env`,
  runs the check first, and stops on any failed prerequisite; a test executes
  the documented block against differently versioned copies of the tree.
- The `setup` and `upgrade-from-ga` package harnesses looked for a candidate
  package by its raw version and could not find the tilde-encoded file the
  build produces, so every correctly versioned candidate failed those gates.
  They now derive the on-disk name with the build's own encoding.

- Scan backoff now prevents the scheduler from dispatching a host again until
  its suppression window expires. Migration 0064 gives scan and intelligence
  backoff independent rows, so a failure or success in one subsystem no longer
  overwrites or clears the other's state. The normal upgrade migration applies
  the schema change; no separate operator action is required.
- License key rotation. The fallback to the previous signing key matched an
  error that only the HMAC path returns, so it could never run and rotation
  would have failed the first time a previous key shipped. **Nothing to do:** no
  release has shipped a previous key yet.
- Enterprise Linux rebuilds are graded against the benchmark they actually run.
  An AlmaLinux or Rocky host asked for a lens keyed to its own distro id, which
  no rule in the corpus emits, so the host got no compliance score at all. It is
  now graded as its upstream, which is what Kensa was already scanning it with.
  **After upgrading, rebuild hosts gain a score where they previously showed
  none.** Confirmed on a live AlmaLinux 9.8 host that had 769 rules evaluated
  and no lens.
- `openwatch migrate` refuses to run against a PostgreSQL version the schema
  cannot build on, instead of failing partway through and leaving the schema
  half applied. Between the hard floor and the supported floor it warns and
  continues. **If you are below the floor, migrate now stops before touching the
  database** rather than after.

### Security

- An idempotent request is now cached per caller, and an unauthenticated
  request is never cached at all. Before this, a stored response was looked up
  by the `Idempotency-Key` header alone, and the cache answered before the
  handler ran. So anyone who knew a used key and its exact body was served the
  stored response, whatever their identity, and no permission check applied.
  **If two of your clients share an Idempotency-Key, they now each get their own
  cached response instead of one seeing the other's.** Existing cached entries
  are dropped on upgrade; a client mid-retry re-executes once, the same as when
  an entry expires.
- Skipping the cache for unauthenticated requests also closes two things it was
  doing quietly. `POST /api/v1/auth/logout` accepts no credentials, is not rate
  limited, and returned a cacheable 204, so anyone who could reach the port
  could write rows without limit and nothing ever removed them. And a login or
  refresh call carrying an `Idempotency-Key` stored its response body, which
  contains a live access token and refresh token, as readable JSON for 24 hours.
- The cache identity now includes the method, path and query, not the request
  body alone. Two different endpoints called with the same key and the same body
  used to share one entry, so one route could answer with another's stored
  response. That now returns 409 `idempotency.key_reused` instead.
- Two diagnostics routes now require a permission. `POST /api/v1/diagnostics:echo`
  requires `system:read` and `POST /api/v1/diagnostics:evaluate-alert` requires
  `policy:read`. Both were reachable without any credentials. Every call to
  `:echo` wrote an audit event and a stored idempotency record, and nothing
  limits the rate, so anyone who could reach the port could grow two tables
  without bound. `:evaluate-alert` returned the deployment's alert thresholds
  one score at a time, so walking the score from 0 to 100 read back the
  configured policy. **Every built-in role holds both permissions**, so a
  signed-in operator is unaffected.
- `GET /api/v1/license` no longer tells an unauthenticated caller who the
  customer is, when the contract ends, or what this host's clock did. The route
  stays reachable without credentials, because the sign-in screen needs to lock
  or unlock controls before anyone logs in, but it now returns only `tier`,
  `status` and `features` to that caller. `customer_id`, `expires_at`,
  `using_prev_key`, `in_grace_period` and the new `clock_rollback_detected`
  require `system:read`. **Every built-in role holds `system:read`, so a
  signed-in operator sees exactly what they saw before.** Only an anonymous
  caller loses fields.
- `POST /api/v1/diagnostics:premium-echo` requires `system:read` and rejects a
  message over 1024 characters. It previously checked the license and nothing
  else, so on a licensed deployment any unauthenticated caller could reach it,
  and there was no length limit on the text it wrote into an audit event and
  into a stored idempotency record. The permission is checked before the
  license check, so a caller who fails it gets 403 and cannot use the 402 to
  discover what the deployment is entitled to.
- Clock-rollback detection works across a restart. The watermark is now stored
  in the database (migration `0057`) instead of process memory, so the check
  survives a reboot. It also compares the current time against that watermark
  rather than the license's `iat`, which never moved when a clock was wound
  back. A deployment that has never recorded a watermark skips the check, which
  is correct on a first boot.
- A detected rollback warns and still loads the license. It sets a flag, emits
  `license.clock_rollback_detected`, and every other check still applies. It
  does not withhold entitlement, because a clock that once jumped forward would
  otherwise drop a licensed deployment to the free tier until someone deleted a
  database row.

## [0.7.1] Eyrie (2026-08-04)

Remediation stops being a black box. v0.7.0 could tell you a fix had been
reverted and nothing more; this release shows what the engine did, what it
found on the host first, and what a fix will do before you approve it.

### Added

- **See what a fix will do before approving it.** Expanding a remediation
  request that has not run shows the plan: the steps that would be applied, how
  the result will be checked, and how each step can be undone, in the engine's
  own words rather than a restatement of the rule. It is planned against the
  host at that moment and nothing is changed. A fix that touches SSH,
  networking, PAM or firewall state says so, and says that the change reverts
  itself if the host stops answering, which is what stops a hardening fix from
  locking you out of the host you are hardening.
- **See what happened, phase by phase.** An executed request now shows the
  Capture, Apply, Validate and Commit phases with the engine's account of each.
  When a fix fails you get the reason instead of only "reverted, host
  unchanged". Three consequences are stated in words because none can be read
  off the status: a step that rollback will not reverse, a change written but
  not live until reboot, and a step that cannot be rolled back at all.
- **See what was on the host before the change.** Each captured step shows a
  one-line summary of the state that was recorded before anything was applied,
  and the plan preview shows the same for the current host. The full captured
  state is still available and is still what an auditor should read; the
  summary is for the screen and is not a substitute for it.

### Fixed

- **A rule that was already compliant no longer looks like a fix that ran, and
  no longer offers to roll back.** When a rule already passed, the engine
  reported the same result as a successful remediation, so OpenWatch marked the
  request executed, showed it as fixed, and offered a Roll back for a change
  that never happened and captured nothing to restore. Such a request now
  reports that no change was made, explains that the host already satisfied the
  rule, and offers no rollback.
- The plan preview no longer reports that a fix has no validators. Every rule
  showed that, and it was wrong: the rule's own check re-runs after a fix is
  applied and the captured state is restored if it does not pass. The preview
  now says so.

### Changed

- **Kensa 0.9.0.** Brings the engine-side surfaces this release is built on.
  Compliance verdicts are unchanged from 0.8.0, so fleet scores do not move on
  upgrade.

## [0.7.0] Eyrie (2026-07-30)

Enforcement and integrity. Authorization and licensing are now guaranteed by the
build rather than by review, and remediation reports what actually happened on
the host.

### Added

- **`openwatch setup` installs and configures a deployment in one command.**
  After installing the packages, run `openwatch setup` as root: it detects the
  distribution, PostgreSQL, SELinux, FIPS and fapolicyd, shows a plan marking
  what is already done, asks before it changes anything, then provisions
  PostgreSQL, creates the role and database, writes the DSN, migrates, creates
  the first administrator, opens the listen port, starts the service, and
  confirms the API answers with `db_connected`. Every change lands in a receipt
  at `/var/lib/openwatch/setup-receipt.json`. It is safe to re-run after a
  part-way failure: each step reports whether it is already satisfied before it
  acts. `--yes` runs unattended, `--save-plan` and `--plan` capture and replay a
  configuration across a fleet, and no credential value is written to either the
  plan or the receipt. `pg_hba.conf` is only edited with `--manage-pg-hba`, and
  `--no-firewall` declines the port. The manual database and configuration steps
  remain documented in the installation guide for anyone who prefers them.
- **`GET /api/v1/capabilities`** lists every capability with whether this
  deployment can use it, so a client can show a locked or upgradable control
  instead of discovering an entitlement by receiving a `402`. Unauthenticated,
  and it reports no customer identity or license detail.
- **Remediation reports what happened, not just success or failure.** Four new
  outcomes appear on remediation requests and in the UI: `staged`, `reverted`,
  `not_applied` and `partially_applied`. A client matching on the remediation
  status enum must handle them. What each means:
  - `staged` the change is written but takes effect at the next reboot. The host
    is changed and a re-scan still reports the rule failing until it reboots.
    You can roll it back.
  - `reverted` validation failed and the host was restored. Nothing was left
    changed.
  - `not_applied` no change was made.
  - `partially_applied` the run did not complete cleanly and some steps cannot
    be reversed automatically. Inspect the host.

### Changed

- **OpenWatch now requires PostgreSQL 15 or newer, and will not install an
  older one.** PostgreSQL 13 left upstream support in November 2025 and 14 does
  so in November 2026, so neither is a supported target for a new install. RHEL
  9 and its derivatives still default to 13, so `openwatch setup` enables the
  `postgresql:16` module stream before installing; if you have already enabled a
  stream, it uses yours. **An existing deployment on an older PostgreSQL keeps
  working and keeps upgrading** - the requirement governs what a new install
  builds, not what an existing one may run. If you ask `setup` to configure a
  database server older than 15 that is already on the host, it refuses and
  prints the `dnf module switch-to` and `pg_upgrade` commands rather than
  changing your cluster's major version for you.
- **`openwatch setup` now writes the `pg_hba.conf` rules itself when it
  installed PostgreSQL in the same run,** so a fresh host is a single command
  with no manual step. On a PostgreSQL that was already on the host it still
  asks: pass `--manage-pg-hba` to let it edit the file, or add the two printed
  lines yourself. `--no-manage-pg-hba` declines in both cases. Whenever it does
  edit, it backs the file up, inserts its rules above the existing ones,
  reloads, and restores the original if the reload fails.
- **`postgresql-contrib` is no longer installed.** Nothing in OpenWatch used it:
  no migration creates an extension, and `gen_random_uuid()` has been part of
  core PostgreSQL since 13. One fewer package on every host.
- **Debian 12, Ubuntu 24.04 and AlmaLinux 10 are now covered by automated
  testing,** so `openwatch setup` runs on them without `--allow-untested`. Each
  is installed from scratch in CI on every change, and the installer is re-run
  to confirm it is safe to repeat. RHEL 10 and Ubuntu 22.04 are recognized but
  still uncovered, and continue to need the flag.
- **The paid tier is now OpenWatch Enterprise and the free tier is OpenWatch
  Community.** Wherever the API reports a license tier, the enum is now
  `free | enterprise` rather than `free | openwatch_plus`. Update any client
  that matches on the literal string `openwatch_plus`. **Action required if you
  hold a license key:** keys minted with the `openwatch_plus` tier must be
  re-issued as `enterprise` before they validate. No deployment gains or loses
  access.
- **SAML 2.0 SSO and FIDO2 / WebAuthn MFA are now available in the free tier.**
  No deployment gains or loses access. `GET /api/v1/license` now lists
  `sso_saml` and `fido2_mfa` in its `features` array; update any client that
  asserts on the array's exact contents or length.
- **Kensa 0.8.0. Compliance verdicts change on the first scan after upgrade, and
  fleet scores move with them.** These are corrections, not regressions, but
  they are visible: password-quality rules now read `pwquality.conf.d/` drop-ins
  as well as the base file, `maxrepeat` and `maxsequence` now fail an explicit
  `=0` (which disables the check and previously passed), and where CIS and STIG
  disagree on a required value the stricter one now ships. Set a looser value
  with a scan variable if your baseline is CIS. Expect drift alerts on the first
  scan. The corpus grows to 769 rules, Ubuntu 22.04 and 24.04 STIG coverage
  rises from about 6 percent to 84 and 86 percent, and CIS Ubuntu coverage
  reaches about 42 and 39 percent. **Upgrade `openwatch` and `kensa-rules`
  together**, in one transaction.
- **Signed attestation reports now require OpenWatch Enterprise.** Generating,
  exporting or scheduling a report of kind `attestation`, including its fleet
  OSCAL assessment-results face, returns `402` without it. Everything else stays
  free: the `executive` report kind at any scope, per-scan and per-host OSCAL
  (`/scans/{id}/oscal`), the report signing key, and listing and reading
  reports. A scheduled attestation report is skipped while unlicensed rather
  than failing.
- **Triggering a connectivity check now requires `host:connectivity_check`**
  instead of `host:read`, because it makes the server open a connection to the
  managed host. **`viewer` and `auditor` lose this;** `ops_lead`,
  `security_admin` and `admin` keep it. Grant the permission to a custom role if
  you need it elsewhere.
- **Three endpoints that answered anonymously now require permission.**
  `POST /api/v1/diagnostics:enqueue-test-job` requires `system:config_write`;
  `POST /api/v1/admin/license:verify` requires `system:read`; and
  `GET /api/v1/license` omits `customer_id` unless the caller holds
  `system:read`. Tier, status and features stay available without a session.
- **`POST /api/v1/auth/logout` can now return `500`.** It does so when the
  server cleared your cookies but could not revoke the session or refresh token,
  which means the credential may stay valid until it expires. Treat any
  non-`204` response as "signed out here, but revoke explicitly": the previous
  behavior reported success either way.
- **The permission `system:config:write` is spelled `system:config_write`** in
  the API contract. The old spelling matched no registered permission. Update
  any client or role definition that used it.
- Assigning a role, minting an API token, or creating a custom role is now
  refused when the requested role cannot be resolved, and a custom role can no
  longer grant a permission its creator does not hold. An unknown role id still
  returns `400`.

### Fixed

- **OpenWatch now runs on Debian and Ubuntu. Earlier `.deb` packages could not
  start at all.** The DEB shipped `/etc/openwatch` owned by `root:root`, and the
  service runs as the `openwatch` user, so it exited immediately with a
  permission error reading its own configuration. The RPM was unaffected.
  v0.7.0 is the first release that works from the `.deb`.
- **`openwatch setup --yes` always failed.** The default plan reads the
  administrator password from an interactive prompt, and `--yes` makes the run
  non-interactive, so the two could never be combined. It now stops in preflight
  and names the flag that resolves it, rather than failing later after printing
  the whole plan. The same applies to any run without a terminal, such as
  `ssh host 'openwatch setup'`. Pass `--admin-password-from` with `generate`,
  `env:NAME` or `file:PATH` for an unattended install.
- **Settings > Compliance policies showed an empty "Scan variables" section
  with no explanation** when the Kensa rule corpus could not be loaded. It now
  reports that the corpus is unavailable and names the package and path to
  check. A deployment that genuinely has no scan variables says so.
- A remediation whose rollback could not be verified is now reported as
  `partially_applied` with a prompt to inspect the host, instead of as a plain
  failure.
- A remediation that only staged a change no longer marks the rule as passing.
  A re-scan correctly continues to report it failing until the host reboots.
- **Rolling back a staged remediation returned a conflict instead of running.**
  The interface offered a Roll back action on a staged change and the request
  was refused, leaving the change in place on the host with no way to undo it
  from the application. Staged remediations can now be rolled back.

### Security

- **Login no longer reveals whether a username exists.** A sign-in attempt for
  an unknown account now costs the same password-hashing work as a real one, so
  response time cannot be used to enumerate accounts.
- Bumped `golang.org/x/text` to 0.39.0 (GO-2026-5970).
- Kensa 0.8.0 corrects two checks that could report a false result: audit rules
  are now matched on whole fields, so a rule watching `/usr/bin/su` no longer
  matches a host that audits only `/usr/bin/sudo`, and password-quality checks
  no longer pass a host whose configuration disables them.

## [0.6.0] Eyrie (2026-07-17)

### Added

- **The framework lens is now the default compliance score on every surface.**
  With an org default lens (or a per-host / per-group target) set, the
  compliance score reflects that framework by default on the hosts list, Scans
  → Coverage, the fleet KPI, the Groups-page averages, and the host-detail
  compliance trend: not only the host-detail hero tile. Previously those
  surfaces showed the raw all-rules score unless a framework was explicitly
  requested. An explicit `?framework=` still overrides. See spec
  `system-compliance-lens`.
- **Framework-scoped posture snapshots: the compliance trend follows the
  lens.** The daily posture rollup now stores an OS-resolved score per framework
  family per host per day (migration 0053) alongside the all-rules series. The
  host trend card and the dashboard fleet trend read the effective lens's
  series, so the trend agrees with the hero tile, and switching the org default
  lens selects a different pre-computed series with no recompute. History is
  start-fresh (per-family series accrues forward from the migration). Specs
  `system-posture-snapshots`, `api-compliance-trend`.

### Fixed

- **Per-host compliance scores resolve to the host's OS-specific benchmark.** A
  family lens (e.g. STIG) is scored against the host's own corpus key (a RHEL 9
  host's STIG = `stig_rhel9`), not the union of every OS variant. Before, the
  hosts list scored a RHEL 9 host against RHEL 8/10 and Ubuntu STIG rules too
  (a family-wide match), so the list read (for example) 70% while the
  host-detail tile read 88% for the same host and lens. Every per-host score
  surface: list, Coverage, host summary, fleet score, Groups averages: now
  agrees. New `framework.OSResolvedMatchSQL`.
- **The Groups page compliance averages are lens-scoped.** The per-group and
  groups-page fleet averages were the last surface still counting all rules;
  they now follow the effective lens (OS-resolved), so the Groups fleet average
  equals the hosts-page fleet KPI.

## [0.5.0] Eyrie (2026-07-14)

### Added

- **Per-host and per-group compliance targets (UI + host override).** Building on
  the per-host and per-group target foundation, a host or a site group can now be
  assigned a target framework family from the UI (the host Compliance tab and the
  Groups page). A host's own target wins over its site group's, which wins over
  the org default; a host's compliance summary and default lens follow that
  effective target. Set via `POST /api/v1/hosts/{id}:target` and
  `POST /api/v1/groups/{id}:target` (`host:write`). See spec
  `system-compliance-lens`.
- **Interactive compliance trend chart.** The host Compliance-trend card and the
  dashboard fleet-trend widget now share one interactive chart. Hover any point
  to read its date and score (the fleet chart also shows host count, failing
  rules, and hosts with critical findings). The chart uses a fixed 0 to 100
  scale with an 80% target line, and a date-positioned axis so a day with no
  snapshot shows as a real gap rather than an interpolated line.

### Fixed

- **The framework-lens allowlist now applies to the per-host lens bar.**
  Disabling a framework family under Settings, Compliance policies, Limit lens
  options now also removes it from a host's "View as" chips, not just the
  org-level picker. Deep links to a disabled family still work; the allowlist is
  a display filter, not a security boundary.
- **The Limit lens options toggle no longer silently reverts,** and changing the
  default lens no longer clears the enabled-frameworks allowlist (the config
  write is a full replace, so the default-lens control now preserves the
  allowlist).
- **Compliance exceptions handle a lapsed request correctly.** A pending request
  whose expiry has already passed is now moved to expired by the hourly sweep
  instead of sitting pending forever, and approving a lapsed request is refused
  with a clear error rather than creating an immediately-dead waiver.

## [0.4.0] Eyrie (2026-07-13)

### Added

- **Org-wide default compliance lens.** A scan always runs the full Kensa
  corpus; a framework lens is a read-time view over that one result. An admin
  can now set an org-wide default lens (Settings, Compliance policies, Framework
  lenses) so the compliance scores on the dashboard, hosts list, and host detail
  default to a chosen framework family (for example STIG or CIS) instead of the
  framework-agnostic All rules baseline. The default is a family, so it resolves
  per host to the OS-appropriate corpus key (`stig_rhel9` on RHEL 9,
  `stig_rhel10` on RHEL 10); a host with no key for the family scores N/A under
  it. All rules stays the factory default. Individual host views can still
  switch lens. Backed by `GET /api/v1/compliance/frameworks` (corpus-derived
  family list, `host:read`) and `GET`/`PUT /api/v1/system/compliance/config`
  (`system:read` / `system:config_write`). See spec `system-compliance-lens`.
- **SMTP email notifications with per-severity routing.** A notification channel
  can now deliver over SMTP to any mail service or a local relay such as Postfix,
  with three transport modes: `starttls` (required, the default), implicit
  `tls` on port 465, and `none` for a trusted local relay. A per-channel
  severity threshold routes alerts by level (for example, high and above), and
  a self-signed-certificate option covers internal relays without a public CA.
  See spec `system-notifications`.
- **Self-service profile editing.** A signed-in user can update their own
  display name, full name, job title, timezone, and phone, and change their
  email. An email change is checked for uniqueness against active accounts. See
  spec `system-user-management`.

### Security

- **Kensa bumped to v0.7.6, patching a root command injection in the
  remediation handlers.** The `file_content`, `file_absent`, and
  `config_append` handlers interpolated `owner`/`group`/`mode` values into
  `chown`/`chmod` unquoted, so a rule or scan-variable value such as
  `owner: "root; touch /tmp/x"` could execute as root on the target host.
  OpenWatch runs single-rule remediation (apply + rollback) in-process
  through these handlers, so this reaches the host-mutating path shipped in
  0.3.0. All sites now shell-quote the value. The public Kensa surface
  OpenWatch links (`api/`, `pkg/kensa/`) is unchanged.

### Changed

- **Go toolchain 1.26.4 to 1.26.5** (required by Kensa v0.7.6).
- **Kensa rule corpus 647 to 748 rules** (RHEL 10 STIG V1R1 coverage
  campaign; additive, no rules removed). Ships via the `kensa-rules`
  package, now 0.7.6.
- **Three built-in scan-variable defaults now use the STIG baseline:**
  `shadow_crypt_min_rounds` 5000 to 100000, `ssh_client_alive_interval`
  900 to 600, and a new `account_inactive_days` (35). Operators who rely
  on the shipped defaults (no override set under Settings, Scan Variables)
  will see the affected rules evaluated against the stricter thresholds on
  the next scan. A host that passed under the old defaults may flip to fail
  (recorded as a pass-to-fail transition). Set a scan-variable override to
  retain the previous values.
- **`kernel_module_state` check widened (leniency only):** a module
  disabled via an `install /bin/false` override, or absent from the kernel
  tree entirely, now counts as disabled. This only turns former false
  failures into passes.

### Fixed

- **Per-host and per-group maintenance now suppress scans everywhere.** Putting
  a host into maintenance (or a group the host belongs to) previously did not
  reliably stop scheduled scans: the scheduler read a per-host flag that the
  maintenance controls no longer wrote. A new `host_effective_maintenance` view
  unifies per-host and per-group maintenance, and the scheduler and worker honor
  it, so a host in maintenance from either source is skipped.
- **Notification channel test surfaces the real failure.** A failed channel
  test returned a bare 400 with no detail. It now reports the underlying error
  (for example, a TLS or connection failure) while scrubbing secrets: a webhook
  URL embedded in an error is stripped so it can't leak into the response.
- **Host-detail "paused for maintenance" tile now reflects real state.** The
  host-detail Auto-scan card read a schedule column the scheduler stopped
  writing (it moved to the per-host/per-group maintenance view in an earlier
  change), so a host in maintenance never showed as paused on its own page. It
  now reads the effective-maintenance view.

---

## [0.3.0] Eyrie (2026-07-06)

### Added

- **Live per-host scan indicator.** While a scan is running, the host now shows
  a live **Running / Queued** state instead of only its last-scan time: on the
  Scans coverage list, the Hosts card/table, and the host-detail hero and
  re-scan buttons. Backed by a new `scan.started` server-sent event and a
  `scan_state` field on the host read models (no polling); the paired
  `scan.completed` clears it. Also fixes the host-detail hero "LAST SCAN" tile,
  which previously always showed a placeholder.
- **Host user password-aging + expiry alerts.** The host **Users** tab is
  redesigned into KPI tiles (accounts / sudo / locked / stale passwords) and
  per-account cards (full name, shell, groups, sudo, status) with a
  password-aging line: when a max-age policy is set it shows time to expiry
  (amber inside the warn window, red once expired); with no policy it shows the
  password's age and flags the missing rotation policy. System/service accounts
  collapse behind "Show all". The OS-intelligence collector now captures the
  GECOS, shell, and `/etc/shadow` aging fields it previously discarded.
- **Password-expiry notifications.** A daily sweep raises a re-nag-safe in-app
  notification for each host user whose password is expired or within a
  configurable warn window (`security.warn_days_before_password_expiry`,
  default 14). Delivery is the in-app bell, scoped to host-readers.

### Changed

- Bumped the Kensa compliance engine to **v0.7.4** (byte-perfect rollback of
  newline-terminated files, `service_state`/`service_enabled` verdict fix, and
  the v0.7.2 atomicity + input-hardening fixes). The rule corpus is 647; ship
  the matching `kensa-rules` 0.7.4 package alongside the binary.

---

## [0.2.1] Eyrie (2026-06-30)

### Changed

- Relicensed the OpenWatch core from the AGPLv3-based Community License to the
  **Apache License 2.0** (see LICENSE and NOTICE). OpenWatch is now permissively
  open source: free to use, modify, self-host, and redistribute, including
  commercially, with attribution and no copyleft obligation. The compiled binary
  still statically links the Kensa engine (BSL-1.1), so a binary distribution is
  a combined Apache/BSL work (see NOTICE).
- The landing and login pages now show the running version live, read from the
  server's version endpoint instead of a hardcoded string. The header badge
  shows the codename and version (for example "Eyrie · v0.2.1") and the footer
  reads "OPENWATCH // v0.2.1 // EYRIE". The stale "pre-release" label is gone.

---

## [0.2.0] Eyrie (2026-06-29)

First general-availability release of OpenWatch. Consolidates the `0.2.0-rc`
series into a stable line; see the rc sections below for the incremental
development history.

### Added

- Two-factor authentication enrollment now shows a scannable QR code, so most
  authenticator apps (Authy, Google Authenticator, 1Password, and similar) can
  be set up by scanning instead of pasting the setup URI by hand.
- Ubuntu 22.04 and 24.04 are now scannable compliance targets. The Kensa v0.7.0
  rule corpus adds Ubuntu coverage (FIPS ciphers and key exchange, password
  hashing, host firewall, and more); previously the corpus was RHEL-only.

### Changed

- Upgraded the Kensa compliance engine to v0.7.0. The rule corpus grows from 538
  to 630 rules, corrects roughly 70 wrong STIG and CIS framework citations (so
  scan results and OSCAL export now report the right control IDs), and repairs a
  class of checks that previously could never fail (about 41 checks, including a
  high-severity blank-password check). The kensa-rules package tracks the engine
  version automatically.

### Security

- The Kensa v0.7.0 upgrade fixes a root command injection in the file-permission
  remediation handler: rule-supplied owner, group, and mode values were spliced
  into chown and chmod unquoted on both the apply and rollback paths, so crafted
  rule content could run arbitrary commands as root during remediation. The
  values are now shell-quoted. Present in the previously bundled v0.6.0.

### Fixed

- A user who began two-factor enrollment but never confirmed it is no longer
  asked for a one-time code at the next sign-in. Previously an unconfirmed
  enrollment demanded a code the user could not produce, locking them out with
  no recovery codes; now only a verified authenticator is required at login.

---

## [0.2.0-rc.17] Eyrie (2026-06-27)

### Security

- Replaced the embedded license and admin-policy signing keys with production
  keys generated offline; the private keys never enter the repository, and a
  build guard now fails the build if a shipped key matches the test key. This
  closes a flaw where anyone with repository access could forge a license or
  an admin policy.
- Hardened the SSO/OIDC client against server-side request forgery: the
  discovery, token, and JWKS fetches now refuse to connect to loopback,
  private, carrier-grade NAT, and link-local addresses, including the cloud
  metadata endpoint. The same guard now backs outbound notification webhooks.
- Bumped `js-yaml` to `>= 4.2.0` (CVE-2026-53550, a quadratic-complexity
  denial-of-service in YAML merge-key handling). Dev-only transitive
  dependency; not in the shipped UI bundle.

### Changed

- Rewrote the operator guides under `docs/guides/` for public publication at
  hanalyx.com/docs: corrected truthfulness defects (rule count is 538;
  FIPS is the Go-native FIPS 140-3 module, not an OpenSSL provider; removed a
  non-shipped Prometheus-metrics claim and a stale multi-container deployment
  description), removed internal source-code references and links, and applied
  the developer documentation style guide.
- The repository now tracks only operator-facing documentation
  (`docs/guides/`, `docs/runbooks/`, `docs/images/`, `docs/README.md`).
  Internal engineering and planning documents are kept local.
- Moved the GPG release-signing public keyring to `security/KEYS`. Operator
  verification is unchanged: import the `KEYS` file from the release with
  `gpg --import KEYS`.

### Fixed

- The local dev launcher (`scripts/openwatch.sh`) now injects the version at
  build time, so a development build reports its real version instead of `dev`.

### Removed

- Removed leftover Python/container-era helper scripts and dead `.gitignore`
  and pre-commit entries. OpenWatch is Go-native; the Python backend was
  archived out of the repository on 2026-06-05.

---

## [0.2.0-rc.16] Eyrie (2026-06-25)

Extends the change-driven notification bell from a durable feed into a full,
severity-ranked, RBAC-scoped action queue: compliance regressions, governance
decisions, remediation failures, and exception-expiry warnings now reach the
specific users who must act on them.

### Added
- In-app notifications now flag when a scan turns a passing rule into a failing
  one: the bell shows one grouped per-host notification ("web-01: 3 rules
  regressed (1 critical)"), severity-ranked and deep-linked to the host. A
  host's first scan (all-new baseline) does not flood the bell, and repeat
  failures collapse onto a single re-surfacing entry. (notifications Slice 2)
- The notification bell is now an action queue for governance: an exception
  awaiting approval reaches the users who can approve it (auditors and
  security/admin roles), an approve or reject reaches the requester, and a
  remediation that fails (or a rollback that does not restore) reaches the
  operators who can re-run it. Each item is severity-ranked and deep-links to
  where you act on it. (notifications Slice 3)
- Approvers are now warned before a compliance exception lapses (within 72
  hours) and notified when it does, so a waiver expiring and its rules snapping
  back into scope never goes unnoticed. The "expiring soon" warning is shown
  once per approver rather than re-pinging on every hourly sweep. (notifications
  Slice 4)

---

## [0.2.0-rc.15] Eyrie (2026-06-25)

A security + reliability candidate on top of rc.14: a production-breaking
remediation fix, full session-timeout enforcement, the durable change-driven
notification bell, and a dashboard/hosts compliance-parity fix.

### Added
- In-app notification feed (the bell): a durable, per-user feed of meaningful
  changes fanned in from the alert engine (host unreachable/recovered,
  compliance drift), with an unread badge, a drawer, and per-item / mark-all
  read state. Replaces the session-scoped report counter. (#679)
- Client-side session idle timeout: the browser now logs out and returns to
  the sign-in page after real user inactivity for the configured window,
  reading the operator-set idle policy. (#675)

### Security
- Session absolute timeout is now a hard ceiling: the cookie-refresh path
  carries the original login's absolute deadline through the refresh-token
  lineage and refuses to extend a session past it (previously a browser could
  be kept alive for the full 7-day refresh window). (#678)
- The server-side idle window now tracks real user activity rather than HTTP
  traffic: background polling and SSE no longer keep an unattended session
  alive. (#678)

### Fixed
- Remediation failed with "not wired" on every hardened packaged install: the
  Kensa rollback store fell on the read-only root under the hardened systemd
  unit. The unit now pins the store inside the writable state tree. (#673)
- The /hosts "Avg compliance" KPI no longer disagrees with the /dashboard
  figure: both now read the same canonical fleet score (passing over
  passing-plus-failing), so skipped rules no longer skew the host page lower.
  (#676)

---

## [0.2.0-rc.14] Eyrie (2026-06-23)

A maintenance candidate on top of rc.13: the Kensa engine moves to v0.6.0, a
known-hosts trust race is closed, hardened hosts that require
keyboard-interactive auth no longer report as falsely degraded, and the
operator guides + README were corrected to the Go reality.

### Changed
- **Kensa engine bumped to v0.6.0** ("atomicity engine": remediation
  crash-recovery). The bundled rule corpus is now **538** (one rule removed
  upstream; was 539), verified by a live end-to-end scan against a RHEL host
  (completed, 538 rules, 0 errors). The three Kensa version pins (`go.mod`, the
  `internal/kensa` module constant, and the `kensa-executor` spec) move
  together. (#670)

### Security
- **Known-hosts `Put` fails closed on a concurrent first-use key conflict.**
  When a row already exists for a hostname with a different key: the first-use
  race where another connection recorded a key first: `Put` now returns a
  host-key mismatch instead of silently reporting success, so the
  trust-on-first-use callback can no longer accept an unverified (possibly
  MITM) host key on that connection. (#668)

### Fixed
- **Liveness privilege probe now routes through `internal/ssh`.** Hardened
  hosts that only offer keyboard-interactive (PAM) auth after a successful
  key/password handshake no longer show as falsely "degraded": the probe now
  shares the same ordered auth methods (key + password + keyboard-interactive)
  as the rest of the SSH layer, instead of a forked dialer that lacked
  keyboard-interactive. (#664)
- **Settings to Scanning**: removed the fake group-maintenance list; the
  section now points to the real Groups page. (#665)
- **Settings to Users**: renamed the "Invite member" action to "Add member" to
  match what it does. (#666)
- Operator-guide truthfulness + accuracy pass (`docs/guides/`): verified every
  documented `openwatch` CLI subcommand, REST endpoint, file path, env var, and
  systemd unit against the binary, `api/openapi.yaml`, and `packaging/`. Fixed
  the verified defects: the RBAC permission counts (`ops_lead` 30 to 32,
  `security_admin` 51 to 56), the scan-trigger endpoint (was the nonexistent
  `/api/v1/scans/kensa/`; the real on-demand trigger is
  `POST /api/v1/hosts/{id}/scans`, also corrected in the Quickstart, which had
  wrongly said no run-scan action exists), stale example versions
  (`0.2.0-rc.11` to `rc.13`), the migration-count example (22 to 46), the
  Kensa rule count (508 to 538), and password-policy claims (12-char to the
  real 8/15). Added "Last Updated" headers to every guide. (#667)

### Docs
- README rewritten to reflect the Go rebuild (accurate built-in roles, FIPS
  build path, per-IP auth rate limiting, 4h to 48h adaptive scan cadence) with
  a current host-management screenshot; redundancy trimmed. (#669)

---

## [0.2.0-rc.13] Eyrie (2026-06-22)

The Reports surface is now a complete compliance-artifact platform, spanning
the executive summary, an auditor/GRC bulk path, two new GRC read-model
kinds, and recurring email delivery.

### Added
- **Framework Attestation report kind** (auditor/GRC): a point-in-time,
  signed attestation that freezes the latest completed scan per in-scope
  host. Faces: a fleet **OSCAL 1.0.6 assessment-results (SAR)** with
  evidence referenced by content hash, a per-(host, rule) **CSV** evidence
  extract, a bounded one-page **PDF cover**, and the canonical **JSON**.
  A frozen, signed compliance rollup (compliance %, pass/fail, top-failing)
  is shown in-app and on the PDF cover.
- **Exception Register report kind** (Compliance/GRC): a point-in-time
  read-model of compliance waivers: counts by state (active, pending,
  expiring-soon) plus the register rows: with CSV + PDF + JSON faces.
- **Remediation Activity report kind** (Operations): a read-model of
  remediation requests over a look-back window (last 7/30/90 days), with
  an outcome summary and CSV + PDF + JSON faces.
- **Scheduled reports + email delivery**: a daily/weekly/monthly schedule
  generates a report and emails its rendered PDF (MIME attachment) through
  an email notification channel. Managed from a live **Scheduled** tab
  (create / pause-resume / delete). Endpoints under
  `/api/v1/reports/schedules`.
- **Asynchronous report rendering** + a new `report.ready` event on the
  event bus: the first producer of the in-app **notification bell**.
- **Ed25519 report signing** with an in-browser **offline Verify**, a
  fleet **framework catalog** endpoint, and a kind selector + scope/period
  pickers on the Library tab.
- Report kinds are admitted by `report_snapshots.kind` (migrations
  0043–0045); `report_schedules` lands in migration 0046.

### Audit
- Report generation and report-schedule create/delete/enable-disable now
  emit audit events (`report.generated`, `report.schedule.*`).

### Security / hardening
- The scheduled-report dispatcher claims due schedules with
  `FOR UPDATE SKIP LOCKED`, so concurrent dispatchers never double-send.
- Report-email subjects are CRLF-sanitized (header-injection defense).

### Docs
- Consolidated the operator/admin/end-user guides under `docs/guides/`
  (install guide, the operator runbooks, supported-distros), merged the two
  upgrade docs into one, and left `docs/engineering/` for internal design docs.
- Archived completed/Python-era docs out of the repo (legacy install guide,
  stage plans, the Q1 plan, the backend-functionality inventories) and fixed
  the stale Go API examples in the Hosts/Remediation guide (real `/api/v1`
  routes on `:8443`).
- Removed residual OpenSCAP/SCAP references from the Go-native docs (the
  engine is Kensa, SSH-based native YAML rules).

### Fixed
- Favicon: `index.html` referenced a missing `/favicon.svg` (404 on every
  page). Now ships the OpenWatch logo favicon set (`.ico` + PNG sizes +
  apple-touch-icon + web manifest), embedded in the single binary.

---

## [0.2.0-rc.12] Eyrie (2026-06-20)

The fleet activity stream and audit trail are now readable end to end: every
event renders a plain-language title instead of a raw dotted code, enum, or
resource UUID. Host detail gains live Activity and Audit tabs, Settings shows
readable audit rows, and the filtered audit trail can be exported to CSV or
JSON (NIST 800-53 AU-7). The Host Management page got its scan link, Group, and
Filters working with a server-persisted view preference, and a pre-release
security pass hardened the new export and fixed a cursor data-loss bug.

### Added

- Activity & audit readability: the unified feed and the audit list now render
  a server-built, human-readable title + summary for all five legs. The three
  legs that previously leaked machine codes (compliance/transaction,
  intelligence, audit) are humanized: a rule's catalog title instead of its
  id, "Package updated" instead of `system.package.updated`, "alice@example.com
  created a host" instead of `host.created` over a UUID. Unmapped codes degrade
  structurally (dots/underscores to spaces) so a newly-added code can never
  surface as a raw dotted enum. (#616, #617)
- Host detail: a live **Activity** tab (host-scoped unified feed) and a
  readable **Audit log** tab, with audit `message`/`resource` filters so you can
  pull one host's lifecycle trail. (#618, #619)
- Settings: a readable **Audit log** view with plain-language rows. (#622)
- Audit export: `GET /api/v1/audit/events/export` streams the filtered audit
  trail as a downloadable CSV (default) or JSON attachment, capped at 10000
  rows, `audit:read`-gated (NIST 800-53 AU-7). (#623)

### Changed

- Host Management: the host card's scan link now opens the latest scan, Group
  and Filters work, and the list/grid view toggle is persisted **per user**
  server-side instead of per browser. (#611)
- Scan detail: the header shows the host's hostname (falling back to its IP)
  instead of a raw host UUID. (#613)
- Automated, schedule-driven events are now attributed to **"The system"**
  instead of the misleading "Someone", which implied a logged-in operator
  clicked a button. (#620)

### Security

- Hardened the audit CSV export against spreadsheet formula injection
  (CWE-1236): a cell beginning with `=`, `+`, `-`, `@`, tab, or CR is prefixed
  with a single quote so it renders as literal text. A truncated export (at the
  10000-row cap) now sets an `X-OpenWatch-Export-Truncated` header and logs a
  warning, so a capped export is never mistaken for the complete trail. (#625)
- Fixed a cursor-pagination data-loss bug in the activity feed and audit list:
  the cursor encoded `occurred_at` alone, so rows sharing a boundary timestamp
  could be silently skipped on the next page (likely on the 5-leg UNION with
  batch inserts). Both now use a compound keyset cursor `(occurred_at, id)` with
  a row-value predicate. Bounded the attacker-controlled User-Agent and
  submitted-username strings recorded in audit detail (256-rune cap +
  control-char strip), neutralizing log forging. (#626)

---

## [0.2.0-rc.11] Eyrie (2026-06-19)

The bundled Kensa scan engine moves to v0.5.2, which corrects a class of false
compliance FAILs on TAB-delimited rules. Single-operator remediation no longer
deadlocks (free-core fixes auto-approve), the Remediation tab updates live and
serializes concurrent fixes, an expired session now redirects cleanly to login,
and the GA-readiness pass hardened CI and the release workflow.

### Added

- Remediation: free-core single-rule remediation is now **auto-approved** on
  request, so an operator can apply a fix without a separate approver. This
  removes the self-review deadlock for single-operator workspaces (you could
  request a fix but never approve your own request). The request lifecycle and
  the approve/reject flow with separation of duties are retained for the
  licensed bulk/automated remediation track (which requests with approval
  required). See `docs/engineering/remediation_governance_adr.md` ("A-keep").

### Changed

- Updated the bundled Kensa scan engine and rule corpus to v0.5.2. v0.5.2 fixes
  a `config_value` matching bug so a `" "` delimiter matches any whitespace
  (including TAB), correcting a class of false FAILs on TAB-delimited rules such
  as RHEL `login.defs`: affected hosts may see their compliance score improve.
  It also adds rule-engine correctness gates (check-method parameter contracts,
  value-domain validation, a comparator + delimiter engine, and a schema/engine
  parity gate). The corpus stays at 539 rules and the engine's frozen API
  surface is unchanged, so OpenWatch's library integration is unaffected
  (kensa v0.5.2).
- Documented remediation/exception governance: a remediation-approval ADR and a
  role matrix covering who can request versus approve a fix or exception, plus a
  self-review rule, and an RBAC spec that drift-locks the role/permission map.
- CI release safety: the release workflow now fails closed on a `v*` tag push
  when no GPG signing key is configured, rather than publishing unsigned
  packages. Manual `workflow_dispatch` trial builds stay permissive (warn +
  publish unsigned).
- CI frontend gate: a failing frontend Vitest suite now hard-fails the build.
  Results are still ingested by specter first (so coverage is reported), then a
  dedicated enforcement step aborts on a real test failure.
- `make lint` now warns when the locally installed `golangci-lint` does not
  match the version pinned in CI, so local runs reproduce CI.

### Fixed

- Auth: an anonymous request to a protected endpoint (no credentials, or a
  session cookie that expired in the browser and is no longer sent) now returns
  **401 `auth.required`** instead of 403. The SPA redirects to login on a 401,
  so an expired session surfaces as a clean re-login prompt rather than a
  dead-end "failed to load." An authenticated caller whose role lacks the
  permission still gets 403 `authz.permission_denied`.
- Remediation now updates live. The Remediation tab and the compliance score
  refresh automatically when a queued fix or rollback finishes, over the SSE
  event stream (new `remediation.completed` topic), instead of requiring a
  manual page refresh.
- Applying several fixes on the same host at once no longer fails the extra
  ones. Concurrent remediations on a host now serialize: a fix whose host is
  busy backs off and requeues (with a short delay, via a new delayed-visibility
  column on the job queue) until the host is free, instead of colliding on the
  per-host SSH guard and being marked failed.
- Documentation version drift: operator guides referenced `0.2.0-rc.5` while
  `packaging/version.env` was `0.2.0-rc.10`; all guides now match.
- SPA static-delivery tests are self-contained (in-memory fixture) instead of
  depending on a magic staged asset filename, so `go test ./internal/server/`
  passes against a real `vite build`, the Makefile stub, or no staged tree.
- Repository hygiene: a stray 34 MB root build artifact was removed and the
  root-level `openwatch` binary path is now gitignored; placeholder credentials
  were stripped from the prototype login page.

---

## [0.2.0-rc.10] Eyrie (2026-06-17)

Per-host SSH credentials become directly manageable from the UI, the bundled
Kensa engine moves to v0.5.0, and a packaging fix stops upgrades from
overwriting an operator's TLS certificate.

### Added

- SSH credentials can now be edited in place. The Settings credentials page
  updates a credential directly instead of deleting and recreating it, so
  changing a name, username, or authentication method no longer forces you to
  re-enter the key or password. Leave a secret field blank to keep the stored
  one (#595).
- Per-host SSH credential management from the host detail page. A host can be
  given its own credential, have that credential edited in place, or be reverted
  to the workspace default, all from the host Edit dialog and the Connectivity
  card's Edit credentials link (#595).
- A Reconnect action on the host Connectivity card runs OS discovery
  immediately, ahead of the scan queue, so you can confirm a host is reachable
  and its SSH credential works right after changing it (#595).

### Changed

- The host Connectivity card now shows the credential the host actually uses
  (its own override or the workspace default) instead of a fixed label (#595).
- Updated the bundled Kensa scan engine and rule corpus to v0.5.0. v0.5.0 adds
  native sudo-with-password support for hosts where passwordless sudo is
  disallowed (a common CIS/STIG control); the change is backward-compatible and
  OpenWatch's existing scan behavior is unchanged. The corpus stays at 539
  rules. The `kensa-rules` package version tracks the engine, so it becomes
  0.5.0 in the next build (#594).

### Fixed

- A package upgrade no longer overwrites your TLS certificate. The demo
  certificate previously shipped inside the package at the production path, so
  `dnf update` or `apt upgrade` silently replaced an operator-installed
  certificate with a fresh self-signed demo on every upgrade. The demo
  certificate is now generated at install time only when the TLS files are
  absent (the same generate-if-absent model already used for the server's
  identity keys), so a certificate you put in place survives upgrades untouched
  (#596). This also covers the one-time upgrade from an earlier build that did
  ship the demo certificate (rc.9 and before): your certificate is preserved
  rather than removed during that transition too (#598).

---

## [0.2.0-rc.9] Eyrie (2026-06-17)

Two fixes that came out of production hardening: password login now works on
PAM-hardened hosts, and compliance scans run across the fleet in parallel
instead of one host at a time.

### Changed

- Compliance scans now run several hosts at once instead of strictly one at a
  time. A new `scan_concurrency` setting (under `[server]`, default 4) controls
  how many hosts scan in parallel; different hosts run concurrently while two
  scans of the same host never overlap. Clearing a large fleet that used to take
  many hours of serial scanning now finishes far sooner (#592).

### Fixed

- Password authentication now works against hardened hosts that accept passwords
  only through PAM keyboard-interactive (servers with `PasswordAuthentication no`
  but `UsePAM yes`). Such a host advertised only `keyboard-interactive`, so a
  password credential previously failed the handshake with "no supported methods
  remain" even though the password was correct (SSH-key auth was unaffected, and
  development hosts that offer plain password auth were never affected) (#591).

---

## [0.2.0-rc.8] Eyrie (2026-06-17)

Settings became a working control panel, OpenWatch started learning how to
reach each host over SSH, package upgrades became a single safe command, and a
pre-release security review closed a batch of perimeter and access-control
gaps.

### Added

- Settings > Users now lets you invite people, manage their accounts, and
  assign roles from the UI instead of showing a placeholder (#552, #553).
- Settings > Notifications can now send compliance alerts to Slack, a generic
  webhook, or email over SMTP, and each channel can be edited after creation
  (#554, #555).
- Settings > Security is live end to end: scoped API tokens you can create and
  revoke, an authentication policy (password strength and session timeouts),
  and single sign-on through an OIDC identity provider (#556, #557, #558).
- Settings > Audit and About now browse the audit log in-app and show the live
  license and build details instead of static text (#552).
- Each host's actions menu now has Edit and Delete entries so you can correct
  or remove a host without leaving the list (#560).
- OpenWatch now learns how to reach each host: it records which SSH
  authentication method and sudo style actually worked and reuses them on the
  next discovery, intelligence, and liveness pass, so it stops retrying
  combinations that already failed (#566, #575, #576).

### Changed

- Upgrading is now one command. `dnf update` (or `apt upgrade`) applies any
  pending database migrations automatically, takes a full database backup
  first, and on a failed migration leaves the service stopped with clear
  recovery steps instead of running against a half-migrated schema. The
  PostgreSQL engine upgrade itself stays an operator-supervised step (#569).
- Web fonts now ship inside the application instead of loading from a font CDN,
  so the interface renders completely in air-gapped deployments (#561).
- Updated the frontend build and CI tooling (Vite, Vitest, lucide-react, zod,
  and several GitHub Actions) to current major versions (#571, #572, #573).
- The web UI now loads faster with no extra infrastructure: the embedded
  single-page app is gzip-compressed and its content-hashed assets are served
  with long-lived immutable caching, so the browser fetches each one only once
  (#582).
- Seven database migrations land this cycle (0030 through 0036: notification
  channels, API tokens, authentication policy, SSO, per-host connection profile,
  and the SSH known-hosts store); the one-command upgrade applies them
  automatically with a pre-upgrade backup (#552 through #558, #566, #584).

### Fixed

- A fresh install now boots on the first try: the Kensa rule corpus and the
  server identity keys are provisioned during installation rather than failing
  at first startup (#564).
- The SMTP notification channel edit form now pre-fills its current settings
  instead of opening blank (#561).
- Removed leftover demo and sample data that could appear on the dashboard,
  the activity feed, and the host lists (#562).
- An expired or invalid session now redirects you to the login page instead of
  leaving you on a page that silently fails to load (#583).

### Security

A pre-release security review (six parallel audit dimensions, every
high-severity finding re-verified by hand) closed eight findings (#584):

- State-changing requests made with a session cookie are now CSRF-protected
  with a double-submit token; a request without a matching token is rejected.
- The login and MFA-verify endpoints are now rate-limited per client address
  to slow online password and one-time-code guessing.
- Every response now carries security headers: HSTS, a content-security policy
  that forbids framing, no-sniff, and a strict referrer policy.
- SSH host keys learned on first connection are now stored in the database, so
  a restart no longer re-trusts every host and a changed host key is detected
  across restarts.
- New passwords are now screened against a built-in list of common and breached
  passwords, with an option to point at a full breach corpus; the check now
  runs in production instead of being silently skipped.
- Reading the audit-event API now requires the audit-read permission instead of
  being open to any caller.
- Creating an API token or assigning a role can no longer grant more access
  than the caller already holds.

---

## [0.2.0-rc.7] Eyrie (2026-06-14)

The navigable-application candidate: rc.6 made compliance scanning work, and
rc.7 makes it a product you move through. The full app shell came alive (a
public Radar homepage, a live fleet dashboard, an activity feed, a scans
overview, and Groups + Reports), historical scan evidence is now durable and
exportable as OSCAL, and the ~539-rule Kensa corpus is browsable. Still a
pre-release, pending the GA fleet-verification gate.

### Added

- **Durable per-scan compliance evidence + `/scans` surface** (#535). The
  write-on-change model (`host_rule_state` + `transactions`) overwrote a
  superseded scan's per-rule evidence, leaving historical proof unrecoverable.
  A content-addressed `scan_results` store (migration 0029, `internal/scanresult/`)
  now retains every rule's outcome and evidence per scan, deduped by content
  hash. New `scan:read`-gated API under `/api/v1/scans`: scan history by host,
  scan detail (per-rule verdicts with catalog title/category/description),
  per-rule evidence, and per-rule + whole-scan OSCAL 1.0.6 export reconstructed
  on demand via Kensa. A scan-detail page is reached from `/scans` (host
  history -> scan detail -> per-rule Formatted / Evidence / OSCAL drill-down,
  Evidence and OSCAL shown as raw JSON). Specs `system-scan-results-store`,
  `api-scans`, `frontend-scan-detail`.
- **Kensa rule-library browser** as the Rules tab on `/scans` (#536). The full
  ~539-rule corpus is browsable with search and severity / category / framework
  filters, framework-reference tags, and a remediation column (manual / atomic /
  staged, with reboot and service-restart hints), plus CSV export. Built on the
  Kensa v0.4.3 read model (`pkg/kensa.LoadRuleSummaries`). `scan:read`-gated.
  Specs `api-rules`, `frontend-rules-library`.
- **Per-rule evidence/OSCAL drill-down on the host Compliance tab** (#537). Each
  rule row on the host-detail Compliance tab expands into the same Formatted /
  Evidence / OSCAL panel as the scan-detail page. The host-compliance API stays
  evidence-free: the drill-down reaches the `scan:read`-gated `/scans` evidence
  endpoints for the host's latest scan, and the control shows only to callers
  holding `scan:read`. Spec `frontend-host-compliance-tab` v1.3.0.
- **Public Radar homepage + enhanced login** (#528). An unauthenticated landing
  page at `/`; the authenticated dashboard moved to `/dashboard`.
- **Fleet dashboard MVP** at `/dashboard`, wired to the live fleet endpoints
  (#529).
- **Activity feed MVP** at `/activity` (#530).
- **Scans overview MVP** at `/scans`: the home for scan history and the rule
  library (#531).
- **Groups + Reports MVP** (#533): Groups organizes the fleet by site and OS
  category; Reports is a reports library. Specs `api-groups`, `frontend-groups`,
  `api-reports`, `frontend-reports`.

### Changed

- Remediation is documented as shipping **beta in GA**; remaining scan-platform
  work split into its own tracking file and reconciled for the release
  (#525, #526).

### Fixed

- The topbar breadcrumb is now set on every navigation page instead of going
  stale after the first route (#534).
- Unrouted sidebar links are disabled rather than navigating to a 404 (#527).
- The frontend's synthesized role->permission baseline omitted `scan:read`,
  which would have redirected every user away from the new scan-detail route
  even though the backend grants `scan:read` to all built-in roles (#535).

---

## [0.2.0-rc.6] Eyrie (2026-06-13)

The compliance-scanning candidate: this RC turns OpenWatch from a scanner
shell into a working compliance platform. Kensa now scans real hosts on an
adaptive schedule, results are viewable through any framework lens, posture
trends accumulate, and operators can govern failing rules with approved
exceptions. Still a pre-release, pending the GA fleet-verification gate.

### Added

- **End-to-end compliance scanning.** On-demand scans (`POST
  /hosts/{id}/scans`, the Run scan button) run the full ~539-rule Kensa
  corpus against a host over an in-memory SSH transport (no private key on
  disk), persist results write-on-change to `transactions` + `host_rule_state`,
  and refresh the UI over the live event stream. (#515)
- **Lens model on the Compliance tab.** One scan, viewed through any
  framework: `GET /hosts/{id}/compliance` (+ `/frameworks`) projects the
  per-rule results through CIS / STIG / NIST / PCI / SRG at query time. The
  lens bar is OS-aware: a RHEL 8 host no longer offers RHEL 9/10 lenses,
  while OS-neutral frameworks always appear. (#515, #518)
- **Adaptive compliance scheduler.** Hosts auto-scan on a five-band,
  state-driven cadence (critical 4h … compliant 48h), operator-editable per
  band under Settings → Scanning & monitoring. Scan-queue depth, fleet
  per-state counts, and a 24-hour schedule strip are exposed. (#515)
- **Scan variables.** Operator overrides for the corpus's templated rule
  variables (Settings → Compliance policies), reloaded into the rule corpus
  on the next scan. (#517)
- **Posture trends.** A daily posture-snapshot rollup powers the 30-day
  per-host trend card and the fleet average-compliance delta on the hosts
  list. (#518)
- **Live host-detail hero tiles.** Auto-scan (next scan + cadence),
  Watchlist (active alerts + waived-rule count), and Connectivity now render
  real data instead of placeholders. (#518)
- **Compliance exception governance.** Operator-approved rule waivers with a
  request → approve/reject → revoke/expire lifecycle, separation of duties,
  and an audit trail. An exception never changes a rule's raw verdict (a
  waived failure stays failing); it is a read-time overlay marking accepted
  risk. Surfaced on the host detail (Waived/Pending badges + a request modal)
  and a fleet approver queue under Settings → Compliance policies.
  (#521, #522, #523)
- **New migrations** 0023–0026: `scan_runs` (scan logbook), compliance-state
  five-band CHECK + backfill, `posture_snapshots`, `compliance_exceptions`.

### Changed

- All tracked documentation reconciled with the Go codebase, including the
  Scanning & Compliance operator guide and the bannered legacy guides; the
  backlog rewritten for the Go rebuild. (#505, #507, #508, #520, #481)

### Fixed

- SSE event streams were silently killed at the HTTP server's 60-second
  write timeout; per-stream write deadlines are now cleared. (#515)
- The alerts lifecycle service was never wired into the serve path, so every
  `/api/v1/alerts*` endpoint returned 503 in production while passing tests.
  Wired, plus a generic guard that every server builder is registered in
  `main.go`. (#518, #519)
- Correlation-ID generation now reads the clock under the lock, restoring
  per-ID uniqueness under concurrency. (#503)
- Cleared the live CodeQL warnings; prototype mockups excluded from scans. (#514)

### CI / tooling

- `specter check --test` annotation-hygiene gate and a pre-push annotation
  hook; restored four dropped connectivity API specs; perf latency budgets
  made non-gating to stop CI flakes. (#512, #509, #510, #506)

### Dependencies

- npm production and development group bumps. (#489, #513)

---

## [0.2.0-rc.5] Eyrie (2026-06-08)

Package-refresh candidate: re-cuts the signed RPM/DEB from `main` so the
published artifacts include the version-endpoint and auth-redirect fixes
that landed after rc.4. Still a pre-release: not GA.

### Added

- `GET /api/v1/version` (anonymous) reporting the OpenWatch, Kensa, and Go
  versions plus commit/build-time, all sourced from build metadata rather
  than constants. Settings → About now renders these live instead of
  hardcoded strings (#500).

### Fixed

- Frontend: an expired/invalid session now always redirects to `/login`
  instead of leaving the user on a raw error envelope. A global, code-aware
  QueryCache/MutationCache handler covers every query and mutation;
  authorization (permission) errors are excluded so they never log a user
  out (#501).
- Release: `v*` tags with a pre-release suffix now publish as GitHub
  pre-releases (a bare `vX.Y.Z` is GA) (#499).

---

## [0.2.0-rc.4] Eyrie (2026-06-08)

The release-readiness candidate: OpenWatch Go is now a single, installable
product. `dnf install ./openwatch-*.rpm` / `apt install ./openwatch_*.deb`
lays down one binary that serves both the API and the built UI, with a
tag-driven, signed release pipeline behind it. This RC also folds in the
host-detail / OS-intelligence / discovery suite that accumulated since the
early rc.3 cut.

### Added

**Distribution & supply chain**

- Native multi-arch packages: RPM (CentOS Stream 9) and DEB (Ubuntu 24.04),
  each built for amd64 and arm64 via `CGO_ENABLED=0` cross-compile (#490).
- The React SPA is embedded into the binary via `go:embed` and served by the
  Go server (static assets + `index.html` fallback; `/api/` paths still 404),
  so one artifact is the whole product: air-gap clean, no separate web tier
  (#486).
- `release.yml`: on a `v*` tag, builds all four packages, generates a
  CycloneDX 1.5 SBOM per artifact (syft), writes `SHA256SUMS`, and publishes
  a GitHub Release (#491).
- Release signing: each RPM (`rpmsign`) and DEB (`dpkg-sig`) is GPG-signed,
  and `SHA256SUMS` gets both a detached GPG signature and a cosign sigstore
  signature; the Hanalyx public key ships as `KEYS`. Every signing layer is
  gated on its key secret and skipped gracefully when absent (#493, #494).
- `package-smoke.yml`: installs the built RPM on Rocky/Alma/Fedora/Oracle and
  the DEB on Ubuntu/Debian, then smoke-tests the binary (#492).
- `docs/runbooks/RELEASING.md`: the gated release process (docs freeze →
  RC → verification gate → GA), including signing-key setup (#492).
- Go module supply-chain spec + depguard allowlist + Dependabot for the
  module set (#416).

**Product features (since rc.3)**

- OS discovery: scheduler, first-contact policy, and fleet sweep that learns
  each host's distro over SSH and persists it to `hosts.os_family` (#467, #471).
- Server intelligence: packages/services/users/network/system collected over
  SSH and surfaced as a host-detail snapshot grid, with a settings page to
  tune collection (#455, #472).
- Host liveness: adaptive, per-state probe intervals and a fleet-health
  surface (#421, #434, #435).
- Alerts: router, persistence, and lifecycle (#424, #444, #445, #420).
- Fleet observability API: read-only fleet endpoints and `hosts/{id}`
  enrichment (liveness + compliance summary) (#427, #428).
- React 19 + MUI v7 + TanStack frontend for auth, hosts, host-detail,
  settings, and an activity feed, with five approved frontend specs at 100%
  AC coverage (#433, #436, #437, #468).
- 16 database migrations (`0007`–`0022`): credentials, compliance schedule,
  transaction log, host liveness, system config, multilayer monitoring,
  system info, intelligence, alerts. **`openwatch migrate` is required on
  upgrade.**

### Changed

- The admin CLI is retired: `openwatch` is the single binary and command
  (`serve`/`worker`/`migrate`/`create-admin`/`check-config`); lifecycle is
  managed by systemd, not a separate `owadm` (#487).
- Repository restructure: the Python backend/frontend were archived out of
  the repo and the Go tree was promoted from `app/` to the repo root (#482).
- Tooling: Prettier + a flat ESLint config for the frontend, with the lint
  pre-commit hook re-enabled; `.env` templates rewritten for the Go server
  (#483, #484, #485).
- Dependabot retargeted for the post-promotion layout (`gomod` at `/`, dead
  `backend`/`docker` ecosystems dropped) (#495).
- SSH connectivity: credential-password sudo fallback extended across
  liveness probes and discovery queries; auth offers both key and password
  methods when configured for both (#460, #469, #470).
- Frontend surfaces the backend's `human_message` instead of a generic HTTP
  error, and retries 401s transparently against the HttpOnly refresh cookie
  (#456, #466).

### Fixed

- Discovery persists the distro ID into `hosts.os_family` rather than the
  family rollup (#471, #022 migration).
- Firewall-rule probe records `0` (not `-1`) when the engine is present but
  inactive (#459).
- Activity feed no longer crashes on a `host_id`-filtered union and wires the
  service in `main` (#477, #478).

---

## [0.2.0-rc.3] Eyrie (2026-05-25)

API hygiene pass driven by manual testing of the rc.2 surface. Three
related cleanups that all surfaced from the same underlying issue: inconsistent naming between API paths/fields and the role/permission
model behind them.

### Added

- `GET /api/v1/openapi.yaml`: serves the embedded OpenAPI 3 spec.
- `GET /docs/`: Swagger UI mounted from the binary (assets embedded
  via go:embed; no CDN dependency, air-gap clean).
- New spec `api-openapi-docs` with 4 ACs pinning the spec/UI endpoints,
  same-origin asset constraint, and byte-identical embed.
- Build-time copy: `make build` now syncs `api/openapi.yaml` into
  `internal/server/openapi_embed.yaml` (gitignored) before compiling.
- Migration 0010: drops the `users.is_admin` column.

### Changed

**Path rename: resource CRUD moves off `/admin/`.**

The design doc (`docs/api_design_principles.md` §12.2) reserves the
`/admin/` namespace for system operations (`POST /admin/operations:*`),
not resource CRUD. Slice A inadvertently put resource endpoints under
`/admin/` which read as a role gate but isn't: `host:read` for example
is held by `viewer`. The rename collapses the disconnect:

| Before | After |
|---|---|
| `/api/v1/admin/users` | `/api/v1/users` |
| `/api/v1/admin/users/{id}` | `/api/v1/users/{id}` |
| `/api/v1/admin/users/{id}/roles:{assign,unassign}` | `/api/v1/users/{id}/roles:{assign,unassign}` |
| `/api/v1/admin/roles` | `/api/v1/roles` |
| `/api/v1/admin/roles:create` | `/api/v1/roles:create` |
| `/api/v1/admin/credentials*` | `/api/v1/credentials*` |
| `/api/v1/admin/hosts*` | `/api/v1/hosts*` |

Genuine operations stay where they belong:
- `/api/v1/admin/license:verify` (unchanged)
- `/api/v1/admin/policies:reload` (unchanged)

`operationId`s renamed in parallel (`postAdminUsers` → `postUsers`,
etc.) so the Swagger UI labels match.

**`users.is_admin` removed entirely.**

The column only ever drove password-policy selection but the API
exposed it as if it were a permission marker. Manual testing showed
the resulting drift case: unassigning the admin role left
`users.is_admin = true` because the column and `user_roles` had
independent lifecycles. The inverse case (assign admin role to a user
created with `is_admin: false`) was also possible and represented a
security gap (admin-tier user, default-tier password policy).

Replacement: password policy now derives from one source. At creation,
`CreateUser` takes an explicit `AdminPolicy` flag (the `create-admin`
CLI sets it true; the HTTP `POST /users` does not). On password
change, `UpdatePassword` looks up the user's primary role: admin role
→ AdminPolicy (15-char minimum), other → DefaultPolicy. No second
column to drift.

Wire response changes:
- `/auth/me` no longer carries `is_admin`. Admin status is implicit
  in `role == "admin"`.
- `/users/{id}` and `/users` response items no longer carry `is_admin`.
- `POST /users` request body no longer accepts `is_admin`.

### Fixed

- Test fixture `freshAPIServer` no longer sets the obsolete `is_admin`
  column when seeding role users.
- `seedAuthUser` test helper renamed parameter `isAdmin` → `adminPolicy`
  to reflect its actual effect.

### Lessons captured

Two API-design issues caught in two sessions of manual testing (the
`/admin/*` prefix overload and the `is_admin` drift): both
semantic-conflation bugs that 100% per-spec coverage missed because
each individual behavior was tested in isolation. The Slice B spec
template will add a meta-AC pattern requiring that any wire field
naming a permission/role/state declare whether it's the SSOT or
documents how it stays in sync with the underlying data.

---

## [0.2.0-rc.2] Eyrie (2026-05-25)

Boot-wiring fixes for the admin surface. `rc.1` shipped a binary whose
JWT signing key and credential DEK were never loaded at boot, so every
`/auth/login` returned 500 and every credential / MFA action failed. The
tests passed because fixtures installed ephemeral keys directly; the
binary's `main.go` did not.

### Added

- `[identity]` config section with `jwt_private_key` and
  `credential_key_file` paths. Both are required for `openwatch serve`:   no silent fallback to ephemeral keys.
- Env-var overrides: `OPENWATCH_IDENTITY_JWT_PRIVATE_KEY`,
  `OPENWATCH_IDENTITY_CREDENTIAL_KEY_FILE`.
- `openwatch create-admin --username --email --password` subcommand.
  Closes the chicken-and-egg in the bootstrap flow (`/admin/users`
  requires an existing admin).
- `release-admin-signoff` AC-14 + `TestRuntimeBoot_LoginEndToEnd` in
  `packaging/tests/runtime_boot_test.go`. Spawns the actual
  `dist/openwatch` binary against a real Postgres and exercises
  migrate → create-admin → serve → login → POST host. Catches the
  "tests pass but binary broken" class of bug that produced `rc.1`.

### Fixed

- `cmd/openwatch/main.go` now calls `identity.LoadJWTKey()` and
  `secretkey.LoadFromFile()` at boot. Missing or unreadable keys fail
  the server with an explicit error instead of allowing the binary to
  serve traffic that 500s on the first login.

### Security note

The `rc.1` regression was not a security issue (`/auth/login` 500-ed
rather than admitted attackers) but it was a release-blocking
correctness gap that 100% spec coverage missed. The new AC-14 binds
sign-off to the artifact, not just the unit tests.

---

## [0.2.0-rc.1] Eyrie (2026-05-25) (yanked)

Tagged locally, never pushed. Superseded by 0.2.0-rc.2: `cmd/openwatch/main.go`
did not load the JWT signing key or credential DEK at boot, so login
returned 500 against the actual binary. See 0.2.0-rc.2 entry for the
fix. Original deliverable details preserved below for traceability.

Release-candidate sign-off for real identity, user CRUD, host inventory,
credential store, the SSH dial layer, and the four admin HTTP surfaces
that knit them together.

### Added

**Specs (9 new, all 100% strict coverage):**
- `system-auth-identity`: Argon2id password hashing, NIST SP 800-63B
  policy, sessions, JWT (RS256), refresh-token rotation with reuse
  detection, TOTP MFA, production identity binder.
- `system-user-management`: users + user_roles + custom roles tables
  with the highest-privilege-wins resolver and `identity.Lookups`
  adapter.
- `system-credential-store`: credentials table (system + host scope),
  AES-256-GCM via the shared `internal/secretkey` DEK, host→system
  resolver, partial unique index for the "one system default" rule.
- `system-host-inventory`: hosts table with INET addresses, TEXT[]
  tags + GIN index, soft delete via `deleted_at`.
- `system-ssh-connectivity`: SSH dial (`golang.org/x/crypto/ssh`),
  known-hosts store, strict / trust-on-first-use modes, NIST SP 800-57
  key strength validation.
- `api-auth`: `/auth/login`, `/auth/me`, `/auth/logout`,
  `/auth/refresh`, `/auth/mfa:enroll`, `/auth/mfa:validate`,
  `/auth/password:change`.
- `api-users`: `/admin/users` (GET/POST), `/admin/users/{id}`
  (GET/DELETE), `/admin/users/{id}/roles:{assign,unassign}`,
  `/admin/roles:create`.
- `api-credentials`: `/admin/credentials` (GET/POST),
  `/admin/credentials/{id}` (GET/DELETE),
  `/admin/hosts/{host_id}/credentials:resolve`. Metadata-only at the
  wire; plaintext + ciphertext never cross the HTTP layer.
- `api-hosts`: `/admin/hosts` (GET/POST), `/admin/hosts/{id}`
  (GET/PATCH/DELETE) with environment + tag filters.

**RBAC additions:**
- New permissions: `credential:read`, `credential:write`,
  `credential:delete`.
- Assigned: `credential:read` to `ops_lead`; `credential:*` to
  `security_admin` and `admin` (via `*` wildcard).

**Audit additions:**
- New event codes: `credential.created`, `credential.deleted`,
  `host.created`, `host.updated`, `host.deleted` (host codes already
  existed; credential codes added in this release).

**End-to-end:**
- `TestAdminE2E_RealIdentity` exercises the full admin flow through a
  real session cookie: login → host create → system credential →
  host-scope credential → resolve (host wins) → soft-delete cred →
  resolve (system fallback) → soft-delete host → confirm audit
  pipeline emitted the expected rows.

**Sign-off:**
- `release-0.2.0-signoff` spec with 13 ACs; the 9 release specs are
  registered in `specter.yaml`.

### Security

- **Removed `X-Stub-Role` / `X-Stub-User-Id` header-based identity
  bypass** (previously inherited from the walking-skeleton phase).
  No exported symbol in `internal/auth`, no middleware mount in
  `server.go`. Identity is now bound exclusively by the production
  binder via session cookie or Bearer JWT. The previous binder was an
  authentication-bypass vector against unauthenticated callers; its
  removal is enforced by source-inspection tests
  (`system-rbac` AC-12 and `release-0.2.0-signoff` AC-13).
- Test fixture seeds one user per built-in role and mints a real
  session via `identity.IssueSession`; `asRole(t, ..., role, ...)`
  attaches the corresponding session cookie. No header-based identity
  short-circuit exists in the test path either.

### Fixed

- `TestResolve_HostScopeWins` in `internal/credential/credential_test.go`
  now seeds a host row before creating a host-scope credential: the
  deferred FK from migration 0008 had previously made the test order
  fragile.
- `release-package-build` AC-12 test now reads the Go-rebuild's own
  `packaging/version.env` first, falling back to the repo-root
  `VERSION`.

### Deferred (not in 0.2.0)

- `POST /hosts/{id}:connectivity-check`: moves to the next release
  with the scan executor.
- OIDC/SAML initiate endpoint that returns 402: license feature
  `sso_saml` is in the registry; the endpoint lands with the SSO
  implementation work.
- PUT-style full updates on hosts and users: only PATCH ships in
  0.2.0.
- Bulk host import and cursor-paginated list: next release.

---

## [0.1.0-stage-0]: pre-2026-05-25

Walking-skeleton phase (pre-0.2.0). See
`docs/stage_0_walking_skeleton.md` and the `release-stage-0-signoff`
spec for the Definition of Done.
