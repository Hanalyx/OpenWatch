// openwatch is the OpenWatch backend daemon (Go rebuild).
//
// Stage 0 day-by-day:
//
//	Day 1: --version prints build metadata; binary exits cleanly.
//	Day 2 (this): subcommands (serve | migrate | check-config), layered
//	       config (defaults → TOML → env → flags), config validation.
//	Day 3: migrate wires goose.
//	Day 4: serve wires chi + TLS + correlation propagation.
//	Days 5+: audit, RBAC, license, policies, queue.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/Hanalyx/openwatch/internal/activity"
	"github.com/Hanalyx/openwatch/internal/alertrouter"
	stdoutchan "github.com/Hanalyx/openwatch/internal/alertrouter/channels/stdout"
	"github.com/Hanalyx/openwatch/internal/alerts"
	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/cron"
	"github.com/Hanalyx/openwatch/internal/envfile"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/accountpolicy"
	"github.com/Hanalyx/openwatch/internal/db"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/Hanalyx/openwatch/internal/dbbackup"
	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/exception"
	"github.com/Hanalyx/openwatch/internal/group"
	"github.com/Hanalyx/openwatch/internal/identity"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
	discoveryscheduler "github.com/Hanalyx/openwatch/internal/intelligence/discovery/scheduler"
	"github.com/Hanalyx/openwatch/internal/intelligence/scheduler"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/license"
	"github.com/Hanalyx/openwatch/internal/liveness"
	openlog "github.com/Hanalyx/openwatch/internal/log"
	"github.com/Hanalyx/openwatch/internal/notification"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/posture"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/report"
	"github.com/Hanalyx/openwatch/internal/reportschedule"
	"github.com/Hanalyx/openwatch/internal/retention"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	compsched "github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/Hanalyx/openwatch/internal/server"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/sshprivilege"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/Hanalyx/openwatch/internal/users"
	"github.com/Hanalyx/openwatch/internal/version"
	"github.com/Hanalyx/openwatch/internal/worker"
)

// reportScheduleTickInterval is how often the scheduled-report dispatcher
// checks for due schedules. A minute is fine: schedule cadences are
// daily/weekly/monthly, so sub-minute precision is unnecessary.
const reportScheduleTickInterval = time.Minute

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the testable entry point. main() wraps it.
func run(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("openwatch", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath  = fs.String("config", config.DefaultConfigPath, "path to TOML config file")
		listen      = fs.String("listen", "", "override [server].listen (host:port)")
		logLevel    = fs.String("log-level", "", "override [logging].level (debug|info|warn|error)")
		showVersion = fs.Bool("version", false, "print version and exit")
		envFile     = fs.String("env-file", "", "read KEY=VALUE settings from a systemd EnvironmentFile as data (no shell evaluation) before loading config")
	)
	fs.Usage = func() { printUsage(stderr) }

	if err := fs.Parse(args); err != nil {
		// fs already printed the error via SetOutput(stderr).
		return 2
	}

	if *showVersion {
		printVersion(stdout)
		return 0
	}

	// Package scripts run as root and need the settings the unit gets from
	// EnvironmentFile=/etc/openwatch/secrets.env. They pass it here instead
	// of sourcing it with a shell, so nothing in it is evaluated and every
	// value matches what systemd gives the service (system-kensa-evidence-key
	// C-07).
	if *envFile != "" {
		if err := envfile.Load(*envFile); err != nil {
			fmt.Fprintf(stderr, "openwatch: --env-file: %v\n", err)
			return 1
		}
	}

	// Detect which flags the user explicitly passed (vs. defaults).
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	// Resolve the subcommand. Default is `serve` for systemd compatibility.
	rest := fs.Args()
	subcommand := "serve"
	if len(rest) > 0 {
		subcommand = rest[0]
		rest = rest[1:]
	}

	overrides := &config.FlagOverrides{}
	if explicit["listen"] {
		overrides.Listen = listen
	}
	if explicit["log-level"] {
		overrides.LogLevel = logLevel
	}

	cfg, err := config.Load(config.LoadOptions{
		Path:          *configPath,
		PathRequired:  explicit["config"],
		EnvLookup:     config.OSEnvLookup,
		FlagOverrides: overrides,
	})
	if err != nil {
		fmt.Fprintf(stderr, "openwatch: %v\n", err)
		return 1
	}

	switch subcommand {
	case "serve":
		return cmdServe(cfg, rest, stdout, stderr)
	case "worker":
		return cmdWorker(cfg, rest, stdout, stderr)
	case "migrate":
		return cmdMigrate(cfg, rest, stdout, stderr)
	case "check-config":
		return cmdCheckConfig(cfg, rest, stdout, stderr)
	case "create-admin":
		return cmdCreateAdmin(cfg, rest, stdout, stderr)
	case "setup":
		return cmdSetup(rest, stdout, stderr)
	case "credential-key":
		return cmdCredentialKey(cfg, rest, stdout, stderr)
	case "evidence-key":
		return cmdEvidenceKey(cfg, rest, stdout, stderr)
	case "kensa-store-check":
		return cmdKensaStoreCheck(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "openwatch: unknown subcommand %q\n\n", subcommand)
		printUsage(stderr)
		return 2
	}
}

// cmdServe runs the HTTPS server. Bootstraps the slog logger with the
// correlation handler, opens the DB pool, inits the audit writer,
// emits system.startup synchronously, and hands off to server.Run.
//
// Spec: specs/system/http-server.spec.yaml AC-1.
func cmdServe(cfg *config.Config, _ []string, stdout, stderr *os.File) int {
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "openwatch serve: invalid config:\n%v\n", err)
		return 1
	}

	// Install the correlation-aware JSON logger as the default.
	logLevel := parseLogLevel(cfg.Logging.Level)
	innerHandler := slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: logLevel})
	slog.SetDefault(slog.New(openlog.NewCorrelationHandler(innerHandler)))

	// Boot correlation: every startup event shares one ID.
	bootID := correlation.Generate(correlation.PrefixBoot)
	bootCtx := correlation.Set(context.Background(), bootID)

	slog.InfoContext(bootCtx, "openwatch starting",
		slog.String("version", version.Version),
		slog.String("commit", version.Commit),
		slog.String("listen", cfg.Server.Listen),
	)

	// Open the DB pool. Single pool shared by audit writer, idempotency
	// middleware, and API handlers.
	pool, err := db.NewPool(bootCtx, cfg.Database.DSN, cfg.Database.MaxConnections)
	if err != nil {
		slog.ErrorContext(bootCtx, "failed to open db pool",
			slog.String("dsn", config.RedactDSN(cfg.Database.DSN)),
			slog.String("error", err.Error()))
		return 1
	}
	defer pool.Close()

	// Refuse to run against a schema this binary was not built for, before
	// anything writes to the database or contacts a host (CP bugs/OW-OW-219).
	if code := refuseMismatchedSchema(bootCtx, pool, "serve", stderr); code != 0 {
		return code
	}

	// Load the JWT signing key. Required for /auth/login and refresh-token
	// rotation. There is no silent fallback to ephemeral — a binary with
	// no signing key would 500 every login.
	if cfg.Identity.JWTPrivateKey == "" {
		slog.ErrorContext(bootCtx, "identity.jwt_private_key is empty",
			slog.String("hint", "set [identity].jwt_private_key in the TOML file or OPENWATCH_IDENTITY_JWT_PRIVATE_KEY env"))
		return 1
	}
	if err := identity.LoadJWTKey(cfg.Identity.JWTPrivateKey); err != nil {
		slog.ErrorContext(bootCtx, "load jwt key failed",
			slog.String("path", cfg.Identity.JWTPrivateKey),
			slog.String("error", err.Error()))
		return 1
	}

	// Load the credential DEK. Required for MFA secret encryption and
	// stored SSH credential encryption.
	if cfg.Identity.CredentialKeyFile == "" {
		slog.ErrorContext(bootCtx, "identity.credential_key_file is empty",
			slog.String("hint", "set [identity].credential_key_file in the TOML file or OPENWATCH_IDENTITY_CREDENTIAL_KEY_FILE env"))
		return 1
	}
	if err := secretkey.LoadFromFile(cfg.Identity.CredentialKeyFile); err != nil {
		slog.ErrorContext(bootCtx, "load credential key failed",
			slog.String("path", cfg.Identity.CredentialKeyFile),
			slog.String("error", err.Error()))
		return 1
	}

	// Init audit (writer goroutine starts; package becomes ready to emit).
	audit.Init(audit.NewStore(pool), audit.DefaultWriterOptions())
	defer audit.Shutdown(5 * time.Second)

	// system.startup is critical: must be durable before we accept traffic.
	if err := audit.EmitSync(bootCtx, audit.SystemStartup, audit.Event{
		ActorType: "system",
		ActorID:   "openwatch",
		Detail: audit.MakeDetail(map[string]interface{}{
			"version": version.Version,
			"commit":  version.Commit,
		}),
	}); err != nil {
		slog.WarnContext(bootCtx, "system.startup audit failed", slog.String("error", err.Error()))
		// Non-fatal: server still starts. Operator alerts on the missing event.
	}

	// License: init keyring; load file if present. Missing license file is
	// not fatal — service stays at free tier.
	if err := license.Init(); err != nil {
		slog.ErrorContext(bootCtx, "license init failed", slog.String("error", err.Error()))
		return 1
	}
	licensePath := "/etc/openwatch/license.lic"
	if envPath := os.Getenv("OPENWATCH_LICENSE_FILE"); envPath != "" {
		licensePath = envPath
	}
	// Load the persisted clock-rollback watermark before verifying. Without
	// it every boot starts at zero, the check skips, and the guard only ever
	// works inside one process lifetime, which leaves the reboot-with-a-
	// wound-back-clock case undetectable. That is the practical attack.
	//
	// A read failure must not block startup. The database is reachable here
	// (the pool is built above), but a degraded read should cost the rollback
	// check, not the service.
	licOpts := license.VerifyOptions{}
	if wm, wmErr := license.Watermark(bootCtx, pool); wmErr != nil {
		slog.WarnContext(bootCtx, "license watermark unreadable, clock-rollback check disabled this boot",
			slog.String("error", wmErr.Error()))
	} else {
		licOpts.LastKnownGood = wm
	}
	if result, err := license.LoadFile(licensePath, licOpts); err != nil || result != license.VerifyValid {
		// LoadFile returns Valid for missing-file (free tier baseline).
		if _, statErr := os.Stat(licensePath); statErr == nil {
			// File exists but failed validation.
			slog.WarnContext(bootCtx, "license file rejected",
				slog.String("path", licensePath),
				slog.String("result", string(result)),
			)
			license.EmitLoadResult(bootCtx, "boot", result, nil, err)
		}
	} else if state := license.CurrentState(); state != nil && state.License != nil {
		slog.InfoContext(bootCtx, "license loaded",
			slog.String("tier", string(state.License.Tier)),
			slog.String("status", string(state.License.Status)),
			slog.Int("features", len(state.License.Features)),
		)
		license.EmitLoadResult(bootCtx, "boot", license.VerifyValid, state.License, nil)
	} else {
		slog.InfoContext(bootCtx, "no license file; running in free tier",
			slog.String("expected_path", licensePath),
		)
	}

	// Advance the watermark once the clock has been accepted, whatever the
	// license outcome was. The watermark records the highest wall clock this
	// DEPLOYMENT has seen, not the state of any license, so a free-tier or
	// unlicensed boot still moves it forward. Doing it only on a valid license
	// would let an operator clear the watermark by removing the file.
	//
	// The write is a ratchet in SQL (GREATEST), so it cannot move backwards
	// and two processes cannot lose an update between them.
	if err := license.AdvanceWatermark(bootCtx, pool, time.Now()); err != nil {
		slog.WarnContext(bootCtx, "could not advance license watermark",
			slog.String("error", err.Error()))
	}

	// Wire shutdown on SIGINT/SIGTERM; SIGHUP triggers license reload.
	ctx, stop := signal.NotifyContext(bootCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Keep the watermark near real time, not merely at last-boot time.
	//
	// Advancing only at boot leaves the interval between boots unguarded: a
	// deployment that runs for a year stores a year-old watermark, so a reboot
	// with the clock set just after that boot verifies cleanly and buys back
	// the whole year against expiry. Ticking hourly bounds what a rollback can
	// recover to roughly the tolerance itself.
	//
	// One UPDATE an hour. The write is a SQL ratchet, so a tick that fires
	// while the clock is behind is a no-op rather than a regression.
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := license.AdvanceWatermark(ctx, pool, time.Now()); err != nil {
					slog.WarnContext(ctx, "could not advance license watermark",
						slog.String("error", err.Error()))
				}
			}
		}
	}()

	// SIGHUP: reload license without restart.
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	go func() {
		for range hupCh {
			result, err := license.LoadFile(licensePath, license.VerifyOptions{})
			if err == nil && result == license.VerifyValid {
				if state := license.CurrentState(); state != nil && state.License != nil {
					slog.InfoContext(bootCtx, "license reloaded via SIGHUP",
						slog.String("tier", string(state.License.Tier)),
					)
					license.EmitLoadResult(bootCtx, "sighup", result, state.License, nil)
				} else {
					slog.InfoContext(bootCtx, "license SIGHUP: no file; free tier retained")
				}
			} else {
				slog.WarnContext(bootCtx, "license SIGHUP failed",
					slog.String("result", string(result)),
					slog.String("error", fmt.Sprintf("%v", err)),
				)
				license.EmitLoadResult(bootCtx, "sighup", result, nil, err)
			}
		}
	}()

	// ---------------------------------------------------------------
	// Slice B wiring. Spec: system-daemon-orchestration.
	//
	// Boot order (C-01, C-09):
	//   1. Pub/sub bus           - Bucket B events
	//   2. Alert router          - subscriber, MUST register and Start
	//                              BEFORE any producer publishes (C-09)
	//   3. Liveness probe loop   - producer: HeartbeatPulse on transitions
	//
	// drift service: constructed below, after router.Start, and handed to
	// the in-process scan worker, which calls DetectForScan per scan
	// completion. Spec system-drift-detector C-11 (1.3.0).
	//
	// OS Intelligence scheduler + on-demand Discovery service land
	// further down (after credSvc + cfgStore are constructed).
	// ---------------------------------------------------------------

	bus := eventbus.NewBus()
	defer bus.Shutdown()

	router, err := alertrouter.NewRouter(bus, alertrouter.Config{})
	if err != nil {
		slog.ErrorContext(bootCtx, "alertrouter init failed", slog.String("error", err.Error()))
		return 1
	}
	// AC-13: register the stdout channel against an empty Tags filter
	// (wildcard — receives every alert). Operators see fired alerts
	// in `journalctl -u openwatch -g alertrouter.alert.sent`.
	router.Register(alertrouter.ChannelRegistration{
		Channel: stdoutchan.New("stdout"),
	})
	// The notification dispatcher fans every alert out to all enabled,
	// tag-matching operator-configured channels (Slack/webhook) loaded
	// from the DB, so new channels take effect without re-registering.
	notifSvc := notification.NewService(pool)
	router.Register(alertrouter.ChannelRegistration{
		Channel: notification.NewDispatchChannel(notifSvc),
	})
	// In-app notification feed (the bell): fan every alert into a durable
	// per-user notification row. Wildcard filter — receives every alert the
	// engine classifies. Spec system-notifications. Design notifications_design.md.
	notifFeedStore := notifyfeed.NewStore(pool)
	router.Register(alertrouter.ChannelRegistration{
		Channel: notifyfeed.NewChannel(notifFeedStore),
	})
	router.Start(ctx) // C-09: subscriber active before any publisher.

	// Compliance drift detector. Constructed after the router subscribes
	// (C-03) so its first DriftDetected has a consumer, with the built-in
	// 10/5/5 pp thresholds (system-drift-detector C-05, 1.3.0). The scan
	// worker below calls it per completed scan (C-11).
	driftSvc := drift.NewService(pool, audit.Emit, drift.DefaultThresholds(), bus)

	// systemconfig store backs operator-tunable runtime values.
	// Connectivity-monitor config (interval, timeout, threshold,
	// maintenance) hot-loads through this. Spec
	// services-connectivity-config.
	cfgStore := systemconfig.NewStore(pool, audit.Emit)

	// v1.3.0 multi-layer adaptive health checks: ICMP ping → SSH
	// banner → sudo. The Pinger picks the best available ICMP
	// strategy at boot (raw with CAP_NET_RAW, else unprivileged via
	// ping_group_range). Both failure modes are logged so operators
	// can confirm — a nil pinger silently falls back to the legacy
	// single-layer SSH-only path. Spec system-liveness-loop C-18.
	pinger, perr := liveness.NewPinger()
	if perr != nil {
		slog.WarnContext(bootCtx, "liveness: ICMP unavailable; falling back to SSH-only probes",
			slog.String("err", perr.Error()))
	} else {
		slog.InfoContext(bootCtx, "liveness: ICMP pinger ready",
			slog.String("mode", string(pinger.Mode())))
		defer func() { _ = pinger.Close() }()
	}

	credSvc := credential.NewService(pool)

	// Per-host SSH connection memory shared by every path that talks to
	// a managed host: the liveness privilege probe, OS discovery, OS
	// intelligence collection, and the compliance scan all lead the dial
	// with this host's last known-good auth method and record what
	// authenticated. Spec system-connection-profile.
	connStore := connprofile.NewStore(pool)

	// Spec system-ssh-connectivity v1.2.0 C-09 / AC-18: thread the
	// SecurityConfig reader so the privilege probe can retry sudo -n
	// failures via sudo -S -k with the credential password — same
	// gating as the collector + discovery firewall probe. WithProfiles
	// adds the per-host auth-method learning (system-connection-profile).
	privProbe := sshprivilege.Probe(credSvc,
		sshprivilege.WithPolicyLoader(cfgStore),
		sshprivilege.WithProfiles(connStore),
		// Dial through internal/ssh (same path as scans/discovery) and pin
		// host keys via the shared TOFU registry instead of ignoring them.
		sshprivilege.WithKnownHosts(knownhosts.NewStore(pool)))

	liveSvc := liveness.NewService(pool, audit.Emit, bus).
		WithConfigLoader(cfgStore.LoadConnectivity).
		WithPinger(pinger).
		WithPrivilegeProbe(privProbe).
		WithMonitoringHistory(true)
	go liveSvc.Run(ctx)

	// OS Discovery service — fingerprints a host via one SSH session,
	// upserts host_system_info + denormalized hosts.os_* columns, and
	// publishes eventbus.HostDiscovered + audit.HostDiscoveryCompleted.
	// Used by POST /hosts/{id}/discovery:run and by the in-process
	// worker that drains host.discovery jobs. Spec system-host-discovery.
	discoSvc := discovery.NewService(pool, audit.Emit, bus).
		WithHostLookup(discovery.PoolHostLookup{Pool: pool}).
		WithCredentialService(credSvc).
		// Profile-aware transport: lead the dial with the host's learned
		// SSH auth method + record what authenticated (system-connection-profile).
		WithSSHTransport(discovery.NewSSHTransport(owssh.ModeTOFU, knownhosts.NewStore(pool)).
			WithProfiles(connStore)).
		// Spec system-ssh-connectivity v1.2.0 C-09 / AC-20: thread the
		// SecurityConfig reader so the firewall probe can retry a
		// sudo -n failure via sudo -S -k with the credential password
		// — same gating as the collector + the privilege probe.
		WithPolicyLoader(cfgStore).
		// Sudo-mode learning for the firewall probe (system-connection-profile).
		WithProfiles(connStore)

	// OS Intelligence collector — runs one RunCycle per host: SSH
	// session, snapshot.Collect (packages/services/users/network/etc.),
	// diff against the prior snapshot, persist + emit events. Spec
	// system-os-intelligence.
	//
	// Collector ships only an SSHTransport INTERFACE, no production
	// implementation (the discovery package has the only one in-tree).
	// Reuse the discovery prod transport via a thin adapter — both
	// interfaces have identical method sets, the wrapper just bridges
	// the package-boundary type mismatch on SSHSession.
	collSvc := collector.NewService(pool, audit.Emit, bus).
		WithCredentialService(credSvc).
		WithHostLookup(collector.PoolHostLookup{Pool: pool}).
		WithSSHTransport(collectorSSHAdapter{
			inner: discovery.NewSSHTransport(owssh.ModeTOFU, knownhosts.NewStore(pool)).
				WithProfiles(connStore),
		}).
		// Spec system-ssh-connectivity v1.1.0 C-09: load the
		// allow_credential_sudo_password knob at cycle start. When the
		// row is missing, LoadSecurity returns DefaultSecurity()
		// (fallback OFF) so existing deployments keep v1.0.0 behavior.
		WithSudoPolicyLoader(func(ctx context.Context) (owssh.SudoPolicy, error) {
			cfg, err := cfgStore.LoadSecurity(ctx)
			return owssh.SudoPolicy{AllowCredentialPassword: cfg.AllowCredentialSudoPassword}, err
		}).
		// Sudo-mode learning across the cycle's sudo commands (system-connection-profile).
		WithProfiles(connStore)

	// Intelligence scheduler — cron-like loop that picks "due" hosts
	// from host_intelligence_state.next_intelligence_at and dispatches
	// RunCycle. Interval + RateLimit + maintenance_global come from
	// systemconfig (operator-tunable via PUT /system/intelligence/config).
	// Spec system-intelligence-scheduler.
	intelSched := scheduler.NewService(pool, intelRunner{collector: collSvc}).
		WithConfigLoader(cfgStore.LoadIntelligence)
	go func() { _ = intelSched.Run(ctx) }()

	// Surface MaintenanceGlobal=true at startup. Without this, the
	// scheduler silently skips every tick and the symptom is
	// indistinguishable from "scheduler not running" (no rows in
	// host_intelligence_state, no rows in host_backoff_state, no
	// error logs). Spec system-daemon-orchestration C-08.
	if cfg, err := cfgStore.LoadIntelligence(bootCtx); err == nil && cfg.MaintenanceGlobal {
		slog.WarnContext(bootCtx, "intelligence scheduler paused at startup",
			slog.String("reason", "system_config.intelligence.maintenance_global=true"),
			slog.String("fix", "PUT /api/v1/system/intelligence/config with maintenance_global=false"),
		)
	}

	// Discovery scheduler — sweeps hosts whose hosts.os_discovered_at
	// is NULL or older than DiscoveryConfig.IntervalSec and enqueues
	// host.discovery jobs. Operator-tunable via
	// PUT /system/discovery/config. Spec system-discovery-scheduler.
	discoSched := discoveryscheduler.NewService(pool).
		WithConfigLoader(cfgStore.LoadDiscovery)
	go func() { _ = discoSched.Run(ctx) }()

	if cfg, err := cfgStore.LoadDiscovery(bootCtx); err == nil && cfg.MaintenanceGlobal {
		slog.WarnContext(bootCtx, "discovery scheduler paused at startup",
			slog.String("reason", "system_config.discovery.maintenance_global=true"),
			slog.String("fix", "PUT /api/v1/system/discovery/config with maintenance_global=false"),
		)
	}

	// Scan-job HMAC key — the same DeriveQueueKey(DEK) the worker
	// verifies with, so POST /hosts/{id}/scans enqueues jobs the worker
	// accepts. Spec api-host-scan / system-scan-runs.
	dekKey, err := secretkey.Active()
	if err != nil {
		slog.ErrorContext(bootCtx, "credential DEK not loaded",
			slog.String("error", err.Error()))
		return 1
	}
	scanQueueKey, err := compsched.DeriveQueueKey(dekKey.Material())
	if err != nil {
		slog.ErrorContext(bootCtx, "derive scan queue key failed",
			slog.String("error", err.Error()))
		return 1
	}

	// In-process scan execution: the serve binary processes scan jobs
	// itself (single-binary deployment); a dedicated `openwatch worker`
	// can run alongside for scale-out. When the kensa-rules corpus is
	// missing the executor keeps its fallback binding — scans then
	// terminate failed (kensa_error) instead of rotting queued — and we
	// warn loudly. Spec system-kensa-executor C-13, system-scan-runs.
	//
	// Corpus resolution (C-16): production — including air-gapped
	// installs, the primary deployment target — relies on the signed
	// kensa-rules package at the loader's default path; the env var is
	// a DEVELOPMENT override only, warned loudly when set.
	scanRulesDir := os.Getenv("OPENWATCH_KENSA_RULES_DIR")
	if scanRulesDir != "" {
		slog.WarnContext(bootCtx, "OPENWATCH_KENSA_RULES_DIR override in use — DEVELOPMENT ONLY; production (especially air-gapped) installs the signed kensa-rules package and must not set this",
			slog.String("rules_dir", scanRulesDir))
	}
	// Rule catalog for the failed-rules read path — same corpus
	// resolution as the scan wiring below, constructed once. Non-fatal:
	// without the corpus the endpoint falls back to rule-id titles.
	// Spec api-host-compliance.
	ruleCatalog, catalogErr := kensa.NewRuleCatalog(scanRulesDir)
	if catalogErr != nil {
		slog.WarnContext(bootCtx, "kensa rule catalog unavailable; failed-rules titles fall back to rule ids",
			slog.String("error", catalogErr.Error()))
		ruleCatalog = nil
	}
	// Rule library (full normalized corpus) for the /api/v1/rules browser —
	// same corpus resolution, same non-fatal posture (nil makes /rules 503).
	// Spec api-rules.
	ruleLibrary, libErr := kensa.NewRuleLibrary(scanRulesDir)
	if libErr != nil {
		slog.WarnContext(bootCtx, "kensa rule library unavailable; /api/v1/rules disabled",
			slog.String("error", libErr.Error()))
		ruleLibrary = nil
	}
	// Variable catalog for the Settings scan-variables surface — same
	// corpus resolution, same non-fatal posture (without it the
	// endpoint lists nothing and rejects overrides).
	varCatalog, varCatErr := kensa.NewVariableCatalog(scanRulesDir)
	if varCatErr != nil {
		slog.WarnContext(bootCtx, "kensa variable catalog unavailable; scan-variables surface disabled",
			slog.String("error", varCatErr.Error()))
		varCatalog = nil
	}

	scanExecutor := kensa.NewExecutor(worker.NewCredentialBridge(credSvc), audit.Emit)
	if scanFn, scanErr := kensa.NewProductionScanFunc(kensa.ScanFuncDeps{
		Pool:        pool,
		Credentials: credSvc,
		RulesDir:    scanRulesDir,
		HostKeyMode: owssh.ModeTOFU,
		KnownHosts:  knownhosts.NewStore(pool),
		Variables: func(ctx context.Context) (map[string]string, error) {
			vars, err := cfgStore.LoadScanVars(ctx)
			return vars, err
		},
		Profiles: connStore,
		Policy: func(ctx context.Context) (bool, error) {
			cfg, err := cfgStore.LoadSecurity(ctx)
			return cfg.AllowCredentialSudoPassword, err
		},
	}); scanErr != nil {
		slog.WarnContext(bootCtx, "kensa scan wiring unavailable — on-demand scans will fail until the kensa-rules package is installed (or OPENWATCH_KENSA_RULES_DIR set)",
			slog.String("error", scanErr.Error()))
	} else {
		scanExecutor = scanExecutor.WithScanFunc(scanFn)
	}
	// Adaptive compliance scheduler — v3.0.0 ladder from systemconfig
	// (scan plan decision #4). Booted like its siblings (intelSched,
	// discoSched): RunManaged refreshes the config before every 60s
	// tick, so Settings edits apply within a tick and Enabled=false /
	// MaintenanceGlobal=true pause dispatch. Hosts are seeded into
	// host_compliance_schedule by migration 0024 + host create.
	// Spec system-scheduler v3.0.0.
	scanCfg, scanCfgErr := cfgStore.LoadScan(bootCtx)
	if scanCfgErr != nil {
		slog.WarnContext(bootCtx, "scan config load failed at boot; scheduler starts from defaults",
			slog.String("error", scanCfgErr.Error()))
		scanCfg = systemconfig.DefaultScan()
	}
	complianceSched := compsched.NewService(pool, compsched.LoadFromConfig(scanCfg), scanQueueKey, audit.Emit)
	complianceSched.Reload(compsched.LoadFromConfig(scanCfg), scanCfg.RateLimit,
		!scanCfg.Enabled || scanCfg.MaintenanceGlobal)
	complianceSched.RunManaged(ctx, 0, cfgStore)
	if !scanCfg.Enabled || scanCfg.MaintenanceGlobal {
		slog.WarnContext(bootCtx, "compliance scheduler paused at startup",
			slog.Bool("enabled", scanCfg.Enabled),
			slog.Bool("maintenance_global", scanCfg.MaintenanceGlobal))
	}

	// Posture snapshots — hourly per-host rollup powering the 30-day
	// trend card + fleet delta. One pass fires immediately at start so
	// a fresh boot has today's row. Spec system-posture-snapshots.
	posture.Run(ctx, pool, 0)

	// Governance action-queue notifications (Slice 3): exceptions pending /
	// decided, remediation failures. Reuses the Slice-1 feed store.
	govProjector := notifyfeed.NewGovernanceProjector(notifFeedStore)

	// Compliance exception governance + its hourly expiry sweep.
	// Spec api-compliance-exceptions.
	exceptionSvc := exception.NewService(pool, audit.Emit).WithNotifier(govProjector)
	exceptionSvc.Run(ctx, 0)

	// Daily host-user password-expiry sweep: reads the collected user
	// snapshots and raises a re-nag-safe in-app notification for accounts
	// within the configured warn window (or expired). Boot pass + daily tick.
	accountpolicy.New(pool, govProjector, cfgStore).Run(ctx, 0)

	// Data retention: one registry of per-table policies, one sweeper
	// that walks it. Boot pass plus a six-hourly tick. This is the one
	// scheduled job whose absence is invisible, since nothing 503s and
	// no page goes blank; the only symptom is a disk that fills months
	// later. Two purge functions already shipped naming a caller that
	// did not exist, so the wiring is guarded by a source-inspection
	// test rather than by memory.
	// Spec system-retention-sweeper C-04, system-daemon-orchestration C-10.
	retention.NewSweeper(pool, audit.Emit).Run(ctx, 0)

	// Remediation governance: request/approve/reject + projected lift (free
	// core), AND the queued single-rule execute/rollback (Tier A free core).
	// Spec api-remediation.
	remediationSvc := remediation.NewService(pool, audit.Emit)
	remTxWriter := transactionlog.NewWriter(pool, audit.Emit)

	// Remediation execution executor: shares the scan executor's per-host
	// inFlight guard by chaining WithRemediateFunc onto it (so a host is never
	// scanned + remediated at the same instant). The apply-enabled Kensa needs
	// a durable SQLite store for rollback pre-state — derive a path from the
	// kensa store env (dev default under the working dir).
	remExecutor := scanExecutor
	// Remediation is composed only with a checked evidence signing key
	// (OW-106, system-kensa-evidence-key); otherwise apply and rollback fail
	// with a stable reason before any host, while scans and the plan preview
	// keep working.
	remWiring := kensa.NewProductionRemediation(bootCtx, kensa.RemediateFuncDeps{
		Pool:        pool,
		Credentials: credSvc,
		RulesDir:    scanRulesDir,
		HostKeyMode: owssh.ModeTOFU,
		KnownHosts:  knownhosts.NewStore(pool),
		Variables: func(ctx context.Context) (map[string]string, error) {
			vars, err := cfgStore.LoadScanVars(ctx)
			return vars, err
		},
		Profiles: connStore,
		Policy: func(ctx context.Context) (bool, error) {
			cfg, err := cfgStore.LoadSecurity(ctx)
			return cfg.AllowCredentialSudoPassword, err
		},
		StorePath: kensaStorePath(bootCtx),
	}, cfg.Kensa.EvidenceSigningKeyFile, cfg.Kensa.EvidencePublicKeyDir)
	remExecutor = applyRemediationWiring(bootCtx, remExecutor, remWiring)
	remediationPlanFn := remWiring.Plan
	remediationWorker := worker.NewRemediationWorker(worker.RemediationConfig{
		Pool:       pool,
		Executor:   remExecutor,
		Service:    remediationSvc,
		Writer:     remTxWriter,
		QueueKey:   scanQueueKey,
		Bus:        bus,
		Emit:       audit.Emit,
		Governance: govProjector,
	})

	scanWorker := worker.NewScanWorker(worker.Config{
		Pool:        pool,
		Executor:    scanExecutor,
		Writer:      remTxWriter,
		ScanResults: scanresult.NewWriter(pool),
		QueueKey:    scanQueueKey,
		Emit:        audit.Emit,
		Bus:         bus,
		Sched:       complianceSched,
		Regressions: notifyfeed.NewProjector(notifFeedStore),
		Drift:       driftSvc,
	})

	// Report signing key. Optional: an empty path yields an ephemeral
	// per-boot key (development) so reports still sign; production sets a
	// durable key so signatures verify across restarts.
	reportSigner, err := report.NewSigner(cfg.Reports.SigningKeyFile)
	if err != nil {
		slog.ErrorContext(bootCtx, "failed to load report signing key",
			slog.String("path", cfg.Reports.SigningKeyFile),
			slog.String("error", err.Error()))
		return 1
	}
	if reportSigner.Ephemeral() {
		slog.WarnContext(bootCtx, "report signing key is EPHEMERAL (per-boot) — DEVELOPMENT ONLY; set [reports].signing_key_file (OPENWATCH_REPORTS_SIGNING_KEY_FILE) in production so report signatures verify across restarts",
			slog.String("key_id", reportSigner.KeyID()))
	} else {
		slog.InfoContext(bootCtx, "report signing key loaded",
			slog.String("key_id", reportSigner.KeyID()))
	}

	// Report service + async render processor. The service enqueues a
	// report.render job for each generated attestation (WithAsyncRender);
	// the processor, registered on the in-process worker, renders the bulk
	// faces and publishes ReportReady on the bus.
	reportSvc := report.NewService(pool).
		WithGroups(group.NewService(pool)).
		WithSigner(reportSigner).
		WithAsyncRender()
	reportRenderProc := report.NewRenderProcessor(reportSvc, bus)

	// Scheduled reports: a cron dispatcher generates due schedules and
	// emails the rendered PDF through an email notification channel.
	reportScheduleSvc := reportschedule.NewService(pool)
	reportScheduleCron := cron.New(reportScheduleTickInterval,
		reportschedule.NewDispatcher(reportScheduleSvc, reportSvc, notifSvc).Tick)
	reportScheduleCron.Start(ctx)
	defer reportScheduleCron.Stop()

	srv := server.New(cfg, pool).
		WithConnectivityConfig(cfgStore, liveSvc).
		WithDiscovery(discoSvc).
		WithEventBus(bus).
		WithActivity(activity.NewService(pool).WithRuleTitler(func(ruleID string) (string, bool) {
			if ruleCatalog == nil {
				return "", false
			}
			m, ok := ruleCatalog.Get(ruleID)
			return m.Title, ok
		})).
		WithAlerts(alerts.NewService(pool, audit.Emit)).
		WithScanQueue(scanQueueKey).
		WithScanWorker(scanWorker).
		WithRemediationWorker(remediationWorker).
		WithRuleCatalog(ruleCatalog).
		WithRuleLibrary(ruleLibrary).
		WithVariableCatalog(varCatalog).
		WithExceptions(exceptionSvc).
		WithRemediation(remediationSvc).
		WithRemediationPlan(remediationPlanFn).
		WithRemediationPlanUnavailable(remWiring.PlanUnavailableCode).
		WithRemediationUnavailable(remWiring.ServiceUnavailableCode()).
		WithGroups(group.NewService(pool)).
		WithReports(reportSvc).
		WithReportSchedules(reportScheduleSvc).
		WithReportWorker(reportRenderProc).
		WithScanResults(scanresult.NewReader(pool)).
		WithNotifications(notifSvc).
		WithNotifyFeed(notifFeedStore)
	runErr := srv.Run(ctx)

	// Shutdown order REVERSE of boot (C-02). liveness.Run + alertrouter
	// observe ctx cancellation via the same ctx srv.Run watched.
	router.Stop()
	// liveSvc.Run returns when ctx is canceled; no explicit Stop call.

	// system.shutdown: best-effort sync emit; failures logged but ignored
	// because shutdown is in progress.
	_ = audit.EmitSync(bootCtx, audit.SystemShutdown, audit.Event{
		ActorType: "system",
		ActorID:   "openwatch",
	})

	if runErr != nil {
		slog.ErrorContext(ctx, "server exited with error", slog.String("error", runErr.Error()))
		return 1
	}
	slog.InfoContext(ctx, "openwatch shut down cleanly")
	return 0
}

// intelRunner adapts collector.Service.RunCycle (which returns
// []collector.Event) into scheduler.RunCycleRunner (which expects
// []any — the scheduler discards the events, it just bumps state on
// success/error). Tiny wrapper rather than changing either side's
// signature.
type intelRunner struct {
	collector *collector.Service
}

func (r intelRunner) RunCycle(ctx context.Context, hostID uuid.UUID) ([]any, error) {
	_, err := r.collector.RunCycle(ctx, hostID)
	return nil, err
}

// collectorSSHAdapter bridges discovery.SSHTransport -> collector.SSHTransport.
// The two packages declare structurally-identical SSHTransport + SSHSession
// interfaces but in their own namespaces, so the same concrete session
// satisfies both. The adapter does the type-narrowing at the
// package boundary.
type collectorSSHAdapter struct {
	inner discovery.SSHTransport
}

func (a collectorSSHAdapter) Dial(ctx context.Context, host string, port int, cred *credential.Credential) (collector.SSHSession, error) {
	sess, err := a.inner.Dial(ctx, host, port, cred)
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// kensaStorePath resolves the durable SQLite path Kensa uses for remediation
// rollback pre-state. Resolution order:
//
//	OPENWATCH_KENSA_STORE_PATH   explicit override (production: a durable path
//	                             under the data dir, e.g.
//	                             /var/lib/openwatch/kensa/remediation.db)
//	<workdir>/.kensa/remediation.db   dev default (warned)
//
// The pre-state log MUST survive restarts for rollback to work, so production
// installs set the env to a persistent location.
func kensaStorePath(ctx context.Context) string {
	if p := os.Getenv("OPENWATCH_KENSA_STORE_PATH"); p != "" {
		return p
	}
	def := filepath.Join(".kensa", "remediation.db")
	slog.WarnContext(ctx, "OPENWATCH_KENSA_STORE_PATH unset — using working-dir default for kensa rollback pre-state; production must set a durable path",
		slog.String("store_path", def))
	return def
}

// parseLogLevel maps the config string to a slog.Level. Unknown values
// default to info (Validate would have caught them earlier).
func parseLogLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// cmdMigrate connects to the configured database and runs goose Up for
// every pending migration.
//
// Flags:
//
//	--status            report the current version + whether migrations are
//	                    pending, WITHOUT applying anything (used by the
//	                    package upgrade scriptlet and by operators).
//	--backup-dir <dir>  pg_dump to <dir> as a restore point BEFORE applying.
//	                    Skipped when the DB has no schema yet (fresh install,
//	                    nothing to back up). If the backup fails the command
//	                    fails WITHOUT migrating — we never migrate without the
//	                    restore point we promised.
func cmdMigrate(cfg *config.Config, args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	backupDir := fs.String("backup-dir", "", "pg_dump to this directory before applying (skipped when the DB has no schema yet)")
	statusOnly := fs.Bool("status", false, "report current version + pending count without applying")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "openwatch migrate: invalid config:\n%v\n", err)
		return 1
	}

	// Generous timeout: a pg_dump of a large DB before migrating can take
	// minutes; this is an operator/scriptlet command, not a hot path.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	pool, err := db.NewPool(ctx, cfg.Database.DSN, cfg.Database.MaxConnections)
	if err != nil {
		fmt.Fprintf(stderr, "openwatch migrate: connect %s: %v\n", config.RedactDSN(cfg.Database.DSN), err)
		return 1
	}
	defer pool.Close()

	// Preflight the server version before touching the schema. Below the hard
	// floor a migration run fails partway through naming a missing function
	// rather than a version, leaving the schema half-applied; refusing here
	// keeps the database untouched. Runs for --status too, so the check is
	// reachable without committing to a migration.
	advisory, err := db.CheckServerVersion(ctx, pool)
	if err != nil {
		fmt.Fprintf(stderr, "openwatch migrate: %v\n", err)
		return 1
	}
	if advisory != "" {
		fmt.Fprintf(stderr, "openwatch migrate: WARNING: %s\n", advisory)
	}

	curr, files, err := migrations.Status(ctx, pool)
	if err != nil {
		fmt.Fprintf(stderr, "openwatch migrate: status: %v\n", err)
		return 1
	}
	total := len(files)

	if *statusOnly {
		fmt.Fprintf(stdout, "current version: %d\n", curr)
		if int(curr) >= total {
			fmt.Fprintln(stdout, "up to date — no migrations pending")
		} else {
			fmt.Fprintf(stdout, "PENDING: %d migration(s) not yet applied — run `openwatch migrate`\n", total-int(curr))
		}
		return 0
	}

	// Restore point before applying — only when a schema already exists; a
	// fresh DB (curr == 0) has nothing to dump. Fail closed on backup error.
	if *backupDir != "" && curr > 0 {
		stamp := time.Now().UTC().Format("20060102T150405Z")
		path, berr := dbbackup.Run(ctx, cfg.Database.DSN, *backupDir, version.Version, stamp)
		if berr != nil {
			fmt.Fprintf(stderr, "openwatch migrate: backup failed, refusing to migrate: %v\n", berr)
			return 1
		}
		fmt.Fprintf(stdout, "backed up to %s\n", path)
	}

	fmt.Fprintf(stdout, "applying migrations against %s ...\n", config.RedactDSN(cfg.Database.DSN))
	if err := migrations.Apply(ctx, pool); err != nil {
		fmt.Fprintf(stderr, "openwatch migrate: %v\n", err)
		return 1
	}

	newVer, _, err := migrations.Status(ctx, pool)
	if err != nil {
		fmt.Fprintf(stderr, "openwatch migrate: status: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "migrations applied — version %d -> %d\n", curr, newVer)
	return 0
}

// cmdCreateAdmin creates the first admin user from the CLI. Closes the
// chicken-and-egg gap: the API requires an admin to create users, so
// the very first user must be inserted out-of-band. Idempotency:
// re-running with an existing username fails fast — no silent
// promotion of an existing user to admin.
//
// Usage: openwatch create-admin --username NAME --email EMAIL [--password PW]
// If --password is omitted, reads the password from stdin (no echo
// when stdin is a TTY; piped input is accepted for automation).
func cmdCreateAdmin(cfg *config.Config, args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("create-admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	username := fs.String("username", "", "admin username (required)")
	email := fs.String("email", "", "admin email (required)")
	password := fs.String("password", "", "admin password (read from stdin if omitted)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *username == "" || *email == "" {
		fmt.Fprintln(stderr, "openwatch create-admin: --username and --email are required")
		return 2
	}
	pw := *password
	if pw == "" {
		// Read one line from stdin (no echo handling — operators run
		// this from automation more often than interactively).
		var line string
		_, err := fmt.Fscanln(os.Stdin, &line)
		if err != nil {
			fmt.Fprintf(stderr, "openwatch create-admin: read password from stdin: %v\n", err)
			return 1
		}
		pw = line
	}
	if pw == "" {
		fmt.Fprintln(stderr, "openwatch create-admin: password is empty")
		return 1
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "openwatch create-admin: invalid config:\n%v\n", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := db.NewPool(ctx, cfg.Database.DSN, cfg.Database.MaxConnections)
	if err != nil {
		fmt.Fprintf(stderr, "openwatch create-admin: connect %s: %v\n",
			config.RedactDSN(cfg.Database.DSN), err)
		return 1
	}
	defer pool.Close()

	svc := users.NewService(pool, identity.DefaultBreachCorpus())
	u, err := svc.CreateUser(ctx, users.CreateParams{
		Username:    *username,
		Email:       *email,
		Password:    pw,
		AdminPolicy: true, // CLI bootstraps admins → require 15-char password
	})
	if err != nil {
		fmt.Fprintf(stderr, "openwatch create-admin: %v\n", err)
		return 1
	}
	if err := svc.AssignRole(ctx, u.ID, "admin", nil); err != nil {
		fmt.Fprintf(stderr, "openwatch create-admin: assign admin role: %v\n", err)
		// User was created but role wasn't — surface both states.
		return 1
	}
	fmt.Fprintf(stdout, "created admin user %s (%s) with id=%s\n",
		u.Username, u.Email, u.ID)
	return 0
}

// cmdCheckConfig prints the resolved configuration (secrets redacted) and
// runs validation. Exit 0 = valid; exit 1 = invalid.
func cmdCheckConfig(cfg *config.Config, _ []string, stdout, stderr *os.File) int {
	fmt.Fprint(stdout, cfg.Summary())
	fmt.Fprintln(stdout)
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "invalid config:\n%v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "config is valid")
	return 0
}

func printVersion(out *os.File) {
	fmt.Fprintf(out, "openwatch %s\n", version.Version)
	fmt.Fprintf(out, "  commit:    %s\n", version.Commit)
	fmt.Fprintf(out, "  built:     %s\n", version.BuildTime)
	// Runtime truth, not the build flag: a binary can carry -X FIPS=true
	// without GOFIPS140 and would otherwise advertise a module it does not
	// have. An auditor reads this off the box, so it has to be measured.
	fmt.Fprintf(out, "  fips:      %t\n", version.FIPSEnabled())
	if version.FIPSEnabled() {
		fmt.Fprintf(out, "  fips_module: %s\n", version.FIPSModule())
		fmt.Fprintf(out, "  fips_mode:   %s\n", version.FIPSMode())
		if version.FIPSMode() == "only" {
			fmt.Fprintf(out, "  WARNING: fips140=only refuses algorithms that "+
				"golang.org/x/crypto/ssh requires; SSH scanning and remediation "+
				"will fail against every host. Use fips140=on.\n")
		}
	}
	if version.FIPSClaimMismatch() {
		fmt.Fprintf(out, "  WARNING: this binary was built with -ldflags FIPS=%s "+
			"but the runtime reports FIPS %t. The build is misconfigured; do not "+
			"rely on its FIPS status.\n", version.FIPS, version.FIPSEnabled())
	}
	fmt.Fprintf(out, "  goversion: %s\n", runtime.Version())
	fmt.Fprintf(out, "  os/arch:   %s/%s\n", runtime.GOOS, runtime.GOARCH)
}

func printUsage(out *os.File) {
	fmt.Fprintf(out, `openwatch — compliance scanning platform (Go rebuild)

usage:
  openwatch [global flags] <subcommand> [subcommand args]

subcommands:
  serve         run the HTTPS API server (default)
  worker        run the scan-job claimer/dispatcher loop
  migrate       apply pending goose migrations
                  --status            report version + pending count, don't apply
                  --backup-dir <dir>  pg_dump a restore point before applying
  create-admin  create the first admin user (requires --username --email --password)
  check-config  validate and print resolved config
  credential-key keep credential protection readable across a credential key rotation
                  rewrap --previous-key-file <path>  re-wrap the fingerprint keys with the active key
                  verify                             check every fingerprint key reads with the active key
  evidence-key   show the Kensa evidence signing key paths (paths) or check the key (check)
  kensa-store-check report whether this release would refuse the Kensa store
                  --db <path>        the remediation store
                  --work-dir <dir>   where the scratch copy is made
  setup         provision the database, configure, and start the service
                  --dry-run          show the plan, change nothing
                  --yes              accept defaults without prompting
                  --plan <file>      apply a saved plan
                  --save-plan <file> capture answers without applying
                  --manage-pg-hba    let setup edit pg_hba.conf

global flags:
  --config <path>       TOML config file (default %s)
  --listen <host:port>  override [server].listen
  --log-level <level>   override [logging].level
  --env-file <path>     load KEY=VALUE settings from a systemd EnvironmentFile,
                        as data, before reading config (package scripts use it)
  --version             print version and exit
  -h, --help            show this help

config layering (highest precedence first):
  CLI flags > env vars (OPENWATCH_<SECTION>_<KEY>) > TOML file > defaults
`, config.DefaultConfigPath)
}
