// cmdWorker entrypoint for the `openwatch worker` subcommand.
//
// Shares boot prerequisites with cmdServe (config, DB pool, audit,
// license, identity, credential DEK) but constructs no HTTP server,
// no event bus, no alert router, no liveness probe. The worker is
// HTTP-free (system-worker-subcommand C-11 / AC-17).
//
// Spec: specs/system/worker-subcommand.spec.yaml

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db"
	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/identity"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/license"
	openlog "github.com/Hanalyx/openwatch/internal/log"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/Hanalyx/openwatch/internal/version"
	"github.com/Hanalyx/openwatch/internal/worker"
)

// cmdWorker runs the scan-job claimer/dispatcher loop. Returns once the
// loop exits cleanly (SIGTERM received and any in-flight job applied)
// or fatally (config / DB / boot prerequisite failure).
//
// Spec: specs/system/worker-subcommand.spec.yaml AC-13, AC-16, AC-17.
func cmdWorker(cfg *config.Config, args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pollInterval := fs.Duration("poll-interval", worker.DefaultPollInterval,
		"empty-queue sleep between dequeue attempts (1s default, 5s max)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "openwatch worker: invalid config:\n%v\n", err)
		return 1
	}

	// Same correlation-aware logger as serve.
	logLevel := parseLogLevel(cfg.Logging.Level)
	innerHandler := slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: logLevel})
	slog.SetDefault(slog.New(openlog.NewCorrelationHandler(innerHandler)))

	bootID := correlation.Generate(correlation.PrefixBoot)
	bootCtx := correlation.Set(context.Background(), bootID)

	slog.InfoContext(bootCtx, "openwatch worker starting",
		slog.String("version", version.Version),
		slog.String("commit", version.Commit),
	)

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
	if code := refuseMismatchedSchema(bootCtx, pool, "worker", stderr); code != 0 {
		return code
	}

	// JWT key — required by audit / license-feature-check call paths
	// shared with serve. Same gate as cmdServe.
	if cfg.Identity.JWTPrivateKey == "" {
		slog.ErrorContext(bootCtx, "identity.jwt_private_key is empty")
		return 1
	}
	if err := identity.LoadJWTKey(cfg.Identity.JWTPrivateKey); err != nil {
		slog.ErrorContext(bootCtx, "load jwt key failed",
			slog.String("path", cfg.Identity.JWTPrivateKey),
			slog.String("error", err.Error()))
		return 1
	}

	// Credential DEK — required to decrypt host credentials AND to
	// derive the queue HMAC key (system-worker-subcommand C-11).
	if cfg.Identity.CredentialKeyFile == "" {
		slog.ErrorContext(bootCtx, "identity.credential_key_file is empty")
		return 1
	}
	if err := secretkey.LoadFromFile(cfg.Identity.CredentialKeyFile); err != nil {
		slog.ErrorContext(bootCtx, "load credential key failed",
			slog.String("path", cfg.Identity.CredentialKeyFile),
			slog.String("error", err.Error()))
		return 1
	}

	dekKey, err := secretkey.Active()
	if err != nil {
		slog.ErrorContext(bootCtx, "credential DEK not loaded",
			slog.String("error", err.Error()))
		return 1
	}
	queueKey, err := scheduler.DeriveQueueKey(dekKey.Material())
	if err != nil {
		slog.ErrorContext(bootCtx, "derive queue key failed",
			slog.String("error", err.Error()))
		return 1
	}

	audit.Init(audit.NewStore(pool), audit.DefaultWriterOptions())
	defer audit.Shutdown(5 * time.Second)

	ctx, stop := signal.NotifyContext(bootCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	protection, protectionErr := startCredentialProtection(ctx, pool)
	if protection == nil {
		logProtectionStartup(ctx, false, protectionErr)
		return 1
	}
	ctx = protection.ctx
	defer protection.Close()
	if protectionErr != nil {
		logProtectionStartup(ctx, true, protectionErr)
	}

	if err := audit.EmitSync(bootCtx, audit.SystemStartup, audit.Event{
		ActorType: "system",
		ActorID:   "openwatch-worker",
		Detail: audit.MakeDetail(map[string]interface{}{
			"version":   version.Version,
			"commit":    version.Commit,
			"component": "worker",
		}),
	}); err != nil {
		slog.WarnContext(bootCtx, "system.startup audit failed",
			slog.String("error", err.Error()))
	}

	if err := license.Init(); err != nil {
		slog.ErrorContext(bootCtx, "license init failed",
			slog.String("error", err.Error()))
		return 1
	}
	licensePath := "/etc/openwatch/license.lic"
	if envPath := os.Getenv("OPENWATCH_LICENSE_FILE"); envPath != "" {
		licensePath = envPath
	}
	// Same watermark handling as serve. A standalone worker verifies licenses
	// too, so it must see the same clock-rollback watermark; otherwise the
	// weaker of the two processes sets the bar. A read failure costs the
	// check, not the process.
	licOpts := license.VerifyOptions{}
	if wm, wmErr := license.Watermark(bootCtx, pool); wmErr != nil {
		slog.WarnContext(bootCtx, "license watermark unreadable, clock-rollback check disabled this boot",
			slog.String("error", wmErr.Error()))
	} else {
		licOpts.LastKnownGood = wm
	}
	if result, err := license.LoadFile(licensePath, licOpts); err != nil || result != license.VerifyValid {
		if _, statErr := os.Stat(licensePath); statErr == nil {
			slog.WarnContext(bootCtx, "license file rejected",
				slog.String("path", licensePath),
				slog.String("result", string(result)),
			)
			license.EmitLoadResult(bootCtx, "boot", result, nil, err)
		}
	} else if state := license.CurrentState(); state != nil && state.License != nil {
		// Mirrors cmdServe. The worker used to emit only on rejection, so a
		// standalone worker running a valid license left no audit record that
		// it had loaded one, while serve recorded both outcomes. An auditor
		// reconstructing which processes held which entitlement saw half the
		// fleet.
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
	if err := license.AdvanceWatermark(bootCtx, pool, time.Now()); err != nil {
		slog.WarnContext(bootCtx, "could not advance license watermark",
			slog.String("error", err.Error()))
	}

	// Wire the scan-job execution chain. The production LegacyScanFunc loads
	// the kensa-rules corpus once and composes the scan-only Kensa over
	// the in-memory transport. Host-key policy matches the discovery
	// transport: TOFU + memory store. Spec system-kensa-executor C-13 /
	// AC-18.
	//
	// Corpus resolution (C-16): production — including air-gapped
	// installs, the primary deployment target — relies on the signed
	// kensa-rules package at the loader's default path
	// (/usr/share/kensa/rules), declared as a dependency of the
	// OpenWatch RPM/DEB. OPENWATCH_KENSA_RULES_DIR is a DEVELOPMENT
	// override only; using it is warned loudly so it cannot creep into
	// a production runbook unnoticed.
	rulesDir := os.Getenv("OPENWATCH_KENSA_RULES_DIR")
	if rulesDir != "" {
		slog.WarnContext(bootCtx, "OPENWATCH_KENSA_RULES_DIR override in use — DEVELOPMENT ONLY; production (especially air-gapped) installs the signed kensa-rules package and must not set this",
			slog.String("rules_dir", rulesDir))
	}
	varStore := systemconfig.NewStore(pool, audit.Emit)
	readDeps := kensa.ReadDependencies{Process: protection.process, Store: protection.process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: varStore, RulesDir: rulesDir, Variables: func(ctx context.Context) (map[string]string, error) {
		values, err := varStore.LoadScanVars(ctx)
		return values, err
	}}
	readCoordinator, err := kensa.NewReadCoordinator(readDeps)
	if err != nil {
		slog.ErrorContext(bootCtx, "protected read composition unavailable")
		return 1
	}
	scanFn, _, err := kensa.NewProductionReadFuncs(readDeps)
	if err != nil {
		slog.ErrorContext(bootCtx, "protected Kensa composition unavailable")
		return 1
	}
	executor := kensa.NewExecutor(nil, audit.Emit).WithScanFunc(scanFn)

	writer := transactionlog.NewWriter(pool, audit.Emit)
	scanResultsWriter := scanresult.NewWriter(pool)

	// Mutations use the same protected process and Executor as scans.
	notifFeedStore := notifyfeed.NewStore(pool)
	remediationSvc := remediation.NewService(pool, audit.Emit)
	binding, _, err := protectedmutation.ProductionCatalog()
	if err != nil {
		slog.ErrorContext(bootCtx, "mutation source binding unavailable")
		return 1
	}
	mutationStore, err := protectedmutation.New(protectedmutation.Dependencies{Pool: pool, QueueKey: queueKey, Observations: protection.process.Observations(), Journal: remediationSvc, Current: writer, Feed: notifyfeed.NewGovernanceProjector(notifFeedStore), Catalog: binding})
	if err != nil {
		slog.ErrorContext(bootCtx, "mutation terminal composition unavailable")
		return 1
	}
	mutationCoordinator, err := protectedmutation.NewCoordinator(bootCtx, protectedmutation.MutationDependencies{Signing: evidenceKeySigning(bootCtx, cfg), Store: mutationStore, Process: protection.process, KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: varStore, RulesDir: rulesDir, NativeStorePath: kensaStorePath(bootCtx), Variables: func(ctx context.Context) (map[string]string, error) { return varStore.LoadScanVars(ctx) }})
	if err != nil {
		slog.ErrorContext(bootCtx, "protected mutation composition unavailable")
		return 1
	}
	defer func() { _ = mutationCoordinator.Close() }()
	executor = executor.WithMutationCoordinator(mutationCoordinator)
	remediationWorker, err := worker.NewProtectedRemediationWorker(worker.RemediationConfig{Pool: pool, Executor: executor, Service: remediationSvc, Writer: writer, QueueKey: queueKey, Emit: audit.Emit}, mutationCoordinator, mutationStore)
	if err != nil {
		slog.ErrorContext(bootCtx, "protected mutation worker unavailable")
		return 1
	}

	// Post-scan schedule updates run here too: the dedicated worker
	// classifies each completed scan into a compliance state so
	// host_compliance_schedule stays fresh whichever process executed
	// the scan. Ladder snapshot is boot-time config; the serve
	// process's RunManaged tick owns dispatch + live reload.
	// Spec system-scheduler v3.0.0 AC-08.
	scanCfg, scanCfgErr := varStore.LoadScan(bootCtx)
	if scanCfgErr != nil {
		slog.WarnContext(bootCtx, "worker: scan config load failed; schedule updates use defaults",
			slog.String("error", scanCfgErr.Error()))
		scanCfg = systemconfig.DefaultScan()
	}
	sched := scheduler.NewService(pool, scheduler.LoadFromConfig(scanCfg), queueKey, audit.Emit)
	sched.Reload(scheduler.LoadFromConfig(scanCfg), scanCfg.RateLimit,
		!scanCfg.Enabled || scanCfg.MaintenanceGlobal)

	terminalStore, err := scanterminal.New(scanterminal.Dependencies{Pool: pool, QueueKey: queueKey, Observations: protection.process.Observations(), History: scanResultsWriter, Current: writer, Schedule: sched, Drift: drift.NewService(pool, audit.Emit, drift.DefaultThresholds(), nil), Feed: notifyfeed.NewProjector(notifFeedStore)})
	if err != nil {
		slog.ErrorContext(bootCtx, "scan terminal composition unavailable")
		return 1
	}
	scanWorker, err := worker.NewProtectedScanWorker(worker.Config{Pool: pool, Executor: executor, QueueKey: queueKey, Emit: audit.Emit, PollInterval: *pollInterval, RemediationProcessor: remediationWorker}, readCoordinator, terminalStore)
	if err != nil {
		slog.ErrorContext(bootCtx, "protected scan worker unavailable")
		return 1
	}

	slog.InfoContext(ctx, "openwatch worker ready",
		slog.Duration("poll_interval", *pollInterval),
	)

	runErr := scanWorker.Run(ctx)
	_ = mutationCoordinator.Close()
	protection.Close()

	_ = audit.EmitSync(bootCtx, audit.SystemShutdown, audit.Event{
		ActorType: "system",
		ActorID:   "openwatch-worker",
	})

	if runErr != nil {
		slog.ErrorContext(ctx, "worker exited with error",
			slog.String("error", runErr.Error()))
		return 1
	}
	slog.InfoContext(ctx, "openwatch worker shut down cleanly")
	return 0
}
