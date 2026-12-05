package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/kensa"
)

// applyRemediationWiring binds the composed remediation seams onto the
// executor, or records why they are unavailable so apply and rollback fail
// with the stable reason before any host contact. It logs the key Kensa
// signs with, or one ERROR naming the code, path and reason
// (system-kensa-evidence-key C-03, C-04).
func applyRemediationWiring(ctx context.Context, exec *kensa.Executor, w kensa.RemediationWiring) *kensa.Executor {
	if w.UnavailableCode != "" {
		slog.ErrorContext(ctx, "remediation unavailable: apply and rollback will be refused without contacting a host; scans continue",
			slog.String("code", w.UnavailableCode),
			slog.String("reason", w.UnavailableMessage),
			slog.String("detail", w.UnavailableDetail),
			slog.Bool("plan_preview", w.Plan != nil))
		return exec.WithRemediationUnavailable(w.UnavailableCode, w.UnavailableMessage)
	}
	slog.InfoContext(ctx, "kensa evidence signing key loaded",
		slog.String("key_id", w.Key.KeyID),
		slog.String("path", w.Key.Path),
		slog.String("source", w.Key.Source),
		slog.String("public_key", w.Key.RetainedPublicKey))
	return exec.WithRemediateFunc(w.Remediate, w.Rollback)
}

// cmdEvidenceKey reports the Kensa evidence signing key settings this
// process would use (system-kensa-evidence-key C-07, AC-17).
//
//	openwatch evidence-key paths   effective key file, its source and the
//	                               public key directory; exit 0
//	openwatch evidence-key check   key_id and paths when the key is usable
//	                               (exit 0), or its stable code and reason
//	                               (exit 1)
//
// Packaging calls `paths` with /etc/openwatch/secrets.env loaded so it
// provisions where the service will look.
func cmdEvidenceKey(cfg *config.Config, args []string, stdout, stderr *os.File) int {
	if len(args) != 1 || (args[0] != "paths" && args[0] != "check") {
		fmt.Fprintln(stderr, "usage: openwatch evidence-key paths|check")
		return 2
	}
	var key kensa.EvidenceKey
	var err error
	if args[0] == "paths" {
		// The package scripts read these lines, so a path that cannot pass
		// through them losslessly is refused here, before they change
		// anything, exactly as serve and the worker refuse it.
		// A relative path is printed resolved against this process's
		// working directory, the way serve and the worker open it;
		// provisioning runs this in the service's working directory.
		var path, source string
		path, source, err = kensa.SelectEvidenceKeyFile(os.Getenv, cfg.Kensa.EvidenceSigningKeyFile, cfg.Kensa.EvidencePublicKeyDir)
		if err == nil {
			dir := cfg.Kensa.EvidencePublicKeyDir
			if path, err = absolute(path); err == nil {
				dir, err = absolute(dir)
			}
			if err != nil {
				fmt.Fprintf(stderr, "openwatch evidence-key: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "key_file=%s\nkey_source=%s\npublic_key_dir=%s\n", path, source, dir)
			return 0
		}
	} else {
		key, err = kensa.ResolveEvidenceKey(os.Getenv, cfg.Kensa.EvidenceSigningKeyFile, cfg.Kensa.EvidencePublicKeyDir)
	}
	if err != nil {
		var kerr *kensa.EvidenceKeyError
		if errors.As(err, &kerr) {
			fmt.Fprintf(stdout, "code=%s\nreason=%s\n", kerr.Code, kerr.Message())
			if kerr.Detail != "" {
				fmt.Fprintf(stderr, "detail: %s\n", kerr.Detail)
			}
			return 1
		}
		fmt.Fprintf(stderr, "openwatch evidence-key: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "key_id=%s\nkey_file=%s\nkey_source=%s\npublic_key=%s\n", key.KeyID, key.Path, key.Source, key.RetainedPublicKey)
	return 0
}

// absolute returns p resolved against the working directory; empty stays
// empty (nothing configured).
func absolute(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	return filepath.Abs(p)
}
