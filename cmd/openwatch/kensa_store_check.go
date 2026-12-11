package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/Hanalyx/openwatch/internal/kensastore"
)

// Exit codes for kensa-store-check. The upgrade helper stops on anything
// but exitStoreClear.
const (
	exitStoreClear       = 0
	exitStoreCheckFailed = 1
	exitStoreInterrupted = 3
)

// cmdKensaStoreCheck reports whether this binary's Kensa would refuse to
// migrate the remediation store, because the store holds transactions an
// earlier release left interrupted. It reads a scratch copy made under
// --work-dir and never opens the store itself, so the store is left
// byte-identical whatever it finds. The upgrade helper runs it with the
// service stopped, before the new binary starts. Spec release-upgrade C-07.
func cmdKensaStoreCheck(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("kensa-store-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	db := fs.String("db", "", "path of the Kensa remediation store (required)")
	workDir := fs.String("work-dir", "", "directory for the scratch copy (required)")
	target := fs.Int("target-schema", kensastore.LinkedSchema,
		"store schema the binary that will open the store migrates to (default: this binary's)")
	if err := fs.Parse(args); err != nil {
		return exitStoreCheckFailed
	}
	if *db == "" || *workDir == "" {
		fmt.Fprintln(stderr, "openwatch kensa-store-check: --db and --work-dir are required")
		return exitStoreCheckFailed
	}

	res, err := kensastore.Check(context.Background(), *db, *workDir, *target)
	if err != nil {
		fmt.Fprintf(stderr, "openwatch kensa-store-check: could not check %s: %v\n", *db, err)
		return exitStoreCheckFailed
	}
	switch {
	case !res.Present:
		fmt.Fprintf(stdout, "kensa-store-check: no store at %s; nothing to check\n", *db)
	case !res.Checked:
		fmt.Fprintf(stdout, "kensa-store-check: %s needs no migration that refuses interrupted transactions\n", *db)
	case len(res.Interrupted) == 0:
		fmt.Fprintf(stdout, "kensa-store-check: %s holds no interrupted transactions\n", *db)
	default:
		fmt.Fprintf(stderr, "kensa-store-check: %s holds %d transaction(s) an earlier release left interrupted:\n",
			*db, len(res.Interrupted))
		for _, f := range res.Interrupted {
			fmt.Fprintf(stderr, "  transaction %s on host %s\n", f.TxnID, f.HostID)
		}
		fmt.Fprintln(stderr, "The new release refuses to open this store until each is finished. Nothing was changed.")
		fmt.Fprintln(stderr, "Finish each with the earlier release's Kensa CLI, as the openwatch user:")
		fmt.Fprintf(stderr, "  kensa recover --db %s --host <host>\n", *db)
		fmt.Fprintln(stderr, "See docs/runbooks/KENSA_REMEDIATION_STORE.md.")
		return exitStoreInterrupted
	}
	return exitStoreClear
}
