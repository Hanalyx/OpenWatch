package main

import (
	"context"
	"log/slog"
	"sync"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/errcause"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/jackc/pgx/v5/pgxpool"
)

// protectionRuntime joins the process's consumer loops before final settlement.
// Add consumers during startup, before Close can begin.
type protectionRuntime struct {
	process   *credprotect.Process
	ctx       context.Context
	cancel    context.CancelFunc
	consumers sync.WaitGroup
	closeOnce sync.Once
}

func startCredentialProtection(parent context.Context, pool *pgxpool.Pool) (*protectionRuntime, error) {
	wrapper, err := secretkey.Active()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	process, err := credprotect.StartProcess(ctx, pool, wrapper)
	if process == nil {
		cancel()
		return nil, err
	}
	return &protectionRuntime{process: process, ctx: ctx, cancel: cancel}, err
}

func (p *protectionRuntime) Go(run func(context.Context)) {
	p.consumers.Go(func() { run(p.ctx) })
}

func (p *protectionRuntime) Close() {
	p.closeOnce.Do(func() {
		p.cancel()
		p.consumers.Wait()
		p.process.Close()
	})
}

// protectionCauseSentinels are errors whose text is fixed and safe to log as
// part of a credential protection startup cause.
var protectionCauseSentinels = []error{secretkey.ErrKeyNotLoaded, credprotect.ErrInvalid, credprotect.ErrProcessUnavailable}

// logProtectionStartup logs the outcome of startCredentialProtection when it
// returned an error: unavailable when no runtime was composed (the process
// exits), refused when it started without its keyring or owner. Each line
// carries the redacted cause (errcause.Of), never the connection string or
// the error's free text.
func logProtectionStartup(ctx context.Context, composed bool, err error) {
	cause := errcause.Of(err, protectionCauseSentinels...)
	if !composed {
		slog.ErrorContext(ctx, "credential protection composition unavailable", "cause", cause)
		return
	}
	slog.ErrorContext(ctx, "credential protection startup unavailable; protected work refused", "cause", cause)
}
