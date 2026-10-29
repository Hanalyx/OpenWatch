package main

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/liveness"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/sshprivilege"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/jackc/pgx/v5/pgxpool"
)

type protectedInventory struct {
	liveness  *liveness.Service
	discovery *discovery.Service
	collector *collector.Service
}

// buildProtectedInventory is the process composition for inventory consumers.
// Failed construction retains refusing consumers; it never installs raw SSH.
func buildProtectedInventory(pool *pgxpool.Pool, process *credprotect.Process, cfg *systemconfig.Store, bus *eventbus.Bus, pinger *liveness.Pinger) (protectedInventory, error) {
	observations := process.Observations()
	reads, err := protectedread.New(protectedread.Dependencies{Process: process, Observations: observations, KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: cfg})
	var publisher interface {
		Publish(context.Context, eventbus.Event)
	}
	if bus != nil {
		publisher = bus
	}
	out := protectedInventory{
		liveness:  liveness.NewService(pool, audit.Emit, bus).WithPinger(pinger).WithProtectedPrivilegeProbe(observations, sshprivilege.ProtectedProbe(reads)).WithMonitoringHistory(true),
		discovery: discovery.NewService(pool, audit.Emit, publisher).WithProtectedReads(observations, reads),
		collector: collector.NewService(pool, audit.Emit, publisher).WithProtectedReads(observations, reads),
	}
	if cfg != nil {
		out.liveness = out.liveness.WithConfigLoader(cfg.LoadConnectivity)
		out.discovery = out.discovery.WithConnectivityLoader(cfg.LoadConnectivity).WithDiscoveryConfigLoader(cfg.LoadDiscovery)
		out.collector = out.collector.WithConnectivityLoader(cfg.LoadConnectivity)
	}
	return out, err
}
