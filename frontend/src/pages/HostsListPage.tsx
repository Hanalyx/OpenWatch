import { useQuery } from '@tanstack/react-query';
import { Link, useSearch, useNavigate } from '@tanstack/react-router';
import { useEffect, useMemo, useState } from 'react';
import {
  Plus,
  RefreshCw,
  ServerOff,
  Search,
  Filter as FilterIcon,
  LayoutGrid,
  List as TableIcon,
  PlayCircle,
  BarChart3,
  Server,
  Shield,
  AlertTriangle,
  Activity as ActivityIcon,
} from 'lucide-react';
import api from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { useDefaultLens } from '@/api/useDefaultLens';
import { HostActionsMenu } from '@/components/hosts/HostActionsMenu';
import { SelectionScanBar } from '@/components/hosts/SelectionScanBar';
import { useAuthStore } from '@/store/useAuthStore';
import { useBreadcrumbStore } from '@/store/useBreadcrumbStore';
import { osDisplayLabel } from '@/utils/osLabel';
import { type DevHost, type DevKpis, type MonitoringBand } from '@/api/host-view-model';
import {
  type GroupKey,
  type HostFilters,
  type TierFilter,
  activeFilterCount,
  applyHostFilters,
  groupHosts,
  parseHostFilters,
  statusLabel,
  tierLabel,
} from '@/api/host-filtering';
import { usePreferencesStore } from '@/store/usePreferencesStore';

// HostsListPage — Host Management surface, prototype-faithful.
//
// Layout matches (archived) docs/prototypes/openwatch-v1/Host Management.html
// pixel-for-pixel:
//
//   • Breadcrumb "Infrastructure / Hosts" (set into TopBar via Zustand)
//   • Page header — title + dynamic subtitle + Add host (the prototype's
//     fleet-wide "Run scan" button is intentionally absent until bulk
//     scan ships — scan plan Phase 5; per-host Scan buttons are live)
//   • 4 KPI cards (icon, label, value with unit, tier-colored bar, delta meta)
//   • Fleet alert banner (red) when fleet is in critical state
//   • Filter bar — search (⌘K hint), Group seg, Filters btn w/ count,
//     view toggle (Table / Cards)
//   • Cards view by default; Table view alternate
//
// The page always renders real backend data — there is no demo/fixture
// fallback. An empty fleet shows the honest empty state.
//
// Spec: frontend-hosts-list.

interface HostsListSearch {
  env?: string;
  tag?: string;
  q?: string;
  view?: 'table' | 'cards';
  group?: 'none' | 'status' | 'os';
  // v1.7.0 filter params — comma-joined multi-select, URL-persisted so a
  // refresh restores the same filtered view (C-04). status: MonitoringBand
  // values; os: osDisplayLabel values; tier: crit|warn|ok|none.
  status?: string;
  os?: string;
  tier?: string;
}

interface ApiHostLiveness {
  reachability_status: 'reachable' | 'unreachable' | 'unknown';
  monitoring_state?: MonitoringBand;
  last_probe_at?: string | null;
  consecutive_failures?: number;
  ssh_consecutive_failures?: number;
  privilege_consecutive_failures?: number;
}

export interface ApiHost {
  id: string;
  hostname: string;
  ip_address: string;
  port?: number;
  display_name?: string;
  environment?: string;
  tags?: string[];
  username?: string;
  created_at: string;
  updated_at: string;
  maintenance_mode?: boolean;
  check_priority?: number;
  /**
   * v1.5.0 — MAX(host_rule_state.last_checked_at); null when the host has no
   * rule state. That is not the same as never scanned: a completed scan that
   * produced no outcome writes no rule state either, and the two look identical
   * from here.
   */
  last_scan_at?: string | null;
  /** v1.6.0 — id of the newest completed scan_run; null when none. Spec api-hosts C-13. */
  latest_scan_id?: string | null;
  /** v1.7.0 — in-flight scan state (queued|running); null when idle. Spec api-hosts C-14. */
  scan_state?: 'queued' | 'running' | null;
  liveness?: ApiHostLiveness | null;
  /**
   * v1.4.0 (api-hosts) — denormalized OS columns populated by
   * system-host-discovery via Kensa. NULL on hosts that have not yet
   * been discovered. Drives the OS column display per
   * frontend-host-list-os v1.0.0.
   */
  os_family?: string | null;
  os_version?: string | null;
  architecture?: string | null;
  platform_identifier?: string | null;
  os_discovered_at?: string | null;
  /**
   * v1.3.0 (frontend-hosts-list AC-16) — per-host compliance rollup
   * from host_rule_state (HostListComplianceSummary in the OpenAPI
   * contract). null when the host has never been scanned.
   */
  compliance_summary?: ApiHostComplianceSummary | null;
}

export interface ApiHostComplianceSummary {
  passing: number;
  failing: number;
  skipped: number;
  error: number;
  total: number;
  /** Rows with current_status=fail and critical severity. */
  critical_failing: number;
  /** Server-computed score, null when the host produced no verdict. */
  score_pct: number | null;
}

// Per-vendor accent for the OS chip. Widened to a string-keyed map so
// that unmapped families (Unknown — pre-Discovery hosts) get the
// neutral var(--ow-fg-dim) fallback rather than crashing the lookup.
// Spec: frontend-host-list-os C-03.
const OS_COLOR: Record<string, string> = {
  Ubuntu: '#e95420',
  RHEL: '#ee0000',
  Debian: '#a80030',
  SUSE: '#30ba78',
};
const OS_COLOR_FALLBACK = 'var(--ow-fg-dim)';

/**
 * complianceTier colors a fleet score, and NO score is not a bad score.
 *
 * `v == null || v < 40` painted an absent score in the same critical red as a
 * fleet at 12%. The server saying "this fleet has no score" then looked
 * identical to the server saying "this fleet is failing", which is the defect
 * this whole arc exists to remove. Absence is neutral; a genuine zero stays
 * critical.
 */
function complianceTier(v: number | null): 'crit' | 'warn' | 'ok' | 'neutral' {
  if (v == null) return 'neutral';
  if (v < 40) return 'crit';
  if (v < 80) return 'warn';
  return 'ok';
}

export function HostsListPage() {
  const search = useSearch({ strict: false }) as HostsListSearch;
  const navigate = useNavigate();
  const canWrite = useAuthStore((s) => s.hasPermission('host:write'));
  const setCrumbs = useBreadcrumbStore((s) => s.setCrumbs);

  useEffect(() => {
    setCrumbs([{ label: 'Infrastructure' }, { label: 'Hosts' }]);
    return () => setCrumbs([]);
  }, [setCrumbs]);

  // View: the URL ?view= wins (shareable / refresh-stable, C-04); absent
  // that, fall back to the user's server-persisted default
  // (system-user-preferences). Toggling sets BOTH so the choice "becomes
  // the default until changed".
  const hostsViewDefault = usePreferencesStore((s) => s.hostsViewDefault);
  const setHostsViewDefault = usePreferencesStore((s) => s.setHostsViewDefault);
  const view: 'table' | 'cards' =
    search.view === 'table' || search.view === 'cards' ? search.view : hostsViewDefault;
  const group: GroupKey =
    search.group === 'status' || search.group === 'os' ? search.group : 'none';
  const query = (search.q ?? '').trim().toLowerCase();
  const filters: HostFilters = useMemo(
    () => parseHostFilters({ status: search.status, os: search.os, tier: search.tier }),
    [search.status, search.os, search.tier],
  );

  // Org default compliance lens — applied to the per-host card scores and the
  // fleet Avg-compliance KPI so /hosts matches the dashboard. Empty = All rules.
  const lens = useDefaultLens();

  const hostsQuery = useQuery({
    queryKey: ['hosts', search.env, search.tag, lens],
    queryFn: async () => {
      const params: Record<string, string> = {};
      if (search.env) params.environment = search.env;
      if (search.tag) params.tag = search.tag;
      if (lens) params.framework = lens;
      const { data, error } = await api.GET('/api/v1/hosts', {
        params: { query: params },
      });
      if (error) throw error;
      return (data as { hosts: ApiHost[] }).hosts;
    },
    retry: 0,
  });

  // The list always reflects real backend data; an empty fleet renders the
  // honest empty state (never substituted with demo/fixture hosts).
  const hosts: DevHost[] = (hostsQuery.data ?? []).map(apiHostToDev);

  const visible = useMemo(() => {
    let out = hosts;
    if (query) {
      out = out.filter((h) => {
        const hay = `${h.hostname} ${h.ip_address} ${h.os}`.toLowerCase();
        return hay.includes(query);
      });
    }
    // v1.7.0 — apply the Status/OS/Compliance filter panel selections.
    return applyHostFilters(out, filters);
  }, [hosts, query, filters]);

  // Sort: down hosts first, then by compliance ascending (matches prototype).
  const sorted = useMemo(() => {
    return [...visible].sort((a, b) => {
      if (a.status !== b.status) return a.status === 'down' ? -1 : 1;
      return (a.compliance ?? -1) - (b.compliance ?? -1);
    });
  }, [visible]);

  // v1.7.0 — partition the sorted list into labeled sections when a Group
  // is active (None yields a single anonymous section). Spec C-10.
  const groups = useMemo(() => groupHosts(sorted, group), [sorted, group]);

  // Selected-host scan (spec frontend-host-selection-scan). The ticked set
  // is kept by id; what is counted and sent is only the ticked hosts the
  // page currently shows, in the order it shows them, so a host a search or
  // filter hides is never sent. No selection exists without host:write.
  const [ticked, setTicked] = useState<ReadonlySet<string>>(() => new Set());
  const selectedIds = useMemo(
    () =>
      canWrite
        ? groups.flatMap((g) => g.hosts.map((h) => h.id)).filter((id) => ticked.has(id))
        : [],
    [canWrite, groups, ticked],
  );
  const selection: HostSelection | undefined = canWrite
    ? {
        has: (id) => ticked.has(id),
        toggle: (id) =>
          setTicked((prev) => {
            const next = new Set(prev);
            if (next.has(id)) next.delete(id);
            else next.add(id);
            return next;
          }),
        setAll: (ids, on) =>
          setTicked((prev) => {
            const next = new Set(prev);
            for (const id of ids) {
              if (on) next.add(id);
              else next.delete(id);
            }
            return next;
          }),
      }
    : undefined;
  const nameOf = (id: string) => {
    const h = hosts.find((x) => x.id === id);
    if (!h) return id;
    return h.hostname === '—' ? h.ip_address : h.hostname;
  };

  // Scan-queue KPI: live queued+running counts from scan_runs.
  // Spec api-host-compliance AC-07 (endpoint) + frontend-hosts-list.
  const scanQueueQuery = useQuery({
    queryKey: ['fleet', 'scan_queue'],
    queryFn: async () => {
      const { data, error, response } = await api.GET('/api/v1/fleet/scan-queue', {});
      if (error || !response.ok) {
        throw new Error(apiErrorMessage(error, `Failed (${response.status})`));
      }
      return data;
    },
    refetchInterval: 30_000,
  });

  // Fleet trend: yesterday-vs-today average for the avg-compliance
  // delta (api-compliance-trend; daily posture snapshots).
  const fleetTrendQuery = useQuery({
    queryKey: ['fleet', 'compliance', 'trend'],
    queryFn: async () => {
      const { data, error, response } = await api.GET('/api/v1/fleet/compliance/trend', {
        params: { query: { days: 2 } },
      });
      if (error) throw error;
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return data;
    },
    refetchInterval: 60_000,
  });

  // Avg-compliance KPI value: source the SAME fleet score the dashboard KPI
  // uses, so the two surfaces can never diverge. GET /api/v1/fleet/score is the
  // EQUAL-HOST MEAN of the per-host scores, each host scored passing over
  // passing plus failing and counting once whatever its rule count. It is not a
  // pooled fraction over every rule row; that is the shape it replaced.
  //
  // There is no client-side fallback. kpisFromHosts returns null for this KPI,
  // so until the query resolves the card shows no score rather than a locally
  // computed stand-in. Shared queryKey with the dashboard widget, so it
  // dedupes and caches. Spec frontend-hosts-list AC-26.
  const fleetScoreQuery = useQuery({
    queryKey: ['fleet', 'score', lens],
    queryFn: async () => {
      const { data, error, response } = await api.GET('/api/v1/fleet/score', {
        params: lens ? { query: { framework: lens } } : {},
      });
      if (error || !response.ok) throw new Error(`HTTP ${response.status}`);
      return data!;
    },
  });

  const kpis = kpisFromHosts(hosts);
  // The authoritative fleet score is the only source for this KPI, so the
  // /hosts headline equals the /dashboard headline exactly: same endpoint,
  // same value, no rounding on either side. Spec frontend-hosts-list AC-26.
  if (fleetScoreQuery.data) {
    // Taken as sent, INCLUDING when it is null. The server already rounded it
    // to one decimal; rounding a fraction here was a second implementation of
    // the formula and could disagree with the dashboard by a whole point.
    //
    // The null case is the point. This condition used to require score_pct
    // !== null, so an authoritative "this fleet has no score" left whatever
    // the page had computed locally on screen: the one answer the server is
    // certain about was the one it could not deliver.
    kpis.avgCompliance.value = fleetScoreQuery.data.score_pct;
  }
  if (scanQueueQuery.data) {
    const q = scanQueueQuery.data.queued;
    const r = scanQueueQuery.data.running;
    kpis.scanQueue = {
      value: q + r,
      scope: q + r === 0 ? 'Idle' : `${r} running`,
      delta: q > 0 ? `${q} queued` : '—',
      deltaTier: 'neutral',
    };
  }

  if (fleetTrendQuery.data) {
    const presented = fleetDeltaFromTrend(fleetTrendQuery.data.days);
    if (presented) {
      kpis.avgCompliance.delta = presented.delta;
      kpis.avgCompliance.deltaTier = presented.tier;
    }
  }

  const fleetAlert = fleetAlertFromHosts(hosts);

  const filterCount = activeFilterCount(filters);
  const hasFilter = !!(search.env || search.tag || query) || filterCount > 0;

  const updateSearch = (next: Partial<HostsListSearch>) => {
    navigate({
      to: '/hosts',
      search: { ...(search as object), ...next } as HostsListSearch,
    });
  };

  const subtitle = useMemo(() => {
    if (hostsQuery.isLoading) return 'Loading…';
    const total = hosts.length;
    if (total === 0) return 'No hosts yet.';
    const downCount = hosts.filter((h) => h.status === 'down').length;
    if (downCount > 0) {
      return `${downCount} of ${total} hosts down. ${kpis.criticalIssues.value} critical issues (${kpis.criticalIssues.scope}).`;
    }
    return `${total} host${total === 1 ? '' : 's'} tracked.`;
  }, [hosts, hostsQuery.isLoading, kpis.criticalIssues]);

  return (
    <div style={{ padding: '20px 28px' }}>
      <title>Host Management — OpenWatch</title>

      {/* Page header */}
      <header
        style={{
          display: 'flex',
          alignItems: 'flex-end',
          justifyContent: 'space-between',
          gap: 20,
          marginBottom: 18,
        }}
      >
        <div>
          <h1
            style={{
              margin: 0,
              fontSize: 24,
              fontWeight: 600,
              letterSpacing: '-0.01em',
            }}
          >
            Host Management
          </h1>
          <p
            style={{
              margin: '4px 0 0',
              color: 'var(--ow-fg-2)',
              fontSize: 13,
            }}
          >
            {subtitle}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {/* Fleet-wide Run scan ships with bulk scan (plan Phase 5);
              no dead control until then. Per-host Scan buttons below
              are live against POST /hosts/{id}/scans. */}
          {canWrite && (
            <Link to="/hosts/new" style={btnPrimary} aria-label="Add host">
              <Plus size={14} /> Add host
            </Link>
          )}
        </div>
      </header>

      {/* KPI row */}
      <section
        aria-label="Fleet KPIs"
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(4, 1fr)',
          gap: 14,
          marginBottom: 14,
        }}
      >
        <KPICard
          icon={<Server size={14} />}
          label="Hosts online"
          value={kpis.hostsOnline.value}
          unit={`/ ${kpis.hostsOnline.total}`}
          tier={
            kpis.hostsOnline.total > 0 && kpis.hostsOnline.value / kpis.hostsOnline.total < 0.3
              ? 'crit'
              : kpis.hostsOnline.value / Math.max(1, kpis.hostsOnline.total) < 0.7
                ? 'warn'
                : 'ok'
          }
          metaLeft={`${kpis.hostsOnline.total - kpis.hostsOnline.value} down`}
          metaRight={kpis.hostsOnline.delta}
          metaRightTier={kpis.hostsOnline.deltaTier}
          barPct={
            kpis.hostsOnline.total > 0 ? (kpis.hostsOnline.value / kpis.hostsOnline.total) * 100 : 0
          }
        />
        <KPICard
          testId="kpi-avg-compliance"
          icon={<Shield size={14} />}
          label="Avg. compliance"
          value={kpis.avgCompliance.value ?? '—'}
          unit={kpis.avgCompliance.value === null ? '' : '%'}
          tier={complianceTier(kpis.avgCompliance.value)}
          metaLeft={
            kpis.avgCompliance.value === null
              ? 'No host scored yet'
              : `Target ≥ ${kpis.avgCompliance.target}%`
          }
          metaRight={kpis.avgCompliance.delta}
          metaRightTier={kpis.avgCompliance.deltaTier}
          barPct={kpis.avgCompliance.value}
        />
        <KPICard
          icon={<AlertTriangle size={14} />}
          label="Critical issues"
          value={kpis.criticalIssues.value}
          unit=""
          tier={
            kpis.criticalIssues.value === 0
              ? 'ok'
              : kpis.criticalIssues.value <= 3
                ? 'warn'
                : 'crit'
          }
          metaLeft={kpis.criticalIssues.scope}
          metaRight={kpis.criticalIssues.delta}
          metaRightTier={kpis.criticalIssues.deltaTier}
          // Bar = severity gauge: each open issue fills 10%; full bar at 10+ issues.
          barPct={Math.min(kpis.criticalIssues.value * 10, 100)}
        />
        <KPICard
          icon={<ActivityIcon size={14} />}
          label="Scan queue"
          value={kpis.scanQueue.value}
          unit=""
          tier={kpis.scanQueue.value === 0 ? 'ok' : kpis.scanQueue.value < 10 ? 'warn' : 'crit'}
          metaLeft={kpis.scanQueue.scope}
          metaRight={kpis.scanQueue.delta}
          metaRightTier={kpis.scanQueue.deltaTier}
          // Bar = queue depth gauge: empty queue → empty bar (healthy);
          // each pending job fills 5%; full bar at 20+ pending.
          barPct={Math.min(kpis.scanQueue.value * 5, 100)}
        />
      </section>

      {/* Fleet alert banner */}
      {fleetAlert && <FleetAlert alert={fleetAlert} />}

      {/* Filter bar */}
      <div
        style={{
          display: 'flex',
          gap: 8,
          alignItems: 'center',
          marginBottom: 14,
        }}
      >
        <SearchBox value={query} onChange={(v) => updateSearch({ q: v || undefined })} />
        <GroupSeg value={group} onChange={(v) => updateSearch({ group: v })} />
        <FiltersControl
          filters={filters}
          count={filterCount}
          hosts={hosts}
          onChange={(next) => updateSearch(next)}
        />
        <div style={{ flex: 1 }} />
        <ViewToggle
          value={view}
          onChange={(v) => {
            // Persist the choice as the per-user default AND reflect it in
            // the URL for this session (shareable / refresh-stable).
            setHostsViewDefault(v);
            updateSearch({ view: v });
          }}
        />
      </div>

      {canWrite && (
        <SelectionScanBar
          selectedIds={selectedIds}
          nameOf={nameOf}
          onClear={() => setTicked(new Set())}
        />
      )}

      {hostsQuery.isError && (
        <ErrorRegion
          message={apiErrorMessage(hostsQuery.error, 'Failed to load hosts')}
          onRetry={() => hostsQuery.refetch()}
        />
      )}
      {!hostsQuery.isError && sorted.length === 0 && !hostsQuery.isLoading && (
        <EmptyRegion
          canAdd={canWrite}
          hasFilter={hasFilter}
          onClear={() => navigate({ to: '/hosts', search: {} })}
        />
      )}
      {sorted.length > 0 &&
        (group === 'none' ? (
          view === 'cards' ? (
            <HostsCards hosts={sorted} selection={selection} />
          ) : (
            <HostsTable hosts={sorted} selection={selection} />
          )
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
            {groups.map((g) => (
              <section key={g.key}>
                <GroupHeader label={g.label} count={g.hosts.length} />
                {view === 'cards' ? (
                  <HostsCards hosts={g.hosts} selection={selection} />
                ) : (
                  <HostsTable hosts={g.hosts} selection={selection} />
                )}
              </section>
            ))}
          </div>
        ))}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// KPI card
// ─────────────────────────────────────────────────────────────────────────

function KPICard({
  testId,
  icon,
  label,
  value,
  unit,
  tier,
  metaLeft,
  metaRight,
  metaRightTier,
  barPct,
}: {
  testId?: string;
  icon: React.ReactNode;
  label: string;
  value: number | string;
  unit: string;
  tier: 'crit' | 'warn' | 'ok' | 'neutral';
  metaLeft: string;
  metaRight: string;
  metaRightTier: 'crit' | 'warn' | 'ok' | 'neutral';
  /** null means there is no value to plot, which is not the same as zero. */
  barPct: number | null;
}) {
  const tierColor =
    tier === 'crit'
      ? 'var(--ow-crit)'
      : tier === 'warn'
        ? 'var(--ow-warn)'
        : tier === 'neutral'
          ? 'var(--ow-fg-3)'
          : 'var(--ow-ok)';
  const tierBg =
    tier === 'crit' ? 'var(--ow-crit-bg)' : tier === 'warn' ? 'var(--ow-warn-bg)' : null;
  // Prototype .kpi.crit / .kpi.warn — tinted gradient + saturated border.
  const cardBg = tierBg
    ? `linear-gradient(180deg, ${tierBg}, var(--ow-bg-1) 60%)`
    : 'var(--ow-bg-1)';
  const cardBorder =
    tier === 'crit'
      ? 'color-mix(in oklab, var(--ow-crit) 40%, var(--ow-line))'
      : tier === 'warn'
        ? 'color-mix(in oklab, var(--ow-warn) 35%, var(--ow-line))'
        : tier === 'ok'
          ? 'color-mix(in oklab, var(--ow-ok) 30%, var(--ow-line))'
          : 'var(--ow-line)';
  const metaRightColor =
    metaRightTier === 'crit'
      ? 'var(--ow-crit)'
      : metaRightTier === 'warn'
        ? 'var(--ow-warn)'
        : metaRightTier === 'ok'
          ? 'var(--ow-ok)'
          : 'var(--ow-fg-2)';
  return (
    <div
      data-testid={testId}
      style={{
        background: cardBg,
        border: `1px solid ${cardBorder}`,
        borderRadius: 'var(--ow-radius)',
        padding: '14px 16px',
        position: 'relative',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 8,
          color: 'var(--ow-fg-2)',
          fontSize: 12,
          fontWeight: 500,
          textTransform: 'uppercase',
          letterSpacing: '0.06em',
        }}
      >
        {icon}
        {label}
      </div>
      <div
        data-testid={testId ? `${testId}-value` : undefined}
        style={{
          marginTop: 10,
          fontSize: 30,
          fontWeight: 600,
          letterSpacing: '-0.02em',
          lineHeight: 1,
          color: tierColor,
          fontVariantNumeric: 'tabular-nums',
        }}
      >
        {value}
        {unit && (
          <span
            data-testid={testId ? `${testId}-unit` : undefined}
            style={{
              fontSize: 16,
              color: 'var(--ow-fg-2)',
              fontWeight: 500,
              marginLeft: 2,
            }}
          >
            {unit}
          </span>
        )}
      </div>
      <div
        style={{
          marginTop: 12,
          height: 6,
          background: 'var(--ow-bg-3)',
          borderRadius: 3,
          overflow: 'hidden',
        }}
      >
        {barPct !== null && (
          <span
            data-testid="kpi-bar-fill"
            style={{
              display: 'block',
              height: '100%',
              width: `${Math.max(0, Math.min(100, barPct))}%`,
              background: tierColor,
            }}
          />
        )}
      </div>
      <div
        style={{
          marginTop: 10,
          display: 'flex',
          justifyContent: 'space-between',
          fontSize: 12,
          color: 'var(--ow-fg-2)',
        }}
      >
        <span data-testid={testId ? `${testId}-meta-left` : undefined}>{metaLeft}</span>
        <span style={{ color: metaRightColor }}>{metaRight}</span>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Fleet alert banner
// ─────────────────────────────────────────────────────────────────────────

interface FleetAlertContent {
  title: string;
  body: string;
  downCount: number;
}

function FleetAlert({ alert }: { alert: FleetAlertContent }) {
  return (
    <div
      role="alert"
      style={{
        display: 'grid',
        gridTemplateColumns: 'auto 1fr auto auto',
        gap: 14,
        alignItems: 'center',
        padding: '14px 18px',
        background: 'color-mix(in oklab, var(--ow-crit) 10%, var(--ow-bg-1))',
        border: '1px solid color-mix(in oklab, var(--ow-crit) 30%, var(--ow-line))',
        borderLeft: '3px solid var(--ow-crit)',
        borderRadius: 'var(--ow-radius)',
        marginBottom: 14,
      }}
    >
      <div
        style={{
          width: 30,
          height: 30,
          borderRadius: 8,
          background: 'color-mix(in oklab, var(--ow-crit) 16%, transparent)',
          display: 'grid',
          placeItems: 'center',
          color: 'var(--ow-crit)',
        }}
      >
        <AlertTriangle size={18} />
      </div>
      <div style={{ fontSize: 13, color: 'var(--ow-fg-1)' }}>
        <strong style={{ color: 'var(--ow-fg-0)', display: 'block' }}>{alert.title}</strong>
        {alert.body}
      </div>
      <button type="button" style={btnSecondarySm}>
        View incident
      </button>
      <button
        type="button"
        style={{
          ...btnSecondarySm,
          background: 'var(--ow-crit)',
          borderColor: 'var(--ow-crit)',
          color: 'var(--ow-crit-on)',
          fontWeight: 600,
        }}
      >
        Triage {alert.downCount} hosts
      </button>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Filter bar pieces
// ─────────────────────────────────────────────────────────────────────────

function SearchBox({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        padding: '0 10px',
        height: 34,
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 8,
        flex: 1,
        maxWidth: 380,
      }}
    >
      <Search size={14} color="var(--ow-fg-3)" />
      <input
        type="search"
        placeholder="Search by hostname, IP, or OS…"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-label="Search hosts"
        style={{
          flex: 1,
          background: 'transparent',
          border: 0,
          outline: 0,
          color: 'var(--ow-fg-0)',
          fontFamily: 'inherit',
          fontSize: 13,
        }}
      />
      <kbd
        style={{
          padding: '1px 6px',
          background: 'var(--ow-bg-2)',
          border: '1px solid var(--ow-line)',
          borderRadius: 4,
          color: 'var(--ow-fg-3)',
          fontSize: 11,
          fontFamily: 'var(--ow-font-mono)',
        }}
      >
        ⌘K
      </kbd>
    </div>
  );
}

function GroupSeg({
  value,
  onChange,
}: {
  value: NonNullable<HostsListSearch['group']>;
  onChange: (v: NonNullable<HostsListSearch['group']>) => void;
}) {
  const options: { value: typeof value; label: string }[] = [
    { value: 'none', label: 'None' },
    { value: 'status', label: 'Status' },
    { value: 'os', label: 'OS' },
  ];
  return (
    <div
      role="radiogroup"
      aria-label="Group hosts by"
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        height: 34,
        padding: '0 4px 0 12px',
        gap: 4,
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 8,
      }}
    >
      <span style={{ fontSize: 12, color: 'var(--ow-fg-2)', marginRight: 4 }}>Group</span>
      {options.map((opt) => {
        const isActive = value === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={isActive}
            onClick={() => onChange(opt.value)}
            style={{
              height: 26,
              padding: '0 10px',
              border: 0,
              background: isActive ? 'var(--ow-bg-3)' : 'transparent',
              color: isActive ? 'var(--ow-fg-0)' : 'var(--ow-fg-2)',
              fontFamily: 'inherit',
              fontSize: 12,
              fontWeight: 500,
              borderRadius: 5,
              cursor: 'pointer',
            }}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

function ViewToggle({
  value,
  onChange,
}: {
  value: 'table' | 'cards';
  onChange: (v: 'table' | 'cards') => void;
}) {
  return (
    <div
      role="radiogroup"
      aria-label="View"
      style={{
        display: 'inline-flex',
        padding: 3,
        height: 34,
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 8,
      }}
    >
      <button
        type="button"
        role="radio"
        aria-checked={value === 'table'}
        aria-label="Table view"
        title="Table view"
        onClick={() => onChange('table')}
        style={{
          ...segBtn,
          background: value === 'table' ? 'var(--ow-bg-3)' : 'transparent',
          color: value === 'table' ? 'var(--ow-fg-0)' : 'var(--ow-fg-2)',
        }}
      >
        <TableIcon size={14} />
      </button>
      <button
        type="button"
        role="radio"
        aria-checked={value === 'cards'}
        aria-label="Cards view"
        title="Cards view"
        onClick={() => onChange('cards')}
        style={{
          ...segBtn,
          background: value === 'cards' ? 'var(--ow-bg-3)' : 'transparent',
          color: value === 'cards' ? 'var(--ow-fg-0)' : 'var(--ow-fg-2)',
        }}
      >
        <LayoutGrid size={14} />
      </button>
    </div>
  );
}

// GroupHeader labels a grouped section (Status / OS) with its member
// count. Spec frontend-hosts-list C-10.
function GroupHeader({ label, count }: { label: string; count: number }) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        margin: '0 0 10px',
        fontSize: 12,
        fontWeight: 600,
        letterSpacing: 0.4,
        textTransform: 'uppercase',
        color: 'var(--ow-fg-2)',
      }}
    >
      <span>{label}</span>
      <span style={{ color: 'var(--ow-fg-3)', fontWeight: 500 }}>{count}</span>
      <span style={{ flex: 1, height: 1, background: 'var(--ow-line)' }} />
    </div>
  );
}

const STATUS_FILTER_OPTIONS: MonitoringBand[] = [
  'critical',
  'down',
  'degraded',
  'online',
  'maintenance',
  'unknown',
];
const TIER_FILTER_OPTIONS: TierFilter[] = ['crit', 'warn', 'ok', 'none'];

function FilterChip({
  label,
  active,
  onClick,
}: {
  label: string;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={active}
      onClick={onClick}
      style={{
        height: 26,
        padding: '0 10px',
        border: `1px solid ${active ? 'var(--ow-info)' : 'var(--ow-line)'}`,
        background: active ? 'color-mix(in oklab, var(--ow-info) 18%, transparent)' : 'transparent',
        color: active ? 'var(--ow-fg-0)' : 'var(--ow-fg-2)',
        fontFamily: 'inherit',
        fontSize: 12,
        borderRadius: 6,
        cursor: 'pointer',
      }}
    >
      {label}
    </button>
  );
}

function FilterSection({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div
        style={{
          fontSize: 11,
          fontWeight: 600,
          textTransform: 'uppercase',
          letterSpacing: 0.4,
          color: 'var(--ow-fg-2)',
          marginBottom: 8,
        }}
      >
        {title}
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>{children}</div>
    </div>
  );
}

// FiltersControl is the Filters button + its popover. Selections are
// multi-select within each dimension (Status / Compliance / OS) and
// persisted to the URL via onChange so a refresh restores them (C-04 /
// C-11). The OS options are derived from the loaded fleet so only present
// families show. Filtering itself is applied client-side by
// applyHostFilters in the page pipeline.
function FiltersControl({
  filters,
  count,
  hosts,
  onChange,
}: {
  filters: HostFilters;
  count: number;
  hosts: DevHost[];
  onChange: (next: Pick<HostsListSearch, 'status' | 'os' | 'tier'>) => void;
}) {
  const [open, setOpen] = useState(false);
  const osOptions = useMemo(
    () => [...new Set(hosts.map((h) => h.os || 'Unknown'))].sort(),
    [hosts],
  );
  const toggle = (dim: 'status' | 'os' | 'tier', val: string) => {
    const cur = filters[dim];
    const next = cur.includes(val) ? cur.filter((v) => v !== val) : [...cur, val];
    onChange({ [dim]: next.length ? next.join(',') : undefined });
  };
  return (
    <div style={{ position: 'relative' }}>
      <button
        type="button"
        style={btnSecondary}
        aria-label="Filters"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <FilterIcon size={14} />
        Filters
        {count > 0 && (
          <span style={{ marginLeft: 4, color: 'var(--ow-info)', fontWeight: 600 }}>{count}</span>
        )}
      </button>
      {open && (
        <>
          <button
            type="button"
            aria-hidden="true"
            tabIndex={-1}
            onClick={() => setOpen(false)}
            style={{
              position: 'fixed',
              inset: 0,
              background: 'transparent',
              border: 0,
              cursor: 'default',
              zIndex: 40,
            }}
          />
          <div
            role="dialog"
            aria-label="Filter hosts"
            style={{
              position: 'absolute',
              top: 40,
              left: 0,
              zIndex: 41,
              width: 284,
              padding: 14,
              background: 'var(--ow-bg-1)',
              border: '1px solid var(--ow-line)',
              borderRadius: 10,
              boxShadow: '0 8px 24px rgba(0,0,0,0.35)',
              display: 'flex',
              flexDirection: 'column',
              gap: 14,
            }}
          >
            <FilterSection title="Status">
              {STATUS_FILTER_OPTIONS.map((b) => (
                <FilterChip
                  key={b}
                  label={statusLabel(b)}
                  active={filters.status.includes(b)}
                  onClick={() => toggle('status', b)}
                />
              ))}
            </FilterSection>
            <FilterSection title="Compliance">
              {TIER_FILTER_OPTIONS.map((t) => (
                <FilterChip
                  key={t}
                  label={tierLabel(t)}
                  active={filters.tier.includes(t)}
                  onClick={() => toggle('tier', t)}
                />
              ))}
            </FilterSection>
            {osOptions.length > 0 && (
              <FilterSection title="Operating system">
                {osOptions.map((os) => (
                  <FilterChip
                    key={os}
                    label={os}
                    active={filters.os.includes(os)}
                    onClick={() => toggle('os', os)}
                  />
                ))}
              </FilterSection>
            )}
            {count > 0 && (
              <button
                type="button"
                onClick={() => onChange({ status: undefined, os: undefined, tier: undefined })}
                style={{
                  alignSelf: 'flex-start',
                  border: 0,
                  background: 'transparent',
                  color: 'var(--ow-info)',
                  fontFamily: 'inherit',
                  fontSize: 12,
                  cursor: 'pointer',
                  padding: 0,
                }}
              >
                Clear all filters
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Cards view — matches prototype `.card` block
// ─────────────────────────────────────────────────────────────────────────

// HostSelection is the page's ticked-host state, handed to the cards and
// table. Undefined means the caller cannot scan (no host:write), and then no
// checkbox renders at all. Spec frontend-host-selection-scan C-03.
interface HostSelection {
  has(id: string): boolean;
  toggle(id: string): void;
  setAll(ids: string[], on: boolean): void;
}

function HostsCards({ hosts, selection }: { hosts: DevHost[]; selection?: HostSelection }) {
  // Prototype renders ~4 cards per row at 1900px wide; let the grid
  // auto-fit at a minimum that keeps 4 cards on a typical 1440-1900px
  // viewport without crowding card content.
  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fill, minmax(380px, 1fr))',
        gap: 14,
      }}
    >
      {hosts.map((host) => (
        <HostCard key={host.id} host={host} selection={selection} />
      ))}
    </div>
  );
}

// ScanHostButton enqueues an on-demand compliance scan via
// POST /hosts/{id}/scans (idempotency-keyed; spec api-host-scan).
// 409 means a scan is already queued or running: surfaced as a
// transient note, not an error. No polling — the scan.completed SSE
// topic invalidates ['hosts'] when results land. Hidden for callers
// without host:write.
// scanStateLabel returns the in-flight indicator text for a host, or null
// when no scan is in flight (callers fall back to the last-scan text). Drives
// the card/row "Running…"/"Queued…" label. Spec frontend-hosts-list AC-27.
function scanStateLabel(state: 'queued' | 'running' | null): string | null {
  if (state === 'running') return 'Running…';
  if (state === 'queued') return 'Queued…';
  return null;
}

function ScanHostButton({ hostId, variant }: { hostId: string; variant: 'card' | 'row' }) {
  const canWrite = useAuthStore((s) => s.hasPermission('host:write'));
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  if (!canWrite) return null;

  const runScan = async () => {
    if (busy) return;
    setBusy(true);
    setNote(null);
    try {
      const { response } = await api.POST('/api/v1/hosts/{id}/scans', {
        params: {
          path: { id: hostId },
          header: { 'Idempotency-Key': crypto.randomUUID() },
        },
      });
      if (response.status === 409) {
        setNote('Scan already running');
      } else if (!response.ok) {
        setNote(`Scan failed (${response.status})`);
      } else {
        setNote('Queued');
      }
    } catch {
      setNote('Scan failed');
    } finally {
      setBusy(false);
      window.setTimeout(() => setNote(null), 4000);
    }
  };

  if (variant === 'row') {
    return (
      <button
        type="button"
        style={iconBtnSm}
        aria-label="Run scan"
        title={note ?? 'Run an on-demand compliance scan'}
        disabled={busy}
        onClick={runScan}
      >
        <PlayCircle size={14} />
      </button>
    );
  }

  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
      {note && (
        <span role="status" style={{ fontSize: 11, color: 'var(--ow-fg-2)' }}>
          {note}
        </span>
      )}
      <button
        type="button"
        onClick={runScan}
        disabled={busy}
        aria-label="Run scan"
        style={{
          height: 28,
          padding: '0 12px',
          background: 'var(--ow-info)',
          color: 'var(--ow-info-on)',
          border: 0,
          borderRadius: 6,
          fontSize: 12,
          fontWeight: 600,
          cursor: busy ? 'default' : 'pointer',
          opacity: busy ? 0.6 : 1,
          display: 'inline-flex',
          alignItems: 'center',
          gap: 5,
        }}
      >
        <PlayCircle size={12} />
        {busy ? 'Queueing' : 'Scan'}
      </button>
    </span>
  );
}

// ViewReportButton links the host card/row chart icon to the latest
// completed scan's detail (report) page, /scans/{latestScanId}. It
// renders nothing when the host has no completed scan (latestScanId null)
// or the viewer lacks scan:read — the destination is scan:read-gated, so
// showing a dead link would only 403. Spec frontend-hosts-list AC-24.
function ViewReportButton({ latestScanId }: { latestScanId: string | null }) {
  const canRead = useAuthStore((s) => s.hasPermission('scan:read'));
  if (!latestScanId || !canRead) return null;
  return (
    <Link
      to="/scans/$scanId"
      params={{ scanId: latestScanId }}
      style={{ ...iconBtnSm, textDecoration: 'none' }}
      aria-label="View latest scan report"
      title="View latest scan report"
    >
      <BarChart3 size={14} />
    </Link>
  );
}

function HostCard({ host, selection }: { host: DevHost; selection?: HostSelection }) {
  const tier = complianceTier(host.compliance);
  const isDown = host.status === 'down';
  const displayName = host.hostname === '—' ? host.ip_address : host.hostname;
  const displaySub = host.hostname === '—' ? 'no hostname' : host.ip_address;
  const tierColor =
    tier === 'crit' ? 'var(--ow-crit)' : tier === 'warn' ? 'var(--ow-warn)' : 'var(--ow-ok)';
  const passPct = host.passed != null ? (host.passed / host.total) * 100 : 0;
  const failPct = host.failed != null ? (host.failed / host.total) * 100 : 0;

  // Prototype `.card.is-down.tinted` — subtle horizontal red wash.
  const cardBg = isDown
    ? 'linear-gradient(90deg, color-mix(in oklab, var(--ow-crit-bg) 70%, transparent), var(--ow-bg-1) 50%)'
    : 'var(--ow-bg-1)';
  return (
    <article
      style={{
        position: 'relative',
        background: cardBg,
        border: '1px solid var(--ow-line)',
        borderRadius: 'var(--ow-radius)',
        padding: 16,
        overflow: 'hidden',
        display: 'flex',
        flexDirection: 'column',
        gap: 14,
      }}
    >
      {/* Card head */}
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
        {selection && (
          <input
            type="checkbox"
            aria-label={`Select ${displayName}`}
            checked={selection.has(host.id)}
            onChange={() => selection.toggle(host.id)}
            style={{ marginTop: 4 }}
          />
        )}
        <div
          style={{
            position: 'relative',
            width: 36,
            height: 36,
            borderRadius: 8,
            background: 'var(--ow-bg-3)',
            display: 'grid',
            placeItems: 'center',
            color: 'var(--ow-fg-2)',
            flexShrink: 0,
          }}
        >
          <Server size={16} />
          <span
            style={{
              position: 'absolute',
              right: -2,
              bottom: -2,
              width: 10,
              height: 10,
              borderRadius: '50%',
              background: isDown ? 'var(--ow-crit)' : 'var(--ow-ok)',
              border: '2px solid var(--ow-bg-1)',
            }}
          />
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 15, fontWeight: 600 }}>
            <Link
              to="/hosts/$hostId"
              params={{ hostId: host.id }}
              style={{
                color: 'var(--ow-fg-0)',
                textDecoration: 'none',
                fontFamily: host.hostname === '—' ? 'var(--ow-font-mono)' : 'inherit',
              }}
            >
              {displayName}
            </Link>
          </div>
          <div
            style={{
              fontSize: 11,
              color: 'var(--ow-fg-3)',
              marginTop: 2,
              display: 'flex',
              alignItems: 'center',
              gap: 8,
            }}
          >
            <span style={{ fontFamily: 'var(--ow-font-mono)' }}>{displaySub}</span>
            <OSChip os={host.os} />
          </div>
        </div>
        <HostActionsMenu hostId={host.id} hostname={displayName} buttonStyle={iconBtnSm} />
      </div>

      {/* Status row */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 8,
          fontSize: 12,
          color: 'var(--ow-fg-2)',
        }}
      >
        <StatusPill band={host.monitoring} />
        <span style={{ fontSize: 12, color: 'var(--ow-fg-2)' }}>
          {host.lastCheckMinutes === null
            ? 'Never probed'
            : `Checked ${formatMinutesAgo(host.lastCheckMinutes)}`}
        </span>
      </div>

      {/* Compliance metric */}
      <div
        style={{
          padding: '10px 12px',
          background: 'var(--ow-bg-2)',
          border: '1px solid var(--ow-line)',
          borderRadius: 6,
        }}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'baseline',
          }}
        >
          <span
            style={{
              fontSize: 11,
              color: 'var(--ow-fg-2)',
              fontWeight: 600,
              textTransform: 'uppercase',
              letterSpacing: '0.04em',
            }}
          >
            Compliance
          </span>
          <span
            style={{
              fontSize: 18,
              fontWeight: 600,
              color: host.compliance == null ? 'var(--ow-fg-3)' : tierColor,
              fontVariantNumeric: 'tabular-nums',
            }}
          >
            {host.compliance == null ? '—' : `${host.compliance.toFixed(1)}%`}
          </span>
        </div>
        {host.compliance == null ? (
          <>
            <div
              style={{
                marginTop: 8,
                height: 5,
                background: 'var(--ow-bg-3)',
                borderRadius: 3,
              }}
            />
            <div
              style={{
                marginTop: 8,
                display: 'flex',
                justifyContent: 'space-between',
                fontSize: 11,
                color: 'var(--ow-fg-3)',
              }}
            >
              <span>No scan data</span>
              <span>Scan needed</span>
            </div>
          </>
        ) : (
          <>
            <div
              style={{
                marginTop: 8,
                height: 5,
                background: 'var(--ow-bg-3)',
                borderRadius: 3,
                overflow: 'hidden',
                display: 'flex',
              }}
            >
              <span style={{ height: '100%', width: `${passPct}%`, background: 'var(--ow-ok)' }} />
              <span
                style={{ height: '100%', width: `${failPct}%`, background: 'var(--ow-crit)' }}
              />
            </div>
            <div
              style={{
                marginTop: 8,
                display: 'flex',
                justifyContent: 'space-between',
                fontSize: 11,
                color: 'var(--ow-fg-3)',
              }}
            >
              <span style={{ fontFamily: 'var(--ow-font-mono)' }}>
                <span style={{ color: 'var(--ow-ok)' }}>{host.passed}</span>
                <span style={{ color: 'var(--ow-fg-3)' }}> passed · </span>
                <span style={{ color: 'var(--ow-crit)' }}>{host.failed}</span>
                <span style={{ color: 'var(--ow-fg-3)' }}> failed</span>
              </span>
              <span style={{ fontFamily: 'var(--ow-font-mono)' }}>{host.total} rules</span>
            </div>
          </>
        )}
      </div>

      {/* Footer */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            fontSize: 12,
            color: host.scanState ? 'var(--ow-link)' : 'var(--ow-fg-2)',
            fontWeight: host.scanState ? 600 : undefined,
          }}
        >
          <RefreshCw size={12} />
          {scanStateLabel(host.scanState) ?? `Last scan ${host.lastScan}`}
        </div>
        <div style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
          <ViewReportButton latestScanId={host.latestScanId} />
          <ScanHostButton hostId={host.id} variant="card" />
        </div>
      </div>
    </article>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Table view (alternate)
// ─────────────────────────────────────────────────────────────────────────

function HostsTable({ hosts, selection }: { hosts: DevHost[]; selection?: HostSelection }) {
  const ids = hosts.map((h) => h.id);
  const allTicked = !!selection && ids.length > 0 && ids.every((id) => selection.has(id));
  const someTicked = !!selection && ids.some((id) => selection.has(id));
  return (
    <div
      style={{
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 'var(--ow-radius)',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '12px 16px',
          borderBottom: '1px solid var(--ow-line)',
        }}
      >
        <div style={{ fontSize: 13, fontWeight: 600 }}>
          All hosts <span style={{ color: 'var(--ow-fg-2)', marginLeft: 6 }}>{hosts.length}</span>
        </div>
        <div style={{ color: 'var(--ow-fg-2)', fontSize: 12 }}>Sorted by status, compliance</div>
      </div>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
        <thead>
          <tr style={{ background: 'var(--ow-bg-2)' }}>
            <th style={{ ...th, width: 36 }}>
              {selection && (
                <input
                  type="checkbox"
                  aria-label="Select all"
                  checked={allTicked}
                  ref={(el) => {
                    if (el) el.indeterminate = someTicked && !allTicked;
                  }}
                  onChange={() => selection.setAll(ids, !allTicked)}
                />
              )}
            </th>
            <th style={th}>Host</th>
            <th style={th}>Status</th>
            <th style={th}>Compliance</th>
            <th style={th}>Rules</th>
            <th style={th}>Last scan</th>
            <th style={{ ...th, textAlign: 'right' }}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {hosts.map((host) => (
            <HostRow key={host.id} host={host} selection={selection} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HostRow({ host, selection }: { host: DevHost; selection?: HostSelection }) {
  const tier = complianceTier(host.compliance);
  const isDown = host.status === 'down';
  const displayName = host.hostname === '—' ? host.ip_address : host.hostname;
  const displaySub = host.hostname === '—' ? 'no hostname' : host.ip_address;
  const tierColor =
    tier === 'crit' ? 'var(--ow-crit)' : tier === 'warn' ? 'var(--ow-warn)' : 'var(--ow-ok)';
  return (
    <tr style={{ borderTop: '1px solid var(--ow-line)' }}>
      <td style={td}>
        {selection && (
          <input
            type="checkbox"
            aria-label={`Select ${displayName}`}
            checked={selection.has(host.id)}
            onChange={() => selection.toggle(host.id)}
          />
        )}
      </td>
      <td style={td}>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <div
            style={{
              position: 'relative',
              width: 22,
              height: 22,
              borderRadius: 5,
              background: 'var(--ow-bg-3)',
              display: 'grid',
              placeItems: 'center',
              color: 'var(--ow-fg-2)',
            }}
          >
            <Server size={12} />
            <span
              style={{
                position: 'absolute',
                right: -2,
                bottom: -2,
                width: 7,
                height: 7,
                borderRadius: '50%',
                background: isDown ? 'var(--ow-crit)' : 'var(--ow-ok)',
                border: '2px solid var(--ow-bg-1)',
              }}
            />
          </div>
          <div>
            <div style={{ fontWeight: 500 }}>
              <Link
                to="/hosts/$hostId"
                params={{ hostId: host.id }}
                style={{ color: 'var(--ow-fg-0)', textDecoration: 'none' }}
              >
                {displayName}
              </Link>
            </div>
            <div
              style={{
                fontSize: 11,
                color: 'var(--ow-fg-3)',
                marginTop: 2,
                display: 'flex',
                alignItems: 'center',
                gap: 6,
              }}
            >
              <span style={{ fontFamily: 'var(--ow-font-mono)' }}>{displaySub}</span>
              <span style={{ color: 'var(--ow-fg-3)' }}>·</span>
              <OSChip os={host.os} />
            </div>
          </div>
        </div>
      </td>
      <td style={td}>
        <StatusPill band={host.monitoring} />
        <div style={{ color: 'var(--ow-fg-3)', fontSize: 11, marginTop: 2 }}>
          {host.lastCheckMinutes === null
            ? 'Never probed'
            : formatMinutesAgo(host.lastCheckMinutes)}
        </div>
      </td>
      <td style={td}>
        {host.compliance == null ? (
          <span style={{ color: 'var(--ow-fg-3)' }}>—</span>
        ) : (
          <div>
            <div
              style={{
                fontSize: 14,
                fontWeight: 600,
                color: tierColor,
                fontVariantNumeric: 'tabular-nums',
              }}
            >
              {host.compliance.toFixed(1)}%
            </div>
            <div
              style={{
                marginTop: 4,
                height: 4,
                background: 'var(--ow-bg-3)',
                borderRadius: 2,
                width: 120,
              }}
            >
              <span
                style={{
                  display: 'block',
                  height: '100%',
                  width: `${host.compliance}%`,
                  background: tierColor,
                  borderRadius: 2,
                }}
              />
            </div>
          </div>
        )}
      </td>
      <td style={td}>
        {host.passed == null ? (
          <span style={{ color: 'var(--ow-fg-3)' }}>—</span>
        ) : (
          <div style={{ fontFamily: 'var(--ow-font-mono)', fontSize: 12 }}>
            <div>
              <span style={{ color: 'var(--ow-ok)' }}>{host.passed}</span>
              <span style={{ color: 'var(--ow-fg-3)' }}> / {host.total} passed</span>
            </div>
            <div>
              <span style={{ color: 'var(--ow-crit)' }}>{host.failed}</span>
              <span style={{ color: 'var(--ow-fg-3)' }}> failed</span>
            </div>
          </div>
        )}
      </td>
      <td style={td}>
        <div
          style={{
            fontFamily: host.scanState ? undefined : 'var(--ow-font-mono)',
            fontSize: 12,
            color: host.scanState ? 'var(--ow-link)' : 'var(--ow-fg-1)',
            fontWeight: host.scanState ? 600 : undefined,
          }}
        >
          {scanStateLabel(host.scanState) ?? host.lastScan}
        </div>
      </td>
      <td style={{ ...td, textAlign: 'right' }}>
        <div style={{ display: 'inline-flex', gap: 4, justifyContent: 'flex-end' }}>
          <ScanHostButton hostId={host.id} variant="row" />
          <ViewReportButton latestScanId={host.latestScanId} />
          <HostActionsMenu hostId={host.id} hostname={displayName} buttonStyle={iconBtnSm} />
        </div>
      </td>
    </tr>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Status pill + OS chip
// ─────────────────────────────────────────────────────────────────────────

// v1.3.0 — band → (label, color, halo bg) lookup. Six bands cover the
// full multi-layer state surface.
const BAND_STYLE: Record<MonitoringBand, { label: string; fg: string; bg: string }> = {
  online: { label: 'ONLINE', fg: 'var(--ow-ok)', bg: 'var(--ow-ok-bg)' },
  degraded: {
    label: 'DEGRADED',
    fg: 'var(--ow-warn)',
    bg: 'var(--ow-warn-bg)',
  },
  critical: {
    label: 'CRITICAL',
    fg: 'var(--ow-crit)',
    bg: 'var(--ow-crit-bg)',
  },
  down: { label: 'DOWN', fg: 'var(--ow-crit)', bg: 'var(--ow-crit-bg)' },
  maintenance: {
    label: 'MAINTENANCE',
    fg: 'var(--ow-fg-2)',
    bg: 'var(--ow-bg-2)',
  },
  unknown: {
    label: 'UNKNOWN',
    fg: 'var(--ow-fg-3)',
    bg: 'var(--ow-bg-2)',
  },
};

function StatusPill({ band }: { band: MonitoringBand }) {
  const { label, fg, bg } = BAND_STYLE[band];
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        height: 22,
        padding: '0 8px',
        background: bg,
        borderRadius: 'var(--ow-radius-full)',
        fontSize: 11,
        color: fg,
        fontWeight: 600,
        letterSpacing: '0.02em',
      }}
      title={`Monitoring state: ${band}`}
    >
      <span
        style={{
          width: 6,
          height: 6,
          borderRadius: '50%',
          background: fg,
          boxShadow: `0 0 0 3px color-mix(in oklab, ${fg} 30%, transparent)`,
        }}
      />
      {label}
    </span>
  );
}

function OSChip({ os }: { os: DevHost['os'] }) {
  const color = OS_COLOR[os] ?? OS_COLOR_FALLBACK;
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        padding: '2px 8px 2px 6px',
        background: 'var(--ow-bg-3)',
        borderRadius: 4,
        fontSize: 12,
        color: 'var(--ow-fg-1)',
      }}
    >
      <span
        style={{
          width: 7,
          height: 7,
          borderRadius: '50%',
          background: color,
          display: 'inline-block',
        }}
      />
      {os}
    </span>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// State regions
// ─────────────────────────────────────────────────────────────────────────

function ErrorRegion({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div
      role="alert"
      style={{
        padding: 20,
        background: 'color-mix(in oklab, var(--ow-crit) 10%, var(--ow-bg-1))',
        border: '1px solid var(--ow-crit)',
        borderRadius: 'var(--ow-radius)',
        color: 'var(--ow-fg-1)',
      }}
    >
      <p style={{ margin: 0, marginBottom: 10 }}>
        <strong>Failed to load hosts.</strong> {message}
      </p>
      <button type="button" onClick={onRetry} style={btnPrimary} aria-label="Retry">
        Retry
      </button>
    </div>
  );
}

function EmptyRegion({
  canAdd,
  hasFilter,
  onClear,
}: {
  canAdd: boolean;
  hasFilter: boolean;
  onClear: () => void;
}) {
  if (hasFilter) {
    return (
      <div
        role="status"
        style={{
          padding: 32,
          textAlign: 'center',
          background: 'var(--ow-bg-1)',
          border: '1px solid var(--ow-line)',
          borderRadius: 'var(--ow-radius)',
        }}
      >
        <p style={{ marginTop: 0 }}>No hosts match your filters</p>
        <button type="button" onClick={onClear} style={btnSecondary}>
          Clear filters
        </button>
      </div>
    );
  }
  return (
    <div
      style={{
        padding: 40,
        textAlign: 'center',
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 'var(--ow-radius)',
      }}
    >
      <ServerOff size={32} color="var(--ow-fg-3)" style={{ marginBottom: 12 }} />
      <h2 style={{ marginTop: 0, fontWeight: 500 }}>No hosts yet</h2>
      <p style={{ color: 'var(--ow-fg-2)' }}>Add your first host to begin tracking compliance.</p>
      {canAdd && (
        <Link to="/hosts/new" style={btnPrimary}>
          <Plus size={14} /> Add your first host
        </Link>
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// API → DevHost mapping (when backend has real data)
// ─────────────────────────────────────────────────────────────────────────

// formatMinutesAgo turns a minute count into a humane "Xm ago" / "Xh ago"
// / "Xd ago" string. Under 1m reads as "just now" since that's the
// 30-second tick range from the adaptive health checks loop.
function formatMinutesAgo(minutes: number): string {
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function apiHostToDev(h: ApiHost): DevHost {
  // v1.3.0: derive both the legacy 'status' (online/down) for components
  // that still consume the binary view, AND the new 'monitoring' band so
  // the StatusPill can render degraded vs critical vs down distinctly.
  const reachable = h.liveness?.reachability_status === 'reachable';
  const monitoring: MonitoringBand =
    h.maintenance_mode === true ? 'maintenance' : (h.liveness?.monitoring_state ?? 'unknown');
  let lastCheckMinutes: number | null = null;
  if (h.liveness?.last_probe_at) {
    const probedAt = new Date(h.liveness.last_probe_at).getTime();
    if (!Number.isNaN(probedAt)) {
      lastCheckMinutes = Math.max(0, Math.round((Date.now() - probedAt) / 60_000));
    }
  }
  // v1.5.0: lastScan derived from host_rule_state's MAX(last_checked_at).
  // "—" when no compliance check has ever run.
  let lastScan = '—';
  if (h.last_scan_at) {
    const at = new Date(h.last_scan_at).getTime();
    if (!Number.isNaN(at)) {
      const minutesAgo = Math.max(0, Math.round((Date.now() - at) / 60_000));
      lastScan = formatMinutesAgo(minutesAgo);
    }
  }
  // v1.3.0 (AC-16): real per-host compliance from the list endpoint's
  // nullable compliance_summary. A null summary (or a zero-rule summary)
  // means the host has never been scanned: compliance/passed/failed stay
  // null so the card keeps the honest "No scan data" rendering with the
  // "Scan needed" hint instead of a fake 0%.
  const cs = h.compliance_summary ?? null;
  const hasScanData = cs !== null && cs.total > 0;
  return {
    id: h.id,
    hostname: h.hostname,
    ip_address: h.ip_address,
    os: osDisplayLabel(h.os_family),
    status: reachable ? 'online' : 'down',
    monitoring,
    maintenance: h.maintenance_mode === true,
    // Sent by the server. It used to be derived here as passing over TOTAL,
    // which was both the replaced formula and a second implementation of it.
    compliance: cs?.score_pct ?? null,
    passed: hasScanData ? cs.passing : null,
    failed: hasScanData ? cs.failing : null,
    total: hasScanData ? cs.total : 0,
    criticalFailing: cs?.critical_failing ?? 0,
    lastCheckMinutes,
    lastScan,
    // v1.6.0: newest completed scan id for the "view report" link; null
    // (icon hidden) when the host has no completed scan. Spec api-hosts C-13.
    latestScanId: h.latest_scan_id ?? null,
    // v1.7.0: in-flight scan state (queued/running) for the live
    // "Running"/"Queued" indicator; null when idle. Spec api-hosts C-14.
    scanState: h.scan_state ?? null,
  };
}

/** One day of the fleet compliance trend, as this page reads it. */
export type FleetTrendDay = {
  score_pct: number | null;
  formula_status: 'identified' | 'legacy_unknown' | 'mixed';
};

/**
 * fleetDeltaFromTrend turns the fleet trend into the KPI delta caption and its
 * tier, or null when there is not even a pair of days to consider.
 *
 * A delta needs two days that both carry a score and share a formula state
 * that is not mixed. Otherwise it says WHICH case applies rather than leaving
 * a blank: the page previously explained only a mixed today, and said
 * "yesterday mixes formulas" while naming the wrong day, so a mixed previous
 * day and a formula mismatch both rendered an unexplained gap.
 *
 * Exported so the contract test drives the presenter the page actually calls
 * rather than reading these sentences out of the source.
 */
export function fleetDeltaFromTrend(
  days: FleetTrendDay[],
): { delta: string; tier: 'ok' | 'crit' | 'neutral' } | null {
  if (days.length < 2) return null;
  const today = days[days.length - 1]!;
  const prev = days[days.length - 2]!;
  const comparable =
    today.score_pct !== null &&
    prev.score_pct !== null &&
    today.formula_status === prev.formula_status &&
    today.formula_status !== 'mixed';
  if (comparable) {
    const diff = Math.round((today.score_pct! - prev.score_pct!) * 10) / 10;
    return {
      delta: diff === 0 ? 'No change vs yesterday' : `${diff > 0 ? '+' : ''}${diff}% vs yesterday`,
      tier: diff > 0 ? 'ok' : diff < 0 ? 'crit' : 'neutral',
    };
  }
  const reason =
    today.formula_status === 'mixed'
      ? 'today mixes formulas'
      : prev.formula_status === 'mixed'
        ? 'yesterday mixes formulas'
        : today.formula_status !== prev.formula_status
          ? 'the two days were scored by different formulas'
          : 'a day in this window has no score';
  return { delta: `No comparison: ${reason}`, tier: 'neutral' };
}

export function kpisFromHosts(hosts: DevHost[]): DevKpis {
  const total = hosts.length;
  const online = hosts.filter((h) => h.status === 'online').length;
  // NO fleet score is computed here. It is read from GET /api/v1/fleet/score
  // and from nowhere else.
  //
  // This used to average the per-host scores locally as a placeholder until
  // that query resolved. A placeholder is still a number an operator reads and
  // acts on, and it was a SECOND implementation of the compliance formula in
  // the browser, which system-compliance-scoring C-14 forbids. It also
  // survived an authoritative null, so a fleet the server could not score
  // showed a locally invented percentage instead of "no score".
  //
  // Until the fleet query resolves the KPI is null, which renders as no score
  // rather than as a guess.
  const avgCompliance: number | null = null;
  // v1.3.0 (AC-18): critical issues = sum of critical_failing across the
  // fleet; the scope counts how many hosts contribute at least one.
  const criticalIssues = hosts.reduce((n, h) => n + (h.criticalFailing ?? 0), 0);
  const affectedHosts = hosts.filter((h) => (h.criticalFailing ?? 0) > 0).length;
  const neutral = 'neutral' as const;
  return {
    hostsOnline: { value: online, total, delta: '', deltaTier: neutral },
    avgCompliance: { value: avgCompliance, target: 80, delta: '', deltaTier: neutral },
    criticalIssues: {
      value: criticalIssues,
      scope:
        criticalIssues > 0
          ? `${affectedHosts} host${affectedHosts === 1 ? '' : 's'} affected`
          : 'No data',
      delta: '',
      deltaTier: neutral,
    },
    scanQueue: { value: 0, scope: 'Idle', delta: '—', deltaTier: neutral },
  } satisfies import('@/api/host-view-model').DevKpis;
}

function fleetAlertFromHosts(hosts: DevHost[]): FleetAlertContent | null {
  if (hosts.length === 0) return null;
  const down = hosts.filter((h) => h.status === 'down').length;
  if (down / hosts.length < 0.5) return null;
  return {
    title: 'Fleet health critical',
    body: `${down} of ${hosts.length} hosts are unreachable.`,
    downCount: down,
  };
}

// ─────────────────────────────────────────────────────────────────────────
// Style atoms
// ─────────────────────────────────────────────────────────────────────────

const btnPrimary: React.CSSProperties = {
  height: 34,
  padding: '0 16px',
  background: 'var(--ow-info)',
  color: 'var(--ow-info-on)',
  border: 0,
  borderRadius: 8,
  fontWeight: 600,
  fontSize: 13,
  cursor: 'pointer',
  textDecoration: 'none',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 6,
};

const btnSecondary: React.CSSProperties = {
  height: 34,
  padding: '0 14px',
  background: 'var(--ow-bg-1)',
  color: 'var(--ow-fg-0)',
  border: '1px solid var(--ow-line)',
  borderRadius: 8,
  fontWeight: 500,
  fontSize: 13,
  cursor: 'pointer',
  textDecoration: 'none',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 6,
};

const btnSecondarySm: React.CSSProperties = {
  ...btnSecondary,
  height: 28,
  padding: '0 12px',
  fontSize: 12,
  borderRadius: 6,
};

const iconBtnSm: React.CSSProperties = {
  width: 26,
  height: 26,
  border: 0,
  background: 'transparent',
  color: 'var(--ow-fg-2)',
  borderRadius: 5,
  display: 'inline-grid',
  placeItems: 'center',
  cursor: 'pointer',
};

const segBtn: React.CSSProperties = {
  border: 0,
  fontFamily: 'inherit',
  padding: '4px 8px',
  borderRadius: 5,
  cursor: 'pointer',
  display: 'inline-grid',
  placeItems: 'center',
};

const th: React.CSSProperties = {
  textAlign: 'left',
  padding: '10px 14px',
  fontSize: 11,
  fontWeight: 600,
  color: 'var(--ow-fg-2)',
  textTransform: 'uppercase',
  letterSpacing: '0.05em',
};

const td: React.CSSProperties = {
  padding: '12px 14px',
  color: 'var(--ow-fg-1)',
  verticalAlign: 'middle',
};
