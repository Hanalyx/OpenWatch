import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import api from '@/api/client';
import { useBreadcrumbStore } from '@/store/useBreadcrumbStore';
import { apiErrorMessage } from '@/api/errors';
import { RulesTab } from './RulesTab';

// ScansPage — the fleet scan overview at /scans, composed entirely from
// endpoints that already ship (no new backend):
//   - getFleetScanQueue   -> running / queued KPIs
//   - GET /hosts          -> per-host coverage (last_scan_at + summary)
//   - getFleetRecentChanges -> the compliance state-change history
//
// MVP (frontend-scans): a scan-queue header + Coverage and History tabs.
// A per-scan "Live" row list and the Rules/Config tabs from the
// openwatch-v1 Scans.html prototype are deferred: there is no scan-run
// listing endpoint (scan-queue is counts only) and scan config already
// lives under Settings.

const FRESH_MS = 48 * 3_600_000; // adaptive scheduler max interval

function ageLabel(iso: string | null | undefined): { text: string; tone: 'ok' | 'warn' | 'crit' } {
  if (!iso) return { text: 'never scanned', tone: 'crit' };
  const ms = Date.now() - new Date(iso).getTime();
  const h = Math.round(ms / 3_600_000);
  const text = h < 1 ? 'just now' : h < 24 ? `${h}h ago` : `${Math.round(h / 24)}d ago`;
  return { text, tone: ms <= FRESH_MS ? 'ok' : 'warn' };
}

const TONE = {
  ok: 'var(--ow-ok)',
  warn: 'var(--ow-warn)',
  crit: 'var(--ow-crit)',
  run: 'var(--ow-link)', // in-flight scan (queued/running): accent, not a freshness tone
};

// freshnessPill resolves the FRESHNESS cell. An in-flight scan (scan_state
// queued/running) takes precedence over the age-derived freshness so the
// operator sees which host is actively being scanned; otherwise the pill
// reflects last_scan_at age. Spec frontend-scans AC-04.
function freshnessPill(
  scanState: 'queued' | 'running' | null | undefined,
  age: { text: string; tone: 'ok' | 'warn' | 'crit' },
): { label: string; tone: keyof typeof TONE } {
  if (scanState === 'running') return { label: 'Running', tone: 'run' };
  if (scanState === 'queued') return { label: 'Queued', tone: 'run' };
  return {
    label: age.tone === 'ok' ? 'current' : age.tone === 'warn' ? 'stale' : 'never',
    tone: age.tone,
  };
}

export function ScansPage() {
  const setCrumbs = useBreadcrumbStore((s) => s.setCrumbs);
  useEffect(() => {
    setCrumbs([{ label: 'Infrastructure' }, { label: 'Scans' }]);
    return () => setCrumbs([]);
  }, [setCrumbs]);

  const [tab, setTab] = useState<'coverage' | 'history' | 'rules'>('coverage');

  const queueQ = useQuery({
    queryKey: ['fleet', 'scan_queue'],
    queryFn: async () => {
      const { data, error, response } = await api.GET('/api/v1/fleet/scan-queue', {});
      if (error || !response.ok)
        throw new Error(apiErrorMessage(error, `Failed (${response.status})`));
      return data!;
    },
    refetchInterval: 15_000,
  });

  const hostsQ = useQuery({
    queryKey: ['hosts'],
    queryFn: async () => {
      const { data, error, response } = await api.GET('/api/v1/hosts', {});
      if (error || !response.ok)
        throw new Error(apiErrorMessage(error, `Failed (${response.status})`));
      return data!;
    },
  });

  const hosts = hostsQ.data?.hosts ?? [];
  const fresh = hosts.filter(
    (h) => h.last_scan_at && Date.now() - new Date(h.last_scan_at).getTime() <= FRESH_MS,
  ).length;

  return (
    <div style={{ padding: '20px 28px 60px' }}>
      <title>Scans · OpenWatch</title>

      <header style={{ marginBottom: 16 }}>
        <h1 style={{ margin: 0, fontSize: 22, fontWeight: 600, letterSpacing: '-0.01em' }}>
          Scans
        </h1>
        <div style={{ color: 'var(--ow-fg-2)', fontSize: 13, marginTop: 2 }}>
          Fleet scan coverage and compliance change history
        </div>
      </header>

      {/* KPI row */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
          gap: 14,
          marginBottom: 18,
        }}
      >
        <Kpi
          label="Up to date"
          value={hostsQ.isPending ? '…' : `${fresh}`}
          unit={hostsQ.isPending ? '' : `/ ${hosts.length}`}
          tone={fresh === hosts.length ? 'ok' : 'warn'}
          sub="scanned within 48h"
        />
        <Kpi
          label="Running"
          value={queueQ.isPending ? '…' : `${queueQ.data?.running ?? 0}`}
          tone={(queueQ.data?.running ?? 0) > 0 ? 'info' : 'fg'}
          sub="scans in progress"
        />
        <Kpi
          label="Queued"
          value={queueQ.isPending ? '…' : `${queueQ.data?.queued ?? 0}`}
          tone="fg"
          sub="awaiting a worker"
        />
      </div>

      {/* tabs */}
      <div
        role="tablist"
        aria-label="Scan views"
        style={{ display: 'flex', gap: 4, marginBottom: 14 }}
      >
        <Tab id="coverage" active={tab === 'coverage'} onClick={() => setTab('coverage')}>
          Coverage
        </Tab>
        <Tab id="history" active={tab === 'history'} onClick={() => setTab('history')}>
          History
        </Tab>
        <Tab id="rules" active={tab === 'rules'} onClick={() => setTab('rules')}>
          Rules
        </Tab>
      </div>

      {tab === 'coverage' ? (
        <CoverageTab
          hosts={hosts}
          isPending={hostsQ.isPending}
          isError={hostsQ.isError}
          error={hostsQ.error}
        />
      ) : tab === 'history' ? (
        <HistoryTab
          hostName={(id: string) =>
            hosts.find((h) => h.id === id)?.hostname ?? `${id.slice(0, 8)}…`
          }
        />
      ) : (
        <RulesTab />
      )}
    </div>
  );
}

// Exported so the contract test renders the PRODUCTION coverage table.
// ScansPage renders this same function.
export function CoverageTab({
  hosts,
  isPending,
  isError,
  error,
}: {
  hosts: {
    id: string;
    hostname: string;
    last_scan_at?: string | null;
    scan_state?: 'queued' | 'running' | null;
    compliance_summary?: {
      passing: number;
      total: number;
      /** Server-computed score; null when the host produced no verdict. */
      score_pct: number | null;
    } | null;
  }[];
  isPending: boolean;
  isError: boolean;
  error: unknown;
}) {
  // Expand a host inline to reveal its durable scan history; each scan
  // links to the scan detail page. Replaces the old direct host-detail
  // deep link so a compliance officer drills into scans, not the host.
  const [openHost, setOpenHost] = useState<string | null>(null);
  if (isError)
    return (
      <Panel>
        <State kind="error" text={apiErrorMessage(error, 'Failed to load hosts')} />
      </Panel>
    );
  if (isPending)
    return (
      <Panel>
        <State kind="loading" />
      </Panel>
    );
  if (hosts.length === 0)
    return (
      <Panel>
        <State kind="empty" text="No hosts yet" />
      </Panel>
    );

  return (
    <Panel>
      <Row head cols="1.4fr 110px 110px 1fr">
        <span>Host</span>
        <span>Compliance</span>
        <span>Freshness</span>
        <span>Last scan</span>
      </Row>
      {hosts.map((h, i) => {
        const age = ageLabel(h.last_scan_at);
        const pill = freshnessPill(h.scan_state, age);
        const cs = h.compliance_summary;
        // Sent by the server. Deriving passing over total here counted every
        // skipped rule as a failure, and showed 0% for a host whose rules all
        // skipped rather than no score at all.
        const pct = cs?.score_pct ?? null;
        const open = openHost === h.id;
        return (
          <div key={h.id}>
            <Row cols="1.4fr 110px 110px 1fr" first={i === 0}>
              <button
                type="button"
                onClick={() => setOpenHost(open ? null : h.id)}
                aria-expanded={open}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 7,
                  background: 'transparent',
                  border: 0,
                  padding: 0,
                  color: 'var(--ow-link)',
                  fontSize: 13,
                  cursor: 'pointer',
                  textAlign: 'left',
                }}
              >
                <span aria-hidden style={{ color: 'var(--ow-fg-3)', fontSize: 11 }}>
                  {open ? '▾' : '▸'}
                </span>
                {h.hostname}
              </button>
              <span style={{ fontSize: 13, color: 'var(--ow-fg-1)' }}>
                {/* "No score", not "n/a": the abbreviation reads as "not
                    applicable", which claims the host had nothing to measure
                    rather than that no verdict was produced. */}
                {pct === null ? 'No score' : `${pct}%`}
              </span>
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 7,
                  fontSize: 12,
                  fontWeight: 500,
                  color: TONE[pill.tone],
                }}
              >
                <span
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: '50%',
                    background: TONE[pill.tone],
                    flexShrink: 0,
                  }}
                />
                {pill.label}
              </span>
              <span style={{ fontSize: 12, color: 'var(--ow-fg-3)' }}>
                {h.scan_state ? 'in progress' : age.text}
              </span>
            </Row>
            {open ? <HostScanHistory hostId={h.id} /> : null}
          </div>
        );
      })}
    </Panel>
  );
}

// HostScanHistory lazily lists a host's durable scans (newest first);
// each row links to the scan detail page. Spec frontend-scan-detail.
export function HostScanHistory({ hostId }: { hostId: string }) {
  const q = useQuery({
    queryKey: ['scans', hostId],
    queryFn: async () => {
      const { data, error } = await api.GET('/api/v1/scans', {
        params: { query: { host_id: hostId, limit: 20 } },
      });
      if (error || !data) throw new Error(apiErrorMessage(error, 'Failed to load scans'));
      return data;
    },
  });
  if (q.isPending) return <SubState text="Loading scans." />;
  if (q.isError)
    return <SubState tone="crit" text={apiErrorMessage(q.error, 'Failed to load scans')} />;
  const scans = q.data.scans ?? [];
  if (scans.length === 0) return <SubState text="No scans recorded for this host yet." />;
  return (
    <div style={{ background: 'var(--ow-bg-1)', padding: '2px 16px 8px 34px' }}>
      {scans.map((s) => (
        <Link
          key={s.scan_id}
          to="/scans/$scanId"
          params={{ scanId: s.scan_id }}
          style={{
            display: 'grid',
            gridTemplateColumns: '1.2fr 80px 80px 90px',
            gap: 12,
            padding: '7px 0',
            alignItems: 'center',
            color: 'var(--ow-fg-1)',
            textDecoration: 'none',
            fontSize: 12,
            borderTop: '1px solid var(--ow-line)',
          }}
        >
          <span style={{ color: 'var(--ow-link)' }}>
            {s.finished_at ? new Date(s.finished_at).toLocaleString() : s.status}
            {/* A scan that finished without completing has no results, so
                say so rather than look like an empty success (OW-OW-224). */}
            {s.finished_at && s.status !== 'completed' ? (
              <span style={{ color: 'var(--ow-crit)', marginLeft: 8 }}>{s.status}</span>
            ) : null}
          </span>
          <span style={{ color: 'var(--ow-ok)' }}>{s.rules_pass} pass</span>
          <span style={{ color: 'var(--ow-crit)' }}>{s.rules_fail} fail</span>
          <span style={{ color: 'var(--ow-fg-3)', fontFamily: 'var(--ow-font-mono)' }}>
            {s.scan_id.slice(0, 8)}
          </span>
        </Link>
      ))}
    </div>
  );
}

function SubState({ text, tone }: { text: string; tone?: 'crit' }) {
  return (
    <div
      style={{
        padding: '8px 16px 8px 34px',
        background: 'var(--ow-bg-1)',
        fontSize: 12,
        color: tone === 'crit' ? 'var(--ow-crit)' : 'var(--ow-fg-3)',
      }}
    >
      {text}
    </div>
  );
}

function HistoryTab({ hostName }: { hostName: (id: string) => string }) {
  const q = useQuery({
    queryKey: ['fleet', 'recent_changes'],
    queryFn: async () => {
      const { data, error, response } = await api.GET('/api/v1/fleet/recent-changes', {});
      if (error || !response.ok)
        throw new Error(apiErrorMessage(error, `Failed (${response.status})`));
      return data!;
    },
  });

  if (q.isError)
    return (
      <Panel>
        <State kind="error" text={apiErrorMessage(q.error, 'Failed to load history')} />
      </Panel>
    );
  if (q.isPending)
    return (
      <Panel>
        <State kind="loading" />
      </Panel>
    );
  const items = q.data.items;
  if (items.length === 0)
    return (
      <Panel>
        <State kind="empty" text="No compliance changes yet" />
      </Panel>
    );

  const statusTone: Record<string, string> = {
    pass: TONE.ok,
    fail: TONE.crit,
    skipped: 'var(--ow-fg-3)',
    error: TONE.warn,
  };

  return (
    <Panel>
      <Row head cols="150px 1.2fr 1fr 120px 120px">
        <span>When</span>
        <span>Host</span>
        <span>Rule</span>
        <span>Status</span>
        <span>Change</span>
      </Row>
      {items.map((t, i) => (
        <Row key={t.id} cols="150px 1.2fr 1fr 120px 120px" first={i === 0}>
          <span
            style={{
              fontSize: 12,
              color: 'var(--ow-fg-3)',
              fontFamily: 'var(--ow-font-mono, monospace)',
            }}
          >
            {new Date(t.occurred_at).toLocaleString(undefined, {
              month: 'short',
              day: 'numeric',
              hour: '2-digit',
              minute: '2-digit',
            })}
          </span>
          <Link
            to="/hosts/$hostId"
            params={{ hostId: t.host_id }}
            style={{ color: 'var(--ow-link)', textDecoration: 'none', fontSize: 13 }}
          >
            {hostName(t.host_id)}
          </Link>
          <span
            style={{
              fontSize: 12,
              fontFamily: 'var(--ow-font-mono, monospace)',
              color: 'var(--ow-fg-1)',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
          >
            {t.rule_id}
          </span>
          <span
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              fontSize: 12,
              fontWeight: 500,
              color: statusTone[t.status] ?? 'var(--ow-fg-2)',
            }}
          >
            <span
              style={{
                width: 7,
                height: 7,
                borderRadius: '50%',
                background: statusTone[t.status] ?? 'var(--ow-fg-3)',
                flexShrink: 0,
              }}
            />
            {t.status}
          </span>
          <span style={{ fontSize: 12, color: 'var(--ow-fg-3)' }}>
            {t.change_kind.replace('_', ' ')}
          </span>
        </Row>
      ))}
    </Panel>
  );
}

function Kpi({
  label,
  value,
  unit,
  tone,
  sub,
}: {
  label: string;
  value: string;
  unit?: string;
  tone: 'ok' | 'warn' | 'info' | 'fg' | 'crit';
  sub: string;
}) {
  const color = tone === 'fg' ? 'var(--ow-fg-0)' : tone === 'info' ? 'var(--ow-info)' : TONE[tone];
  return (
    <div
      style={{
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 'var(--ow-radius)',
        padding: '14px 16px',
      }}
    >
      <div
        style={{
          fontSize: 11,
          fontWeight: 500,
          color: 'var(--ow-fg-2)',
          textTransform: 'uppercase',
          letterSpacing: '0.06em',
        }}
      >
        {label}
      </div>
      <div
        style={{
          fontSize: 26,
          fontWeight: 600,
          lineHeight: 1,
          color,
          fontVariantNumeric: 'tabular-nums',
          display: 'flex',
          alignItems: 'baseline',
          gap: 6,
          marginTop: 8,
        }}
      >
        {value}
        {unit && (
          <span style={{ fontSize: 14, color: 'var(--ow-fg-2)', fontWeight: 500 }}>{unit}</span>
        )}
      </div>
      <div style={{ color: 'var(--ow-fg-3)', fontSize: 11, marginTop: 8 }}>{sub}</div>
    </div>
  );
}

function Tab({
  id,
  active,
  onClick,
  children,
}: {
  id: string;
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      role="tab"
      id={`scans-tab-${id}`}
      aria-selected={active}
      onClick={onClick}
      style={{
        height: 34,
        padding: '0 14px',
        border: 0,
        borderBottom: `2px solid ${active ? 'var(--ow-info)' : 'transparent'}`,
        background: 'transparent',
        color: active ? 'var(--ow-fg-0)' : 'var(--ow-fg-2)',
        fontFamily: 'inherit',
        fontSize: 13,
        fontWeight: 600,
        cursor: 'pointer',
      }}
    >
      {children}
    </button>
  );
}

function Panel({ children }: { children: React.ReactNode }) {
  return (
    <div
      style={{
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 'var(--ow-radius)',
        overflow: 'hidden',
      }}
    >
      {children}
    </div>
  );
}

function Row({
  children,
  cols,
  head,
  first,
}: {
  children: React.ReactNode;
  cols: string;
  head?: boolean;
  first?: boolean;
}) {
  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: cols,
        gap: 12,
        padding: head ? '10px 16px' : '11px 16px',
        alignItems: 'center',
        background: head ? 'var(--ow-bg-2)' : undefined,
        borderTop: head || first ? 'none' : '1px solid var(--ow-line)',
        borderBottom: head ? '1px solid var(--ow-line)' : undefined,
        fontSize: head ? 11 : 13,
        fontWeight: head ? 600 : undefined,
        textTransform: head ? 'uppercase' : undefined,
        letterSpacing: head ? '0.04em' : undefined,
        color: head ? 'var(--ow-fg-3)' : undefined,
      }}
    >
      {children}
    </div>
  );
}

function State({ kind, text }: { kind: 'loading' | 'error' | 'empty'; text?: string }) {
  const color = kind === 'error' ? 'var(--ow-crit)' : 'var(--ow-fg-3)';
  return (
    <div
      role={kind === 'error' ? 'alert' : 'status'}
      style={{
        padding: kind === 'empty' ? '40px 16px' : '16px',
        textAlign: kind === 'empty' ? 'center' : 'left',
        color,
        fontSize: 13,
      }}
    >
      {text ?? (kind === 'loading' ? 'Loading…' : 'No data')}
    </div>
  );
}
