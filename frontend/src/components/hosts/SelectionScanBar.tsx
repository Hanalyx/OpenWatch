import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { PlayCircle, RotateCcw, X } from 'lucide-react';
import api from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import type { components } from '@/api/schema';

// SelectionScanBar starts one ordinary on-demand scan per selected host
// through POST /api/v1/hosts:scan (postHostsScan) and lists the per-host
// answer. Spec frontend-host-selection-scan; API api-host-selection-scan.
//
// One submit is one request: the selected ids, in page order, with an
// Idempotency-Key minted for that submit (C-01, C-02). A request that did
// not complete (no response, or a 5xx) keeps its key and body, and Retry
// resends them unchanged, so the server replays its stored answer instead of
// queueing a host twice. A new press of Scan selected is a new submit with a
// new key. Rendered only for callers with host:write (the page decides, C-03).

type ScanOutcome = components['schemas']['HostSelectionScanOutcome'];

/** The API's maxItems for host_ids (owner decision O-2). Spec C-04. */
export const SELECTION_SCAN_LIMIT = 100;

type Attempt = { key: string; hostIds: string[] };

type Answer =
  | { kind: 'results'; results: ScanOutcome[] }
  | { kind: 'incomplete'; attempt: Attempt }
  | { kind: 'refused'; message: string };

/** outcomeText labels one result entry from its own fields only (C-05). */
export function outcomeText(r: ScanOutcome): string {
  switch (r.outcome) {
    case 'queued':
      return `Queued as scan ${r.scan_id ?? 'unknown'}`;
    case 'already_active':
      return `Already ${r.status ?? 'active'} as scan ${r.scan_id ?? 'unknown'}`;
    case 'not_found':
      return 'Not available: the host was not found or has been removed.';
  }
}

/** outcomeSummary counts each outcome, in a fixed order. */
export function outcomeSummary(results: ScanOutcome[]): string {
  const n = (o: ScanOutcome['outcome']) => results.filter((r) => r.outcome === o).length;
  return `${n('queued')} queued, ${n('already_active')} already active, ${n('not_found')} not available`;
}

export function SelectionScanBar({
  selectedIds,
  nameOf,
  onClear,
}: {
  /** The selected host ids that the page shows, in page order. */
  selectedIds: string[];
  /** The display name for a host id; falls back to the id. */
  nameOf: (id: string) => string;
  /** Clears the page's selection. Called after a 207 and by Clear selection. */
  onClear: () => void;
}) {
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<Answer | null>(null);

  const count = selectedIds.length;
  const overLimit = count > SELECTION_SCAN_LIMIT;

  const send = async (attempt: Attempt) => {
    setBusy(true);
    setAnswer(null);
    try {
      const { data, error, response } = await api.POST('/api/v1/hosts:scan', {
        params: { header: { 'Idempotency-Key': attempt.key } },
        body: { host_ids: attempt.hostIds },
      });
      if (response.ok && data) {
        setAnswer({ kind: 'results', results: data.results });
        onClear();
        // The new runs change each host's scan_state and the queue KPI.
        void queryClient.invalidateQueries({ queryKey: ['hosts'] });
        void queryClient.invalidateQueries({ queryKey: ['fleet', 'scan_queue'] });
      } else if (response.status >= 500) {
        setAnswer({ kind: 'incomplete', attempt });
      } else if (response.status === 403) {
        setAnswer({ kind: 'refused', message: 'You do not have permission to start scans.' });
      } else {
        setAnswer({
          kind: 'refused',
          message: apiErrorMessage(error, `The scan request was refused (${response.status}).`),
        });
      }
    } catch {
      // No response at all: the request may or may not have reached the
      // server. Retry with the same key and body is safe either way.
      setAnswer({ kind: 'incomplete', attempt });
    } finally {
      setBusy(false);
    }
  };

  const submit = () => {
    if (busy || count === 0 || overLimit) return;
    void send({ key: crypto.randomUUID(), hostIds: [...selectedIds] });
  };

  if (count === 0 && answer === null) return null;

  return (
    <section
      aria-label="Selected hosts"
      style={{
        background: 'var(--ow-bg-1)',
        border: '1px solid var(--ow-line)',
        borderRadius: 'var(--ow-radius)',
        padding: '10px 14px',
        marginBottom: 14,
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
        fontSize: 13,
      }}
    >
      {count > 0 && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span data-testid="selection-count" style={{ fontWeight: 600 }}>
            {count} selected
          </span>
          {overLimit && (
            <span data-testid="selection-limit" style={{ color: 'var(--ow-warn)' }}>
              Select at most {SELECTION_SCAN_LIMIT} hosts to scan. {count} are selected.
            </span>
          )}
          <div style={{ flex: 1 }} />
          <button
            type="button"
            onClick={onClear}
            disabled={busy}
            style={secondaryBtn}
            aria-label="Clear selection"
          >
            <X size={12} /> Clear selection
          </button>
          <button
            type="button"
            onClick={submit}
            disabled={busy || overLimit}
            aria-label="Scan selected hosts"
            style={{ ...primaryBtn, opacity: busy || overLimit ? 0.6 : 1 }}
          >
            <PlayCircle size={12} /> {busy ? 'Starting scans' : 'Scan selected'}
          </button>
        </div>
      )}

      {answer?.kind === 'incomplete' && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span role="alert" style={{ color: 'var(--ow-crit)' }}>
            The scan request did not complete. Retry sends the same request.
          </span>
          <button
            type="button"
            onClick={() => void send(answer.attempt)}
            disabled={busy}
            aria-label="Retry scan request"
            style={secondaryBtn}
          >
            <RotateCcw size={12} /> Retry
          </button>
        </div>
      )}

      {answer?.kind === 'refused' && (
        <span role="alert" style={{ color: 'var(--ow-crit)' }}>
          {answer.message}
        </span>
      )}

      {answer?.kind === 'results' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span data-testid="selection-summary" style={{ fontWeight: 600 }}>
              {outcomeSummary(answer.results)}
            </span>
            <div style={{ flex: 1 }} />
            <button
              type="button"
              onClick={() => setAnswer(null)}
              aria-label="Dismiss results"
              style={secondaryBtn}
            >
              Dismiss
            </button>
          </div>
          <ul
            aria-label="Scan request results"
            style={{ margin: 0, padding: 0, listStyle: 'none', display: 'grid', gap: 4 }}
          >
            {answer.results.map((r) => (
              <li key={r.host_id} style={{ display: 'flex', gap: 10 }}>
                <span
                  data-testid="selection-result-host"
                  style={{ fontWeight: 500, minWidth: 160 }}
                >
                  {nameOf(r.host_id)}
                </span>
                <span
                  data-testid="selection-result-text"
                  style={{
                    color: r.outcome === 'not_found' ? 'var(--ow-warn)' : 'var(--ow-fg-2)',
                    fontFamily: r.outcome === 'not_found' ? undefined : 'var(--ow-font-mono)',
                  }}
                >
                  {outcomeText(r)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

const primaryBtn: React.CSSProperties = {
  height: 28,
  padding: '0 12px',
  background: 'var(--ow-info)',
  color: 'var(--ow-info-on)',
  border: 0,
  borderRadius: 6,
  fontSize: 12,
  fontWeight: 600,
  cursor: 'pointer',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 5,
};

const secondaryBtn: React.CSSProperties = {
  height: 28,
  padding: '0 10px',
  background: 'var(--ow-bg-2)',
  color: 'var(--ow-fg-1)',
  border: '1px solid var(--ow-line)',
  borderRadius: 6,
  fontSize: 12,
  cursor: 'pointer',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 5,
};
