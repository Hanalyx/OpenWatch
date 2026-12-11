// @spec frontend-scan-detail
//
// AC traceability (this file):
//
//   AC-10  frontend-scan-detail/AC-10 - a scan history row that finished without completing states its status
//
// A failed scan has finished_at set and no rule results. Before this, the
// history row showed only the finish time with "0 pass" and "0 fail", the
// same as a completed scan that evaluated nothing (bugs/OW-OW-224).

import type React from 'react';
import { describe, expect, test, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const { getMock } = vi.hoisted(() => ({ getMock: vi.fn() }));
vi.mock('@/api/client', () => ({ default: { GET: getMock } }));
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, params }: { children?: React.ReactNode; params?: { scanId?: string } }) => (
    <a data-testid={`scan-row-${params?.scanId ?? ''}`}>{children}</a>
  ),
  useNavigate: () => () => undefined,
}));

import { HostScanHistory } from '@/pages/scans/ScansPage';

const FINISHED = '2026-12-11T10:00:00Z';

function scan(id: string, status: string, finished: string | null, pass = 0, fail = 0) {
  return {
    scan_id: id,
    host_id: 'host-1',
    status,
    trigger_source: 'on_demand',
    queued_at: '2026-12-11T09:59:00Z',
    started_at: '2026-12-11T09:59:30Z',
    finished_at: finished,
    policy_version: 'v3',
    rules_pass: pass,
    rules_fail: fail,
    rules_skipped: 0,
    rules_error: 0,
  };
}

// The element whose own trimmed text is exactly `text`. Row textContent runs
// the cells together ("AMfailed0 pass"), so word matching on it is unreliable.
function spanWithText(row: HTMLElement, text: string): Element | undefined {
  return Array.from(row.querySelectorAll('span')).find((el) => {
    const own = Array.from(el.childNodes)
      .filter((n) => n.nodeType === Node.TEXT_NODE)
      .map((n) => n.textContent ?? '')
      .join('')
      .trim();
    return own === text;
  });
}

const FAILED_ID = 'aaaaaaaa-1111-4222-8333-444455556666';
const COMPLETED_ID = 'bbbbbbbb-1111-4222-8333-444455556666';
const RUNNING_ID = 'cccccccc-1111-4222-8333-444455556666';

describe('frontend-scan-detail v1.3.0 - scan history status (OW-OW-224)', () => {
  // @ac AC-10
  test('frontend-scan-detail/AC-10 - a scan history row that finished without completing states its status', async () => {
    getMock.mockResolvedValue({
      data: {
        scans: [
          scan(FAILED_ID, 'failed', FINISHED),
          scan(COMPLETED_ID, 'completed', FINISHED, 12, 3),
          scan(RUNNING_ID, 'running', null),
        ],
      },
      error: undefined,
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <HostScanHistory hostId="host-1" />
      </QueryClientProvider>,
    );

    const failedRow = await screen.findByTestId(`scan-row-${FAILED_ID}`);
    const completedRow = screen.getByTestId(`scan-row-${COMPLETED_ID}`);
    const runningRow = screen.getByTestId(`scan-row-${RUNNING_ID}`);
    const finishedText = new Date(FINISHED).toLocaleString();

    // The failed row says so, beside its finish time, in the crit tone.
    expect(failedRow.textContent).toContain(finishedText);
    const label = spanWithText(failedRow, 'failed');
    expect(label, 'the failed row states its status').toBeDefined();
    expect(label?.getAttribute('style') ?? '').toContain('var(--ow-crit)');

    // A completed row shows the finish time alone.
    expect(completedRow.textContent).toContain(finishedText);
    expect(completedRow.textContent).not.toContain('completed');
    expect(completedRow.textContent).not.toContain('failed');

    // A run that has not finished still shows its status in place of a time.
    expect(runningRow.textContent).not.toContain(finishedText);
    expect(spanWithText(runningRow, 'running'), 'the running row states its status').toBeDefined();
  });
});
