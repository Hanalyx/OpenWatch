// @spec frontend-remediation-tab
//
// The row action renders Roll back from the server's rollback_available, not
// from the status alone. Executed and staged rows each appear with the field
// true and false, so a gate on status only, or on the field only for one
// status, fails.

import type React from 'react';
import { expect, test, vi } from 'vitest';
import { render } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('@/api/client', () => ({ default: { GET: vi.fn(), POST: vi.fn() } }));
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children }: { children?: React.ReactNode }) => <span>{children}</span>,
  useNavigate: () => () => undefined,
  useParams: () => ({}),
  useSearch: () => ({}),
}));

import { RemediationRowAction } from '@/pages/HostDetailPage';

// @ac AC-12
test('frontend-remediation-tab/AC-12 — Roll back is offered only when the server holds a protected record', () => {
  const cases = [
    { status: 'executed', available: true, button: true },
    { status: 'executed', available: false, button: false },
    { status: 'staged', available: true, button: true },
    { status: 'staged', available: false, button: false },
  ];
  for (const c of cases) {
    const id = `${c.status}/rollback_available=${c.available}`;
    const { container, unmount } = render(
      <QueryClientProvider client={new QueryClient()}>
        <RemediationRowAction
          request={{
            id: '00000000-0000-0000-0000-000000000001',
            status: c.status,
            rollback_available: c.available,
          }}
          hostId="00000000-0000-0000-0000-000000000002"
          canApprove
          canExecute
          canRollback
        />
      </QueryClientProvider>,
    );
    const buttons = Array.from(container.querySelectorAll('button')).map((b) => b.textContent);
    const text = container.textContent ?? '';
    expect(buttons.includes('Roll back'), `${id}: Roll back button`).toBe(c.button);
    expect(text.includes('Rollback unavailable'), `${id}: unavailable note`).toBe(!c.button);
    // Either way the change is on the host, so the status still says so.
    expect(text, `${id}: status`).toContain(
      c.status === 'staged' ? 'Staged, reboot required' : 'Fixed',
    );
    unmount();
  }
});
