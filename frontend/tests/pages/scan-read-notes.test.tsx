// @spec frontend-scan-detail
//
// AC traceability (this file):
//   AC-11  frontend-scan-detail/AC-11 — the scan detail names an off-pin corpus and a truncated command ledger

import { describe, expect, test } from 'vitest';
import { render, screen } from '@testing-library/react';

import { ScanReadNotes } from '@/pages/scans/ScanDetailPage';

const READ = {
  version: 1 as const,
  coverage: 'complete' as const,
  commands: 2613,
  attempts: 0,
  password_writes: 0,
  supported: 2613,
  unsupported: 0,
  corpus_pinned: true,
};

describe('frontend-scan-detail', () => {
  // @ac AC-11
  test('frontend-scan-detail/AC-11 — off-pin corpus and truncated ledger are named', () => {
    const { rerender } = render(<ScanReadNotes read={READ} />);
    expect(screen.queryByText(/not the pinned corpus/i)).toBeNull();
    expect(screen.queryByText(/command ledger truncated/i)).toBeNull();

    rerender(
      <ScanReadNotes
        read={{ ...READ, corpus_pinned: false, truncated_at: 8000, total_commands: 9100 }}
      />,
    );
    expect(screen.getByText(/not the pinned corpus/i)).toBeTruthy();
    expect(screen.getByText(/command ledger truncated/i)).toBeTruthy();
    expect(screen.getByText(/8000 of 9100/)).toBeTruthy();
  });

  // @ac AC-11
  test('frontend-scan-detail/AC-11 — a legacy scan without a read summary shows nothing', () => {
    const { container } = render(<ScanReadNotes read={undefined} />);
    expect(container.textContent).toBe('');
  });
});
