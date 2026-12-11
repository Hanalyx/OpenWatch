import React from 'react';
import { expect, test } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { readFileSync } from 'node:fs';
import { CardSystem } from '@/pages/host-detail/CardSystem';
import { ObservationSummary } from '@/pages/host-detail/ObservationNotes';

// @spec frontend-host-detail-system-card
// @ac AC-09
test('frontend-host-detail-system-card/AC-09 refused and never-observed reads', () => {
  for (const observed of [true, false]) {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      React.createElement(
        QueryClientProvider,
        { client },
        React.createElement(CardSystem, {
          host: { id: 'host', hostname: 'host', ip_address: '192.0.2.10' },
          intelligenceSnapshot: null,
          systemInfo: {
            observation_attempts: {
              firewall: {
                evaluation: 'not_evaluated',
                origin_status: observed ? 'current' : 'unknown',
                attempt_origin_status: 'current',
                reason: 'no_profile',
                observed_at: observed ? new Date(Date.now() - 2 * 86400000).toISOString() : null,
              },
            },
          } as React.ComponentProps<typeof CardSystem>['systemInfo'],
        }),
      ),
    );
    expect(screen.getByText(/Not evaluated/)).toBeInTheDocument();
    expect(screen.getByText(/No approved sudo profile/)).toBeInTheDocument();
    expect(
      screen.getByText(observed ? /Last observed 2d ago/ : /No observation yet/),
    ).toBeInTheDocument();
    cleanup();
  }
});

// @spec frontend-host-detail-system-card
// @ac AC-09
test('frontend-host-detail-system-card/AC-09 page retains observation metadata', () => {
  const source = readFileSync('src/pages/HostDetailPage.tsx', 'utf8');
  expect(source).toContain('privilege_observation');
  expect(source).toContain('observation_attempts');
  expect(source).not.toContain('return raw?.snapshot ?? null');
});

// @spec frontend-host-detail-system-card
// @ac AC-09
test('frontend-host-detail-system-card/AC-09 unknown and changed attribution cannot imply success', () => {
  for (const observation of [
    undefined,
    { evaluation: 'not_evaluated', origin_status: 'current', value: true, reason: 'slot_busy' },
    { evaluation: 'evaluated', origin_status: 'origin_changed', value: true },
    { evaluation: 'evaluated', origin_status: 'current', value: true, reason: 'future_refusal' },
    {
      evaluation: 'evaluated',
      origin_status: 'current',
      attempt_origin_status: 'origin_changed',
      value: true,
    },
  ]) {
    render(
      React.createElement(ObservationSummary, {
        label: 'Privilege',
        observation: observation as React.ComponentProps<typeof ObservationSummary>['observation'],
      }),
    );
    expect(screen.queryByText(/Observed success/)).toBeNull();
    expect(screen.queryByText(/Observed failure/)).toBeNull();
    cleanup();
  }
  for (const value of [true, false]) {
    render(
      React.createElement(ObservationSummary, {
        label: 'Privilege',
        observation: { evaluation: 'evaluated', origin_status: 'current', value },
      }),
    );
    expect(screen.getByText(value ? /Observed success/ : /Observed failure/)).toBeInTheDocument();
    cleanup();
  }
});

// @spec system-sudo-refusal-reason
// @ac AC-07
test('system-sudo-refusal-reason/AC-07 sudo password refusals name the host fix', () => {
  const copy = {
    sudo_password_required: /Sudo on the host needs a password, and OpenWatch sent none/,
    sudo_refused: /Sudo refused OpenWatch's account without a password/,
  };
  for (const [reason, text] of Object.entries(copy)) {
    render(
      React.createElement(ObservationSummary, {
        label: 'Privilege',
        observation: { evaluation: 'not_evaluated', origin_status: 'current', reason },
      } as React.ComponentProps<typeof ObservationSummary>),
    );
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.queryByText(/Unrecognized observation reason/)).toBeNull();
    cleanup();
  }
});
