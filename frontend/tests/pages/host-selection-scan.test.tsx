// @spec frontend-host-selection-scan
//
// Selected-host scan in Host Management, proven by MOUNTING HostsListPage
// with the generated client mocked at its boundary. Every input and every
// promised value comes from specs/frontend/host-selection-scan.spec.yaml,
// and trackFixture fails a case that leaves a fixture key unasserted.

import type React from 'react';
import { expect, test, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { loadCriterion, trackFixture } from '../support/spec-fixture';
import type { components } from '@/api/schema';

type Schemas = components['schemas'];

// The page reads its view from the URL. Each case sets it before mounting.
let search: Record<string, string> = { view: 'table' };
let canWrite = true;

vi.mock('@tanstack/react-router', () => ({
  Link: ({ children }: { children?: React.ReactNode }) => <span>{children}</span>,
  useNavigate: () => () => undefined,
  useSearch: () => search,
}));

vi.mock('@/store/useAuthStore', () => ({
  useAuthStore: (sel: (s: unknown) => unknown) =>
    sel({ hasPermission: (p: string) => (p === 'host:write' ? canWrite : true) }),
}));
vi.mock('@/store/useBreadcrumbStore', () => ({
  useBreadcrumbStore: (sel: (s: unknown) => unknown) => sel({ setCrumbs: () => undefined }),
}));
vi.mock('@/store/usePreferencesStore', () => ({
  usePreferencesStore: (sel: (s: unknown) => unknown) =>
    sel({ hostsViewDefault: 'table', setHostsViewDefault: () => undefined }),
}));

const get = vi.fn();
const post = vi.fn();
vi.mock('@/api/client', () => ({
  default: {
    GET: (...a: unknown[]) => get(...a),
    POST: (...a: unknown[]) => post(...a),
  },
}));

import { HostsListPage } from '@/pages/HostsListPage';

type FixtureHost = { id: string; hostname: string };
type PostInit = { params: { header: Record<string, string> }; body: { host_ids: string[] } };

/** hostRow builds one list item against the generated contract. */
function hostRow(h: FixtureHost) {
  return {
    id: h.id,
    hostname: h.hostname,
    ip_address: '10.0.0.1',
    port: 22,
    environment: 'production',
    last_scan_at: null,
    liveness: { reachability_status: 'reachable', monitoring_state: 'online' },
  } satisfies Schemas['HostListItem'];
}

function serveHosts(hosts: FixtureHost[]) {
  const list = { hosts: hosts.map(hostRow) } satisfies Schemas['HostListResponse'];
  get.mockImplementation((url: string) =>
    Promise.resolve(
      url === '/api/v1/hosts'
        ? { data: list, error: undefined, response: { ok: true, status: 200 } }
        : { data: undefined, error: undefined, response: { ok: true, status: 200 } },
    ),
  );
}

function answer207(results: Schemas['HostSelectionScanOutcome'][]) {
  const data = { results } satisfies Schemas['HostSelectionScanResult'];
  return Promise.resolve({ data, error: undefined, response: { ok: true, status: 207 } });
}

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <HostsListPage />
    </QueryClientProvider>,
  );
}

/** selectionPosts returns the init object of every POST to the selection endpoint. */
function selectionPosts(): PostInit[] {
  return post.mock.calls.filter((c) => c[0] === '/api/v1/hosts:scan').map((c) => c[1] as PostInit);
}

async function tick(hostnames: string[]) {
  for (const name of hostnames) {
    fireEvent.click(await screen.findByLabelText(`Select ${name}`));
  }
}

function resultRows() {
  const list = screen.getByRole('list', { name: 'Scan request results' });
  return within(list)
    .getAllByRole('listitem')
    .map((li) => ({
      host: within(li).getByTestId('selection-result-host').textContent,
      text: within(li).getByTestId('selection-result-text').textContent,
    }));
}

beforeEach(() => {
  get.mockReset();
  post.mockReset();
  search = { view: 'table' };
  canWrite = true;
});

// @ac AC-01
test('frontend-host-selection-scan/AC-01: three of four selected send one request for exactly those three', async () => {
  const { inputs, expected } = loadCriterion(
    'host-selection-scan',
    'frontend-host-selection-scan',
    'AC-01',
  );
  const inp = trackFixture(inputs, 'AC-01 inputs');
  const exp = trackFixture(expected, 'AC-01 expected_output');
  const hosts = inp.get<FixtureHost[]>('hosts');
  const ticks = inp.get<string[]>('tick');
  canWrite = inp.get<boolean>('can_write');
  inp.allConsumed();

  serveHosts(hosts);
  post.mockImplementation(() =>
    answer207(
      ticks.map((name, i) => ({
        host_id: hosts.find((h) => h.hostname === name)!.id,
        outcome: 'queued',
        scan_id: `aaaaaaaa-aaaa-4aaa-8aaa-00000000000${i}`,
        status: 'queued',
        queued_at: '2026-12-09T09:00:00Z',
      })),
    ),
  );
  mount();
  await tick(ticks);

  expect(screen.getByTestId('selection-count').textContent).toBe(exp.get<string>('bar_count_text'));
  fireEvent.click(screen.getByRole('button', { name: 'Scan selected hosts' }));
  await screen.findByRole('list', { name: 'Scan request results' });

  const path = exp.get<string>('path');
  const sent = post.mock.calls.filter((c) => c[0] === path);
  expect(sent.length, 'POSTs to the selection endpoint').toBe(exp.get<number>('post_count'));
  const init = sent[0]![1] as PostInit;
  expect(init.body.host_ids, 'host_ids, in page order').toEqual(exp.get<string[]>('host_ids'));
  expect(init.body.host_ids).not.toContain(exp.get<string>('unselected_host_absent'));
  const key = init.params.header['Idempotency-Key'];
  expect(typeof key === 'string' && key.length > 0, 'Idempotency-Key is non-empty').toBe(
    exp.get<boolean>('idempotency_key_non_empty'),
  );
  expect(
    post.mock.calls.filter((c) => c[0] === '/api/v1/hosts/{id}/scans').length,
    'per-host scan requests',
  ).toBe(exp.get<number>('per_host_scan_requests'));
  expect(post.mock.calls.length, 'no other POST').toBe(exp.get<number>('post_count'));
  exp.allConsumed();
});

// @ac AC-02
test('frontend-host-selection-scan/AC-02: a mixed result lists every host with its own outcome', async () => {
  const { inputs, expected } = loadCriterion(
    'host-selection-scan',
    'frontend-host-selection-scan',
    'AC-02',
  );
  const inp = trackFixture(inputs, 'AC-02 inputs');
  const exp = trackFixture(expected, 'AC-02 expected_output');
  const hosts = inp.get<FixtureHost[]>('hosts');
  const ticks = inp.get<string[]>('tick');
  const status = inp.get<number>('response_status');
  const results = inp.get<Schemas['HostSelectionScanOutcome'][]>('response_results');
  inp.allConsumed();
  expect(status, 'the fixture answers 207').toBe(207);

  serveHosts(hosts);
  post.mockImplementation(() => answer207(results));
  mount();
  await tick(ticks);
  fireEvent.click(screen.getByRole('button', { name: 'Scan selected hosts' }));
  await screen.findByRole('list', { name: 'Scan request results' });

  expect(resultRows()).toEqual(exp.get<{ host: string; text: string }[]>('rows'));
  expect(screen.getByTestId('selection-summary').textContent).toBe(exp.get<string>('summary'));

  const cleared = exp.get<boolean>('selection_cleared');
  for (const name of ticks) {
    expect((screen.getByLabelText(`Select ${name}`) as HTMLInputElement).checked).toBe(!cleared);
  }
  expect(screen.queryByTestId('selection-count') === null).toBe(cleared);
  exp.allConsumed();
});

// @ac AC-03
test('frontend-host-selection-scan/AC-03: a retry of the same submit resends the same key and body and lists each host once', async () => {
  const { inputs, expected } = loadCriterion(
    'host-selection-scan',
    'frontend-host-selection-scan',
    'AC-03',
  );
  const inp = trackFixture(inputs, 'AC-03 inputs');
  const exp = trackFixture(expected, 'AC-03 expected_output');
  const hosts = inp.get<FixtureHost[]>('hosts');
  const ticks = inp.get<string[]>('tick');
  const first = inp.get<string>('first_attempt');
  const secondStatus = inp.get<number>('second_attempt_status');
  const secondResults = inp.get<Schemas['HostSelectionScanOutcome'][]>('second_attempt_results');
  const thenTicks = inp.get<string[]>('then_new_submit_ticks');
  inp.allConsumed();
  expect(first, 'the first attempt fails without a response').toBe('network_failure');
  expect(secondStatus, 'the retry answers 207').toBe(207);

  serveHosts(hosts);
  post
    .mockImplementationOnce(() => Promise.reject(new TypeError('Failed to fetch')))
    .mockImplementationOnce(() => answer207(secondResults))
    .mockImplementation(() =>
      answer207([
        {
          host_id: hosts.find((h) => h.hostname === thenTicks[0])!.id,
          outcome: 'queued',
          scan_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
          status: 'queued',
          queued_at: '2026-12-09T09:05:00Z',
        },
      ]),
    );
  mount();
  await tick(ticks);
  fireEvent.click(screen.getByRole('button', { name: 'Scan selected hosts' }));

  expect((await screen.findByRole('alert')).textContent).toBe(exp.get<string>('failure_text'));
  fireEvent.click(screen.getByRole('button', { name: 'Retry scan request' }));
  await screen.findByRole('list', { name: 'Scan request results' });

  const sent = selectionPosts();
  expect(sent.length, 'POSTs after the retry').toBe(exp.get<number>('retry_post_count'));
  const [a, b] = sent as [PostInit, PostInit];
  expect(
    b.params.header['Idempotency-Key'] === a.params.header['Idempotency-Key'],
    'same key on retry',
  ).toBe(exp.get<boolean>('same_key_on_retry'));
  expect(JSON.stringify(b.body) === JSON.stringify(a.body), 'same body on retry').toBe(
    exp.get<boolean>('same_body_on_retry'),
  );

  const rows = resultRows();
  expect(rows.length, 'rows after the retry').toBe(exp.get<number>('rows_after_retry'));
  const names = rows.map((r) => r.host);
  expect(new Set(names).size === names.length && names.length === ticks.length).toBe(
    exp.get<boolean>('each_host_listed_once'),
  );
  expect(screen.queryByRole('alert'), 'the failure note is gone').toBeNull();

  await tick(thenTicks);
  fireEvent.click(screen.getByRole('button', { name: 'Scan selected hosts' }));
  await waitFor(() => expect(selectionPosts().length).toBe(3));
  const c = selectionPosts()[2]!;
  expect(c.body.host_ids).toEqual(thenTicks.map((n) => hosts.find((h) => h.hostname === n)!.id));
  expect(
    c.params.header['Idempotency-Key'] !== a.params.header['Idempotency-Key'],
    'a new submit mints a new key',
  ).toBe(exp.get<boolean>('new_submit_key_differs'));
  exp.allConsumed();
});

// @ac AC-04
test('frontend-host-selection-scan/AC-04: without host:write no selection control renders in either view', async () => {
  const { inputs, expected } = loadCriterion(
    'host-selection-scan',
    'frontend-host-selection-scan',
    'AC-04',
  );
  const inp = trackFixture(inputs, 'AC-04 inputs');
  const exp = trackFixture(expected, 'AC-04 expected_output');
  const hosts = inp.get<FixtureHost[]>('hosts');
  canWrite = inp.get<boolean>('can_write');
  const views = inp.get<string[]>('views');
  inp.allConsumed();
  expect(views.length, 'both views are exercised').toBe(2);

  const perView = exp.get<number>('hosts_rendered_per_view');
  const checkboxes = exp.get<number>('host_checkboxes');
  const selectAll = exp.get<number>('select_all_checkboxes');
  const controls = exp.get<number>('scan_selected_controls');
  const posts = exp.get<number>('post_count');
  exp.allConsumed();

  serveHosts(hosts);
  for (const view of views) {
    search = { view };
    const { unmount } = mount();
    for (const h of hosts) {
      await screen.findAllByText(h.hostname);
    }
    const shown = hosts.filter((h) => screen.queryAllByText(h.hostname).length > 0).length;
    expect(shown, `${view}: hosts rendered`).toBe(perView);
    expect(screen.queryAllByRole('checkbox').length, `${view}: host checkboxes`).toBe(checkboxes);
    expect(screen.queryAllByLabelText('Select all').length, `${view}: select-all`).toBe(selectAll);
    expect(
      screen.queryAllByRole('button', { name: 'Scan selected hosts' }).length,
      `${view}: Scan selected`,
    ).toBe(controls);
    unmount();
  }
  expect(post.mock.calls.length, 'POSTs').toBe(posts);
});

// @ac AC-05
test('frontend-host-selection-scan/AC-05: a selection over 100 hosts cannot be sent', async () => {
  const { inputs, expected } = loadCriterion(
    'host-selection-scan',
    'frontend-host-selection-scan',
    'AC-05',
  );
  const inp = trackFixture(inputs, 'AC-05 inputs');
  const exp = trackFixture(expected, 'AC-05 expected_output');
  const count = inp.get<number>('host_count');
  const action = inp.get<string>('action');
  inp.allConsumed();
  expect(action).toBe('select_all');

  const hosts: FixtureHost[] = Array.from({ length: count }, (_, i) => ({
    id: `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`,
    hostname: `host-${String(i + 1).padStart(3, '0')}`,
  }));
  serveHosts(hosts);
  mount();
  fireEvent.click(await screen.findByLabelText('Select all'));

  expect(screen.getByTestId('selection-count').textContent).toBe(exp.get<string>('bar_count_text'));
  expect(screen.getByTestId('selection-limit').textContent).toBe(exp.get<string>('limit_text'));
  const button = screen.getByRole('button', { name: 'Scan selected hosts' });
  expect((button as HTMLButtonElement).disabled).toBe(exp.get<boolean>('scan_selected_disabled'));
  fireEvent.click(button);
  expect(post.mock.calls.length, 'POSTs').toBe(exp.get<number>('post_count'));

  fireEvent.click(screen.getByLabelText('Select host-001'));
  expect(
    !(screen.getByRole('button', { name: 'Scan selected hosts' }) as HTMLButtonElement).disabled,
  ).toBe(exp.get<boolean>('enabled_after_unticking_one'));
  expect(screen.queryByTestId('selection-limit')).toBeNull();
  exp.allConsumed();
  // 101 mounted rows, re-rendered on each tick, take seconds under jsdom on a
  // loaded machine; the default 5 s budget measures the machine, not the page.
}, 30_000);

// @ac AC-06
test('frontend-host-selection-scan/AC-06: a whole-request 403 shows a permission message and no rows', async () => {
  const { inputs, expected } = loadCriterion(
    'host-selection-scan',
    'frontend-host-selection-scan',
    'AC-06',
  );
  const inp = trackFixture(inputs, 'AC-06 inputs');
  const exp = trackFixture(expected, 'AC-06 expected_output');
  const hosts = inp.get<FixtureHost[]>('hosts');
  const ticks = inp.get<string[]>('tick');
  const status = inp.get<number>('response_status');
  inp.allConsumed();

  serveHosts(hosts);
  post.mockImplementation(() =>
    Promise.resolve({
      data: undefined,
      error: {
        error: {
          code: 'authz.permission_denied',
          human_message: 'Permission denied',
          retryable: false,
        },
      },
      response: { ok: false, status },
    }),
  );
  mount();
  await tick(ticks);
  fireEvent.click(screen.getByRole('button', { name: 'Scan selected hosts' }));

  expect((await screen.findByRole('alert')).textContent).toBe(exp.get<string>('message'));
  expect(screen.queryAllByRole('list', { name: 'Scan request results' }).length).toBe(
    exp.get<number>('result_rows'),
  );
  expect(screen.queryAllByRole('button', { name: 'Retry scan request' }).length > 0).toBe(
    exp.get<boolean>('retry_offered'),
  );
  exp.allConsumed();
});

// @ac AC-07
test('frontend-host-selection-scan/AC-07: a ticked host the search hides is neither counted nor sent', async () => {
  const { inputs, expected } = loadCriterion(
    'host-selection-scan',
    'frontend-host-selection-scan',
    'AC-07',
  );
  const inp = trackFixture(inputs, 'AC-07 inputs');
  const exp = trackFixture(expected, 'AC-07 expected_output');
  const hosts = inp.get<FixtureHost[]>('hosts');
  const before = inp.get<string[]>('tick_before_search');
  const q = inp.get<string>('search');
  const after = inp.get<string[]>('tick_after_search');
  inp.allConsumed();

  serveHosts(hosts);
  post.mockImplementation(() => answer207([]));
  mount();
  await tick(before);
  // The page reads the search from the URL on every render; the next tick
  // re-renders it with the narrowed search.
  search = { view: 'table', q };
  await tick(after);

  expect(screen.getByTestId('selection-count').textContent).toBe(exp.get<string>('bar_count_text'));
  fireEvent.click(screen.getByRole('button', { name: 'Scan selected hosts' }));
  await waitFor(() => expect(selectionPosts().length).toBe(1));
  const sent = selectionPosts()[0]!;
  expect(sent.body.host_ids).toEqual(exp.get<string[]>('host_ids'));
  expect(sent.body.host_ids).not.toContain(exp.get<string>('hidden_host_not_sent'));
  exp.allConsumed();
});
