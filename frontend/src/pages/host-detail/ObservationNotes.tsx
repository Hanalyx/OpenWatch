import type { components } from '@/api/schema';

type Observation = components['schemas']['ObservationStatus'] &
  Partial<Pick<components['schemas']['FieldObservationStatus'], 'attempt_origin_status'>>;
export type ObservationAttempts = components['schemas']['ObservationAttempts'];

const REASONS: Record<string, string> = {
  no_profile: 'No approved sudo profile',
  profile_stale: 'Sudo profile needs validation',
  profile_expired: 'Sudo profile expired',
  policy_refused: 'Blocked by protection policy',
  slot_busy: 'Another protected attempt is active',
  admission_expired: 'Admission window expired',
  account_changed: 'Account changed during the read',
  origin_changed: 'Account or endpoint changed',
  protection_unavailable: 'Protection is unavailable',
  not_recorded: 'Outcome could not be recorded',
  execution_not_established: 'Command execution could not be confirmed',
  sudo_password_required: 'Sudo on the host needs a password, and OpenWatch sent none',
  sudo_refused: "Sudo refused OpenWatch's account without a password",
  canceled: 'Read canceled',
  timeout: 'Read timed out',
  deadline_exceeded: 'Read timed out',
  partial: 'Only part of this category was observed',
  failed: 'Read failed',
  transport: 'Connection failed',
  unknown: 'Observation unknown',
};

export function observationReason(reason: string | undefined): string {
  if (!reason) return '';
  return REASONS[reason] ?? `Unrecognized observation reason (${reason})`;
}

export function formatTimeAgo(iso: string): string {
  const then = new Date(iso).getTime();
  if (!Number.isFinite(then)) return 'earlier';
  const mins = Math.max(0, Math.round((Date.now() - then) / 60000));
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

const FIELDS: Record<string, string> = {
  'users.passwd': 'User accounts',
  'users.shadow': 'Password status',
  os_release: 'Operating system',
  uname: 'Kernel',
  memory: 'Memory',
  disk: 'Disk',
  hostname: 'Hostname',
  fqdn: 'Domain name',
  selinux: 'SELinux',
  apparmor: 'AppArmor',
  firewall: 'Firewall',
  groups: 'Groups',
  packages: 'Packages',
  services: 'Services',
  ports: 'Listening ports',
  interfaces: 'Network interfaces',
  interface_stats: 'Interface statistics',
  routes: 'Routes',
  kernel_release: 'Kernel',
  uptime: 'Uptime',
  mountpoints: 'Mounts',
  reboot: 'Reboot status',
};

export function ObservationSummary({
  label,
  observation,
}: {
  label: string;
  observation?: Observation | null;
}) {
  const current =
    observation?.origin_status === 'current' &&
    (observation.attempt_origin_status === undefined ||
      observation.attempt_origin_status === 'current');
  const evaluated = observation?.evaluation === 'evaluated' && current && !observation.reason;
  const status = evaluated
    ? observation.value === true
      ? 'Observed success'
      : observation.value === false
        ? 'Observed failure'
        : 'Observed'
    : observation?.evaluation === 'not_evaluated'
      ? 'Not evaluated'
      : 'Observation unknown';
  const reason =
    observation?.origin_status === 'origin_changed' ||
    observation?.attempt_origin_status === 'origin_changed'
      ? observationReason('origin_changed')
      : observationReason(observation?.reason);
  return (
    <div style={{ color: 'var(--ow-fg-2)', fontSize: 12, marginBlock: 6 }}>
      {label}: {status}. {reason && `${reason}. `}
      {observation?.observed_at
        ? `Last observed ${formatTimeAgo(observation.observed_at)}`
        : 'No observation yet'}
    </div>
  );
}

export function ObservationNotes({
  attempts,
  label,
}: {
  attempts?: ObservationAttempts | null;
  label: string;
}) {
  const entries = Object.entries(attempts ?? {}).filter(
    ([, value]) =>
      value.evaluation !== 'evaluated' ||
      value.origin_status !== 'current' ||
      value.attempt_origin_status !== 'current' ||
      !!value.reason,
  );
  if (entries.length === 0) return null;
  return (
    <details style={{ marginBlock: 10 }}>
      <summary>{label}</summary>
      {entries.map(([key, value]) => (
        <ObservationSummary
          key={key}
          label={FIELDS[key] ?? (key.startsWith('config:') ? `Configuration ${key.slice(7)}` : key)}
          observation={value}
        />
      ))}
    </details>
  );
}
