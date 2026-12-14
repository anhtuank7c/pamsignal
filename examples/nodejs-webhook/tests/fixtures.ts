/**
 * Payload builders shared by store.test.ts and api.test.ts, mirroring the
 * helpers in the Python example's tests/test_store.py.
 *
 * Payload shapes follow docs/alerts.md (Custom webhook, ECS JSON). The
 * scenario used throughout: alice logs in over SSH to web-01, runs sudo to
 * root, su to bob, then logs out; bob runs sudo to root from his own login.
 */

export type Payload = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

export const T0 = Date.UTC(2026, 11, 11, 2, 0, 0);

export function at(seconds: number): string {
  return new Date(T0 + seconds * 1000).toISOString().slice(0, 19) + '+0000';
}

/** Build an ECS payload the way PAMSignal does. */
export function payload(action: string, seconds: number, fields: Record<string, unknown> = {}): Payload {
  const f = { ...fields };
  const take = (key: string, fallback?: unknown): unknown => {
    const v = key in f ? f[key] : fallback;
    delete f[key];
    return v;
  };
  const p: Payload = {
    '@timestamp': at(seconds),
    event: { action, kind: take('kind', 'event') },
    host: { hostname: take('host', 'web-01') },
    pamsignal: {},
  };
  if ('user' in f) p.user = { name: take('user') };
  if ('target' in f) {
    p.user = p.user ?? {};
    p.user.target = { name: take('target') };
  }
  if ('service' in f) p.service = { name: take('service') };
  if ('pid' in f) p.process = { pid: take('pid') };
  if ('ip' in f) p.source = { ip: take('ip'), port: take('port', 0) };
  Object.assign(p.pamsignal, f);
  return p;
}

export function aliceDay(): Payload[] {
  return [
    payload('login_success', 0, { user: 'alice', service: 'sshd', pid: 100, ip: '203.0.113.7', port: 51234, auth_method: 'publickey' }),
    payload('session_opened', 0, { user: 'alice', service: 'sshd', pid: 100 }),
    payload('session_opened', 60, { user: 'root', service: 'sudo', pid: 200, actor: 'alice' }),
    payload('session_closed', 190, { user: 'root', service: 'sudo', pid: 200 }),
    payload('session_opened', 300, { user: 'bob', service: 'su', pid: 300, actor: 'alice' }),
    payload('session_closed', 400, { user: 'bob', service: 'su', pid: 300 }),
    payload('session_closed', 4320, { user: 'alice', service: 'sshd', pid: 100 }),
  ];
}

export function bobSudo(): Payload[] {
  return [
    payload('login_success', 500, { user: 'bob', service: 'sshd', pid: 500, ip: '198.51.100.9' }),
    payload('session_opened', 500, { user: 'bob', service: 'sshd', pid: 500 }),
    payload('session_opened', 510, { user: 'root', service: 'sudo', pid: 510, actor: 'bob' }),
    payload('session_closed', 520, { user: 'root', service: 'sudo', pid: 510 }),
  ];
}

export function scanner(): Payload[] {
  return [
    payload('login_failure', 600, { user: 'oracle', service: 'sshd', ip: '192.0.2.66' }),
    payload('brute_force_detected', 610, { user: 'oracle', ip: '192.0.2.66', kind: 'alert', attempts: 12, window_sec: 300 }),
  ];
}
