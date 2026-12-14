/**
 * Tests for store.ts: normalization, session correlation and timeline
 * queries. Mirrors tests/test_store.py in the Python example, which is the
 * reference for every expected value below.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';

import * as store from '../src/store';
import { Payload, T0, aliceDay, bobSudo, payload, scanner } from './fixtures';

const isPosix = process.platform !== 'win32';

let db: DatabaseSync;

beforeEach(() => {
  db = store.connect(process.env.DB_PATH!);
});

afterEach(() => {
  db.close();
});

function record(...payloads: Payload[]): void {
  for (const p of payloads) store.recordEvent(db, p, new Date(T0 + 3600 * 1000));
}

function sessions(): Record<string, unknown>[] {
  return db.prepare('SELECT * FROM sessions ORDER BY id').all();
}

const sorted = (xs: string[]): string[] => [...xs].sort();

// =============================================================================
// Schema
// =============================================================================

describe('schema', () => {
  it('sets user_version 2, WAL and foreign keys', () => {
    expect(db.prepare('PRAGMA user_version').get()).toEqual({ user_version: 2 });
    expect(db.prepare('PRAGMA journal_mode').get()).toEqual({ journal_mode: 'wal' });
    expect(db.prepare('PRAGMA foreign_keys').get()).toEqual({ foreign_keys: 1 });
    expect(db.prepare('PRAGMA busy_timeout').get()).toEqual({ timeout: 5000 });
  });

  it('creates the same tables and indexes as the Python store', () => {
    const names = db
      .prepare("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name")
      .all()
      .map((r) => `${r.type}:${r.name}`);
    expect(names).toEqual([
      'table:events',
      'index:events_event_id',
      'index:events_host',
      'index:events_key',
      'index:events_principal',
      'index:events_stream',
      'index:events_target',
      'index:events_ts',
      'index:events_user',
      'table:sessions',
      'index:sessions_key',
      'index:sessions_principal',
      'index:sessions_user',
    ]);
  });

  it('reopens an existing store without changes', () => {
    record(...aliceDay());
    store.connect(process.env.DB_PATH!).close();
    expect(db.prepare('SELECT COUNT(*) AS n FROM events').get()).toEqual({ n: 7 });
  });
});

// =============================================================================
// Normalization
// =============================================================================

describe('normalize', () => {
  const T0_DATE = new Date(T0);

  it('flattens a login payload', () => {
    const row = store.normalize(
      payload('login_success', 0, { user: 'alice', service: 'sshd', pid: 100, ip: '203.0.113.7', port: 51234, auth_method: 'publickey' }),
      T0_DATE,
    );
    expect(row.ts).toBe('2026-12-11T02:00:00Z');
    expect(row.host).toBe('web-01');
    expect(row.action).toBe('login_success');
    expect(row.user_name).toBe('alice');
    expect(row.principal).toBe('alice');
    expect(row.source_ip).toBe('203.0.113.7');
    expect(row.source_port).toBe(51234);
    expect(row.pid).toBe(100);
    expect(row.auth_method).toBe('publickey');
  });

  it('makes the actor the principal', () => {
    const row = store.normalize(payload('session_opened', 0, { user: 'root', service: 'sudo', actor: 'alice' }), T0_DATE);
    expect(row.user_name).toBe('root');
    expect(row.actor).toBe('alice');
    expect(row.principal).toBe('alice');
  });

  it('keeps the target of a local brute force', () => {
    const row = store.normalize(
      payload('brute_force_detected', 0, { user: 'alice', target: 'root', service: 'sudo' }),
      T0_DATE,
    );
    expect(row.principal).toBe('alice');
    expect(row.target_user).toBe('root');
  });

  it('converts a timestamp offset to UTC', () => {
    const p = payload('login_success', 0, { user: 'a' });
    p['@timestamp'] = '2026-12-11T09:00:00+0700';
    expect(store.normalize(p, T0_DATE).ts).toBe('2026-12-11T02:00:00Z');
  });

  it.each([
    ['2026-12-11T09:00:00+07:00', '2026-12-11T02:00:00Z'],
    ['2026-12-11T02:00:00.999999Z', '2026-12-11T02:00:00Z'],
    ['2026-12-11t02:00:00+0000', '2026-12-11T02:00:00Z'],
    ['2026-12-1T2:0:0+0000', '2026-12-01T02:00:00Z'],
  ])('accepts the strptime variant %p', (ts, expected) => {
    const p = payload('login_success', 0, { user: 'a' });
    p['@timestamp'] = ts;
    expect(store.normalize(p, T0_DATE).ts).toBe(expected);
  });

  it.each([null, '', 'yesterday', 12345, 'x'.repeat(100), '2026-02-30T00:00:00+0000', '2026-12-11T02:00:60+0000', '2026-12-11T02:00:00+2400', '2026-12-11T02:00:00'])(
    'falls back to the receive time for bad timestamp %p',
    (bad) => {
      const p = payload('login_success', 0, { user: 'a' });
      p['@timestamp'] = bad;
      expect(store.normalize(p, new Date(T0 + 5 * 60 * 1000)).ts).toBe('2026-12-11T02:05:00Z');
    },
  );

  it('replaces control characters', () => {
    const row = store.normalize(payload('login_success', 0, { user: 'admin\nFAKE\x1b[31m\x7f' }), T0_DATE);
    expect(row.user_name).toBe('admin?FAKE?[31m?');
  });

  it('caps long values', () => {
    const row = store.normalize(payload('login_success', 0, { user: 'A'.repeat(5000) }), T0_DATE);
    expect(row.user_name).toHaveLength(store.MAX_TEXT);
  });

  it('counts the cap in code points like Python', () => {
    const row = store.normalize(payload('login_success', 0, { user: '\u{1F525}'.repeat(300) }), T0_DATE);
    expect(Array.from(row.user_name!)).toHaveLength(store.MAX_TEXT);
  });

  it('turns wrong types into null', () => {
    const p = {
      event: 'not-an-object',
      host: ['web-01'],
      user: { name: { nested: 1 } },
      process: { pid: '100' },
      source: { ip: '', port: true },
      pamsignal: null,
    };
    const row = store.normalize(p, T0_DATE);
    expect(row.action).toBe('(unknown)');
    expect(row.host).toBe('(unknown)');
    expect(row.user_name).toBeNull();
    expect(row.pid).toBeNull();
    expect(row.source_ip).toBeNull();
    expect(row.source_port).toBeNull();
  });

  it('accepts integers only for integer columns', () => {
    const p = payload('brute_force_detected', 0, { attempts: 1.5, failures: false, window_sec: 300 });
    p.event.severity = '3';
    const row = store.normalize(p, T0_DATE);
    expect(row.attempts).toBeNull();
    expect(row.failures).toBeNull();
    expect(row.window_sec).toBe(300);
    expect(row.severity).toBeNull();
  });

  it('stores numbers as text where a string is expected', () => {
    const p = payload('login_success', 0, { user: 1001 });
    expect(store.normalize(p, T0_DATE).user_name).toBe('1001');
  });

  it('keeps the raw payload', () => {
    expect(store.normalize(payload('test_alert', 0), T0_DATE).raw).toContain('"test_alert"');
  });

  it('ignores inherited properties', () => {
    const p = JSON.parse('{"event":{"action":"x"},"pamsignal":{},"__proto__":{"host":{"hostname":"evil"}}}');
    expect(store.normalize(p, T0_DATE).host).toBe('(unknown)');
  });
});

describe('cleanText', () => {
  it.each([
    [null, null],
    [undefined, null],
    ['', null],
    [true, null],
    [{ a: 1 }, null],
    [['a'], null],
    ['alice', 'alice'],
    [42, '42'],
    ['a\x00b', 'a?b'],
  ])('cleanText(%p) is %p', (input, expected) => {
    expect(store.cleanText(input)).toBe(expected);
  });
});

// =============================================================================
// Session correlation
// =============================================================================

describe('sessions', () => {
  it('turns an ssh login into one session with its source', () => {
    record(...aliceDay());
    const ssh = sessions()[0];
    expect(ssh.service).toBe('sshd');
    expect(ssh.principal).toBe('alice');
    expect(ssh.source_ip).toBe('203.0.113.7');
    expect(ssh.source_port).toBe(51234);
    expect(ssh.auth_method).toBe('publickey');
    expect(ssh.opened_at).toBe('2026-12-11T02:00:00Z');
    expect(ssh.closed_at).toBe('2026-12-11T03:12:00Z');
  });

  it('nests sudo and su under the login', () => {
    record(...aliceDay());
    const [ssh, sudo, su] = sessions();
    expect(sudo.parent_id).toBe(ssh.id);
    expect(su.parent_id).toBe(ssh.id);
    expect(sudo.principal).toBe('alice');
    expect(sudo.user_name).toBe('root');
    expect(sudo.closed_at).toBe('2026-12-11T02:03:10Z');
  });

  it('files the close event under the actor', () => {
    record(...aliceDay());
    const close = db
      .prepare("SELECT principal FROM events WHERE action = 'session_closed' AND service = 'sudo'")
      .get();
    expect(close?.principal).toBe('alice');
  });

  it('merges a close that arrives before its open', () => {
    // Two curl processes race: the close alert lands first.
    record(
      payload('session_closed', 1, { user: 'root', service: 'sudo', pid: 200 }),
      payload('session_opened', 0, { user: 'root', service: 'sudo', pid: 200, actor: 'alice' }),
    );
    const rows = sessions();
    expect(rows).toHaveLength(1);
    expect(rows[0].opened_at).toBe('2026-12-11T02:00:00Z');
    expect(rows[0].closed_at).toBe('2026-12-11T02:00:01Z');
    expect(rows[0].principal).toBe('alice');
    const principals = new Set(db.prepare('SELECT principal FROM events').all().map((r) => r.principal));
    expect([...principals]).toEqual(['alice']);
  });

  it('gives a session the source of a login alert that arrives after it', () => {
    record(
      payload('session_opened', 0, { user: 'alice', service: 'sshd', pid: 100 }),
      payload('login_success', 0, { user: 'alice', service: 'sshd', pid: 100, ip: '203.0.113.7', auth_method: 'password' }),
    );
    expect(sessions()[0].source_ip).toBe('203.0.113.7');
    const linked = db.prepare("SELECT session_id FROM events WHERE action = 'login_success'").get();
    expect(linked?.session_id).toBe(sessions()[0].id);
  });

  it('does not link a login far from the session', () => {
    record(
      payload('login_success', 0, { user: 'alice', service: 'sshd', pid: 100, ip: '1.2.3.4' }),
      payload('session_opened', 3600, { user: 'alice', service: 'sshd', pid: 100 }),
    );
    expect(sessions()[0].source_ip).toBeNull();
  });

  it('closes the newest session on pid reuse', () => {
    record(
      payload('session_opened', 0, { user: 'root', service: 'sudo', pid: 200, actor: 'alice' }),
      payload('session_closed', 10, { user: 'root', service: 'sudo', pid: 200 }),
      payload('session_opened', 100, { user: 'root', service: 'sudo', pid: 200, actor: 'bob' }),
      payload('session_closed', 110, { user: 'root', service: 'sudo', pid: 200 }),
    );
    const [first, second] = sessions();
    expect([first.principal, first.closed_at]).toEqual(['alice', '2026-12-11T02:00:10Z']);
    expect([second.principal, second.closed_at]).toEqual(['bob', '2026-12-11T02:01:50Z']);
  });

  it('keeps sessions on different hosts apart', () => {
    record(
      payload('session_opened', 0, { user: 'alice', service: 'sshd', pid: 100, host: 'web-01' }),
      payload('session_closed', 10, { user: 'alice', service: 'sshd', pid: 100, host: 'db-01' }),
    );
    const [web, dbHost] = sessions();
    expect(web.closed_at).toBeNull();
    expect(dbHost.opened_at).toBeNull();
    expect(dbHost.host).toBe('db-01');
  });

  it('gives sudo without an actor no parent', () => {
    record(
      payload('session_opened', 0, { user: 'alice', service: 'sshd', pid: 100 }),
      payload('session_opened', 5, { user: 'root', service: 'sudo', pid: 200 }),
    );
    expect(sessions()[1].parent_id).toBeNull();
  });

  it('gives sudo after logout no parent', () => {
    record(
      payload('session_opened', 0, { user: 'alice', service: 'sshd', pid: 100 }),
      payload('session_closed', 10, { user: 'alice', service: 'sshd', pid: 100 }),
      payload('session_opened', 20, { user: 'root', service: 'sudo', pid: 200, actor: 'alice' }),
    );
    expect(sessions()[1].parent_id).toBeNull();
  });

  it('stores an event without pid unlinked', () => {
    record(payload('session_closed', 0, { user: 'alice', service: 'sshd' }));
    expect(db.prepare('SELECT COUNT(*) AS n FROM events').get()).toEqual({ n: 1 });
  });

  it('rolls back a failed event completely', () => {
    const p = payload('login_success', 0, { user: 'alice', service: 'sshd', pid: 100 });
    // Year 1 puts the 2-minute link window before year 1: Python raises
    // OverflowError there; either way nothing may be left behind.
    p['@timestamp'] = '0001-01-01T00:00:30+0000';
    expect(() => record(p)).toThrow();
    expect(db.prepare('SELECT COUNT(*) AS n FROM events').get()).toEqual({ n: 0 });
    record(payload('login_success', 0, { user: 'alice' }));
    expect(db.prepare('SELECT COUNT(*) AS n FROM events').get()).toEqual({ n: 1 });
  });
});

// =============================================================================
// Queries
// =============================================================================

describe('queries', () => {
  it('lists alice only her events', () => {
    record(...aliceDay(), ...bobSudo());
    const events = store.queryEvents(db, 'alice');
    expect(events).toHaveLength(7);
    expect(events.every((e) => e.principal === 'alice')).toBe(true);
    const ts = events.map((e) => e.ts as string);
    expect(ts).toEqual(sorted(ts));
    expect(events[0]).not.toHaveProperty('raw');
  });

  it('shows every way into root', () => {
    record(...aliceDay(), ...bobSudo());
    const actors = store.queryEvents(db, 'root').map((e) => `${e.action}/${e.principal}`);
    expect(actors).toContain('session_opened/alice');
    expect(actors).toContain('session_opened/bob');
  });

  it('respects host and window', () => {
    record(...aliceDay());
    record(payload('login_success', 50, { user: 'alice', service: 'sshd', host: 'db-01' }));
    expect(new Set(store.queryEvents(db, 'alice', { host: 'db-01' }).map((e) => e.host))).toEqual(new Set(['db-01']));
    const window = store.queryEvents(db, 'alice', { since: '2026-12-11T02:01:00Z', until: '2026-12-11T02:06:00Z' });
    expect(window.map((e) => e.action)).toEqual(['session_opened', 'session_closed', 'session_opened']);
  });

  it('limits events', () => {
    record(...aliceDay());
    expect(store.queryEvents(db, 'alice', { limit: 2 })).toHaveLength(2);
  });

  it('gives a close event its session start', () => {
    record(...aliceDay());
    const close = store.queryEvents(db, 'alice').filter((e) => e.action === 'session_closed');
    expect(close[0].session_opened_at).toBe('2026-12-11T02:01:00Z');
  });

  it('lists the sessions of alice', () => {
    record(...aliceDay(), ...bobSudo());
    const rows = store.querySessions(db, 'alice');
    expect(rows.map((r) => [r.service, r.user_name])).toEqual([
      ['sshd', 'alice'],
      ['sudo', 'root'],
      ['su', 'bob'],
    ]);
  });

  it('includes a long login that overlaps the window', () => {
    record(...aliceDay());
    const rows = store.querySessions(db, 'alice', { since: '2026-12-11T03:00:00Z' });
    expect(rows.map((r) => r.service)).toEqual(['sshd']);
  });

  it('skips accounts seen only in failures', () => {
    record(...aliceDay(), ...bobSudo(), ...scanner());
    const users = Object.fromEntries(store.queryUsers(db).map((u) => [u.user, u]));
    expect(sorted(Object.keys(users))).toEqual(['alice', 'bob']);
    expect(users.alice.sudo).toBe(1);
    expect(users.alice.su).toBe(1);
    expect(users.alice.logins).toBe(1);
    expect(users.bob.hosts).toEqual(['web-01']);
    expect(users.bob.alerts).toBe(0);
  });

  it('counts zero, not null', () => {
    // PAMSignal always sends event.kind; a hand-made payload may not.
    record({ event: { action: 'login_success' }, user: { name: 'eve' } });
    const [eve] = store.queryUsers(db);
    expect([eve.logins, eve.alerts, eve.sudo, eve.su]).toEqual([1, 0, 0, 0]);
  });

  it('lists scanned names with includeFailedOnly', () => {
    record(...aliceDay(), ...scanner());
    const users = Object.fromEntries(store.queryUsers(db, { includeFailedOnly: true }).map((u) => [u.user, u]));
    expect(users.oracle.failures).toBe(1);
    expect(users.oracle.alerts).toBe(1);
  });

  it('lists hosts', () => {
    record(...aliceDay(), payload('test_alert', 0, { host: 'db-01' }));
    expect(store.queryHosts(db).map((h) => h.host)).toEqual(['db-01', 'web-01']);
  });

  it('binds the user value as a parameter', () => {
    record(...aliceDay());
    expect(store.queryEvents(db, "' OR 1=1 --")).toEqual([]);
  });

  it('keeps open sessions when pruning', () => {
    record(
      payload('session_opened', 0, { user: 'alice', service: 'sshd', pid: 100 }),
      payload('session_opened', 10, { user: 'root', service: 'sudo', pid: 200, actor: 'alice' }),
      payload('session_closed', 20, { user: 'root', service: 'sudo', pid: 200 }),
    );
    expect(store.prune(db, '2026-12-11T03:00:00Z')).toEqual([3, 1]);
    expect(sessions().map((s) => s.service)).toEqual(['sshd']);
  });
});

// =============================================================================
// Time parsing
// =============================================================================

describe('parseWhen', () => {
  const NOW = new Date(T0);
  const fmt = (d: Date): string => store.formatTs(d.getTime());

  it.each([
    ['now', '2026-12-11T02:00:00Z'],
    ['90m', '2026-12-11T00:30:00Z'],
    ['12h', '2026-12-10T14:00:00Z'],
    ['7d', '2026-12-04T02:00:00Z'],
    ['2w', '2026-11-27T02:00:00Z'],
    ['2026-11-24T09:00+07:00', '2026-11-24T02:00:00Z'],
    ['2026-11-24T09:00:00Z', '2026-11-24T09:00:00Z'],
    ['2026-11-24T09:00z', '2026-11-24T09:00:00Z'],
    ['2026-11-24T09:00:00.5-03', '2026-11-24T12:00:00Z'],
    ['20261124T0900+0000', '2026-11-24T09:00:00Z'],
    ['2026-W48-1T00:00Z', '2026-11-23T00:00:00Z'],
  ])('parses %p', (text, expected) => {
    expect(store.parseWhen(text, NOW)).toBe(expected);
  });

  it('reads a naive time as local time', () => {
    expect(store.parseWhen('2026-11-24 09:00', NOW)).toBe(fmt(new Date(2026, 10, 24, 9, 0)));
    expect(store.parseWhen('2026-11-24', NOW)).toBe(fmt(new Date(2026, 10, 24)));
  });

  it('takes today as local midnight', () => {
    const offsetMs = -NOW.getTimezoneOffset() * 60000;
    const local = T0 + offsetMs;
    const midnight = local - (local % 86400000) - offsetMs;
    expect(store.parseWhen('today', NOW)).toBe(store.formatTs(midnight));
    expect(store.parseWhen('yesterday', NOW)).toBe(store.formatTs(midnight - 86400000));
  });

  it.each(['', 'Z', 'soon', '7 days', '-1d', '1y', '2026-13-01', '2026-11-24T', '2026-11-24T24:00', '2026-11-24T09:00+24:00', '999999w'])(
    'rejects %p',
    (bad) => {
      expect(() => store.parseWhen(bad, NOW)).toThrow(store.ValueError);
    },
  );
});

// =============================================================================
// File safety
// =============================================================================

(isPosix ? it : it.skip)('creates a new database owner-only (0600)', () => {
  const file = path.join(path.dirname(process.env.DB_PATH!), 'fresh.db');
  store.connect(file).close();
  expect(fs.statSync(file).mode & 0o777).toBe(0o600);
});

(isPosix ? it : it.skip)('refuses a symlink as the database', () => {
  const dir = path.dirname(process.env.DB_PATH!);
  const target = path.join(dir, 'elsewhere.db');
  const link = path.join(dir, 'link.db');
  fs.symlinkSync(target, link);
  expect(() => store.connect(link)).toThrow(/symlink/);
  expect(fs.existsSync(target)).toBe(false);
});

// =============================================================================
// Fleet-wide views
// =============================================================================

describe('fleet queries', () => {
  it('pages the feed newest first', () => {
    record(...aliceDay(), ...bobSudo());
    const [page1, cursor] = store.queryFeed(db, { limit: 4 });
    expect(page1).toHaveLength(4);
    expect(cursor).toBeTruthy();
    const ts = page1.map((e) => e.ts as string);
    expect(ts).toEqual(sorted(ts).reverse());
    const [page2, cursor2] = store.queryFeed(db, { limit: 4, cursor });
    const [page3, cursor3] = store.queryFeed(db, { limit: 4, cursor: cursor2 });
    const ids = [...page1, ...page2, ...page3].map((e) => e.id);
    expect(new Set(ids).size).toBe(11);
    expect(ids).toHaveLength(11);
    expect(cursor3).toBeNull();
  });

  it('pages through equal timestamps', () => {
    record(...[0, 1, 2, 3, 4].map((i) => payload('login_failure', 0, { user: `u${i}`, ip: '192.0.2.1' })));
    const seen: string[] = [];
    let cursor: string | null = null;
    for (;;) {
      const [page, next]: [Record<string, unknown>[], string | null] = store.queryFeed(db, { limit: 2, cursor });
      seen.push(...page.map((e) => e.user_name as string));
      cursor = next;
      if (!cursor) break;
    }
    expect(sorted(seen)).toEqual(['u0', 'u1', 'u2', 'u3', 'u4']);
  });

  it.each(['x', '2026-12-11T02:00:00Z', '2026-12-11T02:00:00Z|x', '1|2', '2026-12-11T02:00:00Z|9999999999999999999'])(
    'rejects the bad cursor %p',
    (bad) => {
      expect(() => store.queryFeed(db, { cursor: bad })).toThrow(store.ValueError);
    },
  );

  it('filters the feed', () => {
    record(...aliceDay(), ...bobSudo(), ...scanner());
    expect(store.queryFeed(db, { kind: 'alert' })[0].map((e) => e.action)).toEqual(['brute_force_detected']);
    expect(new Set(store.queryFeed(db, { ip: '192.0.2.66' })[0].map((e) => e.user_name))).toEqual(new Set(['oracle']));
    const sudo = store.queryFeed(db, { actions: ['session_opened'], user: 'root' })[0];
    expect(new Set(sudo.map((e) => e.principal))).toEqual(new Set(['alice', 'bob']));
    expect(store.queryFeed(db, { host: 'db-01' })[0]).toEqual([]);
    const su = store.queryFeed(db, { services: ['su', 'nope'] })[0];
    expect(new Set(su.map((e) => e.service))).toEqual(new Set(['su']));
  });

  it('returns one event with its parsed raw payload', () => {
    record(...scanner());
    const feed = store.queryFeed(db)[0];
    const first = feed[feed.length - 1];
    const event = store.getEvent(db, first.id as number)!;
    expect((event.raw as Payload).event.action).toBe('login_failure');
    expect(store.getEvent(db, 99999)).toBeNull();
  });

  it('lists open sessions whatever the window', () => {
    record(...aliceDay(), payload('session_opened', 5000, { user: 'carol', service: 'sshd', pid: 900 }));
    const rows = store.querySessionList(db, { openOnly: true, since: '2030-01-01T00:00:00Z' });
    expect(rows.map((r) => r.principal)).toEqual(['carol']);
    expect(store.queryHosts(db)[0].open_sessions).toBe(1);
  });

  it('lists sessions newest first', () => {
    record(...aliceDay(), ...bobSudo());
    expect(store.querySessionList(db, { user: 'root' }).map((r) => r.principal)).toEqual(['bob', 'alice']);
    expect(store.querySessionList(db, { services: ['su'] }).map((r) => r.user_name)).toEqual(['bob']);
  });

  it('computes stats', () => {
    record(...aliceDay(), ...bobSudo(), ...scanner());
    const stats = store.queryStats(db);
    const t = stats.totals as Record<string, number>;
    expect([t.logins, t.failures, t.sudo, t.su, t.alerts]).toEqual([2, 1, 2, 1, 1]);
    expect(t.hosts).toBe(1);
    expect(t.open_sessions).toBe(1); // bob is still logged in
    expect((stats.series as Record<string, unknown>[]).map((b) => b.t)).toEqual([
      '2026-12-11T02:00:00Z',
      '2026-12-11T03:00:00Z',
    ]);
    expect((stats.top_failed_sources as Record<string, unknown>[])[0].ip).toBe('192.0.2.66');
    const day = store.queryStats(db, { bucket: 'day' });
    expect((day.series as Record<string, unknown>[]).map((b) => b.t)).toEqual(['2026-12-11T00:00:00Z']);
    expect(() => store.queryStats(db, { bucket: 'week' })).toThrow(store.ValueError);
  });

  it('computes stats on an empty store', () => {
    const stats = store.queryStats(db);
    const t = stats.totals as Record<string, number>;
    expect(t.events).toBe(0);
    expect(t.logins).toBe(0);
    expect(stats.series).toEqual([]);
    expect(stats.top_failed_sources).toEqual([]);
  });

  it('lists sources', () => {
    record(...aliceDay(), ...scanner());
    record(payload('login_failure', 700, { user: 'admin', ip: '192.0.2.66' }));
    const byIp = Object.fromEntries(store.querySources(db).map((s) => [s.ip, s]));
    expect(byIp['192.0.2.66'].accounts).toEqual(['admin', 'oracle']);
    expect(byIp['192.0.2.66'].failures).toBe(2);
    expect(byIp['203.0.113.7'].logins).toBe(1);
    expect(store.querySources(db, { user: 'alice' }).map((s) => s.ip)).toEqual(['203.0.113.7']);
  });

  it('reports health', () => {
    expect(store.health(db).events).toBe(0);
    record(...scanner());
    const h = store.health(db);
    expect(h.events).toBe(2);
    expect(h.last_event).toBe('2026-12-11T02:10:10Z');
  });

  it('reads integers beyond 2^53 written by another implementation', () => {
    record(payload('login_success', 0, { user: 'alice', service: 'sshd', pid: 100 }));
    db.exec('UPDATE events SET pid = 9223372036854775807');
    const [event] = store.queryEvents(db, 'alice');
    expect(JSON.stringify({ pid: event.pid })).toBe('{"pid":9223372036854775807}');
  });
});
