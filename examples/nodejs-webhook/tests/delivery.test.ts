/**
 * Delivery completeness: dedupe on event.id, sequence gaps, heartbeats.
 * Mirrors tests/test_delivery.py in the Python example.
 *
 * With `webhook_delivery = journal` PAMSignal delivers at least once and
 * numbers every event within its stream (one daemon start); heartbeats carry
 * the last number handed out. See docs/alerts.md, "Reliable delivery".
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import request from 'supertest';

import app from '../src/app';
import * as store from '../src/store';
import { Payload, T0, payload } from './fixtures';

const STREAM = '5f0c3e2a9b8d4c1e8f7a6b5c4d3e9a21';
const OTHER = '0b4c2f1e9a8d4c7b6e5f4a3b2c1d0e9f';
const SECRET = 'test-secret';
const API_TOKEN = 'api-token';

/** A login_failure as the journal forwarder sends it. */
function numbered(seq: number, host = 'web-01', stream = STREAM): Payload {
  const p = payload('login_failure', seq, { user: 'root', ip: '203.0.113.9', host });
  p.event.id = `${stream.slice(0, 8)}-${seq.toString(16).padStart(16, '0')}`;
  p.event.sequence = seq;
  p.pamsignal.stream = stream;
  return p;
}

function heartbeat(seconds: number, last: number, host = 'web-01', stream = STREAM): Payload {
  const p = payload('heartbeat', seconds, { kind: 'state', host });
  p.event.id = `${stream}-hb-${seconds.toString(16).padStart(16, '0')}`;
  Object.assign(p.pamsignal, { stream, last_sequence: last, heartbeat_sec: 300 });
  return p;
}

const minutesAfter = (minutes: number): Date => new Date(T0 + minutes * 60 * 1000);

let db: DatabaseSync;

beforeEach(() => {
  db = store.connect(process.env.DB_PATH!);
});

afterEach(() => {
  db.close();
});

function put(p: Payload, minutes = 60): store.StoreResult {
  return store.storeEvent(db, p, minutesAfter(minutes));
}

function count(table: string): number {
  return Number((db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n);
}

const ts = (seconds: number): string => store.formatTs(T0 + seconds * 1000);

describe('dedupe', () => {
  it('stores a copy with the same event.id once', () => {
    const first = put(numbered(1));
    const again = put(numbered(1));
    expect(first.duplicate).toBe(false);
    expect(again).toEqual({ ...first, duplicate: true });
    expect(count('events')).toBe(1);
  });

  it('stores the same event.id from another host', () => {
    put(numbered(1));
    expect(put(numbered(1, 'db-01')).duplicate).toBe(false);
    expect(count('events')).toBe(2);
  });

  it('never dedupes an event without an id', () => {
    const p = payload('login_success', 0, { user: 'alice' });
    put(p);
    expect(put(p).duplicate).toBe(false);
    expect(count('events')).toBe(2);
  });

  it('does not touch sessions for a duplicate', () => {
    const p = payload('session_opened', 0, { user: 'alice', service: 'sshd', pid: 7 });
    p.event.id = 'abc-0001';
    put(p);
    put(p);
    expect(count('sessions')).toBe(1);
  });

  it('cleans the new columns', () => {
    const p = numbered(3);
    p.event.id = 'id\x1b[31m' + 'x'.repeat(400);
    p.event.sequence = 0; // sequences start at 1
    p.pamsignal.stream = { not: 'text' };
    const row = db
      .prepare('SELECT event_id, stream, sequence FROM events WHERE id = ?')
      .get(put(p).id) as Record<string, unknown>;
    expect((row.event_id as string).startsWith('id?[31m')).toBe(true);
    expect((row.event_id as string).length).toBe(store.MAX_TEXT);
    expect(row.stream).toBeNull();
    expect(row.sequence).toBeNull();
  });
});

describe('gaps as events arrive', () => {
  it('reports a skipped sequence', () => {
    put(numbered(1));
    put(numbered(2));
    const result = put(numbered(5));
    expect([result.missing, result.first_missing]).toEqual([2, 3]);
    expect(put(numbered(6)).missing).toBe(0);
  });

  it('reports a heartbeat beyond the highest sequence', () => {
    put(numbered(1));
    const result = put(heartbeat(100, 4));
    expect([result.missing, result.first_missing]).toEqual([3, 2]);
    expect(put(heartbeat(400, 1)).missing).toBe(0);
  });

  it('reports nothing for a stream without sequences', () => {
    // webhook_delivery = direct: heartbeats carry last_sequence, events no
    // sequence, so nothing can be counted.
    put(payload('login_failure', 1, { user: 'root' }));
    expect(put(heartbeat(100, 40)).missing).toBe(0);
    expect(store.queryGaps(db)).toEqual([]);
    expect(store.queryStreams(db)[0].missing).toBe(0);
  });

  it('does not count the first event of a stream as a gap', () => {
    // The receiver may have started after the daemon.
    expect(put(numbered(40)).missing).toBe(0);
  });
});

describe('streams and gaps when asked', () => {
  it('counts received and missing numbers', () => {
    for (const seq of [1, 2, 5, 6]) put(numbered(seq));
    put(heartbeat(100, 8));
    const [s, ...rest] = store.queryStreams(db, { now: minutesAfter(61) });
    expect(rest).toEqual([]);
    expect(s.stream).toBe(STREAM);
    expect([s.received, s.min_sequence, s.max_sequence]).toEqual([4, 1, 6]);
    expect(s.announced_sequence).toBe(8);
    expect(s.missing).toBe(4); // 3, 4, and 7, 8 at the tail
    expect(s.heartbeat_sec).toBe(300);
    expect(s.current).toBe(true);
    expect(s.heartbeat_overdue).toBe(false);
  });

  it('lists holes and the tail', () => {
    for (const seq of [1, 2, 5, 6]) put(numbered(seq));
    put(heartbeat(100, 8));
    const gaps = store.queryGaps(db);
    expect(gaps.map((g) => [g.kind, g.first_sequence, g.last_sequence, g.missing])).toEqual([
      ['hole', 3, 4, 2],
      ['tail', 7, 8, 2],
    ]);
    expect([gaps[0].after, gaps[0].before]).toEqual([ts(2), ts(5)]);
    expect([gaps[1].after, gaps[1].before]).toEqual([ts(6), ts(100)]);
  });

  it('closes a hole when the late copy arrives', () => {
    for (const seq of [1, 3]) put(numbered(seq));
    expect(store.queryGaps(db)).toHaveLength(1);
    put(numbered(2));
    expect(store.queryGaps(db)).toEqual([]);
    expect(store.queryStreams(db)[0].missing).toBe(0);
  });

  it('starts a new stream after a restart', () => {
    for (const seq of [1, 2]) put(numbered(seq), 60);
    for (const seq of [1, 3]) put(numbered(seq, 'web-01', OTHER), 90);
    const streams = store.queryStreams(db, { host: 'web-01' });
    expect(streams.map((s) => [s.stream, s.current, s.missing])).toEqual([
      [STREAM, false, 0],
      [OTHER, true, 1],
    ]);
    expect(store.queryGaps(db).map((g) => g.stream)).toEqual([OTHER]);
    expect(store.queryGaps(db, { stream: STREAM })).toEqual([]);
  });

  it('marks only the current stream overdue', () => {
    put(heartbeat(0, 0), 0);
    const [late] = store.queryStreams(db, { now: new Date(T0 + (2 * 300 + 1) * 1000) });
    expect(late.heartbeat_overdue).toBe(true);
    const [onTime] = store.queryStreams(db, { now: new Date(T0 + 600 * 1000) });
    expect(onTime.heartbeat_overdue).toBe(false);
  });

  it('filters and limits gaps', () => {
    for (const seq of [1, 3, 5, 7]) put(numbered(seq));
    put(numbered(1, 'db-01'));
    put(numbered(9, 'db-01'));
    expect(store.queryGaps(db)).toHaveLength(4);
    expect(store.queryGaps(db, { limit: 2 })).toHaveLength(2);
    expect(store.queryGaps(db, { host: 'db-01' }).map((g) => g.host)).toEqual(['db-01']);
  });
});

describe('schema upgrade', () => {
  it('upgrades a version 1 file in place', () => {
    const file = path.join(path.dirname(process.env.DB_PATH!), 'old.db');
    const schema = (
      db.prepare("SELECT sql FROM sqlite_master WHERE name = 'events'").get() as { sql: string }
    ).sql;
    expect(fs.existsSync(file)).toBe(false);

    let v1 = schema;
    for (const [name, kind] of store.V2_COLUMNS) {
      const column = new RegExp(`,\\s*${name}\\s+${kind}`);
      expect(v1).toMatch(column);
      v1 = v1.replace(column, '');
    }
    const sessions = (
      db.prepare("SELECT sql FROM sqlite_master WHERE name = 'sessions'").get() as { sql: string }
    ).sql;
    const old = new DatabaseSync(file);
    old.exec(sessions);
    old.exec(v1);
    old.exec(
      "INSERT INTO events (ts, received_at, host, action, raw) " +
        "VALUES ('2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'web-01', 'x', '{}')",
    );
    old.exec('PRAGMA user_version = 1');
    old.close();

    const upgraded = store.connect(file);
    try {
      expect(upgraded.prepare('PRAGMA user_version').get()).toEqual({ user_version: 2 });
      expect(upgraded.prepare('SELECT event_id FROM events').get()).toEqual({ event_id: null });
      store.storeEvent(upgraded, numbered(1));
      expect(store.storeEvent(upgraded, numbered(1)).duplicate).toBe(true);
    } finally {
      upgraded.close();
    }
  });
});

describe('webhook and API', () => {
  beforeAll(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterAll(() => {
    jest.restoreAllMocks();
    delete process.env.WEBHOOK_SECRET;
  });

  beforeEach(() => {
    process.env.WEBHOOK_SECRET = SECRET;
    process.env.API_TOKEN = API_TOKEN;
  });

  const post = (body: unknown) =>
    request(app).post('/webhook/pamsignal').set('Authorization', `Bearer ${SECRET}`).send(body as object);
  const get = (url: string, token = API_TOKEN) =>
    request(app).get(url).set('Authorization', `Bearer ${token}`);

  it('acknowledges a duplicate', async () => {
    expect((await post(numbered(1))).body.message).toBe('Event received');
    const response = await post(numbered(1));
    expect(response.status).toBe(200);
    expect(response.body.message).toBe('Duplicate ignored');
  });

  it('serves streams and gaps', async () => {
    for (const seq of [1, 4]) await post(numbered(seq));
    await post(numbered(1, 'db-01'));
    const streams = (await get('/api/streams?host=web-01')).body.streams;
    expect(streams.map((s: Payload) => [s.host, s.missing])).toEqual([['web-01', 2]]);
    const gaps = (await get('/api/gaps')).body.gaps;
    expect(gaps.map((g: Payload) => [g.host, g.first_sequence, g.last_sequence])).toEqual([
      ['web-01', 2, 3],
    ]);
    expect((await get('/api/gaps?host=db-01')).body).toEqual({ gaps: [] });
    expect((await get('/api/gaps?limit=x')).status).toBe(400);
    expect((await get('/api/streams', 'wrong')).status).toBe(401);
  });

  it('adds the new fields to events', async () => {
    await post(numbered(1));
    const [event] = (await get('/api/events')).body.events;
    expect(event.event_id).toBe(numbered(1).event.id);
    expect([event.stream, event.sequence]).toEqual([STREAM, 1]);
  });
});
