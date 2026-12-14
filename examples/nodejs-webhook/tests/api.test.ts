/**
 * Tests for event storage on the webhook path and the read-only /api/
 * routes. Mirrors tests/test_api.py in the Python example: both backends
 * answer the same API v1 contract.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

import request from 'supertest';

import app from '../src/app';
import * as store from '../src/store';
import { Payload, aliceDay, bobSudo, payload, scanner } from './fixtures';

const SECRET = 'test-secret';
const API_TOKEN = 'api-token';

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

function post(body: unknown, token = SECRET) {
  return request(app).post('/webhook/pamsignal').set('Authorization', `Bearer ${token}`).send(body as object);
}

function get(url: string, token = API_TOKEN) {
  return request(app).get(url).set('Authorization', `Bearer ${token}`);
}

function storedEvents(): Record<string, unknown>[] {
  const db = store.connect(process.env.DB_PATH!);
  try {
    return db.prepare('SELECT * FROM events ORDER BY id').all();
  } finally {
    db.close();
  }
}

async function load(payloads: Payload[]): Promise<void> {
  for (const p of payloads) {
    const response = await post(p);
    expect(response.status).toBe(200);
  }
}

describe('storage', () => {
  it('stores an accepted event', async () => {
    expect((await post(payload('login_success', 0, { user: 'alice' }))).status).toBe(200);
    const rows = storedEvents();
    expect(rows).toHaveLength(1);
    expect(rows[0].user_name).toBe('alice');
  });

  it('does not store rejected requests', async () => {
    await request(app).post('/webhook/pamsignal').send(payload('login_success', 0, { user: 'x' }));
    await post({ event: { action: 'x' } });
    await request(app)
      .post('/webhook/pamsignal')
      .set('Authorization', `Bearer ${SECRET}`)
      .set('Content-Type', 'text/plain')
      .send('{"event":{},"pamsignal":{}}');
    expect(storedEvents()).toEqual([]);
  });

  it('stores a minimal payload', async () => {
    expect((await post({ event: { action: 'x' }, pamsignal: {} })).status).toBe(200);
    expect(storedEvents()[0].host).toBe('(unknown)');
  });

  it('answers 500 when the event cannot be stored', async () => {
    // A directory cannot be opened as a database.
    process.env.DB_PATH = path.dirname(process.env.DB_PATH!);
    const response = await post(payload('login_success', 0, { user: 'alice' }));
    expect(response.status).toBe(500);
    expect(response.body).toEqual({ error: 'Internal Server Error: event not stored' });
  });

  it('stores before dispatching, and dispatches nothing on failure', async () => {
    const original = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    const log = jest.spyOn(console, 'log').mockImplementation(() => {});
    const error = jest.spyOn(console, 'error').mockImplementation(() => {});
    try {
      process.env.DB_PATH = path.dirname(process.env.DB_PATH!);
      expect((await post(payload('login_success', 0, { user: 'alice' }))).status).toBe(500);
      expect(log).not.toHaveBeenCalled();
      expect(String(error.mock.calls[0][0])).toContain('[STORE FAILED]');
    } finally {
      process.env.NODE_ENV = original;
      log.mockRestore();
      error.mockRestore();
    }
  });
});

describe('API auth', () => {
  it('does not exist without API_TOKEN', async () => {
    delete process.env.API_TOKEN;
    for (const url of ['/api/users', '/api/health', '/api/events/1', '/api/nope']) {
      const response = await get(url);
      expect(response.status).toBe(404);
      expect(response.body).toEqual({ error: 'Not Found' });
    }
    expect((await request(app).post('/api/users')).status).toBe(404);
  });

  it.each(['', 'wrong', SECRET, API_TOKEN.slice(0, 3)])('rejects the token %p', async (token) => {
    const response = await get('/api/users', token);
    expect(response.status).toBe(401);
    expect(response.body).toEqual({ error: 'Unauthorized: Invalid or missing token' });
  });

  it('rejects a request without Authorization', async () => {
    expect((await request(app).get('/api/users')).status).toBe(401);
  });

  it('does not open the API with the webhook secret', async () => {
    expect((await get('/api/timeline?user=alice', SECRET)).status).toBe(401);
  });

  it('does not open the webhook with the API token', async () => {
    expect((await post(payload('login_success', 0, { user: 'x' }), API_TOKEN)).status).toBe(401);
  });

  it('is read-only', async () => {
    const response = await request(app).post('/api/users').set('Authorization', `Bearer ${API_TOKEN}`);
    expect(response.status).toBe(405);
    expect(response.headers.allow).toBe('GET, HEAD, OPTIONS');
    for (const method of ['put', 'delete', 'patch'] as const) {
      expect((await request(app)[method]('/api/events/1')).status).toBe(405);
    }
  });

  it('answers unknown API paths with a JSON 404', async () => {
    for (const url of ['/api/nope', '/api/hosts/', '/api/Hosts', '/api/events/abc', '/api/events/-1']) {
      const response = await get(url);
      expect(response.status).toBe(404);
      expect(response.body).toEqual({ error: 'Not Found' });
    }
  });

  it('rejects a non-ASCII token without crashing', async () => {
    const auth = Buffer.from('Bearer café', 'utf8').toString('latin1');
    expect((await request(app).get('/api/users').set('Authorization', auth)).status).toBe(401);
    const response = await request(app)
      .post('/webhook/pamsignal')
      .set('Authorization', auth)
      .send(payload('login_success', 0, { user: 'x' }));
    expect(response.status).toBe(401);
  });
});

describe('API queries', () => {
  beforeEach(async () => {
    await load([...aliceDay(), ...bobSudo()]);
  });

  it('serves a timeline', async () => {
    const body = (await get('/api/timeline?user=alice&since=2026-12-01')).body;
    expect(body.user).toBe('alice');
    expect(body.host).toBeNull();
    expect(body.until).toBeNull();
    expect(body.events).toHaveLength(7);
    expect(body.sessions.map((s: Payload) => s.service)).toEqual(['sshd', 'sudo', 'su']);
    expect(body.sessions[1].parent_id).toBe(body.sessions[0].id);
  });

  it('applies limit and host to the timeline', async () => {
    expect((await get('/api/timeline?user=alice&since=2026-12-01&limit=2')).body.events).toHaveLength(2);
    const body = (await get('/api/timeline?user=alice&since=2026-12-01&host=db-01')).body;
    expect(body.events).toEqual([]);
    expect(body.sessions).toEqual([]);
  });

  it('requires a user for the timeline', async () => {
    const response = await get('/api/timeline');
    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: 'Bad Request: user is required' });
  });

  it.each([
    ['since=soon', 'invalid since'],
    ['until=x', 'invalid until'],
    ['limit=abc', 'invalid limit'],
    ['limit=', 'invalid limit'],
  ])('rejects the timeline argument %p', async (query, message) => {
    const response = await get(`/api/timeline?user=alice&${query}`);
    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: `Bad Request: ${message}` });
  });

  it('takes Python int() forms and clamps the limit', async () => {
    expect((await get('/api/timeline?user=alice&since=2026-12-01&limit=%201_0%20')).body.events).toHaveLength(7);
    expect((await get('/api/timeline?user=alice&since=2026-12-01&limit=-5')).body.events).toHaveLength(1);
    expect((await get('/api/timeline?user=alice&since=2026-12-01&limit=99999999999999999999')).status).toBe(200);
  });

  it('lists users', async () => {
    const body = (await get('/api/users?since=2026-12-01')).body;
    expect(body.users.map((u: Payload) => u.user).sort()).toEqual(['alice', 'bob']);
  });

  it('defaults to a seven day window', async () => {
    // The fixture data is dated 2026-12-11; whether it falls inside the last
    // 7 days depends on today's date, so only check the window shape.
    const body = (await get('/api/timeline?user=alice')).body;
    expect(body.since).not.toBeNull();
    expect(body.until).toBeNull();
    const sevenDays = Date.now() - 7 * 86400 * 1000;
    expect(Math.abs(Date.parse(body.since) - sevenDays)).toBeLessThan(60 * 1000);
  });

  it('drops the default window for an empty since', async () => {
    const body = (await get('/api/timeline?user=alice&since=')).body;
    expect(body.since).toBeNull();
    expect(body.events).toHaveLength(7);
  });

  it('lists hosts', async () => {
    expect((await get('/api/hosts')).body.hosts.map((h: Payload) => h.host)).toEqual(['web-01']);
  });

  it('answers with sorted keys like Flask', async () => {
    const text = (await get('/api/health')).text;
    expect(text.startsWith('{"api_version":1,"backend":"node","events":11,')).toBe(true);
  });

  it('answers HEAD', async () => {
    const response = await request(app).head('/api/hosts').set('Authorization', `Bearer ${API_TOKEN}`);
    expect(response.status).toBe(200);
  });
});

describe('query injection', () => {
  beforeEach(async () => {
    await load(aliceDay());
  });

  it.each([
    '/api/timeline?user[]=alice',
    '/api/timeline?user=alice&user=bob',
    '/api/timeline?user[$ne]=x',
    '/api/timeline?user=alice&host[]=web-01',
    '/api/timeline?user=alice&since[]=7d',
    '/api/timeline?user=alice&limit[]=1',
    '/api/events?action[]=login_success',
    '/api/events?cursor[a]=b',
    '/api/events?ip[]=1',
    '/api/sessions?open[]=1',
    '/api/users?all[]=1',
    '/api/stats?bucket[]=day',
    '/api/sources?user[0]=alice',
  ])('rejects the array or object value in %p', async (url) => {
    const response = await get(url);
    expect(response.status).toBe(400);
    expect(response.body.error).toMatch(/^Bad Request: invalid /);
  });

  it('binds text values as parameters', async () => {
    const body = (await get("/api/timeline?user=' OR 1=1 --&since=2026-12-01")).body;
    expect(body.events).toEqual([]);
  });
});

describe('fleet API', () => {
  beforeEach(async () => {
    await load([...aliceDay(), ...bobSudo(), ...scanner()]);
  });

  it('reports health', async () => {
    const body = (await get('/api/health')).body;
    expect(body).toEqual({
      api_version: 1,
      backend: 'node',
      events: 13,
      last_event: '2026-12-11T03:12:00Z',
      last_received: expect.stringMatching(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/),
    });
  });

  it('pages the event feed with a cursor', async () => {
    const body = (await get('/api/events?since=2026-12-01&limit=5')).body;
    expect(body.events).toHaveLength(5);
    expect(body.next_cursor).toMatch(/^2026-12-11T\d\d:\d\d:\d\dZ\|\d+$/);
    expect(body.events[0]).not.toHaveProperty('raw');
    const next = await get(`/api/events?since=2026-12-01&limit=5&cursor=${encodeURIComponent(body.next_cursor)}`);
    expect(next.status).toBe(200);
    const first = new Set(body.events.map((e: Payload) => e.id));
    expect(next.body.events.some((e: Payload) => first.has(e.id))).toBe(false);
    const last = await get(`/api/events?since=2026-12-01&limit=5&cursor=${encodeURIComponent(next.body.next_cursor)}`);
    expect(last.body.events).toHaveLength(3);
    expect(last.body.next_cursor).toBeNull();
  });

  it('filters the event feed', async () => {
    let body = (await get('/api/events?since=2026-12-01&action=login_success,login_failure&ip=192.0.2.66')).body;
    expect(body.events.map((e: Payload) => e.action)).toEqual(['login_failure']);
    body = (await get('/api/events?since=2026-12-01&kind=alert')).body;
    expect(body.events.map((e: Payload) => e.action)).toEqual(['brute_force_detected']);
    body = (await get('/api/events?since=2026-12-01&action=%20,login_failure,,')).body;
    expect(body.events.map((e: Payload) => e.action)).toEqual(['login_failure']);
  });

  it.each([
    ['cursor=nope', 'invalid cursor'],
    ['cursor=2026-12-11T02:00:00Z|99999999999999999999', 'invalid cursor'],
    ['limit=x', 'invalid limit'],
    ['since=bad', 'invalid since'],
    [`action=${Array.from({ length: 21 }, (_, i) => `a${i}`).join(',')}`, 'too many values in action'],
    [`service=${Array.from({ length: 21 }, (_, i) => `s${i}`).join(',')}`, 'too many values in service'],
  ])('rejects the event argument %p', async (query, message) => {
    const response = await get(`/api/events?${query}`);
    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: `Bad Request: ${message}` });
  });

  it('serves one event with its raw payload', async () => {
    const first = (await get('/api/events?since=2026-12-01&limit=1')).body.events[0];
    const body = (await get(`/api/events/${first.id}`)).body;
    expect(body.event.raw.event.action).toBe(first.action);
    expect(body.event.id).toBe(first.id);
    expect((await get('/api/events/999999')).status).toBe(404);
    expect((await get('/api/events/99999999999999999999')).status).toBe(404);
    expect((await get('/api/events/abc')).status).toBe(404);
  });

  it('filters events and sessions by service', async () => {
    const events = (await get('/api/events?since=2026-12-01&service=sudo,su')).body.events;
    expect(new Set(events.map((e: Payload) => e.service))).toEqual(new Set(['sudo', 'su']));
    const sessions = (await get('/api/sessions?since=2026-12-01&service=sudo')).body.sessions;
    expect(sessions.map((s: Payload) => [s.principal, s.user_name])).toEqual([
      ['bob', 'root'],
      ['alice', 'root'],
    ]);
    const spaced = (await get('/api/sessions?since=2026-12-01&service=%20sshd%20,,')).body.sessions;
    expect(spaced.map((s: Payload) => s.service)).toEqual(['sshd', 'sshd']);
    const tooMany = Array.from({ length: 21 }, (_, i) => `s${i}`).join(',');
    const response = await get(`/api/sessions?service=${tooMany}`);
    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: 'Bad Request: too many values in service' });
    expect((await get('/api/events?service[]=sudo')).status).toBe(400);
  });

  it('lists sessions and open sessions', async () => {
    const body = (await get('/api/sessions?since=2026-12-01&user=root')).body;
    expect(body.sessions.map((s: Payload) => s.principal)).toEqual(['bob', 'alice']);
    const open = (await get('/api/sessions?open=1')).body.sessions;
    expect(open.map((s: Payload) => [s.principal, s.service])).toEqual([['bob', 'sshd']]);
  });

  it('serves stats', async () => {
    const body = (await get('/api/stats?since=2026-12-01&bucket=day')).body;
    expect(body.bucket).toBe('day');
    expect(body.totals.failures).toBe(1);
    expect(body.until).toBeNull();
    expect(body.series).toEqual([
      { t: '2026-12-11T00:00:00Z', logins: 2, failures: 1, sudo: 2, su: 1, alerts: 1 },
    ]);
    const bad = await get('/api/stats?bucket=week');
    expect(bad.status).toBe(400);
    expect(bad.body).toEqual({ error: 'Bad Request: bucket must be hour or day' });
  });

  it('lists sources', async () => {
    const body = (await get('/api/sources?since=2026-12-01')).body;
    expect(body.sources.map((s: Payload) => s.ip).sort()).toEqual(['192.0.2.66', '198.51.100.9', '203.0.113.7']);
  });

  it.each([
    '/api/health',
    '/api/hosts',
    '/api/users',
    '/api/timeline?user=alice',
    '/api/events',
    '/api/events/1',
    '/api/sessions',
    '/api/stats',
    '/api/sources',
  ])('requires the token on %p', async (url) => {
    expect((await get(url, 'wrong')).status).toBe(401);
  });

  it('answers 500 as JSON when the store cannot be opened', async () => {
    process.env.DB_PATH = path.dirname(process.env.DB_PATH!);
    const response = await get('/api/health');
    expect(response.status).toBe(500);
    expect(response.body).toEqual({ error: 'Internal Server Error' });
  });

  it('rejects bad timeline arguments before opening the store', async () => {
    process.env.DB_PATH = path.dirname(process.env.DB_PATH!);
    expect((await get('/api/timeline?user=alice&since=soon')).status).toBe(400);
    expect((await get('/api/timeline?user=alice')).status).toBe(500);
  });
});

(process.platform !== 'win32' ? it : it.skip)('creates the store owner-only from the webhook', async () => {
  await post(payload('test_alert', 0));
  expect(fs.statSync(process.env.DB_PATH!).mode & 0o777).toBe(0o600);
});
