/**
 * Read-only timeline API under /api/, the same contract (API v1) as the
 * Python example's app.py, so a client can use either backend.
 *
 * Separate token from WEBHOOK_SECRET on purpose: the webhook secret sits in
 * pamsignal.conf on every monitored server, and reading the timeline of all
 * servers must not be possible with a credential copied from one of them.
 * Without API_TOKEN the API does not exist (404).
 */

import { Router, Request, Response, NextFunction } from 'express';
import type { DatabaseSync } from 'node:sqlite';

import * as store from './store';
import { bearerMatches, dbPath, safe } from './util';

// Upper bound for ?limit= on /api/timeline.
export const MAX_API_EVENTS = 5000;

// Version of the read-only /api/ contract, shared with the Python example and
// expected by API clients. Bump on a breaking change.
export const API_VERSION = 1;

/** An error answered as JSON; `description` follows "Bad Request: ". */
class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly description = '',
  ) {
    super(description);
  }
}

const badRequest = (description: string): HttpError => new HttpError(400, description);

const MESSAGES: Record<number, string> = {
  401: 'Unauthorized: Invalid or missing token',
  404: 'Not Found',
  405: 'Method Not Allowed',
  500: 'Internal Server Error',
};

// JSON.isRawJSON marks the exact big integers store.ts may return.
const isRawJSON = (JSON as unknown as { isRawJSON?: (v: unknown) => boolean }).isRawJSON;

// Object keys are sorted like Flask's jsonify, so both backends produce the
// same document for the same data.
function sortKeys(_key: string, value: unknown): unknown {
  if (
    value === null ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    (isRawJSON && isRawJSON(value))
  ) {
    return value;
  }
  const sorted: Record<string, unknown> = {};
  for (const k of Object.keys(value).sort()) {
    sorted[k] = (value as Record<string, unknown>)[k];
  }
  return sorted;
}

function sendJson(res: Response, status: number, body: unknown): void {
  res.status(status).type('application/json').send(JSON.stringify(body, sortKeys));
}

function sendError(res: Response, err: HttpError): void {
  const message = MESSAGES[err.status] ?? `Bad Request: ${err.description}`;
  sendJson(res, err.status, { error: message });
}

// --- Query arguments ---------------------------------------------------------
//
// Express's query parser turns `?user[]=a` or `?user[a]=b` into arrays and
// objects. Only a plain string is ever accepted; anything else is a 400 and
// never reaches SQL.

function arg(req: Request, name: string): string | undefined {
  const query = req.query as Record<string, unknown>;
  if (!Object.prototype.hasOwnProperty.call(query, name)) return undefined;
  const value = query[name];
  if (typeof value !== 'string') throw badRequest(`invalid ${name}`);
  return value;
}

function timeArg(req: Request, name: string, fallback: string | null = null): string | null {
  const value = arg(req, name) ?? fallback;
  if (value === null || value === '') return null;
  try {
    return store.parseWhen(value);
  } catch {
    throw badRequest(`invalid ${name}`);
  }
}

function textArg(req: Request, name: string): string | null {
  const value = arg(req, name);
  return value ? store.cleanText(value) : null;
}

// Python's int(): surrounding whitespace, a sign, digits with single
// underscores between them.
const PY_INT = /^[+-]?\d+(?:_\d+)*$/;

function limitArg(req: Request, fallback: number, maximum: number = MAX_API_EVENTS): number {
  const text = store.pyStrip(arg(req, 'limit') ?? String(fallback));
  if (!PY_INT.test(text)) throw badRequest('invalid limit');
  const limit = Number(text.replace(/_/g, ''));
  return Math.max(1, Math.min(limit, maximum));
}

/** Comma-separated values (trimmed, cleaned, empties dropped), at most 20. */
function listArg(req: Request, name: string): string[] | null {
  const values = (arg(req, name) ?? '')
    .split(',')
    .map((x) => store.cleanText(store.pyStrip(x)))
    .filter((v): v is string => v !== null);
  if (values.length > 20) throw badRequest(`too many values in ${name}`);
  return values.length > 0 ? values : null;
}

function flagArg(req: Request, name: string): boolean {
  return arg(req, name) === '1';
}

// --- Plumbing ------------------------------------------------------------------

// Opens the store on first use, so arguments checked before the first call
// are rejected without touching the database (like Flask's `_db()`).
type Handler = (req: Request, db: () => DatabaseSync) => unknown;

/** Check the token, run `handler` on a per-request connection, answer JSON. */
function endpoint(handler: Handler) {
  return (req: Request, res: Response): void => {
    let conn: DatabaseSync | undefined;
    try {
      const token = process.env.API_TOKEN ?? '';
      if (!bearerMatches(req, token)) throw new HttpError(401);
      const body = handler(req, () => (conn ??= store.connect(dbPath())));
      sendJson(res, 200, body);
    } catch (err) {
      if (err instanceof HttpError) {
        sendError(res, err);
        return;
      }
      if (process.env.NODE_ENV !== 'test') {
        console.error(`[API FAILED] ${safe(req.path)}: ${safe((err as Error)?.message)}`);
      }
      sendError(res, new HttpError(500));
    } finally {
      conn?.close();
    }
  };
}

const router = Router({ caseSensitive: true, strict: true });

// app.ts mounts this router at /api, which Express matches without regard to
// case or a trailing slash. Like Flask, serve only /api/<route> exactly.
router.use((req: Request, _res: Response, next: NextFunction) => {
  if (!req.originalUrl.startsWith('/api/')) {
    next('router');
    return;
  }
  next();
});

// Without API_TOKEN every /api path answers 404, whatever the method.
router.use((_req: Request, res: Response, next: NextFunction) => {
  if (!process.env.API_TOKEN) {
    sendError(res, new HttpError(404));
    return;
  }
  next();
});

const MAX_ID = 2n ** 63n - 1n;

/** GET (and HEAD) only; other methods on a known route get 405. */
function readOnly(path: string, handler: Handler): void {
  router.get(path, endpoint(handler));
  router.all(path, (req: Request, res: Response) => {
    res.set('Allow', 'GET, HEAD, OPTIONS');
    if (req.method === 'OPTIONS') {
      res.status(200).end();
      return;
    }
    sendError(res, new HttpError(405));
  });
}

readOnly('/hosts', (_req, db) => ({ hosts: store.queryHosts(db()) }));

readOnly('/users', (req, db) => ({
  users: store.queryUsers(db(), {
    host: textArg(req, 'host'),
    since: timeArg(req, 'since', '7d'),
    until: timeArg(req, 'until'),
    includeFailedOnly: flagArg(req, 'all'),
  }),
}));

readOnly('/health', (_req, db) => ({
  api_version: API_VERSION,
  backend: 'node',
  ...store.health(db()),
}));

readOnly('/timeline', (req, db) => {
  const user = textArg(req, 'user');
  if (!user) throw badRequest('user is required');
  const limit = limitArg(req, 1000);
  const host = textArg(req, 'host');
  const since = timeArg(req, 'since', '7d');
  const until = timeArg(req, 'until');
  const conn = db();
  return {
    user,
    host,
    since,
    until,
    sessions: store.querySessions(conn, user, { host, since, until }),
    events: store.queryEvents(conn, user, { host, since, until, limit }),
  };
});

readOnly('/events', (req, db) => {
  const conn = db();
  const options: store.FeedOptions = {
    host: textArg(req, 'host'),
    user: textArg(req, 'user'),
    actions: listArg(req, 'action'),
    services: listArg(req, 'service'),
    kind: textArg(req, 'kind'),
    ip: textArg(req, 'ip'),
    since: timeArg(req, 'since', '7d'),
    until: timeArg(req, 'until'),
    limit: limitArg(req, 200, 1000),
    cursor: arg(req, 'cursor') || null,
  };
  try {
    const [events, nextCursor] = store.queryFeed(conn, options);
    return { events, next_cursor: nextCursor };
  } catch (err) {
    if (err instanceof store.ValueError) throw badRequest('invalid cursor');
    throw err;
  }
});

// Digits only, like Flask's <int:event_id>; anything else is an unknown route.
readOnly('/events/:id(\\d+)', (req, db) => {
  const id = req.params.id;
  if (BigInt(id) > MAX_ID) throw new HttpError(404);
  const event = store.getEvent(db(), BigInt(id));
  if (event === null) throw new HttpError(404);
  return { event };
});

readOnly('/sessions', (req, db) => ({
  sessions: store.querySessionList(db(), {
    host: textArg(req, 'host'),
    user: textArg(req, 'user'),
    services: listArg(req, 'service'),
    openOnly: flagArg(req, 'open'),
    since: timeArg(req, 'since', '7d'),
    until: timeArg(req, 'until'),
    limit: limitArg(req, 200, 1000),
  }),
}));

readOnly('/stats', (req, db) => {
  const since = timeArg(req, 'since', '24h');
  const until = timeArg(req, 'until');
  const conn = db();
  const host = textArg(req, 'host');
  const bucket = arg(req, 'bucket') ?? 'hour';
  try {
    return { since, until, ...store.queryStats(conn, { host, since, until, bucket }) };
  } catch (err) {
    if (err instanceof store.ValueError) throw badRequest('bucket must be hour or day');
    throw err;
  }
});

readOnly('/streams', (req, db) => ({
  streams: store.queryStreams(db(), { host: textArg(req, 'host') }),
}));

readOnly('/gaps', (req, db) => ({
  gaps: store.queryGaps(db(), {
    host: textArg(req, 'host'),
    stream: textArg(req, 'stream'),
    limit: limitArg(req, 500, 5000),
  }),
}));

readOnly('/sources', (req, db) => ({
  sources: store.querySources(db(), {
    host: textArg(req, 'host'),
    user: textArg(req, 'user'),
    since: timeArg(req, 'since', '7d'),
    until: timeArg(req, 'until'),
    limit: limitArg(req, 500, 1000),
  }),
}));

// Anything else under /api/.
router.use((_req: Request, res: Response) => {
  sendError(res, new HttpError(404));
});

export default router;
