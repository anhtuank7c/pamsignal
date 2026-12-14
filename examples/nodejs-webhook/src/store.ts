/**
 * SQLite event store and per-user timeline queries for the PAMSignal receiver.
 *
 * A port of examples/python-webhook/src/store.py: same schema, same
 * normalization, same session correlation and the same queries, so one
 * database file can be written and read by either implementation and the
 * read-only /api/ answers the same JSON.
 *
 * Every webhook payload becomes one row in `events`. PAM session events are
 * also folded into `sessions`, so a session has a start, an end and, for sudo
 * and su, the login session it was started from:
 *
 *     alice  ssh login from 203.0.113.7 (publickey)   09:00:01 -> 10:12:00
 *              sudo to root                           09:01:00 -> 09:03:10
 *              su to bob                              09:30:00 -> (open)
 *
 * Who is responsible for an event (`principal`) is decided here, once:
 *
 * - `pamsignal.actor` when PAMSignal sent one: the account whose login session
 *   ran sudo or su. A sudo-to-root session by alice belongs to alice.
 * - otherwise `user.name`: the account that logged in, failed to log in or,
 *   for a local brute force, typed the passwords.
 * - a `session_closed` payload carries no actor, so it inherits the principal
 *   of the session it closes.
 *
 * Correlation keys come from the payload only (host, PAM service, pid, user),
 * so the store works for any number of monitored servers. Alerts are sent by
 * separate curl processes and can arrive out of order; every link below is
 * made from whichever side arrives second.
 *
 * All values are untrusted text from the network: they are stored through
 * bound parameters only, control characters are replaced and lengths capped
 * before they reach a column. The full payload is kept as JSON in
 * `events.raw` for evidence.
 *
 * Uses the built-in node:sqlite module (Node.js >= 22.13), so the example
 * keeps zero native dependencies.
 */

import * as fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type { SQLInputValue, SQLOutputValue, StatementResultingChanges } from 'node:sqlite';

export const SCHEMA_VERSION = 2;

// Column cap for any text value taken from a payload. PAM user names, host
// names and IPs are far shorter; the cap only bounds what a hostile peer can
// make us store per column.
export const MAX_TEXT = 256;

// Sessions a sudo or su session can be nested under.
const LOGIN_SERVICES = ['sshd', 'login'];

// A login_success and the session_opened that follows it carry the same pid
// and are normally a few milliseconds apart. Anything further apart than this
// is treated as unrelated (pid reuse).
const LINK_WINDOW_MS = 2 * 60 * 1000;

const LOGIN_ACTIONS = ['login_success', 'login_after_failures'];

const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0; // not defined on Windows

const SCHEMA = `
CREATE TABLE IF NOT EXISTS sessions (
    id              INTEGER PRIMARY KEY,
    host            TEXT NOT NULL,
    service         TEXT,
    user_name       TEXT,
    actor           TEXT,
    principal       TEXT,
    pid             INTEGER,
    source_ip       TEXT,
    source_port     INTEGER,
    auth_method     TEXT,
    opened_at       TEXT,
    closed_at       TEXT,
    parent_id       INTEGER REFERENCES sessions(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS sessions_principal ON sessions(principal, opened_at);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_name, opened_at);
CREATE INDEX IF NOT EXISTS sessions_key ON sessions(host, pid, service, user_name);

CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY,
    ts              TEXT NOT NULL,
    received_at     TEXT NOT NULL,
    host            TEXT NOT NULL,
    action          TEXT NOT NULL,
    kind            TEXT,
    outcome         TEXT,
    severity        INTEGER,
    service         TEXT,
    user_name       TEXT,
    actor           TEXT,
    target_user     TEXT,
    principal       TEXT,
    source_ip       TEXT,
    source_port     INTEGER,
    pid             INTEGER,
    uid             TEXT,
    auth_method     TEXT,
    attempts        INTEGER,
    failures        INTEGER,
    window_sec      INTEGER,
    provider        TEXT,
    service_label   TEXT,
    session_id      INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    raw             TEXT NOT NULL,
    event_id        TEXT,
    stream          TEXT,
    sequence        INTEGER,
    last_sequence   INTEGER,
    heartbeat_sec   INTEGER
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_principal ON events(principal, ts);
CREATE INDEX IF NOT EXISTS events_user ON events(user_name, ts);
CREATE INDEX IF NOT EXISTS events_target ON events(target_user, ts);
CREATE INDEX IF NOT EXISTS events_host ON events(host, ts);
CREATE INDEX IF NOT EXISTS events_key ON events(host, pid, service, user_name);
`;

// Columns added in schema version 2, in order. A version 1 file gets them
// through ALTER TABLE; its rows keep NULL, so they are never deduplicated
// and carry no sequence.
export const V2_COLUMNS: [string, string][] = [
  ['event_id', 'TEXT'],
  ['stream', 'TEXT'],
  ['sequence', 'INTEGER'],
  ['last_sequence', 'INTEGER'],
  ['heartbeat_sec', 'INTEGER'],
];

const V2_INDEXES = [
  `CREATE UNIQUE INDEX IF NOT EXISTS events_event_id ON events(host, event_id)
    WHERE event_id IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS events_stream ON events(host, stream, sequence)
    WHERE stream IS NOT NULL`,
];

/** A rejected argument: the counterpart of Python's ValueError in store.py. */
export class ValueError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ValueError';
  }
}

/** A row as returned to callers: integers are plain numbers. */
export type Row = Record<string, unknown>;

type RawRow = Record<string, SQLOutputValue>;
type Id = number | bigint;

// =============================================================================
// Connection
// =============================================================================

/**
 * Open the store and create the schema if needed.
 *
 * The connection runs in autocommit mode; recordEvent opens its own
 * `BEGIN IMMEDIATE` transaction so the correlation reads and writes of one
 * event are atomic even with several receiver processes on one file.
 */
export function connect(file: string): DatabaseSync {
  createPrivate(file);
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA busy_timeout = 5000');
    db.exec('PRAGMA foreign_keys = ON');
    db.exec('PRAGMA journal_mode = WAL');
    db.exec(SCHEMA);
    const version = rawGet(db, 'PRAGMA user_version')?.user_version;
    if (typeof version === 'bigint' && version < BigInt(SCHEMA_VERSION)) {
      upgrade(db);
    }
  } catch (err) {
    db.close();
    throw err;
  }
  return db;
}

/** Bring a new or version 1 file to SCHEMA_VERSION, in one transaction. */
function upgrade(db: DatabaseSync): void {
  db.exec('BEGIN IMMEDIATE');
  try {
    const have = new Set(rawAll(db, 'PRAGMA table_info(events)').map((r) => r.name));
    for (const [name, kind] of V2_COLUMNS) {
      if (!have.has(name)) db.exec(`ALTER TABLE events ADD COLUMN ${name} ${kind}`);
    }
    for (const statement of V2_INDEXES) db.exec(statement);
    db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
    db.exec('COMMIT');
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // No transaction left to roll back; report the original error.
    }
    throw err;
  }
}

function errno(err: unknown): string | undefined {
  return (err as NodeJS.ErrnoException | null)?.code;
}

/**
 * Create the database file owner-only (0600) if it does not exist yet.
 *
 * The store holds who logged in where and from which address. SQLite gives
 * its -wal and -shm files the same mode as the database, so this covers
 * them too. An existing file keeps the mode it has. A symlink is refused,
 * dangling or not: whoever can plant one in the data directory must not be
 * able to point the store at another file.
 */
function createPrivate(file: string): void {
  let isLink = false;
  try {
    isLink = fs.lstatSync(file).isSymbolicLink();
  } catch (err) {
    if (errno(err) !== 'ENOENT' && errno(err) !== 'ENOTDIR') throw err;
  }
  if (isLink) {
    throw new Error(`refusing to open a symlink as the event store: ${file}`);
  }
  let fd: number;
  try {
    const { O_WRONLY, O_CREAT, O_EXCL } = fs.constants;
    fd = fs.openSync(file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
  } catch (err) {
    if (errno(err) === 'EEXIST') return;
    throw err;
  }
  fs.closeSync(fd);
}

// Every statement reads integers as BigInt so a value written by the Python
// receiver (which accepts the full 64-bit range) can never make a read throw.
function prepare(db: DatabaseSync, sql: string) {
  const stmt = db.prepare(sql);
  stmt.setReadBigInts(true);
  return stmt;
}

function rawAll(db: DatabaseSync, sql: string, params: SQLInputValue[] = []): RawRow[] {
  return prepare(db, sql).all(...params);
}

function rawGet(db: DatabaseSync, sql: string, params: SQLInputValue[] = []): RawRow | undefined {
  return prepare(db, sql).get(...params);
}

function run(db: DatabaseSync, sql: string, params: SQLInputValue[] = []): StatementResultingChanges {
  return prepare(db, sql).run(...params);
}

const MIN_SAFE = BigInt(Number.MIN_SAFE_INTEGER);
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

// JSON.rawJSON (V8 12+) serializes an integer beyond 2^53 exactly, the way
// Python's json module does. Typed here because TypeScript's lib lacks it.
const jsonRaw = (JSON as unknown as { rawJSON?: (text: string) => unknown }).rawJSON;

function jsValue(v: SQLOutputValue): unknown {
  if (typeof v !== 'bigint') return v;
  if (v >= MIN_SAFE && v <= MAX_SAFE) return Number(v);
  return jsonRaw ? jsonRaw(v.toString()) : Number(v);
}

function plain(r: RawRow): Row {
  const out: Row = {};
  for (const key of Object.keys(r)) out[key] = jsValue(r[key]);
  return out;
}

// =============================================================================
// Payload normalization
// =============================================================================

// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\x00-\x1f\x7f]/g;

/**
 * Return a printable, length-capped string, or null for empty/missing.
 *
 * Only strings and numbers are accepted; nested objects, arrays and booleans
 * are not flattened into a column (they stay visible in `raw`). Control
 * characters (below 0x20 and DEL) become '?' so a stored value can never
 * break a terminal or a log line when it is printed later. The cap counts
 * code points, like Python's str slicing.
 */
export function cleanText(value: unknown, limit: number = MAX_TEXT): string | null {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const cleaned = String(value).replace(CONTROL_CHARS, '?');
  let out = cleaned;
  if (cleaned.length > limit) {
    out = '';
    let n = 0;
    for (const ch of cleaned) {
      if (n++ >= limit) break;
      out += ch;
    }
  }
  return out === '' ? null : out;
}

/** Integers only (not booleans, not fractions), within the exact JS range. */
function toInt(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) ? value : null;
}

/** An integer counter from the payload, or null when absent or below minimum. */
function toCount(value: unknown, minimum: number): number | null {
  const n = toInt(value);
  return n !== null && n >= minimum ? n : null;
}

function obj(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function field(o: Record<string, unknown>, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(o, key) ? o[key] : undefined;
}

/** UTC, second precision, string-sortable: 2026-12-11T02:00:01Z. */
export function formatTs(ms: number): string {
  const d = new Date(ms);
  const year = d.getUTCFullYear();
  if (Number.isNaN(year) || year < 1 || year > 9999) {
    throw new ValueError('time out of range');
  }
  return d.toISOString().slice(0, 19) + 'Z';
}

/** Inverse of formatTs. */
export function parseTs(text: string): number {
  return Date.parse(text);
}

// Milliseconds since the epoch for a proleptic Gregorian UTC date-time,
// including years 1-99 that Date.UTC would map to 1900-1999.
function utcMs(y: number, mo: number, d: number, h = 0, mi = 0, s = 0): number {
  const date = new Date(Date.UTC(2000, mo - 1, d, h, mi, s));
  date.setUTCFullYear(y);
  return date.getTime();
}

function daysInMonth(y: number, mo: number): number {
  if (mo === 2) return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28;
  return [4, 6, 9, 11].includes(mo) ? 30 : 31;
}

function validDate(y: number, mo: number, d: number): boolean {
  return y >= 1 && y <= 9999 && mo >= 1 && mo <= 12 && d >= 1 && d <= daysInMonth(y, mo);
}

function microseconds(fraction: string | undefined): number {
  return fraction ? Number(fraction.slice(0, 6).padEnd(6, '0')) : 0;
}

// Seconds + microseconds to a whole-second UTC timestamp, truncating like
// Python's strftime("%S"). Returns null when the result leaves years 1-9999.
function wholeSeconds(sec: number, us: number): number | null {
  const ms = (sec + Math.floor(us / 1e6)) * 1000;
  const year = new Date(ms).getUTCFullYear();
  return year >= 1 && year <= 9999 ? ms : null;
}

// Python's datetime.strptime with "%Y-%m-%dT%H:%M:%S%z" and the ".%f"
// variant: case-insensitive "T", one- or two-digit month/day/time fields,
// offsets +HHMM, +HH:MM, with optional seconds, or "Z".
const EVENT_TIME = new RegExp(
  '^(\\d{4})-(1[0-2]|0[1-9]|[1-9])-(3[01]|[12]\\d|0[1-9]|[1-9]| [1-9])[Tt]' +
    '(2[0-3]|[01]\\d|\\d):([0-5]\\d|\\d):(6[01]|[0-5]\\d|\\d)(?:\\.(\\d{1,6}))?' +
    '([+-]\\d\\d:?[0-5]\\d(?::?[0-5]\\d(?:\\.\\d{1,6})?)?|Z)$',
);
const OFFSET_COLON = /^([+-])(\d\d):([0-5]\d)(?::([0-5]\d)(?:\.(\d{1,6}))?)?$/;
const OFFSET_PLAIN = /^([+-])(\d\d)([0-5]\d)(?:([0-5]\d)(?:\.(\d{1,6}))?)?$/;

/** Parse PAMSignal's @timestamp (2026-03-29T14:23:01+0000) to epoch ms. */
function eventTime(value: unknown): number | null {
  if (typeof value !== 'string' || value.length > 64) return null;
  const m = EVENT_TIME.exec(value);
  if (!m) return null;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map((x) => Number(x.trim()));
  if (!validDate(y, mo, d) || s > 59) return null;
  let offSec = 0;
  let offUs = 0;
  if (m[8] !== 'Z') {
    const z = OFFSET_COLON.exec(m[8]) ?? OFFSET_PLAIN.exec(m[8]);
    if (!z) return null; // mixed use of ':' is rejected by Python too
    const sign = z[1] === '-' ? -1 : 1;
    offSec = sign * (Number(z[2]) * 3600 + Number(z[3]) * 60 + Number(z[4] ?? 0));
    offUs = sign * microseconds(z[5]);
    if (Math.abs(offSec * 1e6 + offUs) >= 86400 * 1e6) return null;
  }
  const base = utcMs(y, mo, d, h, mi, s) / 1000;
  return wholeSeconds(base - offSec, microseconds(m[7]) - offUs);
}

export interface EventRow {
  ts: string;
  received_at: string;
  host: string;
  action: string;
  kind: string | null;
  outcome: string | null;
  severity: number | null;
  service: string | null;
  user_name: string | null;
  actor: string | null;
  target_user: string | null;
  principal: string | null;
  source_ip: string | null;
  source_port: number | null;
  pid: number | null;
  uid: string | null;
  auth_method: string | null;
  attempts: number | null;
  failures: number | null;
  window_sec: number | null;
  provider: string | null;
  service_label: string | null;
  session_id: number | null;
  raw: string;
  event_id: string | null;
  stream: string | null;
  sequence: number | null;
  last_sequence: number | null;
  heartbeat_sec: number | null;
}

/**
 * Flatten one ECS payload into the columns of `events`.
 *
 * Missing or malformed fields become null; the event is still stored. When
 * @timestamp cannot be parsed the receive time is used instead, so the row
 * still sorts into the timeline.
 */
export function normalize(payload: Record<string, unknown>, receivedAt: Date): EventRow {
  const event = obj(field(payload, 'event'));
  const host = obj(field(payload, 'host'));
  const user = obj(field(payload, 'user'));
  const target = obj(field(user, 'target'));
  const service = obj(field(payload, 'service'));
  const source = obj(field(payload, 'source'));
  const proc = obj(field(payload, 'process'));
  const procUser = obj(field(proc, 'user'));
  const ps = obj(field(payload, 'pamsignal'));
  const labels = obj(field(payload, 'labels'));

  const when = eventTime(field(payload, '@timestamp')) ?? receivedAt.getTime();
  const userName = cleanText(field(user, 'name'));
  const actor = cleanText(field(ps, 'actor'));

  return {
    ts: formatTs(when),
    received_at: formatTs(receivedAt.getTime()),
    host: cleanText(field(host, 'hostname')) ?? '(unknown)',
    action: cleanText(field(event, 'action')) ?? '(unknown)',
    kind: cleanText(field(event, 'kind')),
    outcome: cleanText(field(event, 'outcome')),
    severity: toInt(field(event, 'severity')),
    service: cleanText(field(service, 'name')),
    user_name: userName,
    actor,
    target_user: cleanText(field(target, 'name')),
    principal: actor ?? userName,
    source_ip: cleanText(field(source, 'ip')),
    source_port: toInt(field(source, 'port')),
    pid: toInt(field(proc, 'pid')),
    uid: cleanText(field(procUser, 'id')),
    auth_method: cleanText(field(ps, 'auth_method')),
    attempts: toInt(field(ps, 'attempts')),
    failures: toInt(field(ps, 'failures')),
    window_sec: toInt(field(ps, 'window_sec')),
    provider: cleanText(field(labels, 'provider')),
    service_label: cleanText(field(labels, 'service_name')),
    session_id: null,
    raw: JSON.stringify(payload),
    event_id: cleanText(field(event, 'id')),
    stream: cleanText(field(ps, 'stream')),
    sequence: toCount(field(event, 'sequence'), 1),
    last_sequence: toCount(field(ps, 'last_sequence'), 0),
    heartbeat_sec: toCount(field(ps, 'heartbeat_sec'), 0),
  };
}

// =============================================================================
// Writing
// =============================================================================

const EVENT_COLUMNS: (keyof EventRow)[] = [
  'ts', 'received_at', 'host', 'action', 'kind', 'outcome', 'severity',
  'service', 'user_name', 'actor', 'target_user', 'principal', 'source_ip',
  'source_port', 'pid', 'uid', 'auth_method', 'attempts', 'failures',
  'window_sec', 'provider', 'service_label', 'session_id', 'raw',
  'event_id', 'stream', 'sequence', 'last_sequence', 'heartbeat_sec',
];

const INSERT_EVENT =
  `INSERT INTO events (${EVENT_COLUMNS.join(', ')}) ` +
  `VALUES (${EVENT_COLUMNS.map(() => '?').join(', ')})`;

/**
 * Store one payload and update the session it belongs to. Returns its id
 * (the id of the stored copy for a duplicate).
 */
export function recordEvent(
  db: DatabaseSync,
  payload: Record<string, unknown>,
  receivedAt: Date = new Date(),
): number {
  return storeEvent(db, payload, receivedAt).id;
}

export interface StoreResult {
  id: number;
  duplicate: boolean;
  missing: number;
  first_missing: number | null;
}

/**
 * Store one payload unless it is a copy of a stored one.
 *
 * Returns `id` (the row, or the stored copy's row for a duplicate),
 * `duplicate`, and `missing`: how many sequence numbers of the stream this
 * payload shows to be missing as it arrives. For an event that is the gap
 * between the highest sequence stored before it and its own; for a
 * heartbeat, the numbers it announces beyond the highest stored. A stream
 * with no sequenced event yet (`webhook_delivery = direct` sends none) never
 * reports missing numbers. `first_missing` is the first of them.
 */
export function storeEvent(
  db: DatabaseSync,
  payload: Record<string, unknown>,
  receivedAt: Date = new Date(),
): StoreResult {
  const row = normalize(payload, receivedAt);
  const result: StoreResult = { id: 0, duplicate: false, missing: 0, first_missing: null };
  db.exec('BEGIN IMMEDIATE');
  let eventId: Id;
  try {
    if (row.event_id !== null) {
      const found = rawGet(db, 'SELECT id FROM events WHERE host = ? AND event_id = ?', [
        row.host,
        row.event_id,
      ]);
      if (found) {
        db.exec('COMMIT');
        return { ...result, id: Number(found.id), duplicate: true };
      }
    }
    checkSequence(db, row, result);
    eventId = run(db, INSERT_EVENT, EVENT_COLUMNS.map((c) => row[c])).lastInsertRowid;
    if (row.action === 'session_opened') {
      onSessionOpened(db, row, eventId);
    } else if (row.action === 'session_closed') {
      onSessionClosed(db, row, eventId);
    } else if (LOGIN_ACTIONS.includes(row.action)) {
      onLogin(db, row, eventId);
    }
    db.exec('COMMIT');
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // No transaction left to roll back; report the original error.
    }
    throw err;
  }
  result.id = Number(eventId);
  return result;
}

/** Fill result.missing for a payload about to be stored. */
function checkSequence(db: DatabaseSync, row: EventRow, result: StoreResult): void {
  if (row.stream === null) return;
  const seq = row.sequence;
  const announced = row.last_sequence;
  if (seq === null && announced === null) return;
  const got = rawGet(db, 'SELECT MAX(sequence) AS top FROM events WHERE host = ? AND stream = ?', [
    row.host,
    row.stream,
  ])?.top;
  if (got === null || got === undefined) return;
  const top = Number(got);
  if (seq !== null && seq > top + 1) {
    result.missing = seq - top - 1;
    result.first_missing = top + 1;
  } else if (seq === null && announced !== null && announced > top) {
    result.missing = announced - top;
    result.first_missing = top + 1;
  }
}

function linkWindow(ts: string): [string, string] {
  const t = parseTs(ts);
  return [formatTs(t - LINK_WINDOW_MS), formatTs(t + LINK_WINDOW_MS)];
}

/**
 * The login session a sudo/su session was started from.
 *
 * pam_unix names that login's account as the actor, so the parent is the
 * actor's most recent ssh or console session on the same host that was open
 * at that moment. With two concurrent logins of the same account this picks
 * the newer one: good enough for a timeline, not proof.
 */
function findParent(db: DatabaseSync, row: EventRow): Id | null {
  if ((row.service !== null && LOGIN_SERVICES.includes(row.service)) || !row.actor) {
    return null;
  }
  const found = rawGet(
    db,
    `SELECT id FROM sessions
     WHERE host = ? AND user_name = ?
       AND service IN ('sshd', 'login')
       AND opened_at <= ?
       AND (closed_at IS NULL OR closed_at >= ?)
     ORDER BY opened_at DESC, id DESC LIMIT 1`,
    [row.host, row.actor, row.ts, row.ts],
  );
  return found ? (found.id as Id) : null;
}

function onSessionOpened(db: DatabaseSync, row: EventRow, eventId: Id): void {
  const parentId = findParent(db, row);

  // The matching session_closed may have arrived first (a short `sudo -n`
  // opens and closes within milliseconds, and each alert is its own curl
  // process). Complete that half-session instead of opening a second one.
  let orphan: RawRow | undefined;
  if (row.pid !== null) {
    orphan = rawGet(
      db,
      `SELECT id FROM sessions
       WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
         AND opened_at IS NULL AND closed_at >= ?
       ORDER BY closed_at, id LIMIT 1`,
      [row.host, row.pid, row.service, row.user_name, row.ts],
    );
  }

  let sessionId: Id;
  if (orphan) {
    sessionId = orphan.id as Id;
    run(
      db,
      `UPDATE sessions SET opened_at = ?, actor = ?, principal = ?, parent_id = ?
       WHERE id = ?`,
      [row.ts, row.actor, row.principal, parentId, sessionId],
    );
    // The close event was filed under the session's user; now that the
    // actor is known, file it under the actor like the open event.
    run(db, 'UPDATE events SET principal = ? WHERE session_id = ?', [row.principal, sessionId]);
  } else {
    sessionId = run(
      db,
      `INSERT INTO sessions
       (host, service, user_name, actor, principal, pid, opened_at, parent_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [row.host, row.service, row.user_name, row.actor, row.principal, row.pid, row.ts, parentId],
    ).lastInsertRowid;
  }

  run(db, 'UPDATE events SET session_id = ? WHERE id = ?', [sessionId, eventId]);

  // Attach the login alert(s) for this session if they arrived first.
  if (row.pid !== null) {
    const [lo, hi] = linkWindow(row.ts);
    const logins = rawAll(
      db,
      `SELECT id, source_ip, source_port, auth_method FROM events
       WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
         AND action IN (${LOGIN_ACTIONS.map(() => '?').join(', ')})
         AND session_id IS NULL AND ts BETWEEN ? AND ?
       ORDER BY ts, id`,
      [row.host, row.pid, row.service, row.user_name, ...LOGIN_ACTIONS, lo, hi],
    );
    for (const login of logins) attachLogin(db, sessionId, login);
  }
}

function onSessionClosed(db: DatabaseSync, row: EventRow, eventId: Id): void {
  let session: RawRow | undefined;
  if (row.pid !== null) {
    session = rawGet(
      db,
      `SELECT id, principal FROM sessions
       WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
         AND closed_at IS NULL AND opened_at <= ?
       ORDER BY opened_at DESC, id DESC LIMIT 1`,
      [row.host, row.pid, row.service, row.user_name, row.ts],
    );
  }

  let sessionId: Id;
  let principal: SQLInputValue;
  if (session) {
    sessionId = session.id as Id;
    principal = session.principal as SQLInputValue;
    run(db, 'UPDATE sessions SET closed_at = ? WHERE id = ?', [row.ts, sessionId]);
  } else {
    // Open not seen (yet): it may still arrive, or the receiver was not
    // running when the session started. Keep a half-session.
    principal = row.principal;
    sessionId = run(
      db,
      `INSERT INTO sessions (host, service, user_name, principal, pid, closed_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [row.host, row.service, row.user_name, principal, row.pid, row.ts],
    ).lastInsertRowid;
  }

  run(db, 'UPDATE events SET session_id = ?, principal = ? WHERE id = ?', [
    sessionId,
    principal,
    eventId,
  ]);
}

function onLogin(db: DatabaseSync, row: EventRow, eventId: Id): void {
  if (row.pid === null) return;
  const [lo, hi] = linkWindow(row.ts);
  const session = rawGet(
    db,
    `SELECT id FROM sessions
     WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
       AND opened_at BETWEEN ? AND ?
     ORDER BY opened_at DESC, id DESC LIMIT 1`,
    [row.host, row.pid, row.service, row.user_name, lo, hi],
  );
  if (session) {
    attachLogin(db, session.id as Id, {
      id: eventId,
      source_ip: row.source_ip,
      source_port: row.source_port,
      auth_method: row.auth_method,
    });
  }
}

function attachLogin(db: DatabaseSync, sessionId: Id, login: RawRow): void {
  run(db, 'UPDATE events SET session_id = ? WHERE id = ?', [sessionId, login.id as Id]);
  run(
    db,
    `UPDATE sessions SET
       source_ip = COALESCE(source_ip, ?),
       source_port = COALESCE(source_port, ?),
       auth_method = COALESCE(auth_method, ?)
     WHERE id = ?`,
    [
      login.source_ip as SQLInputValue,
      login.source_port as SQLInputValue,
      login.auth_method as SQLInputValue,
      sessionId,
    ],
  );
}

/**
 * Delete events older than `before` and sessions that ended before it.
 *
 * Sessions still open are kept whatever their age. Returns the number of
 * [events, sessions] removed.
 */
export function prune(db: DatabaseSync, before: string): [number, number] {
  db.exec('BEGIN IMMEDIATE');
  let result: [number, number];
  try {
    const events = run(db, 'DELETE FROM events WHERE ts < ?', [before]).changes;
    const sessions = run(
      db,
      'DELETE FROM sessions WHERE closed_at IS NOT NULL AND closed_at < ?',
      [before],
    ).changes;
    db.exec('COMMIT');
    result = [Number(events), Number(sessions)];
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // No transaction left to roll back; report the original error.
    }
    throw err;
  }
  return result;
}

// =============================================================================
// Reading
// =============================================================================

const RELATIVE = /^(\d{1,6})([smhdw])$/;
const UNIT_MS: Record<string, number> = {
  s: 1000,
  m: 60 * 1000,
  h: 3600 * 1000,
  d: 86400 * 1000,
  w: 7 * 86400 * 1000,
};

// The characters Python's str.strip() removes.
const PY_SPACE = '\\t\\n\\x0b\\x0c\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const PY_STRIP = new RegExp(`^[${PY_SPACE}]+|[${PY_SPACE}]+$`, 'g');

/** Python's str.strip(): JS trim() uses a slightly different whitespace set. */
export function pyStrip(text: string): string {
  return text.replace(PY_STRIP, '');
}

/**
 * Turn a user-supplied time into a stored timestamp (UTC).
 *
 * Accepts `now`, `today`, `yesterday`, a relative age (`90m`, `12h`, `7d`,
 * `2w`) or an ISO date/time (`2026-11-24`, `2026-11-24 09:00`,
 * `2026-11-24T09:00+07:00`). A time without an offset is local time.
 * Throws ValueError for anything else.
 */
export function parseWhen(text: string, now: Date = new Date()): string {
  const nowMs = now.getTime();
  const t = pyStrip(text).toLowerCase();
  if (t === 'now') return formatTs(nowMs);
  if (t === 'today' || t === 'yesterday') {
    // Python computes midnight in the UTC offset in force right now.
    const offsetMs = -now.getTimezoneOffset() * 60 * 1000;
    const local = nowMs + offsetMs;
    let midnight = local - (((local % 86400000) + 86400000) % 86400000) - offsetMs;
    if (t === 'yesterday') midnight -= 86400000;
    return formatTs(midnight);
  }
  const rel = RELATIVE.exec(t);
  if (rel) {
    return formatTs(nowMs - Number(rel[1]) * UNIT_MS[rel[2]]);
  }
  let iso = pyStrip(text);
  if (iso.endsWith('Z') || iso.endsWith('z')) {
    iso = iso.slice(0, -1) + '+00:00';
  }
  const ms = fromIsoFormat(iso);
  if (ms === null) throw new ValueError(`unrecognised time: ${JSON.stringify(text)}`);
  return formatTs(ms);
}

// Python 3.11+ datetime.fromisoformat (the C implementation in CPython's
// Modules/_datetimemodule.c): a date (YYYY-MM-DD, YYYYMMDD or an ISO week
// date), then optionally any single separator character and a time
// HH[[:]MM[[:]SS]][{.,}fraction] with an optional Z or +HH[[:]MM[[:]SS]]
// offset. Returns epoch ms, or null when Python would raise ValueError.
const ISO_DATE = /^(\d{4})(?:-(\d\d)-(\d\d)|(\d\d)(\d\d)|-W(\d\d)(?:-(\d))?|W(\d\d)(\d)?)$/;

const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9';

interface Hms {
  h: number;
  m: number;
  s: number;
  us: number;
  // CPython's return code 1: something other than the end of the string
  // follows (the caller decides whether that is an error).
  trailing: boolean;
}

/**
 * Port of CPython's parse_hh_mm_ss_ff: [HH[:?MM[:?SS]]][{.,}fraction] in
 * `str`, stopping at index `end` (the start of the offset, if any).
 */
function parseHms(str: string, end: number): Hms | null {
  const at = (i: number): string => (i < str.length ? str[i] : '\0');
  const vals = [0, 0, 0];
  let p = 0;
  let hasSep = true;
  for (let i = 0; i < 3; i++) {
    if (!isDigit(at(p)) || !isDigit(at(p + 1))) return null;
    vals[i] = Number(str.slice(p, p + 2));
    p += 2;
    const c = at(p++);
    if (i === 0) hasSep = c === ':';
    if (p >= end) return { h: vals[0], m: vals[1], s: vals[2], us: 0, trailing: c !== '\0' };
    if (hasSep && c === ':') continue;
    if (c === '.' || c === ',') break;
    if (hasSep) return null; // malformed time separator
    p--;
  }
  const toParse = Math.min(end - p, 6);
  const digits = str.slice(p, p + toParse);
  if (!/^\d+$/.test(digits)) return null;
  const us = Number(digits) * 10 ** (6 - toParse);
  p += toParse;
  while (isDigit(at(p))) p++; // digits beyond microseconds are dropped
  return { h: vals[0], m: vals[1], s: vals[2], us, trailing: at(p) !== '\0' };
}

function isoDateLength(s: string): number {
  // Mirrors CPython's _find_isoformat_datetime_separator.
  if (s.length === 7) return 7;
  if (s[4] === '-') {
    if (s[5] !== 'W') return 10;
    if (s.length > 8 && s[8] === '-') {
      if (s.length === 9) return -1;
      if (s.length > 10 && /\d/.test(s[10])) return 8;
      return 10;
    }
    return 8;
  }
  if (s[4] === 'W') {
    let idx = 7;
    while (idx < s.length && /\d/.test(s[idx])) idx++;
    if (idx < 9) return idx;
    return idx % 2 === 0 ? 7 : 8;
  }
  return 8;
}

function isoWeekToMs(y: number, week: number, day: number): number | null {
  if (week < 1 || day < 1 || day > 7) return null;
  if (week === 53) {
    // Only years starting on a Thursday, or leap years starting on a Wednesday.
    const jan1 = new Date(utcMs(y, 1, 1)).getUTCDay();
    const leap = daysInMonth(y, 2) === 29;
    if (!(jan1 === 4 || (jan1 === 3 && leap))) return null;
  } else if (week > 53) {
    return null;
  }
  const jan4 = utcMs(y, 1, 4);
  const jan4Weekday = (new Date(jan4).getUTCDay() + 6) % 7; // Monday = 0
  const week1Monday = jan4 - jan4Weekday * 86400000;
  return week1Monday + ((week - 1) * 7 + (day - 1)) * 86400000;
}

function fromIsoFormat(s: string): number | null {
  if (s.length < 7) return null;
  const dateLen = isoDateLength(s);
  if (dateLen < 0 || dateLen > s.length) return null;
  const dm = ISO_DATE.exec(s.slice(0, dateLen));
  if (!dm) return null;
  const year = Number(dm[1]);
  if (year < 1) return null;
  let dayMs: number | null;
  let y = year;
  let mo = 1;
  let d = 1;
  if (dm[6] !== undefined || dm[8] !== undefined) {
    dayMs = isoWeekToMs(year, Number(dm[6] ?? dm[8]), Number(dm[7] ?? dm[9] ?? 1));
    if (dayMs === null) return null;
    const dt = new Date(dayMs);
    [y, mo, d] = [dt.getUTCFullYear(), dt.getUTCMonth() + 1, dt.getUTCDate()];
  } else {
    mo = Number(dm[2] ?? dm[4]);
    d = Number(dm[3] ?? dm[5]);
  }
  if (!validDate(y, mo, d)) return null;

  let h = 0;
  let mi = 0;
  let sec = 0;
  let us = 0;
  let offset: number | null = null; // seconds east of UTC; null = local time
  let offUs = 0;
  if (s.length > dateLen) {
    // A separator was given, so a time must follow it.
    const timeText = s.slice(dateLen + 1);
    let tzPos = timeText.search(/[+\-Z]/);
    if (tzPos < 0) tzPos = timeText.length;
    const tm = parseHms(timeText, timeText === '' ? 1 : tzPos);
    if (!tm) return null;
    ({ h, m: mi, s: sec, us } = tm);
    if (h > 23 || mi > 59 || sec > 59) return null;
    if (tzPos === timeText.length) {
      if (tm.trailing) return null;
    } else if (timeText[tzPos] === 'Z') {
      if (tzPos + 1 < timeText.length) return null;
      offset = 0;
    } else {
      const tz = timeText.slice(tzPos + 1);
      const om = parseHms(tz, tz.length);
      if (!om || om.trailing) return null;
      const sign = timeText[tzPos] === '-' ? -1 : 1;
      offset = sign * (om.h * 3600 + om.m * 60 + om.s);
      // CPython returns UTC for a zero whole-second offset, dropping its
      // fraction.
      offUs = offset === 0 ? 0 : sign * om.us;
      if (Math.abs(offset * 1e6 + offUs) >= 86400 * 1e6) return null;
    }
  }
  if (offset === null) {
    // Naive means local time.
    const local = new Date(2000, mo - 1, d, h, mi, sec);
    local.setFullYear(y);
    return wholeSeconds(local.getTime() / 1000, us);
  }
  return wholeSeconds(utcMs(y, mo, d, h, mi, sec) / 1000 - offset, us - offUs);
}

function rangeSql(column: string, since: string | null, until: string | null): [string, string[]] {
  const clauses: string[] = [];
  const args: string[] = [];
  if (since) {
    clauses.push(`${column} >= ?`);
    args.push(since);
  }
  if (until) {
    clauses.push(`${column} <= ?`);
    args.push(until);
  }
  return [clauses.map((c) => ` AND ${c}`).join(''), args];
}

function count(cond: string): string {
  return `SUM(CASE WHEN ${cond} THEN 1 ELSE 0 END)`;
}

// A session counts as open when its start was received and its end was not.
// A close that was never delivered keeps a session "open" forever, so callers
// label these as "no close received yet" rather than "still logged in".
const OPEN = 'opened_at IS NOT NULL AND closed_at IS NULL';

const EVENT_SELECT = `SELECT e.*, s.opened_at AS session_opened_at,
                          s.closed_at AS session_closed_at
                   FROM events e LEFT JOIN sessions s ON s.id = e.session_id`;

function eventDict(r: RawRow): Row {
  const d = plain(r);
  delete d.raw;
  return d;
}

export interface Window {
  host?: string | null;
  since?: string | null;
  until?: string | null;
}

/**
 * Every event the user is part of, oldest first.
 *
 * Matches the account as the responsible person (principal), as the
 * account used (user.name) and as the account someone tried to become
 * (user.target.name), so `root` lists every way into root.
 */
export function queryEvents(
  db: DatabaseSync,
  user: string,
  { host = null, since = null, until = null, limit = 1000 }: Window & { limit?: number } = {},
): Row[] {
  let sql = EVENT_SELECT + ' WHERE (e.principal = ? OR e.user_name = ? OR e.target_user = ?)';
  const args: SQLInputValue[] = [user, user, user];
  if (host) {
    sql += ' AND e.host = ?';
    args.push(host);
  }
  const [rng, rargs] = rangeSql('e.ts', since, until);
  sql += rng + ' ORDER BY e.ts, e.id LIMIT ?';
  args.push(...rargs, limit);
  return rawAll(db, sql, args).map(eventDict);
}

/**
 * Sessions the user started or ran as, overlapping [since, until].
 *
 * A session counts when the user is its principal (alice's ssh login, and
 * her sudo to root) or its account (every session that ran as root).
 */
export function querySessions(
  db: DatabaseSync,
  user: string,
  { host = null, since = null, until = null }: Window = {},
): Row[] {
  let sql = `SELECT * FROM sessions
             WHERE (principal = ? OR user_name = ?)`;
  const args: SQLInputValue[] = [user, user];
  if (host) {
    sql += ' AND host = ?';
    args.push(host);
  }
  if (since) {
    sql += " AND COALESCE(closed_at, '9999') >= ?";
    args.push(since);
  }
  if (until) {
    sql += ' AND COALESCE(opened_at, closed_at) <= ?';
    args.push(until);
  }
  sql += ' ORDER BY host, COALESCE(opened_at, closed_at), id';
  return rawAll(db, sql, args).map(plain);
}

/**
 * One row per responsible account, most recently active first.
 *
 * By default an account that only ever appeared in failed logins (`admin`,
 * `oracle`, `test` from an internet scanner) is left out, so the list shows
 * people who actually got in. `includeFailedOnly` lists them too.
 */
export function queryUsers(
  db: DatabaseSync,
  {
    host = null,
    since = null,
    until = null,
    includeFailedOnly = false,
  }: Window & { includeFailedOnly?: boolean } = {},
): Row[] {
  let where = ' WHERE principal IS NOT NULL';
  const args: SQLInputValue[] = [];
  if (host) {
    where += ' AND host = ?';
    args.push(host);
  }
  const [rng, rargs] = rangeSql('ts', since, until);
  where += rng;
  args.push(...rargs);

  let sql = `SELECT principal AS user,
                     COUNT(*) AS events,
                     MIN(ts) AS first_seen,
                     MAX(ts) AS last_seen,
                     ${count("action = 'login_success'")} AS logins,
                     ${count("action = 'login_failure'")} AS failures,
                     ${count("action = 'session_opened' AND service = 'sudo'")} AS sudo,
                     ${count("action = 'session_opened' AND service = 'su'")} AS su,
                     ${count("kind = 'alert'")} AS alerts
              FROM events${where} GROUP BY principal`;
  if (!includeFailedOnly) {
    sql += ` HAVING ${count("action IN ('login_success', 'session_opened')")} > 0`;
  }
  sql += ' ORDER BY last_seen DESC';
  const rows = rawAll(db, sql, args).map(plain);

  const hosts = new Map<string, string[]>();
  for (const r of rawAll(db, `SELECT DISTINCT principal, host FROM events${where} ORDER BY host`, args)) {
    const key = r.principal as string;
    if (!hosts.has(key)) hosts.set(key, []);
    hosts.get(key)!.push(r.host as string);
  }
  for (const d of rows) d.hosts = hosts.get(d.user as string) ?? [];
  return rows;
}

/** Every monitored server that has sent at least one event. */
export function queryHosts(db: DatabaseSync): Row[] {
  const sql = `SELECT e.host, COUNT(*) AS events, MIN(e.ts) AS first_seen,
                     MAX(e.ts) AS last_seen, MAX(e.received_at) AS last_received,
                     (SELECT COUNT(*) FROM sessions s
                      WHERE s.host = e.host AND ${OPEN}) AS open_sessions
              FROM events e GROUP BY e.host ORDER BY e.host`;
  return rawAll(db, sql).map(plain);
}

// --- Delivery completeness ------------------------------------------------

// Heartbeats older than this many intervals mean the host, its daemon, its
// forwarder or the network path to this receiver is down.
export const HEARTBEAT_GRACE = 2;

function streamFilters(host: string | null, stream: string | null): [string, string[]] {
  let sql = '';
  const args: string[] = [];
  if (host !== null) {
    sql += ' AND host = ?';
    args.push(host);
  }
  if (stream !== null) {
    sql += ' AND stream = ?';
    args.push(stream);
  }
  return [sql, args];
}

/**
 * One row per daemon start (`pamsignal.stream`) of every host.
 *
 * `received` counts the distinct sequence numbers stored, `missing` the
 * numbers absent between the lowest and the highest stored, plus those a
 * heartbeat announced beyond the highest. Numbers below the lowest are not
 * counted: they predate this receiver or were pruned. `current` marks the
 * host's most recently heard stream; only that one can be
 * `heartbeat_overdue`, because an older stream ended when the daemon
 * restarted. `heartbeat_overdue` is null when the host sends no heartbeats.
 */
export function queryStreams(
  db: DatabaseSync,
  opts: { host?: string | null; now?: Date } = {},
): Row[] {
  const [where, args] = streamFilters(opts.host ?? null, null);
  const sql = `SELECT host, stream,
                     MIN(ts) AS first_seen, MAX(ts) AS last_seen,
                     MIN(received_at) AS first_received,
                     MAX(received_at) AS last_received,
                     COUNT(DISTINCT sequence) AS received,
                     MIN(sequence) AS min_sequence, MAX(sequence) AS max_sequence,
                     MAX(last_sequence) AS announced_sequence,
                     MAX(CASE WHEN action = 'heartbeat' THEN ts END)
                         AS last_heartbeat,
                     MAX(CASE WHEN action = 'heartbeat' THEN received_at END)
                         AS last_heartbeat_received,
                     (SELECT h.heartbeat_sec FROM events h
                      WHERE h.host = e.host AND h.stream = e.stream
                        AND h.heartbeat_sec IS NOT NULL
                      ORDER BY h.ts DESC, h.id DESC LIMIT 1) AS heartbeat_sec
              FROM events e
              WHERE stream IS NOT NULL${where}
              GROUP BY host, stream
              ORDER BY host, first_received, stream`;
  const rows = rawAll(db, sql, args).map(plain);
  const newest = new Map<string, [string, string]>();
  const later = (a: [string, string], b: [string, string]): boolean =>
    a[0] !== b[0] ? a[0] > b[0] : a[1] > b[1];
  for (const r of rows) {
    const key: [string, string] = [r.last_received as string, r.stream as string];
    const seen = newest.get(r.host as string);
    if (!seen || later(key, seen)) newest.set(r.host as string, key);
  }
  const clock = (opts.now ?? new Date()).getTime();
  for (const r of rows) {
    const top = r.max_sequence as number | null;
    const low = r.min_sequence as number | null;
    const announced = r.announced_sequence as number | null;
    let missing = 0;
    if (top !== null && low !== null) {
      missing = top - low + 1 - (r.received as number);
      if (announced !== null && announced > top) missing += announced - top;
    }
    r.missing = missing;
    const best = newest.get(r.host as string) as [string, string];
    r.current = best[0] === r.last_received && best[1] === r.stream;
    let overdue: boolean | null = null;
    const every = r.heartbeat_sec as number | null;
    if (r.current && every && r.last_heartbeat_received) {
      const age = (clock - parseTs(r.last_heartbeat_received as string)) / 1000;
      overdue = age > HEARTBEAT_GRACE * every;
    }
    r.heartbeat_overdue = overdue;
  }
  return rows;
}

/**
 * Runs of missing sequence numbers, by host, stream and first number.
 *
 * `kind` is `hole` for numbers missing between two stored events (`after`
 * and `before` are their times) and `tail` for numbers a heartbeat
 * announced beyond the highest stored (`before` is the first heartbeat that
 * announced them). The `delivery_gap` events the forwarder sends when the
 * journal lost entries are ordinary events: list them with
 * `queryFeed({ actions: ['delivery_gap'] })`.
 */
export function queryGaps(
  db: DatabaseSync,
  opts: { host?: string | null; stream?: string | null; limit?: number } = {},
): Row[] {
  const [where, args] = streamFilters(opts.host ?? null, opts.stream ?? null);
  const sql = `WITH seq AS (
                SELECT host, stream, sequence, ts,
                       LAG(sequence) OVER w AS prev, LAG(ts) OVER w AS prev_ts
                FROM events
                WHERE stream IS NOT NULL AND sequence IS NOT NULL${where}
                WINDOW w AS (PARTITION BY host, stream ORDER BY sequence)
              ),
              tops AS (
                SELECT host, stream, MAX(sequence) AS top,
                       MAX(last_sequence) AS announced
                FROM events WHERE stream IS NOT NULL${where}
                GROUP BY host, stream
                HAVING top IS NOT NULL AND announced > top
              )
              SELECT host, stream, prev + 1 AS first_sequence,
                     sequence - 1 AS last_sequence, sequence - prev - 1 AS missing,
                     'hole' AS kind, prev_ts AS after, ts AS before
              FROM seq WHERE prev IS NOT NULL AND sequence > prev + 1
              UNION ALL
              SELECT t.host, t.stream, t.top + 1, t.announced, t.announced - t.top,
                     'tail',
                     (SELECT MAX(e.ts) FROM events e WHERE e.host = t.host
                        AND e.stream = t.stream AND e.sequence = t.top),
                     (SELECT MIN(e.ts) FROM events e WHERE e.host = t.host
                        AND e.stream = t.stream AND e.last_sequence > t.top)
              FROM tops t
              ORDER BY host, stream, first_sequence
              LIMIT ?`;
  return rawAll(db, sql, [...args, ...args, opts.limit ?? 500]).map(plain);
}

// --- Fleet-wide views (used by the /api/ routes) --------------------------

const CURSOR = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\|(\d{1,19})$/;
const MAX_ROWID = 2n ** 63n - 1n;

export interface FeedOptions extends Window {
  user?: string | null;
  actions?: string[] | null;
  services?: string[] | null;
  kind?: string | null;
  ip?: string | null;
  limit?: number;
  cursor?: string | null;
}

/**
 * Events across the fleet, newest first, with keyset paging.
 *
 * `user` matches every role (principal, account, target) like queryEvents.
 * `cursor` is the `next_cursor` of the previous page; it is validated here
 * and throws ValueError when malformed. Returns the page and the cursor for
 * the next one (null on the last page).
 */
export function queryFeed(
  db: DatabaseSync,
  {
    host = null,
    user = null,
    actions = null,
    kind = null,
    ip = null,
    services = null,
    since = null,
    until = null,
    limit = 200,
    cursor = null,
  }: FeedOptions = {},
): [Row[], string | null] {
  let sql = EVENT_SELECT + ' WHERE 1 = 1';
  const args: SQLInputValue[] = [];
  if (host) {
    sql += ' AND e.host = ?';
    args.push(host);
  }
  if (user) {
    sql += ' AND (e.principal = ? OR e.user_name = ? OR e.target_user = ?)';
    args.push(user, user, user);
  }
  if (actions && actions.length > 0) {
    sql += ` AND e.action IN (${actions.map(() => '?').join(', ')})`;
    args.push(...actions);
  }
  if (kind) {
    sql += ' AND e.kind = ?';
    args.push(kind);
  }
  if (ip) {
    sql += ' AND e.source_ip = ?';
    args.push(ip);
  }
  if (services && services.length > 0) {
    sql += ` AND e.service IN (${services.map(() => '?').join(', ')})`;
    args.push(...services);
  }
  const [rng, rargs] = rangeSql('e.ts', since, until);
  sql += rng;
  args.push(...rargs);
  if (cursor) {
    const m = CURSOR.exec(cursor);
    if (!m || BigInt(m[2]) > MAX_ROWID) throw new ValueError('invalid cursor');
    sql += ' AND (e.ts < ? OR (e.ts = ? AND e.id < ?))';
    args.push(m[1], m[1], BigInt(m[2]));
  }
  sql += ' ORDER BY e.ts DESC, e.id DESC LIMIT ?';
  args.push(limit + 1);
  let raw = rawAll(db, sql, args);
  let nextCursor: string | null = null;
  if (raw.length > limit) {
    raw = raw.slice(0, limit);
    const last = raw[raw.length - 1];
    nextCursor = `${last.ts}|${last.id}`;
  }
  return [raw.map(eventDict), nextCursor];
}

/** One event with its original payload (parsed JSON) under `raw`. */
export function getEvent(db: DatabaseSync, eventId: number | bigint): Row | null {
  const r = rawGet(db, EVENT_SELECT + ' WHERE e.id = ?', [eventId]);
  if (r === undefined) return null;
  const d = plain(r);
  try {
    d.raw = JSON.parse(d.raw as string);
  } catch {
    // keep the stored text if it is not JSON
  }
  return d;
}

/**
 * Sessions across the fleet, most recent start first.
 *
 * With `openOnly`, every session without a close is returned whatever the
 * window, because "who is on the servers now" ignores `since`.
 */
export function querySessionList(
  db: DatabaseSync,
  {
    host = null,
    user = null,
    services = null,
    openOnly = false,
    since = null,
    until = null,
    limit = 200,
  }: Window & {
    user?: string | null;
    services?: string[] | null;
    openOnly?: boolean;
    limit?: number;
  } = {},
): Row[] {
  let sql = 'SELECT * FROM sessions WHERE 1 = 1';
  const args: SQLInputValue[] = [];
  if (host) {
    sql += ' AND host = ?';
    args.push(host);
  }
  if (user) {
    sql += ' AND (principal = ? OR user_name = ?)';
    args.push(user, user);
  }
  if (services && services.length > 0) {
    sql += ` AND service IN (${services.map(() => '?').join(', ')})`;
    args.push(...services);
  }
  if (openOnly) {
    sql += ` AND ${OPEN}`;
  } else {
    if (since) {
      sql += " AND COALESCE(closed_at, '9999') >= ?";
      args.push(since);
    }
    if (until) {
      sql += ' AND COALESCE(opened_at, closed_at) <= ?';
      args.push(until);
    }
  }
  sql += ' ORDER BY COALESCE(opened_at, closed_at) DESC, id DESC LIMIT ?';
  args.push(limit);
  return rawAll(db, sql, args).map(plain);
}

/**
 * Totals, a time series and the noisiest failing sources for a window.
 *
 * Buckets are UTC hours or days, keyed by their start time.
 */
export function queryStats(
  db: DatabaseSync,
  { host = null, since = null, until = null, bucket = 'hour' }: Window & { bucket?: string } = {},
): Row {
  if (bucket !== 'hour' && bucket !== 'day') {
    throw new ValueError('bucket must be hour or day');
  }
  const key =
    bucket === 'hour' ? "substr(ts, 1, 13) || ':00:00Z'" : "substr(ts, 1, 10) || 'T00:00:00Z'";
  let where = ' WHERE 1 = 1';
  const args: SQLInputValue[] = [];
  if (host) {
    where += ' AND host = ?';
    args.push(host);
  }
  const [rng, rargs] = rangeSql('ts', since, until);
  where += rng;
  args.push(...rargs);

  const measures = `${count("action = 'login_success'")} AS logins,
                   ${count("action = 'login_failure'")} AS failures,
                   ${count("action = 'session_opened' AND service = 'sudo'")} AS sudo,
                   ${count("action = 'session_opened' AND service = 'su'")} AS su,
                   ${count("kind = 'alert'")} AS alerts`;

  const totals = plain(
    rawGet(
      db,
      `SELECT COUNT(*) AS events, ${measures},
              COUNT(DISTINCT principal) AS users,
              COUNT(DISTINCT host) AS hosts
       FROM events${where}`,
      args,
    )!,
  );
  for (const k of Object.keys(totals)) totals[k] = totals[k] || 0;

  let openSql = `SELECT COUNT(*) AS n FROM sessions WHERE ${OPEN}`;
  const openArgs: SQLInputValue[] = [];
  if (host) {
    openSql += ' AND host = ?';
    openArgs.push(host);
  }
  totals.open_sessions = jsValue(rawGet(db, openSql, openArgs)!.n);

  const series = rawAll(
    db,
    `SELECT ${key} AS t, ${measures} FROM events${where} GROUP BY t ORDER BY t`,
    args,
  ).map(plain);

  const failed = rawAll(
    db,
    `SELECT source_ip AS ip, COUNT(*) AS failures, MAX(ts) AS last_seen,
            COUNT(DISTINCT user_name) AS accounts
     FROM events${where}
       AND action = 'login_failure' AND source_ip IS NOT NULL
     GROUP BY source_ip ORDER BY failures DESC, last_seen DESC LIMIT 10`,
    args,
  ).map(plain);

  return { bucket, totals, series, top_failed_sources: failed };
}

/**
 * Source IPs seen in login events, with what came from each.
 *
 * `accounts` lists the account names tried or used from that address,
 * which is how a single attacker address shows up against many names.
 */
export function querySources(
  db: DatabaseSync,
  {
    host = null,
    user = null,
    since = null,
    until = null,
    limit = 500,
  }: Window & { user?: string | null; limit?: number } = {},
): Row[] {
  let where = ' WHERE source_ip IS NOT NULL';
  const args: SQLInputValue[] = [];
  if (host) {
    where += ' AND host = ?';
    args.push(host);
  }
  if (user) {
    where += ' AND (principal = ? OR user_name = ?)';
    args.push(user, user);
  }
  const [rng, rargs] = rangeSql('ts', since, until);
  where += rng;
  args.push(...rargs);
  const sql = `SELECT source_ip AS ip, COUNT(*) AS events,
                     SUM(CASE WHEN action IN ('login_success', 'login_after_failures')
                              THEN 1 ELSE 0 END) AS logins,
                     SUM(CASE WHEN action = 'login_failure' THEN 1 ELSE 0 END) AS failures,
                     SUM(CASE WHEN kind = 'alert' THEN 1 ELSE 0 END) AS alerts,
                     MIN(ts) AS first_seen, MAX(ts) AS last_seen
              FROM events${where} GROUP BY source_ip
              ORDER BY last_seen DESC LIMIT ?`;
  const rows = rawAll(db, sql, [...args, limit]).map(plain);
  const names = new Map<string, string[]>();
  const hosts = new Map<string, string[]>();
  for (const r of rawAll(db, `SELECT DISTINCT source_ip, user_name, host FROM events${where}`, args)) {
    const ip = r.source_ip as string;
    if (!names.has(ip)) names.set(ip, []);
    if (!hosts.has(ip)) hosts.set(ip, []);
    const userName = r.user_name as string | null;
    if (userName && !names.get(ip)!.includes(userName)) names.get(ip)!.push(userName);
    if (!hosts.get(ip)!.includes(r.host as string)) hosts.get(ip)!.push(r.host as string);
  }
  for (const d of rows) {
    d.accounts = sortStrings(names.get(d.ip as string) ?? []);
    d.hosts = sortStrings(hosts.get(d.ip as string) ?? []);
  }
  return rows;
}

// Python sorts str by code point; JS's default sort compares UTF-16 units.
function sortStrings(list: string[]): string[] {
  const cmp = (a: string, b: string): number => {
    const ia = a[Symbol.iterator]();
    const ib = b[Symbol.iterator]();
    for (;;) {
      const x = ia.next();
      const y = ib.next();
      if (x.done || y.done) return x.done ? (y.done ? 0 : -1) : 1;
      const d = x.value.codePointAt(0)! - y.value.codePointAt(0)!;
      if (d !== 0) return d;
    }
  };
  return [...list].sort(cmp);
}

/** Size and freshness of the store. */
export function health(db: DatabaseSync): Row {
  return plain(
    rawGet(
      db,
      'SELECT COUNT(*) AS events, MAX(ts) AS last_event, MAX(received_at) AS last_received ' +
        'FROM events',
    )!,
  );
}
