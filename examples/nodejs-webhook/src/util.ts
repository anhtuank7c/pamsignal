import { timingSafeEqual } from 'node:crypto';

import type { Request } from 'express';

export const DEFAULT_DB_PATH = 'pamsignal-events.db';

/** The event store file: DB_PATH, or pamsignal-events.db in the working dir. */
export function dbPath(): string {
  return process.env.DB_PATH || DEFAULT_DB_PATH;
}

/**
 * Constant-time string comparison. `a === b` short-circuits at the first
 * differing byte, leaking the secret byte-by-byte via response-time
 * differences. timingSafeEqual requires equal-length buffers.
 */
export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) {
    // Still do a fixed-length compare so total time stays input-independent.
    timingSafeEqual(ab, ab);
    return false;
  }
  return timingSafeEqual(ab, bb);
}

/** True when the request carries `Authorization: Bearer <secret>`. */
export function bearerMatches(req: Request, secret: string): boolean {
  const authHeader = req.headers.authorization ?? '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice('Bearer '.length) : '';
  return safeEqual(token, secret);
}

/**
 * Strip control characters from user-controlled values before logging.
 * PAMSignal payloads are JSON, so an attacker can put newlines, ANSI escape
 * sequences, or fake log lines in any string field. Replace anything below
 * 0x20 (and DEL) with '?' and cap length so a malicious peer cannot inject
 * log entries or terminal escapes into the receiver's stdout.
 */
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\x00-\x1f\x7f]/g;
export function safe(value: unknown): string {
  if (value === undefined || value === null) return String(value);
  return String(value).replace(CONTROL_CHARS, '?').slice(0, 200);
}
