import express, { Request, Response, NextFunction } from 'express';
import helmet from 'helmet';
import morgan from 'morgan';

import api from './api';
import * as store from './store';
import { bearerMatches, dbPath, safe, safeEqual } from './util';

export { safe, safeEqual };

const app = express();

// Express best practices: security headers and request logging
// Disable morgan during tests to avoid cluttering test output
if (process.env.NODE_ENV !== 'test') {
  app.use(morgan('combined'));
}
app.use(helmet());

// Parse JSON bodies (PAMSignal sends JSON payloads). 64 KB cap keeps an
// unauthenticated attacker from forcing unbounded JSON allocation; PAMSignal
// payloads are well under 4 KB in practice.
app.use(express.json({ limit: '64kb' }));

/**
 * Authentication Middleware
 *
 * Enforces the use of a Bearer token in the Authorization header.
 * Configure pamsignal.conf with:
 *   webhook_auth_header = Authorization: Bearer <token>
 */
const authenticate = (req: Request, res: Response, next: NextFunction): void => {
  const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;

  if (!WEBHOOK_SECRET) {
    if (process.env.NODE_ENV !== 'test') {
      console.warn('[WARN] WEBHOOK_SECRET is not set. Accepting all requests.');
    }
    return next();
  }

  if (bearerMatches(req, WEBHOOK_SECRET)) {
    return next();
  }

  if (process.env.NODE_ENV !== 'test') {
    console.warn(`[AUTH FAILED] Unauthorized access attempt from IP: ${req.ip}`);
  }
  res.status(401).json({ error: 'Unauthorized: Invalid or missing token' });
};

/**
 * PAMSignal Webhook Endpoint
 */
app.post('/webhook/pamsignal', authenticate, (req: Request, res: Response): void => {
  // express.json() silently skips parsing for non-application/json bodies
  // (req.body stays undefined). Without this explicit 415 a text/plain POST
  // would fall through to the payload validator and return 400, which is
  // technically wrong: ASVS-aligned APIs answer 415 for unsupported media
  // types so clients can tell the difference between "your body was bad"
  // and "I don't accept this content type".
  if (!req.is('application/json')) {
    res.status(415).json({ error: 'Unsupported Media Type: expected application/json' });
    return;
  }

  const payload = req.body;

  // Basic validation to ensure it's a valid PAMSignal ECS payload
  if (!payload || !payload.event || !payload.pamsignal) {
    if (process.env.NODE_ENV !== 'test') console.warn('[BAD REQUEST] Invalid payload format received');
    res.status(400).json({ error: 'Bad Request: Invalid payload format' });
    return;
  }

  // Store the event before logging it. A failed write answers 500 so
  // `pamsignal --test-alert` (which checks the status) reports the channel
  // as FAILED instead of silently losing the timeline. Normal alerts are
  // fire-and-forget either way.
  //
  // Delivery is at least once: a copy of a stored event (same host and
  // event.id) is acknowledged with 200 like the first one, so the sender
  // moves on, and is not stored or printed again.
  let stored: store.StoreResult;
  try {
    const db = store.connect(dbPath());
    try {
      stored = store.storeEvent(db, payload);
    } finally {
      db.close();
    }
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.error(
        `[STORE FAILED] could not write event to ${safe(dbPath())}: ${safe((err as Error)?.message)}`,
      );
    }
    res.status(500).json({ error: 'Internal Server Error: event not stored' });
    return;
  }

  const { event, user, source, host, process: proc, pamsignal } = payload;
  const eventAction = event.action;

  if (stored.duplicate) {
    if (process.env.NODE_ENV !== 'test') {
      console.log(`[DUPLICATE] Event ${safe(event?.id)} from ${safe(host?.hostname)} was already stored`);
    }
    res.status(200).json({ status: 'success', message: 'Duplicate ignored' });
    return;
  }
  if (stored.missing > 0 && process.env.NODE_ENV !== 'test') {
    const first = stored.first_missing as number;
    console.log(
      `[GAP] ${stored.missing} event(s) missing from ${safe(host?.hostname)}, stream ` +
        `${safe(pamsignal?.stream)}: sequence ${first} to ${first + stored.missing - 1}`,
    );
  }

  // Handle the different PAMSignal events
  if (process.env.NODE_ENV !== 'test') {
    switch (eventAction) {
      case 'login_success':
        console.log(`[LOGIN_SUCCESS] User '${safe(user?.name)}' logged in via ${safe(source?.ip)} on ${safe(host?.hostname)} (PID: ${safe(proc?.pid)})`);
        break;

      case 'login_failure':
        console.log(`[LOGIN_FAILED] Failed login attempt for user '${safe(user?.name)}' from ${safe(source?.ip)} on ${safe(host?.hostname)}`);
        break;

      case 'brute_force_detected':
        console.log(`[BRUTE_FORCE] ${safe(pamsignal?.attempts)} failed attempts detected from IP ${safe(source?.ip)} in ${safe(pamsignal?.window_sec)}s!`);
        break;

      case 'login_after_failures':
        console.log(`[LOGIN_AFTER_FAILURES] User '${safe(user?.name)}' logged in from ${safe(source?.ip)} after ${safe(pamsignal?.failures)} failed attempts on ${safe(host?.hostname)}: possible guessed password!`);
        break;

      case 'test_alert':
        console.log(`[TEST_ALERT] Test alert received from ${safe(host?.hostname)}, webhook channel is working`);
        break;

      case 'session_opened':
        console.log(`[SESSION_OPEN] Session opened for user '${safe(user?.name)}' on ${safe(host?.hostname)}`);
        break;

      case 'session_closed':
        console.log(`[SESSION_CLOSE] Session closed for user '${safe(user?.name)}' on ${safe(host?.hostname)}`);
        break;

      case 'heartbeat':
        console.log(`[HEARTBEAT] ${safe(host?.hostname)} is up, last sequence ${safe(pamsignal?.last_sequence)}`);
        break;

      case 'delivery_gap':
        console.log(
          `[DELIVERY_GAP] ${safe(host?.hostname)}: events between ${safe(pamsignal?.after)} and ` +
            `${safe(pamsignal?.until)} may be lost (${safe(pamsignal?.reason)})`,
        );
        break;

      default:
        console.log(`[UNKNOWN_EVENT] Received unknown event action: ${safe(eventAction)}`);
        break;
    }
  }

  // Respond quickly to avoid tying up the sender
  res.status(200).json({ status: 'success', message: 'Event received' });
});

// Read-only timeline API (enabled by API_TOKEN), see api.ts.
app.use('/api', api);

export default app;
