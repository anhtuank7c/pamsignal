# PAMSignal Node.js Webhook Receiver

> **English** · [Tiếng Việt](../../docs/vi/examples/nodejs-webhook.md)

This is a ready-to-use example of a Custom Webhook receiver built with **TypeScript**, Node.js, and Express. It receives structured ECS JSON alerts from PAMSignal, stores them in SQLite, and serves them through a read-only JSON API. It follows the same contract as the [Python example](../python-webhook/README.md): the same webhook endpoint, env vars and mTLS behavior, the same database schema (either receiver can read a file the other wrote) and the same `/api/` routes and JSON, so a client written for one works with either backend.

This example incorporates Express best practices, including:
- **TypeScript** for strict type safety and modern syntax
- **Security Headers** using `helmet`
- **Request Logging** using `morgan`
- **Authentication** using a secret Bearer token
- A **SQLite event store** (Node.js's built-in `node:sqlite`, no extra dependency) that links each login to its `sudo` and `su` sessions and its logout, served by a read-only API (see [Event store and read-only API](#event-store-and-read-only-api))

## Getting Started

### 1. Install Dependencies

Ensure you have Node.js 22.13 or later (the event store uses the built-in `node:sqlite` module) and [pnpm](https://pnpm.io/installation), then run:

```bash
pnpm install
```

Use pnpm rather than npm: the lockfile is `pnpm-lock.yaml`, and the security overrides for vulnerable transitive dependencies live in `pnpm-workspace.yaml`, which npm ignores.

Some Node.js versions still mark `node:sqlite` as experimental and print `ExperimentalWarning: SQLite is an experimental feature and might change at any time` once at startup. The warning is harmless.

### 2. Configure Environment

Copy the example environment file and set a strong secret token:

```bash
cp .env.example .env
```

Edit `.env` and set `WEBHOOK_SECRET` to a random string (e.g. `openssl rand -hex 32`).

Two optional settings control the event store and the API:

| Variable | Default | Meaning |
|---|---|---|
| `DB_PATH` | `./pamsignal-events.db` | SQLite file that receives every event. Created on the first event, owner-only (`0600`). A symlink is refused |
| `API_TOKEN` | unset | Enables the [read-only API](#read-only-api). Use a different value from `WEBHOOK_SECRET` |

### 3. Build & Run the Server

```bash
# Compile TypeScript to JavaScript (outputs to dist/ directory)
pnpm run build

# Run the compiled code for production
pnpm start

# For development (auto-restarts on file changes without building)
pnpm run dev
```

The server will start listening on `http://localhost:3000/webhook/pamsignal` and prints where it stores events:

```text
PAMSignal Webhook Receiver listening on http://localhost:3000/webhook/pamsignal
Storing events in /opt/pamsignal-nodejs-webhook/pamsignal-events.db
```

With `API_TOKEN` set it also prints `Timeline API enabled on http://localhost:3000/api/`.

## Integrating with PAMSignal

This Express app strictly enforces `Authorization: Bearer <token>` to avoid leaking secrets through URL access logs. PAMSignal supports this directly via the `webhook_auth_header` config key, so no reverse proxy is required.

PAMSignal only sends to HTTPS: `webhook_url` must start with `https://` (the config is rejected otherwise) and curl runs with `--proto =https`. The plain-HTTP mode above is for curl and Bruno tests. For real alerts, run the receiver with TLS (see [Mutual TLS](#mutual-tls-advanced)) or behind a TLS reverse proxy.

### Direct configuration (recommended)

Edit `/etc/pamsignal/pamsignal.conf`:

```ini
webhook_url = https://your-receiver.example.com/webhook/pamsignal
webhook_auth_header = Authorization: Bearer your_super_secret_token_here
```

Reload PAMSignal to apply the changes:

```bash
sudo systemctl reload pamsignal
```

Then check the channel end to end. `--test-alert` sends one `test_alert` payload to every configured channel and reports `ok` or `FAILED` for each; the receiver logs a `[TEST_ALERT]` line:

```bash
sudo -u pamsignal pamsignal --test-alert
```

The header value is passed to curl via a memfd-backed config file, so the token never appears in `/proc/<pid>/cmdline`. Set `0640 root:pamsignal` on `pamsignal.conf` to keep the value off-disk-readable for non-daemon users.

### Reverse proxy (alternative)

If you front the receiver with Nginx/Caddy/Traefik anyway (TLS termination, rate-limit, etc.), you can let the proxy inject the header instead:

- Proxy: `proxy_set_header Authorization "Bearer your_super_secret_token_here";`
- pamsignal.conf: `webhook_url = https://your-secure-proxy.local/webhook/pamsignal` (omit `webhook_auth_header`)

### Mutual TLS (advanced)

If you already run an internal PKI, this example can run as an mTLS-enforcing HTTPS receiver that pairs with pamsignal's `webhook_client_cert` / `webhook_client_key` config. The server picks HTTPS over plain HTTP automatically when the TLS env vars are set.

#### Local end-to-end demo

```bash
# 1. Generate a CA + server cert + client cert in the shared dir.
#    The `./certs/` path here is a symlink to ../shared-certs/, so the
#    Python example and the Bruno collection pick up the same files.
(cd ../shared-certs && ./gen-test-certs.sh)

# 2. Configure this example to listen on HTTPS and require a client cert.
cat >> .env <<'EOF'
TLS_KEY_PATH=./certs/server.key
TLS_CERT_PATH=./certs/server.crt
TLS_CLIENT_CA_PATH=./certs/ca.crt
TLS_REQUIRE_CLIENT_CERT=true
EOF

# 3. Start the receiver.
pnpm run dev   # or: pnpm run build && pnpm start
```

You should see `PAMSignal Webhook Receiver listening on https://localhost:3000/webhook/pamsignal (mTLS, client cert required)`.

#### Configure pamsignal

In `/etc/pamsignal/pamsignal.conf`:

```ini
webhook_url = https://localhost:3000/webhook/pamsignal
webhook_auth_header = Authorization: Bearer your_super_secret_token_here
webhook_client_cert = /etc/pamsignal/webhook-client.crt
webhook_client_key  = /etc/pamsignal/webhook-client.key
# Required because the demo CA isn't in the system trust store.
webhook_ca_bundle   = /etc/pamsignal/webhook-ca.crt
```

PAMSignal will not use the files from `./certs/` directly: it opens each path with `O_NOFOLLOW` (symlinks are rejected), each file must be owned by `root` or the daemon user, the key must not be group- or world-readable, and the unit's `ProtectHome=yes` hides `/home`. Copy them into place, with the key owned by `pamsignal` because curl runs as that user:

```bash
sudo install -m 0644 -o root -g root certs/client.crt /etc/pamsignal/webhook-client.crt
sudo install -m 0644 -o root -g root certs/ca.crt     /etc/pamsignal/webhook-ca.crt
sudo install -m 0600 -o pamsignal -g pamsignal certs/client.key /etc/pamsignal/webhook-client.key
sudo -u pamsignal pamsignal --check-config
```

Reload pamsignal (`sudo systemctl reload pamsignal`) and run `sudo -u pamsignal pamsignal --test-alert`; the receiver should log a `[TEST_ALERT]` line. A request from any client without a valid cert (e.g. `curl https://localhost:3000/webhook/pamsignal`) will be rejected at the TLS handshake before reaching Express.

#### Production layout

For production deployments, replace the demo files with ones managed by your cert pipeline (cert-manager, certbot, `systemd-creds`, internal CA + ACME, etc.). The four env vars and the `webhook_*` config keys are unchanged. `gen-test-certs.sh` is for local/CI testing; do not ship its output to production.

mTLS combines additively with `webhook_auth_header` if the receiver wants both (mTLS for transport-layer service identity, Bearer for per-request authorization). The Express middleware in this example checks the Bearer token regardless of the transport, so an mTLS-only deployment can simply leave `WEBHOOK_SECRET` unset (or set both for defense in depth).

## What PAMSignal sends

PAMSignal posts one ECS JSON object per alert. The receiver checks only that `event` and `pamsignal` are present, then logs one line per `event.action`:

| `event.action` | When | Fields the log line uses |
|---|---|---|
| `login_success` | Successful login | `user.name`, `source.ip`, `host.hostname`, `process.pid` |
| `login_failure` | Failed login (`sudo`/`su` failures are not sent one by one; they only count toward brute force) | `user.name`, `source.ip`, `host.hostname` |
| `session_opened`, `session_closed` | Session start and end | `user.name`, `host.hostname` |
| `brute_force_detected` | `fail_threshold` failures inside `fail_window_sec` | `pamsignal.attempts`, `source.ip`, `pamsignal.window_sec` |
| `login_after_failures` | A login that succeeds right after a run of failures from the same IP | `user.name`, `source.ip`, `pamsignal.failures`, `host.hostname` |
| `test_alert` | `pamsignal --test-alert` | `host.hostname` |
| `heartbeat` | Every `webhook_heartbeat_sec` with `webhook_delivery = journal` or `webhook_heartbeat_post = 1` | `host.hostname`, `pamsignal.last_sequence` |
| `delivery_gap` | The journal forwarder found entries it had not delivered gone from the journal | `host.hostname`, `pamsignal.after`, `pamsignal.until`, `pamsignal.reason` |

Any other action is logged as `[UNKNOWN_EVENT]`. Two payload shapes matter if you extend the handler:

- Session events have no `source` object. When the session was opened from another account (for example a `sudo` session started by `alice`), `pamsignal.actor` holds that account and `user.name` stays the session's user.
- A local `sudo`/`su` brute force has no `source` object: `user.name` is the account typing the passwords and `user.target.name` the account it tried to become. The demo log line prints `source.ip`, so it shows `undefined` for this case.

Full payload examples and the field reference are in [docs/alerts.md](../../docs/alerts.md#custom-webhook-ecs-json).

## Event store and read-only API

A chat channel shows alerts one by one, mixed across servers and people, so it is hard to see that alice logged in, became root two minutes later, switched to `deploy`, and logged out an hour after. This receiver keeps every alert in SQLite and links the ones that belong together, so you can ask about one person or look at the whole fleet.

Every accepted payload is stored before its console line is logged. If the write fails, the receiver answers `500` with `{"error": "Internal Server Error: event not stored"}`, so `pamsignal --test-alert` reports the channel as `FAILED` instead of silently losing events.

The store is a port of the Python example's `store.py`: the same tables, columns, indexes and `PRAGMA user_version = 2`, WAL mode, and the same linking rules. You can point both receivers, or the Python `timeline.py` CLI, at the same file.

### How events are linked

| What | How |
|---|---|
| Who is responsible | `pamsignal.actor` when PAMSignal sends one (the account whose login ran `sudo` or `su`), otherwise `user.name`. A `sudo` to root by alice belongs to alice |
| Session start and end | `session_opened` and `session_closed` with the same host, PAM service, `process.pid` and user. The close event takes the responsible person from its session, because PAMSignal sends the actor only on the open event |
| Where a login came from | The `login_success` with the same host, service, pid and user, within 2 minutes of the session start: gives the session its source IP, port and auth method |
| `sudo`/`su` inside a login | The actor's newest ssh or console session on the same host that was open at that moment. With two simultaneous logins of the same account, it picks the newer one |

Each alert is sent by its own curl process, so a short `sudo` can deliver its close before its open. Every link is made by whichever event arrives second, so the order does not matter. Times come from the payload's `@timestamp` and are stored in UTC (`2026-12-11T02:00:01Z`); the arrival time is used only when `@timestamp` is missing or invalid.

### Read-only API

Set `API_TOKEN` to serve the stored data as JSON. This is version 1 of the API, identical to the Python example's. Every route needs `Authorization: Bearer <API_TOKEN>`. Most routes take `host`, `since` and `until`; times can be `now`, `today`, `yesterday`, an age (`90m`, `12h`, `7d`, `2w`) or a date (`2026-11-24`, `2026-11-24 09:00`, `2026-11-24T09:00+07:00`), and a date without an offset is the receiver's local time. Responses use UTC timestamps.

| Route | Returns |
|---|---|
| `GET /api/health` | `api_version` (1), `backend` (`node`), the number of stored events, and the newest event and arrival times |
| `GET /api/hosts` | Every server that has sent an event, with its first and last event, last arrival and open session count |
| `GET /api/users` | One entry per person: counts of logins, `sudo`, `su`, failures and alerts, first and last event, hosts. Default window 7 days; `all=1` adds names seen only in failed logins |
| `GET /api/timeline?user=alice` | `sessions` (with `parent_id` for nesting) and `events` (oldest first, `limit` up to 5000, default 1000). `user` matches the person responsible, the account used and the account someone tried to become |
| `GET /api/events` | Events across the fleet, newest first. Filters: `user`, `action` and `service` (each comma separated, up to 20 values), `kind`, `ip`. `limit` up to 1000 (default 200); pass the returned `next_cursor` as `cursor` for the next page |
| `GET /api/events/<id>` | One event with its original payload, parsed, under `raw` |
| `GET /api/sessions` | Sessions, most recent start first (`user`, `service` as a comma-separated list of up to 20, `limit` up to 1000). `open=1` lists every session without a close, whatever the window |
| `GET /api/stats` | Totals, a time series (`bucket=hour` or `day`) and the top failing source IPs. Default window 24 hours |
| `GET /api/streams` | One entry per host and daemon start (`pamsignal.stream`): `received` and `missing` sequence numbers, `min_sequence`, `max_sequence`, `announced_sequence` (the highest `pamsignal.last_sequence` a heartbeat sent), first and last event and arrival times, the last heartbeat and `heartbeat_sec`, `current` (the stream the host was heard from last) and `heartbeat_overdue` (`null` when the stream is not current or has no heartbeat). Filter: `host` |
| `GET /api/gaps` | Runs of missing sequence numbers by host and stream: `first_sequence`, `last_sequence`, `missing`, `kind` (`hole` between two stored events, `tail` when a heartbeat announced numbers beyond the highest stored), and `after` and `before`, the event times around the run. Filters `host` and `stream`, `limit` up to 5000 (default 500) |
| `GET /api/sources` | Source IPs with their logins, failures and alerts, the account names tried from each, and hosts |

```bash
curl -s -H "Authorization: Bearer $API_TOKEN" \
     "http://localhost:3000/api/timeline?user=alice&since=2026-12-01"
```

Errors are JSON: `400` with `{"error": "Bad Request: <reason>"}` for an invalid argument, `401` for a missing or wrong token, `404` for an unknown route or event, and `405` for any method other than `GET`. Give each query parameter once as plain text: a repeated parameter (`user=a&user=b`) or a bracket form (`user[]=a`) is rejected with `400` and never reaches a query.

The API has its own token on purpose: `WEBHOOK_SECRET` is stored in `pamsignal.conf` on every monitored server, and a copy taken from one of them must not read what happened on all the others. Each token opens only its own routes. Without `API_TOKEN` every `/api/` path answers 404.

### Duplicates and missing events

PAMSignal can deliver the same event twice: with `webhook_delivery = journal` delivery is at least once, and with `direct` curl retries a post whose answer got lost. Every payload except the test alert carries `event.id`, so the receiver stores each `(host.hostname, event.id)` once. A repeat is logged as `[DUPLICATE]`, answered `200` with `{"status": "success", "message": "Duplicate ignored"}`, and changes nothing else, sessions included. A payload without `event.id` is always stored.

With `webhook_delivery = journal` every event also carries `event.sequence`, its number within `pamsignal.stream` (one daemon start), and every heartbeat says in `pamsignal.last_sequence` which number was handed out last. The receiver uses them to find the events it never got:

- When an event skips numbers (`41`, then `44`), or a heartbeat announces numbers beyond the highest one stored, the receiver logs `[GAP] 2 event(s) missing from web-01, stream <id>: sequence 42 to 43`.
- The missing numbers are worked out from the stored rows each time you ask, so a copy that arrives later closes its gap by itself.
- A new `pamsignal.stream` means the daemon restarted and counts from `1` again. Numbers below the lowest one stored are not counted as missing: they predate this receiver or were pruned.
- Only the stream a host was heard from last can have an overdue heartbeat, because an older stream ended with a restart. No heartbeat for more than two `pamsignal.heartbeat_sec` intervals means the daemon, the forwarder, the host or the network path is down.

With `webhook_delivery = direct` events carry no sequence, so nothing is counted as missing; heartbeats (`webhook_heartbeat_post = 1`) still show whether a host is reporting. Compare with the server's journal instead, as [Reliable delivery](../../docs/alerts.md#reliable-delivery-journal-mode) explains. A `delivery_gap` event, which the forwarder sends when the journal itself lost entries during a long outage, is stored like any other event; list them with `GET /api/events?action=delivery_gap`.

The Python example's `timeline.py streams` prints the same view from this receiver's file.

Stored events carry the new values as `event_id`, `stream`, `sequence`, `last_sequence` and `heartbeat_sec` in every route that returns events.

These columns came with schema version 2 (`PRAGMA user_version = 2`). A database written by an earlier version of this example or of the Python one is upgraded in place the first time the receiver opens it: five columns and two indexes are added and no row is rewritten.

### What the store cannot show

- **The commands run with `sudo`.** PAMSignal reads PAM messages, which say that alice opened a `sudo` session as root, not what she ran. sudo's own log line (`COMMAND=`) and auditd have that; [`who-did-what`](../who-did-what/README.md) shows both, on the server itself.
- **Failed `sudo`/`su` passwords one by one.** PAMSignal does not send them as alerts, only the brute-force alert once they pass `fail_threshold`.
- **Events filtered out by `enable_notification_type`.** That setting also gates the webhook. Leave it at the default (`all`), or keep at least `session_open`, `session_close` and `login_success`, or the sessions have holes.
- **Anything sent while the receiver was down, with `webhook_delivery = direct`.** Direct delivery retries a post for about a minute at most, then drops it. A session whose open was missed is shown with its start unknown. The server's journal (`journalctl -t pamsignal`) still has every event. With `webhook_delivery = journal` the forwarder delivers the backlog when the receiver is back, and [missing events](#duplicates-and-missing-events) shows anything that still did not arrive.

### Retention

The database grows with every alert. This example has no CLI of its own, so delete old events with SQL, keeping sessions that are still open (the same rule as the Python CLI's `prune`):

```bash
sqlite3 /var/lib/pamsignal-webhook/events.db <<'SQL'
.timeout 5000
BEGIN IMMEDIATE;
DELETE FROM events WHERE ts < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-90 days');
DELETE FROM sessions WHERE closed_at IS NOT NULL
  AND closed_at < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-90 days');
COMMIT;
SQL
```

Because the file format is shared, the Python example's CLI works too, run from `examples/python-webhook/`:

```bash
uv run python src/timeline.py --db /var/lib/pamsignal-webhook/events.db prune --older-than 90d
```

Run either one from a daily cron job or systemd timer, as root or the service user, since the state directory is readable only by its owner. Keep the window at least as long as an investigation might need to look back. See the [Python example](../python-webhook/README.md#per-user-timeline) for the rest of what `timeline.py` can show from the same file.

## Deploying as a Systemd Daemon

For production, you should run this webhook receiver as a background service so it automatically starts on boot and restarts if it crashes. 

1. Ensure you have compiled the code:
   ```bash
   pnpm run build
   ```

2. Create a systemd service file. Open `/etc/systemd/system/pamsignal-webhook.service`:
   ```bash
   sudo nano /etc/systemd/system/pamsignal-webhook.service
   ```

3. Paste the following configuration. Make sure to update `WorkingDirectory` to the actual path of your project and `User` to your actual non-root user:

   ```ini
   [Unit]
   Description=PAMSignal Node.js Webhook Receiver
   After=network.target

   [Service]
   Type=simple
   # Update this to the user you want to run the Node.js process as
   User=www-data
   # Update this to the absolute path of this example directory
   WorkingDirectory=/opt/pamsignal-nodejs-webhook
   # Path to your Node.js executable (find it with `which node`)
   ExecStart=/usr/bin/node dist/server.js
   Restart=on-failure
   RestartSec=5
   
   # Load the environment variables from the .env file
   EnvironmentFile=/opt/pamsignal-nodejs-webhook/.env

   # Event store. ProtectSystem=strict makes the code directory read-only,
   # so the database lives in /var/lib/pamsignal-webhook instead.
   StateDirectory=pamsignal-webhook
   StateDirectoryMode=0700
   Environment=DB_PATH=/var/lib/pamsignal-webhook/events.db
   UMask=0077

   # Security Hardening
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes

   [Install]
   WantedBy=multi-user.target
   ```

4. Enable and start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now pamsignal-webhook
   sudo systemctl status pamsignal-webhook
   ```

5. View the logs in real-time:
   ```bash
   journalctl -u pamsignal-webhook -f
   ```

## Testing it manually

### Using Bruno API Client

A shared **Bruno** collection lives at [`../bruno-collection/`](../bruno-collection/) and works against any receiver that implements the PAMSignal webhook contract. This Node.js example and the Python Flask example both qualify. It ships two environments:

- **Local**: plain HTTP, Bearer-token only
- **Local-mTLS**: HTTPS with a client cert (pair with `TLS_REQUIRE_CLIENT_CERT=true` here)

See [`../bruno-collection/README.md`](../bruno-collection/README.md) for cert-symlink setup. Quick start:

1. Download [Bruno](https://www.usebruno.com/).
2. Click **Open Collection** (not *Import Collection*, which expects Postman/OpenAPI JSON) and select the `examples/bruno-collection` folder.
3. Pick the environment from the dropdown (top right): `Local` or `Local-mTLS`.
4. Update the chosen environment's `WEBHOOK_SECRET` to match your `.env` and click **Send**.

### Using Curl

You can also simulate a PAMSignal brute-force alert using `curl` to test the Express server. The receiver only checks that `event` and `pamsignal` exist, so a trimmed payload is enough:

```bash
# Testing with Bearer Token header
curl -X POST http://localhost:3000/webhook/pamsignal \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer your_super_secret_token_here" \
     -d '{
       "event": { "action": "brute_force_detected" },
       "source": { "ip": "203.0.113.50" },
       "pamsignal": { "attempts": 12, "window_sec": 300 }
     }'
```

The receiver logs `[BRUTE_FORCE] 12 failed attempts detected from IP 203.0.113.50 in 300s!` to its console (or `journalctl -u pamsignal-webhook` when run as a service).

## Unit Tests

This project includes a Jest test suite that verifies authentication (Bearer token), payload validation, a real HTTP round trip, the mTLS handshake path, the event store (session linking, out-of-order delivery, pid reuse, hostile values) and the read-only API. Each test gets its own temporary database through `DB_PATH`.

To run the tests:

```bash
pnpm test
```
