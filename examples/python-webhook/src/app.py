"""PAMSignal webhook receiver: Flask application.

Mirrors the behavior of the Node.js example:
  - Bearer-token authentication (Authorization header).
  - Lightweight payload validation for PAMSignal's ECS JSON shape.
  - Per-action logging with the same [ACTION] tags.

On top of that it keeps every event in a SQLite file (see store.py) and
serves a read-only, per-user timeline under /api/ when API_TOKEN is set.
"""

from __future__ import annotations

import hmac
import logging
import os
import sqlite3

from flask import Flask, abort, g, jsonify, request

import store

logger = logging.getLogger("pamsignal-webhook")

DEFAULT_DB_PATH = "pamsignal-events.db"

# Upper bound for ?limit= on /api/timeline.
MAX_API_EVENTS = 5000

# Version of the read-only /api/ contract, shared with the Node example and
# expected by API clients. Bump on a breaking change.
API_VERSION = 1

# 64 KB body cap. PAMSignal payloads are well under 4 KB; this keeps an
# unauthenticated attacker from forcing unbounded JSON allocation. Flask raises
# 413 automatically when exceeded.
MAX_BODY_BYTES = 64 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES


def _is_test() -> bool:
    return os.environ.get("FLASK_ENV") == "test"


def _safe(value: object) -> str:
    """Strip control characters from user-controlled values before logging.

    PAMSignal payloads are JSON, so an attacker can put newlines, ANSI escape
    sequences, or fake-looking log lines in any string field. Replace anything
    below 0x20 (and DEL) with '?' and cap length so a malicious peer cannot
    inject log entries or terminal escapes into the receiver's stdout.
    """
    if value is None:
        return "None"
    s = str(value)
    cleaned = "".join(c if (c >= " " and c != "\x7f") else "?" for c in s)
    return cleaned[:200]


def _bearer_matches(secret: str) -> bool:
    auth = request.headers.get("Authorization", "")
    # Constant-time compare: `==` short-circuits at the first differing
    # byte, leaking the secret via response-time differences.
    # hmac.compare_digest handles unequal-length inputs in constant time.
    # Compare bytes: on str it raises TypeError for non-ASCII input, which a
    # client controls through the header.
    token = auth[len("Bearer ") :] if auth.startswith("Bearer ") else ""
    return hmac.compare_digest(token.encode(), secret.encode())


def _db_path() -> str:
    return os.environ.get("DB_PATH") or DEFAULT_DB_PATH


def _db() -> sqlite3.Connection:
    """One connection per request, closed by _close_db."""
    if "db" not in g:
        g.db = store.connect(_db_path())
    return g.db


@app.teardown_appcontext
def _close_db(_exc: BaseException | None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@app.post("/webhook/pamsignal")
def webhook():
    # --- Authentication ------------------------------------------------------
    secret = os.environ.get("WEBHOOK_SECRET")
    if secret:
        if not _bearer_matches(secret):
            if not _is_test():
                logger.warning(
                    "[AUTH FAILED] Unauthorized access attempt from IP: %s",
                    request.remote_addr,
                )
            return jsonify({"error": "Unauthorized: Invalid or missing token"}), 401
    elif not _is_test():
        logger.warning("WEBHOOK_SECRET is not set. Accepting all requests.")

    # --- Content-Type --------------------------------------------------------
    if not request.is_json:
        return (
            jsonify({"error": "Unsupported Media Type: expected application/json"}),
            415,
        )

    # --- Payload validation --------------------------------------------------
    payload = request.get_json(silent=True)
    if (
        not payload
        or not isinstance(payload, dict)
        or "event" not in payload
        or "pamsignal" not in payload
    ):
        if not _is_test():
            logger.warning("[BAD REQUEST] Invalid payload format received")
        return jsonify({"error": "Bad Request: Invalid payload format"}), 400

    # --- Store ---------------------------------------------------------------
    # A failed write answers 500 so `pamsignal --test-alert` (which checks
    # the status) reports the channel as FAILED instead of silently losing
    # the timeline. Normal alerts are fire-and-forget either way.
    #
    # Delivery is at least once: a copy of a stored event (same host and
    # event.id) is acknowledged with 200 like the first one, so the sender
    # moves on, and is not stored or printed again.
    try:
        stored = store.store_event(_db(), payload)
    except (sqlite3.Error, OSError) as exc:
        logger.error("[STORE FAILED] could not write event to %s: %s", _db_path(), exc)
        return jsonify({"error": "Internal Server Error: event not stored"}), 500
    if stored["duplicate"]:
        if not _is_test():
            print(
                f"[DUPLICATE] Event {_safe((payload.get('event') or {}).get('id'))} "
                f"from {_safe((payload.get('host') or {}).get('hostname'))} "
                "was already stored",
                flush=True,
            )
        return jsonify({"status": "success", "message": "Duplicate ignored"}), 200
    if stored["missing"] and not _is_test():
        first = stored["first_missing"]
        print(
            f"[GAP] {stored['missing']} event(s) missing from "
            f"{_safe((payload.get('host') or {}).get('hostname'))}, stream "
            f"{_safe((payload.get('pamsignal') or {}).get('stream'))}: sequence "
            f"{first} to {first + stored['missing'] - 1}",
            flush=True,
        )

    # --- Dispatch ------------------------------------------------------------
    if not _is_test():
        event = payload.get("event") or {}
        user = payload.get("user") or {}
        source = payload.get("source") or {}
        host = payload.get("host") or {}
        proc = payload.get("process") or {}
        ps = payload.get("pamsignal") or {}
        action = event.get("action")

        if action == "login_success":
            print(
                f"[LOGIN_SUCCESS] User '{_safe(user.get('name'))}' logged in via "
                f"{_safe(source.get('ip'))} on {_safe(host.get('hostname'))} "
                f"(PID: {_safe(proc.get('pid'))})",
                flush=True,
            )
        elif action == "login_failure":
            print(
                f"[LOGIN_FAILED] Failed login attempt for user "
                f"'{_safe(user.get('name'))}' from {_safe(source.get('ip'))} on "
                f"{_safe(host.get('hostname'))}",
                flush=True,
            )
        elif action == "brute_force_detected":
            print(
                f"[BRUTE_FORCE] {_safe(ps.get('attempts'))} failed attempts "
                f"detected from IP {_safe(source.get('ip'))} in "
                f"{_safe(ps.get('window_sec'))}s!",
                flush=True,
            )
        elif action == "login_after_failures":
            print(
                f"[LOGIN_AFTER_FAILURES] User '{_safe(user.get('name'))}' "
                f"logged in from {_safe(source.get('ip'))} after "
                f"{_safe(ps.get('failures'))} failed attempts on "
                f"{_safe(host.get('hostname'))}: possible guessed password!",
                flush=True,
            )
        elif action == "test_alert":
            print(
                f"[TEST_ALERT] Test alert received from "
                f"{_safe(host.get('hostname'))}, webhook channel is working",
                flush=True,
            )
        elif action == "session_opened":
            print(
                f"[SESSION_OPEN] Session opened for user "
                f"'{_safe(user.get('name'))}' on {_safe(host.get('hostname'))}",
                flush=True,
            )
        elif action == "session_closed":
            print(
                f"[SESSION_CLOSE] Session closed for user "
                f"'{_safe(user.get('name'))}' on {_safe(host.get('hostname'))}",
                flush=True,
            )
        elif action == "heartbeat":
            print(
                f"[HEARTBEAT] {_safe(host.get('hostname'))} is up, last sequence "
                f"{_safe(ps.get('last_sequence'))}",
                flush=True,
            )
        elif action == "delivery_gap":
            print(
                f"[DELIVERY_GAP] {_safe(host.get('hostname'))}: events between "
                f"{_safe(ps.get('after'))} and {_safe(ps.get('until'))} may be "
                f"lost ({_safe(ps.get('reason'))})",
                flush=True,
            )
        else:
            print(
                f"[UNKNOWN_EVENT] Received unknown event action: {_safe(action)}",
                flush=True,
            )

    return jsonify({"status": "success", "message": "Event received"}), 200


# =============================================================================
# Read-only timeline API
# =============================================================================
#
# Separate token from WEBHOOK_SECRET on purpose: the webhook secret sits in
# pamsignal.conf on every monitored server, and reading the timeline of all
# servers must not be possible with a credential copied from one of them.
# Without API_TOKEN the API does not exist (404).


def _require_api_token() -> None:
    token = os.environ.get("API_TOKEN")
    if not token:
        abort(404)
    if not _bearer_matches(token):
        abort(401)


def _time_arg(name: str, default: str | None = None) -> str | None:
    value = request.args.get(name, default)
    if value is None or value == "":
        return None
    try:
        return store.parse_when(value)
    except ValueError:
        abort(400, description=f"invalid {name}")


def _text_arg(name: str) -> str | None:
    value = request.args.get(name)
    return store.clean_text(value) if value else None


@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(404)
def _api_error(err):
    if not request.path.startswith("/api/"):
        return err
    messages = {401: "Unauthorized: Invalid or missing token", 404: "Not Found"}
    message = messages.get(err.code) or f"Bad Request: {err.description}"
    return jsonify({"error": message}), err.code


@app.get("/api/hosts")
def api_hosts():
    _require_api_token()
    return jsonify({"hosts": store.query_hosts(_db())})


@app.get("/api/users")
def api_users():
    _require_api_token()
    users = store.query_users(
        _db(),
        host=_text_arg("host"),
        since=_time_arg("since", "7d"),
        until=_time_arg("until"),
        include_failed_only=request.args.get("all") == "1",
    )
    return jsonify({"users": users})


def _limit_arg(default: int, maximum: int = MAX_API_EVENTS) -> int:
    try:
        limit = int(request.args.get("limit", str(default)))
    except ValueError:
        abort(400, description="invalid limit")
    return max(1, min(limit, maximum))


@app.get("/api/health")
def api_health():
    _require_api_token()
    return jsonify(
        {"api_version": API_VERSION, "backend": "python", **store.health(_db())}
    )


@app.get("/api/timeline")
def api_timeline():
    _require_api_token()
    user = _text_arg("user")
    if not user:
        abort(400, description="user is required")
    limit = _limit_arg(1000)
    host = _text_arg("host")
    since = _time_arg("since", "7d")
    until = _time_arg("until")
    conn = _db()
    return jsonify(
        {
            "user": user,
            "host": host,
            "since": since,
            "until": until,
            "sessions": store.query_sessions(
                conn, user, host=host, since=since, until=until
            ),
            "events": store.query_events(
                conn, user, host=host, since=since, until=until, limit=limit
            ),
        }
    )


def _list_arg(name: str) -> list[str] | None:
    """Comma-separated values, at most 20."""
    values = [
        v
        for v in (
            store.clean_text(x.strip()) for x in request.args.get(name, "").split(",")
        )
        if v
    ]
    if len(values) > 20:
        abort(400, description=f"too many values in {name}")
    return values or None


@app.get("/api/events")
def api_events():
    _require_api_token()
    try:
        events, next_cursor = store.query_feed(
            _db(),
            host=_text_arg("host"),
            user=_text_arg("user"),
            actions=_list_arg("action"),
            services=_list_arg("service"),
            kind=_text_arg("kind"),
            ip=_text_arg("ip"),
            since=_time_arg("since", "7d"),
            until=_time_arg("until"),
            limit=_limit_arg(200, 1000),
            cursor=request.args.get("cursor") or None,
        )
    except ValueError:
        abort(400, description="invalid cursor")
    return jsonify({"events": events, "next_cursor": next_cursor})


@app.get("/api/events/<int:event_id>")
def api_event(event_id: int):
    _require_api_token()
    event = store.get_event(_db(), event_id)
    if event is None:
        abort(404)
    return jsonify({"event": event})


@app.get("/api/sessions")
def api_sessions():
    _require_api_token()
    sessions = store.query_session_list(
        _db(),
        host=_text_arg("host"),
        user=_text_arg("user"),
        services=_list_arg("service"),
        open_only=request.args.get("open") == "1",
        since=_time_arg("since", "7d"),
        until=_time_arg("until"),
        limit=_limit_arg(200, 1000),
    )
    return jsonify({"sessions": sessions})


@app.get("/api/stats")
def api_stats():
    _require_api_token()
    since = _time_arg("since", "24h")
    until = _time_arg("until")
    try:
        stats = store.query_stats(
            _db(),
            host=_text_arg("host"),
            since=since,
            until=until,
            bucket=request.args.get("bucket", "hour"),
        )
    except ValueError:
        abort(400, description="bucket must be hour or day")
    return jsonify({"since": since, "until": until, **stats})


@app.get("/api/streams")
def api_streams():
    _require_api_token()
    return jsonify({"streams": store.query_streams(_db(), host=_text_arg("host"))})


@app.get("/api/gaps")
def api_gaps():
    _require_api_token()
    gaps = store.query_gaps(
        _db(),
        host=_text_arg("host"),
        stream=_text_arg("stream"),
        limit=_limit_arg(500, 5000),
    )
    return jsonify({"gaps": gaps})


@app.get("/api/sources")
def api_sources():
    _require_api_token()
    sources = store.query_sources(
        _db(),
        host=_text_arg("host"),
        user=_text_arg("user"),
        since=_time_arg("since", "7d"),
        until=_time_arg("until"),
        limit=_limit_arg(500, 1000),
    )
    return jsonify({"sources": sources})
