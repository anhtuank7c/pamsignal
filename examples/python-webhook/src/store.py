"""SQLite event store and per-user timeline queries for the PAMSignal receiver.

Every webhook payload becomes one row in `events`. PAM session events are
also folded into `sessions`, so a session has a start, an end and, for sudo
and su, the login session it was started from. That turns a flat stream of
alerts into a per-user story:

    alice  ssh login from 203.0.113.7 (publickey)   09:00:01 -> 10:12:00
             sudo to root                           09:01:00 -> 09:03:10
             su to bob                              09:30:00 -> (open)

Who is responsible for an event (`principal`) is decided here, once:

- `pamsignal.actor` when PAMSignal sent one: the account whose login session
  ran sudo or su. A sudo-to-root session by alice belongs to alice.
- otherwise `user.name`: the account that logged in, failed to log in or, for
  a local brute force, typed the passwords.
- a `session_closed` payload carries no actor, so it inherits the principal of
  the session it closes.

Correlation keys come from the payload only (host, PAM service, pid, user),
so the store works for any number of monitored servers. Alerts are sent by
separate curl processes and can arrive out of order; every link below is made
from whichever side arrives second.

All values are untrusted text from the network: they are stored through
bound parameters only, control characters are replaced and lengths capped
before they reach a column. The full payload is kept as JSON in `events.raw`
for evidence.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

# Column cap for any text value taken from a payload. PAM user names, host
# names and IPs are far shorter; the cap only bounds what a hostile peer can
# make us store per column.
MAX_TEXT = 256

# Sessions a sudo or su session can be nested under.
LOGIN_SERVICES = ("sshd", "login")

# A login_success and the session_opened that follows it carry the same pid
# and are normally a few milliseconds apart. Anything further apart than this
# is treated as unrelated (pid reuse).
LINK_WINDOW = timedelta(minutes=2)

LOGIN_ACTIONS = ("login_success", "login_after_failures")

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)  # not defined on Windows

_SCHEMA = """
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
    raw             TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_principal ON events(principal, ts);
CREATE INDEX IF NOT EXISTS events_user ON events(user_name, ts);
CREATE INDEX IF NOT EXISTS events_target ON events(target_user, ts);
CREATE INDEX IF NOT EXISTS events_host ON events(host, ts);
CREATE INDEX IF NOT EXISTS events_key ON events(host, pid, service, user_name);
"""


# =============================================================================
# Connection
# =============================================================================


def connect(path: str | Path, *, readonly: bool = False) -> sqlite3.Connection:
    """Open the store. Creates the schema unless `readonly` is set.

    The connection runs in autocommit mode; `record_event` opens its own
    `BEGIN IMMEDIATE` transaction so the correlation reads and writes of one
    event are atomic even with several receiver processes on one file.
    """
    if readonly:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
    else:
        _create_private(Path(path))
        conn = sqlite3.connect(str(path), timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if not readonly:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(_SCHEMA)
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    return conn


def _create_private(path: Path) -> None:
    """Create the database file owner-only (0600) if it does not exist yet.

    The store holds who logged in where and from which address. SQLite gives
    its -wal and -shm files the same mode as the database, so this covers
    them too. An existing file keeps the mode it has. A symlink is refused,
    dangling or not: whoever can plant one in the data directory must not be
    able to point the store at another file.
    """
    if path.is_symlink():
        raise OSError(f"refusing to open a symlink as the event store: {path}")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
    except FileExistsError:
        return
    os.close(fd)


# =============================================================================
# Payload normalization
# =============================================================================


def clean_text(value: object, limit: int = MAX_TEXT) -> str | None:
    """Return a printable, length-capped string, or None for empty/missing.

    Only strings and numbers are accepted; nested objects and lists are not
    flattened into a column (they stay visible in `raw`). Control characters
    (below 0x20 and DEL) become '?' so a stored value can never break a
    terminal or a log line when it is printed later.
    """
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    s = str(value)
    s = "".join(c if (c >= " " and c != "\x7f") else "?" for c in s)[:limit]
    return s or None


def _int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if not -(2**63) <= value < 2**63:
        return None
    return value


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def format_ts(dt: datetime) -> str:
    """UTC, second precision, string-sortable: 2026-12-11T02:00:01Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(text: str) -> datetime:
    """Inverse of format_ts."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _event_time(value: object) -> datetime | None:
    """Parse PAMSignal's @timestamp (2026-03-29T14:23:01+0000)."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def normalize(payload: dict[str, Any], received_at: datetime) -> dict[str, Any]:
    """Flatten one ECS payload into the columns of `events`.

    Missing or malformed fields become None; the event is still stored. When
    @timestamp cannot be parsed the receive time is used instead, so the row
    still sorts into the timeline.
    """
    event = _obj(payload.get("event"))
    host = _obj(payload.get("host"))
    user = _obj(payload.get("user"))
    target = _obj(user.get("target"))
    service = _obj(payload.get("service"))
    source = _obj(payload.get("source"))
    process = _obj(payload.get("process"))
    proc_user = _obj(process.get("user"))
    ps = _obj(payload.get("pamsignal"))
    labels = _obj(payload.get("labels"))

    when = _event_time(payload.get("@timestamp")) or received_at
    user_name = clean_text(user.get("name"))
    actor = clean_text(ps.get("actor"))

    return {
        "ts": format_ts(when),
        "received_at": format_ts(received_at),
        "host": clean_text(host.get("hostname")) or "(unknown)",
        "action": clean_text(event.get("action")) or "(unknown)",
        "kind": clean_text(event.get("kind")),
        "outcome": clean_text(event.get("outcome")),
        "severity": _int(event.get("severity")),
        "service": clean_text(service.get("name")),
        "user_name": user_name,
        "actor": actor,
        "target_user": clean_text(target.get("name")),
        "principal": actor or user_name,
        "source_ip": clean_text(source.get("ip")),
        "source_port": _int(source.get("port")),
        "pid": _int(process.get("pid")),
        "uid": clean_text(proc_user.get("id")),
        "auth_method": clean_text(ps.get("auth_method")),
        "attempts": _int(ps.get("attempts")),
        "failures": _int(ps.get("failures")),
        "window_sec": _int(ps.get("window_sec")),
        "provider": clean_text(labels.get("provider")),
        "service_label": clean_text(labels.get("service_name")),
        "session_id": None,
        "raw": json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
    }


# =============================================================================
# Writing
# =============================================================================

_EVENT_COLUMNS = (
    "ts", "received_at", "host", "action", "kind", "outcome", "severity",
    "service", "user_name", "actor", "target_user", "principal", "source_ip",
    "source_port", "pid", "uid", "auth_method", "attempts", "failures",
    "window_sec", "provider", "service_label", "session_id", "raw",
)  # fmt: skip


def record_event(
    conn: sqlite3.Connection,
    payload: dict[str, Any],
    received_at: datetime | None = None,
) -> int:
    """Store one payload and update the session it belongs to. Returns its id."""
    row = normalize(payload, received_at or datetime.now(timezone.utc))
    conn.execute("BEGIN IMMEDIATE")
    try:
        placeholders = ", ".join("?" for _ in _EVENT_COLUMNS)
        cur = conn.execute(
            f"INSERT INTO events ({', '.join(_EVENT_COLUMNS)}) VALUES ({placeholders})",
            [row[c] for c in _EVENT_COLUMNS],
        )
        event_id = int(cur.lastrowid)
        action = row["action"]
        if action == "session_opened":
            _on_session_opened(conn, row, event_id)
        elif action == "session_closed":
            _on_session_closed(conn, row, event_id)
        elif action in LOGIN_ACTIONS:
            _on_login(conn, row, event_id)
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return event_id


def _window(ts: str) -> tuple[str, str]:
    t = parse_ts(ts)
    return format_ts(t - LINK_WINDOW), format_ts(t + LINK_WINDOW)


def _find_parent(conn: sqlite3.Connection, row: dict[str, Any]) -> int | None:
    """The login session a sudo/su session was started from.

    pam_unix names that login's account as the actor, so the parent is the
    actor's most recent ssh or console session on the same host that was open
    at that moment. With two concurrent logins of the same account this picks
    the newer one: good enough for a timeline, not proof.
    """
    if row["service"] in LOGIN_SERVICES or not row["actor"]:
        return None
    found = conn.execute(
        """SELECT id FROM sessions
           WHERE host = ? AND user_name = ?
             AND service IN ('sshd', 'login')
             AND opened_at <= ?
             AND (closed_at IS NULL OR closed_at >= ?)
           ORDER BY opened_at DESC, id DESC LIMIT 1""",
        (row["host"], row["actor"], row["ts"], row["ts"]),
    ).fetchone()
    return found["id"] if found else None


def _on_session_opened(
    conn: sqlite3.Connection, row: dict[str, Any], event_id: int
) -> None:
    parent_id = _find_parent(conn, row)

    # The matching session_closed may have arrived first (a short `sudo -n`
    # opens and closes within milliseconds, and each alert is its own curl
    # process). Complete that half-session instead of opening a second one.
    orphan = None
    if row["pid"] is not None:
        orphan = conn.execute(
            """SELECT id FROM sessions
               WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
                 AND opened_at IS NULL AND closed_at >= ?
               ORDER BY closed_at, id LIMIT 1""",
            (row["host"], row["pid"], row["service"], row["user_name"], row["ts"]),
        ).fetchone()

    if orphan:
        session_id = orphan["id"]
        conn.execute(
            """UPDATE sessions SET opened_at = ?, actor = ?, principal = ?, parent_id = ?
               WHERE id = ?""",
            (row["ts"], row["actor"], row["principal"], parent_id, session_id),
        )
        # The close event was filed under the session's user; now that the
        # actor is known, file it under the actor like the open event.
        conn.execute(
            "UPDATE events SET principal = ? WHERE session_id = ?",
            (row["principal"], session_id),
        )
    else:
        cur = conn.execute(
            """INSERT INTO sessions
               (host, service, user_name, actor, principal, pid, opened_at, parent_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                row["host"], row["service"], row["user_name"], row["actor"],
                row["principal"], row["pid"], row["ts"], parent_id,
            ),
        )  # fmt: skip
        session_id = int(cur.lastrowid)

    conn.execute(
        "UPDATE events SET session_id = ? WHERE id = ?", (session_id, event_id)
    )

    # Attach the login alert(s) for this session if they arrived first.
    if row["pid"] is not None:
        lo, hi = _window(row["ts"])
        logins = conn.execute(
            f"""SELECT id, source_ip, source_port, auth_method FROM events
                WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
                  AND action IN ({", ".join("?" for _ in LOGIN_ACTIONS)})
                  AND session_id IS NULL AND ts BETWEEN ? AND ?
                ORDER BY ts, id""",
            (
                row["host"],
                row["pid"],
                row["service"],
                row["user_name"],
                *LOGIN_ACTIONS,
                lo,
                hi,
            ),
        ).fetchall()
        for login in logins:
            _attach_login(conn, session_id, login)


def _on_session_closed(
    conn: sqlite3.Connection, row: dict[str, Any], event_id: int
) -> None:
    session = None
    if row["pid"] is not None:
        session = conn.execute(
            """SELECT id, principal FROM sessions
               WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
                 AND closed_at IS NULL AND opened_at <= ?
               ORDER BY opened_at DESC, id DESC LIMIT 1""",
            (row["host"], row["pid"], row["service"], row["user_name"], row["ts"]),
        ).fetchone()

    if session:
        session_id = session["id"]
        principal = session["principal"]
        conn.execute(
            "UPDATE sessions SET closed_at = ? WHERE id = ?", (row["ts"], session_id)
        )
    else:
        # Open not seen (yet): it may still arrive, or the receiver was not
        # running when the session started. Keep a half-session.
        principal = row["principal"]
        cur = conn.execute(
            """INSERT INTO sessions (host, service, user_name, principal, pid, closed_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                row["host"],
                row["service"],
                row["user_name"],
                principal,
                row["pid"],
                row["ts"],
            ),
        )
        session_id = int(cur.lastrowid)

    conn.execute(
        "UPDATE events SET session_id = ?, principal = ? WHERE id = ?",
        (session_id, principal, event_id),
    )


def _on_login(conn: sqlite3.Connection, row: dict[str, Any], event_id: int) -> None:
    if row["pid"] is None:
        return
    lo, hi = _window(row["ts"])
    session = conn.execute(
        """SELECT id FROM sessions
           WHERE host = ? AND pid = ? AND service IS ? AND user_name IS ?
             AND opened_at BETWEEN ? AND ?
           ORDER BY opened_at DESC, id DESC LIMIT 1""",
        (row["host"], row["pid"], row["service"], row["user_name"], lo, hi),
    ).fetchone()
    if session:
        login = {
            "id": event_id,
            "source_ip": row["source_ip"],
            "source_port": row["source_port"],
            "auth_method": row["auth_method"],
        }
        _attach_login(conn, session["id"], login)


def _attach_login(conn: sqlite3.Connection, session_id: int, login: Any) -> None:
    conn.execute(
        "UPDATE events SET session_id = ? WHERE id = ?", (session_id, login["id"])
    )
    conn.execute(
        """UPDATE sessions SET
             source_ip = COALESCE(source_ip, ?),
             source_port = COALESCE(source_port, ?),
             auth_method = COALESCE(auth_method, ?)
           WHERE id = ?""",
        (login["source_ip"], login["source_port"], login["auth_method"], session_id),
    )


def prune(conn: sqlite3.Connection, before: str) -> tuple[int, int]:
    """Delete events older than `before` and sessions that ended before it.

    Sessions still open are kept whatever their age. Returns the number of
    (events, sessions) removed.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        events = conn.execute("DELETE FROM events WHERE ts < ?", (before,)).rowcount
        sessions = conn.execute(
            "DELETE FROM sessions WHERE closed_at IS NOT NULL AND closed_at < ?",
            (before,),
        ).rowcount
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return events, sessions


# =============================================================================
# Reading
# =============================================================================

_RELATIVE = re.compile(r"^([0-9]{1,6})([smhdw])$", re.ASCII)
_UNIT = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


def parse_when(text: str, now: datetime | None = None) -> str:
    """Turn a user-supplied time into a stored timestamp (UTC).

    Accepts `now`, `today`, `yesterday`, a relative age (`90m`, `12h`, `7d`,
    `2w`) or an ISO date/time (`2026-11-24`, `2026-11-24 09:00`,
    `2026-11-24T09:00+07:00`). A time without an offset is local time.
    Raises ValueError for anything else.
    """
    now = (now or datetime.now(timezone.utc)).astimezone()
    t = text.strip().lower()
    if t == "now":
        return format_ts(now)
    if t in ("today", "yesterday"):
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        if t == "yesterday":
            midnight -= timedelta(days=1)
        return format_ts(midnight)
    m = _RELATIVE.match(t)
    if m:
        try:
            return format_ts(now - timedelta(**{_UNIT[m.group(2)]: int(m.group(1))}))
        except OverflowError:  # e.g. 999999d reaches before year 1
            raise ValueError(f"time out of range: {text!r}") from None
    iso = text.strip()
    if iso[-1:] in ("Z", "z"):
        iso = iso[:-1] + "+00:00"  # fromisoformat takes "Z" only from 3.11
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        raise ValueError(f"unrecognised time: {text!r}") from None
    if dt.tzinfo is None:
        dt = dt.astimezone()  # naive means local time
    return format_ts(dt)


def _range_sql(
    column: str, since: str | None, until: str | None
) -> tuple[str, list[str]]:
    clauses, args = [], []
    if since:
        clauses.append(f"{column} >= ?")
        args.append(since)
    if until:
        clauses.append(f"{column} <= ?")
        args.append(until)
    return "".join(f" AND {c}" for c in clauses), args


def query_events(
    conn: sqlite3.Connection,
    user: str,
    *,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 1000,
) -> list[dict[str, Any]]:
    """Every event the user is part of, oldest first.

    Matches the account as the responsible person (principal), as the
    account used (user.name) and as the account someone tried to become
    (user.target.name), so `root` lists every way into root.
    """
    sql = (
        _EVENT_SELECT
        + " WHERE (e.principal = ? OR e.user_name = ? OR e.target_user = ?)"
    )
    args: list[Any] = [user, user, user]
    if host:
        sql += " AND e.host = ?"
        args.append(host)
    rng, rargs = _range_sql("e.ts", since, until)
    sql += rng + " ORDER BY e.ts, e.id LIMIT ?"
    args += rargs + [limit]
    return [_event_dict(r) for r in conn.execute(sql, args)]


def _event_dict(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d.pop("raw", None)
    return d


def query_sessions(
    conn: sqlite3.Connection,
    user: str,
    *,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
) -> list[dict[str, Any]]:
    """Sessions the user started or ran as, overlapping [since, until].

    A session counts when the user is its principal (alice's ssh login, and
    her sudo to root) or its account (every session that ran as root).
    """
    sql = """SELECT * FROM sessions
             WHERE (principal = ? OR user_name = ?)"""
    args: list[Any] = [user, user]
    if host:
        sql += " AND host = ?"
        args.append(host)
    if since:
        sql += " AND COALESCE(closed_at, '9999') >= ?"
        args.append(since)
    if until:
        sql += " AND COALESCE(opened_at, closed_at) <= ?"
        args.append(until)
    sql += " ORDER BY host, COALESCE(opened_at, closed_at), id"
    return [dict(r) for r in conn.execute(sql, args)]


def query_users(
    conn: sqlite3.Connection,
    *,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    include_failed_only: bool = False,
) -> list[dict[str, Any]]:
    """One row per responsible account, most recently active first.

    By default an account that only ever appeared in failed logins (`admin`,
    `oracle`, `test` from an internet scanner) is left out, so the list shows
    people who actually got in. `include_failed_only` lists them too.
    """
    where = " WHERE principal IS NOT NULL"
    args: list[Any] = []
    if host:
        where += " AND host = ?"
        args.append(host)
    rng, rargs = _range_sql("ts", since, until)
    where += rng
    args += rargs

    def count(cond: str) -> str:
        return f"SUM(CASE WHEN {cond} THEN 1 ELSE 0 END)"

    sql = f"""SELECT principal AS user,
                     COUNT(*) AS events,
                     MIN(ts) AS first_seen,
                     MAX(ts) AS last_seen,
                     {count("action = 'login_success'")} AS logins,
                     {count("action = 'login_failure'")} AS failures,
                     {count("action = 'session_opened' AND service = 'sudo'")} AS sudo,
                     {count("action = 'session_opened' AND service = 'su'")} AS su,
                     {count("kind = 'alert'")} AS alerts
              FROM events{where} GROUP BY principal"""
    if not include_failed_only:
        got_in = count("action IN ('login_success', 'session_opened')")
        sql += f" HAVING {got_in} > 0"
    sql += " ORDER BY last_seen DESC"
    rows = [dict(r) for r in conn.execute(sql, args)]

    hosts: dict[str, list[str]] = {}
    for r in conn.execute(
        f"SELECT DISTINCT principal, host FROM events{where} ORDER BY host", args
    ):
        hosts.setdefault(r["principal"], []).append(r["host"])
    for d in rows:
        d["hosts"] = hosts.get(d["user"], [])
    return rows


def query_hosts(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every monitored server that has sent at least one event."""
    sql = f"""SELECT e.host, COUNT(*) AS events, MIN(e.ts) AS first_seen,
                     MAX(e.ts) AS last_seen, MAX(e.received_at) AS last_received,
                     (SELECT COUNT(*) FROM sessions s
                      WHERE s.host = e.host AND {_OPEN}) AS open_sessions
              FROM events e GROUP BY e.host ORDER BY e.host"""
    return [dict(r) for r in conn.execute(sql)]


# --- Fleet-wide views (used by the /api/ routes) --------------------------

# A session counts as open when its start was received and its end was not.
# A close that was never delivered keeps a session "open" forever, so callers
# label these as "no close received yet" rather than "still logged in".
_OPEN = "opened_at IS NOT NULL AND closed_at IS NULL"

_EVENT_SELECT = """SELECT e.*, s.opened_at AS session_opened_at,
                          s.closed_at AS session_closed_at
                   FROM events e LEFT JOIN sessions s ON s.id = e.session_id"""

_CURSOR = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\|(\d{1,19})$", re.ASCII)


def query_feed(
    conn: sqlite3.Connection,
    *,
    host: str | None = None,
    user: str | None = None,
    actions: list[str] | None = None,
    kind: str | None = None,
    ip: str | None = None,
    services: list[str] | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 200,
    cursor: str | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Events across the fleet, newest first, with keyset paging.

    `user` matches every role (principal, account, target) like
    query_events. `cursor` is the `next_cursor` of the previous page; it is
    validated here and raises ValueError when malformed. Returns the page
    and the cursor for the next one (None on the last page).
    """
    sql = _EVENT_SELECT + " WHERE 1 = 1"
    args: list[Any] = []
    if host:
        sql += " AND e.host = ?"
        args.append(host)
    if user:
        sql += " AND (e.principal = ? OR e.user_name = ? OR e.target_user = ?)"
        args += [user, user, user]
    if actions:
        sql += f" AND e.action IN ({', '.join('?' for _ in actions)})"
        args += actions
    if kind:
        sql += " AND e.kind = ?"
        args.append(kind)
    if ip:
        sql += " AND e.source_ip = ?"
        args.append(ip)
    if services:
        sql += f" AND e.service IN ({', '.join('?' for _ in services)})"
        args += services
    rng, rargs = _range_sql("e.ts", since, until)
    sql += rng
    args += rargs
    if cursor:
        m = _CURSOR.match(cursor)
        if not m or int(m.group(2)) >= 2**63:
            raise ValueError("invalid cursor")
        sql += " AND (e.ts < ? OR (e.ts = ? AND e.id < ?))"
        args += [m.group(1), m.group(1), int(m.group(2))]
    sql += " ORDER BY e.ts DESC, e.id DESC LIMIT ?"
    args.append(limit + 1)
    rows = [_event_dict(r) for r in conn.execute(sql, args)]
    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = f"{rows[-1]['ts']}|{rows[-1]['id']}"
    return rows, next_cursor


def get_event(conn: sqlite3.Connection, event_id: int) -> dict[str, Any] | None:
    """One event with its original payload (parsed JSON) under `raw`."""
    if not 0 < event_id < 2**63:
        return None
    r = conn.execute(_EVENT_SELECT + " WHERE e.id = ?", (event_id,)).fetchone()
    if r is None:
        return None
    d = dict(r)
    try:
        d["raw"] = json.loads(d["raw"])
    except (TypeError, ValueError):
        pass  # keep the stored text if it is not JSON
    return d


def query_session_list(
    conn: sqlite3.Connection,
    *,
    host: str | None = None,
    user: str | None = None,
    services: list[str] | None = None,
    open_only: bool = False,
    since: str | None = None,
    until: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Sessions across the fleet, most recent start first.

    With `open_only`, every session without a close is returned whatever
    the window, because "who is on the servers now" ignores `since`.
    """
    sql = "SELECT * FROM sessions WHERE 1 = 1"
    args: list[Any] = []
    if host:
        sql += " AND host = ?"
        args.append(host)
    if user:
        sql += " AND (principal = ? OR user_name = ?)"
        args += [user, user]
    if services:
        sql += f" AND service IN ({', '.join('?' for _ in services)})"
        args += services
    if open_only:
        sql += f" AND {_OPEN}"
    else:
        if since:
            sql += " AND COALESCE(closed_at, '9999') >= ?"
            args.append(since)
        if until:
            sql += " AND COALESCE(opened_at, closed_at) <= ?"
            args.append(until)
    sql += " ORDER BY COALESCE(opened_at, closed_at) DESC, id DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in conn.execute(sql, args)]


def query_stats(
    conn: sqlite3.Connection,
    *,
    host: str | None = None,
    since: str | None = None,
    until: str | None = None,
    bucket: str = "hour",
) -> dict[str, Any]:
    """Totals, a time series and the noisiest failing sources for a window.

    Buckets are UTC hours or days, keyed by their start time.
    """
    if bucket not in ("hour", "day"):
        raise ValueError("bucket must be hour or day")
    key = (
        "substr(ts, 1, 13) || ':00:00Z'"
        if bucket == "hour"
        else "substr(ts, 1, 10) || 'T00:00:00Z'"
    )
    where = " WHERE 1 = 1"
    args: list[Any] = []
    if host:
        where += " AND host = ?"
        args.append(host)
    rng, rargs = _range_sql("ts", since, until)
    where += rng
    args += rargs

    def count(cond: str) -> str:
        return f"SUM(CASE WHEN {cond} THEN 1 ELSE 0 END)"

    measures = f"""{count("action = 'login_success'")} AS logins,
                   {count("action = 'login_failure'")} AS failures,
                   {count("action = 'session_opened' AND service = 'sudo'")} AS sudo,
                   {count("action = 'session_opened' AND service = 'su'")} AS su,
                   {count("kind = 'alert'")} AS alerts"""

    totals = dict(
        conn.execute(
            f"""SELECT COUNT(*) AS events, {measures},
                       COUNT(DISTINCT principal) AS users,
                       COUNT(DISTINCT host) AS hosts
                FROM events{where}""",
            args,
        ).fetchone()
    )
    for k, v in totals.items():
        totals[k] = v or 0

    open_sql = f"SELECT COUNT(*) FROM sessions WHERE {_OPEN}"
    open_args: list[Any] = []
    if host:
        open_sql += " AND host = ?"
        open_args.append(host)
    totals["open_sessions"] = conn.execute(open_sql, open_args).fetchone()[0]

    series = [
        dict(r)
        for r in conn.execute(
            f"SELECT {key} AS t, {measures} FROM events{where} GROUP BY t ORDER BY t",
            args,
        )
    ]

    failed = [
        dict(r)
        for r in conn.execute(
            f"""SELECT source_ip AS ip, COUNT(*) AS failures, MAX(ts) AS last_seen,
                       COUNT(DISTINCT user_name) AS accounts
                FROM events{where}
                  AND action = 'login_failure' AND source_ip IS NOT NULL
                GROUP BY source_ip ORDER BY failures DESC, last_seen DESC LIMIT 10""",
            args,
        )
    ]
    return {
        "bucket": bucket,
        "totals": totals,
        "series": series,
        "top_failed_sources": failed,
    }


def query_sources(
    conn: sqlite3.Connection,
    *,
    host: str | None = None,
    user: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Source IPs seen in login events, with what came from each.

    `accounts` lists the account names tried or used from that address,
    which is how a single attacker address shows up against many names.
    """
    where = " WHERE source_ip IS NOT NULL"
    args: list[Any] = []
    if host:
        where += " AND host = ?"
        args.append(host)
    if user:
        where += " AND (principal = ? OR user_name = ?)"
        args += [user, user]
    rng, rargs = _range_sql("ts", since, until)
    where += rng
    args += rargs
    sql = f"""SELECT source_ip AS ip, COUNT(*) AS events,
                     SUM(CASE WHEN action IN ('login_success', 'login_after_failures')
                              THEN 1 ELSE 0 END) AS logins,
                     SUM(CASE WHEN action = 'login_failure' THEN 1 ELSE 0 END) AS failures,
                     SUM(CASE WHEN kind = 'alert' THEN 1 ELSE 0 END) AS alerts,
                     MIN(ts) AS first_seen, MAX(ts) AS last_seen
              FROM events{where} GROUP BY source_ip
              ORDER BY last_seen DESC LIMIT ?"""
    rows = [dict(r) for r in conn.execute(sql, [*args, limit])]
    names: dict[str, list[str]] = {}
    hosts: dict[str, list[str]] = {}
    for r in conn.execute(
        f"SELECT DISTINCT source_ip, user_name, host FROM events{where}", args
    ):
        if r["user_name"] and r["user_name"] not in names.setdefault(
            r["source_ip"], []
        ):
            names[r["source_ip"]].append(r["user_name"])
        if r["host"] not in hosts.setdefault(r["source_ip"], []):
            hosts[r["source_ip"]].append(r["host"])
    for d in rows:
        d["accounts"] = sorted(names.get(d["ip"], []))
        d["hosts"] = sorted(hosts.get(d["ip"], []))
    return rows


def health(conn: sqlite3.Connection) -> dict[str, Any]:
    """Size and freshness of the store."""
    r = conn.execute(
        "SELECT COUNT(*) AS events, MAX(ts) AS last_event, MAX(received_at) AS last_received "
        "FROM events"
    ).fetchone()
    return dict(r)
