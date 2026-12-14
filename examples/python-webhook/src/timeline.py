"""Investigate the stored PAMSignal events, one person at a time.

    uv run python src/timeline.py users                    # who used which server
    uv run python src/timeline.py sessions --user alice    # her logins, sudo and su, nested
    uv run python src/timeline.py events --user alice      # every event, oldest first
    uv run python src/timeline.py hosts                    # which servers report in
    uv run python src/timeline.py streams                  # did every event arrive?
    uv run python src/timeline.py prune --older-than 90d   # retention

Reads the SQLite file written by the receiver (DB_PATH, default
./pamsignal-events.db) and never changes it, except for `prune`. Times are
shown in this machine's local time zone; `--utc` shows UTC.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

import store

DEFAULT_DB_PATH = "pamsignal-events.db"

_SERVICE_NAMES = {"sshd": "ssh", "login": "console", "sudo": "sudo", "su": "su"}


# =============================================================================
# Formatting helpers
# =============================================================================


def _s(value: object) -> str:
    """Printable text. Stored values are already cleaned; this is a second
    line of defense for a database written by something else."""
    return store.clean_text(value) or "-"


class Clock:
    def __init__(self, utc: bool) -> None:
        self.utc = utc

    def dt(self, ts: str | None) -> datetime | None:
        if not ts:
            return None
        t = store.parse_ts(ts)
        return t if self.utc else t.astimezone()

    def full(self, ts: str | None) -> str:
        t = self.dt(ts)
        return t.strftime("%Y-%m-%d %H:%M:%S") if t else "?"

    def end(self, start: str | None, end: str | None) -> str:
        """End time, shortened to HH:MM:SS when it is on the start's day."""
        if not end:
            return "(open)"
        e, s = self.dt(end), self.dt(start)
        if s and e and s.date() == e.date():
            return e.strftime("%H:%M:%S")
        return self.full(end)

    def zone(self) -> str:
        if self.utc:
            return "UTC"
        return datetime.now().astimezone().strftime("UTC%z")


def duration(start: str | None, end: str | None) -> str:
    if not start or not end:
        return ""
    secs = int((store.parse_ts(end) - store.parse_ts(start)).total_seconds())
    if secs < 0:
        return ""
    d, rem = divmod(secs, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d}d{h}h"
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def _source(row: dict[str, Any]) -> str:
    ip = row.get("source_ip")
    if not ip:
        return ""
    port = row.get("source_port")
    text = f"{_s(ip)}:{port}" if port else _s(ip)
    method = row.get("auth_method")
    return f" from {text}" + (f" ({_s(method)})" if method else "")


def session_label(s: dict[str, Any]) -> str:
    service = s.get("service")
    user = _s(s.get("user_name"))
    who = _s(s.get("principal"))
    if service == "sshd":
        return f"ssh login as {user}{_source(s)}"
    if service == "login":
        return f"console login as {user}"
    if service in ("sudo", "su"):
        if s.get("actor"):
            return f"{service}: {who} -> {user}"
        if s.get("opened_at"):
            # No actor: sudo from cron, or pam_unix logged no name.
            return f"{service} -> {user} (no login session)"
        return f"{service} -> {user} (start not received)"
    return f"{_s(service)} session as {user}"


def describe(e: dict[str, Any]) -> str:
    """One line for one event, written from the investigator's point of view."""
    action = e["action"]
    service = e.get("service")
    svc = _SERVICE_NAMES.get(service or "", _s(service))
    user = _s(e.get("user_name"))
    if action == "login_success":
        return f"logged in as {user} over {svc}{_source(e)}"
    if action == "login_failure":
        return f"failed login as {user} over {svc}{_source(e)}"
    if action == "login_after_failures":
        return (
            f"LOGIN AFTER {_s(e.get('failures'))} FAILURES as {user}{_source(e)}: "
            "possible guessed password"
        )
    if action == "brute_force_detected":
        window = _s(e.get("window_sec"))
        if e.get("target_user"):
            return (
                f"BRUTE FORCE: {user} failed {svc} to {_s(e.get('target_user'))} "
                f"{_s(e.get('attempts'))} times in {window}s"
            )
        return (
            f"BRUTE FORCE: {_s(e.get('attempts'))} failed logins as {user} "
            f"in {window}s{_source(e)}"
        )
    if action in ("session_opened", "session_closed"):
        verb = "opened" if action == "session_opened" else "closed"
        if service in ("sudo", "su"):
            actor = e.get("actor") or (
                e.get("principal") if e.get("principal") != user else None
            )
            head = (
                f"{service} {_s(actor)} -> {user}" if actor else f"{service} -> {user}"
            )
            text = f"{head} {'started' if verb == 'opened' else 'ended'}"
        elif service == "sshd":
            text = f"ssh session as {user} {verb}"
        elif service == "login":
            text = f"console session as {user} {verb}"
        else:
            text = f"{svc} session as {user} {verb}"
        if verb == "closed":
            took = duration(e.get("session_opened_at"), e.get("ts"))
            if took:
                text += f" after {took}"
        return text
    if action == "test_alert":
        return "test alert"
    return f"{_s(action)} ({svc}, user {user})"


# =============================================================================
# Commands
# =============================================================================


def cmd_users(conn: sqlite3.Connection, args: argparse.Namespace, clock: Clock) -> int:
    rows = store.query_users(
        conn,
        host=args.host,
        since=args.since,
        until=args.until,
        include_failed_only=args.all,
    )
    if not rows:
        print("No users in this window.")
        return 0
    print(
        f"{'USER':<16} {'LAST SEEN':<19}  {'LOGINS':>6} {'SUDO':>5} {'SU':>4} "
        f"{'FAILED':>6} {'ALERTS':>6}  HOSTS"
    )
    for r in rows:
        print(
            f"{_s(r['user']):<16} {clock.full(r['last_seen']):<19}  {r['logins']:>6} "
            f"{r['sudo']:>5} {r['su']:>4} {r['failures']:>6} {r['alerts']:>6}  "
            f"{', '.join(_s(h) for h in r['hosts'])}"
        )
    return 0


def cmd_hosts(conn: sqlite3.Connection, args: argparse.Namespace, clock: Clock) -> int:
    rows = store.query_hosts(conn)
    if not rows:
        print("No events stored yet.")
        return 0
    print(f"{'HOST':<24} {'EVENTS':>7}  {'FIRST EVENT':<19}  {'LAST EVENT':<19}")
    for r in rows:
        print(
            f"{_s(r['host']):<24} {r['events']:>7}  {clock.full(r['first_seen']):<19}  "
            f"{clock.full(r['last_seen']):<19}"
        )
    return 0


def cmd_streams(conn: sqlite3.Connection, args: argparse.Namespace, clock: Clock) -> int:
    """Completeness per daemon start: sequence numbers received and missing.

    Only `webhook_delivery = journal` numbers its events; with `direct` a
    stream shows its heartbeats and nothing can be counted as missing.
    """
    rows = store.query_streams(conn, host=args.host)
    if not rows:
        print("No stream seen yet (heartbeats or webhook_delivery = journal).")
        return 0
    print(
        f"{'HOST':<24} {'STREAM':<10} {'RECEIVED':>8} {'MISSING':>7}  "
        f"{'SEQUENCES':<13}  LAST HEARTBEAT"
    )
    for r in rows:
        seqs = (
            f"{r['min_sequence']}-{r['max_sequence']}"
            if r["max_sequence"] is not None
            else "-"
        )
        beat = clock.full(r["last_heartbeat"]) if r["last_heartbeat"] else "-"
        if r["heartbeat_overdue"]:
            beat += "  OVERDUE"
        elif not r["current"]:
            beat += "  (ended)"
        print(
            f"{_s(r['host']):<24} {_s(r['stream'])[:10]:<10} {r['received']:>8} "
            f"{r['missing']:>7}  {seqs:<13}  {beat}"
        )
    gaps = store.query_gaps(conn, host=args.host, limit=args.limit)
    if gaps:
        print("\nMissing sequence numbers:")
        for g in gaps:
            run = (
                str(g["first_sequence"])
                if g["first_sequence"] == g["last_sequence"]
                else f"{g['first_sequence']}-{g['last_sequence']}"
            )
            where = (
                f"after {clock.full(g['after'])}, before {clock.full(g['before'])}"
                if g["kind"] == "hole"
                else f"after {clock.full(g['after'])}, announced by a heartbeat at "
                f"{clock.full(g['before'])}"
            )
            print(
                f"  {_s(g['host'])} {_s(g['stream'])[:10]}  {run}  "
                f"({g['missing']} missing, {where})"
            )
    return 0


def cmd_sessions(
    conn: sqlite3.Connection, args: argparse.Namespace, clock: Clock
) -> int:
    rows = store.query_sessions(
        conn, args.user, host=args.host, since=args.since, until=args.until
    )
    _header("Sessions", args, clock)
    if not rows:
        print("  (none)")
        return 0

    by_id = {r["id"]: r for r in rows}
    children: dict[int, list[dict[str, Any]]] = {}
    roots: list[dict[str, Any]] = []
    for r in rows:
        if r["parent_id"] in by_id:
            children.setdefault(r["parent_id"], []).append(r)
        else:
            roots.append(r)

    def show(r: dict[str, Any], depth: int) -> None:
        start = r["opened_at"]
        when = f"{clock.full(start) if start else '(start unknown)':<19} -> {clock.end(start, r['closed_at']):<8}"
        took = duration(start, r["closed_at"])
        indent = "  " * depth + ("+ " if depth else "")
        print(f"  {when} {took:>7}  {indent}{session_label(r)}")
        for child in children.get(r["id"], []):
            show(child, depth + 1)

    host = None
    for r in roots:
        if r["host"] != host:
            host = r["host"]
            print(f"\n{_s(host)}")
        show(r, 0)
    return 0


def cmd_events(conn: sqlite3.Connection, args: argparse.Namespace, clock: Clock) -> int:
    rows = store.query_events(
        conn,
        args.user,
        host=args.host,
        since=args.since,
        until=args.until,
        limit=args.limit,
    )
    _header("Events", args, clock)
    if not rows:
        print("  (none)")
        return 0
    width = max(len(_s(r["host"])) for r in rows)
    for r in rows:
        mark = "!" if r.get("kind") == "alert" else " "
        print(f"{mark} {clock.full(r['ts'])}  {_s(r['host']):<{width}}  {describe(r)}")
    if len(rows) == args.limit:
        print(
            f"  (stopped at --limit {args.limit}; narrow --since/--until or raise --limit)"
        )
    return 0


def cmd_prune(conn: sqlite3.Connection, args: argparse.Namespace, clock: Clock) -> int:
    events, sessions = store.prune(conn, args.older_than)
    print(
        f"Removed {events} events and {sessions} sessions older than "
        f"{clock.full(args.older_than)}."
    )
    return 0


def _header(title: str, args: argparse.Namespace, clock: Clock) -> None:
    span = f"{clock.full(args.since) if args.since else 'start'} .. "
    span += clock.full(args.until) if args.until else "now"
    where = f" on {args.host}" if args.host else ""
    print(f"{title} for {args.user}{where}, {span} ({clock.zone()})")


# =============================================================================
# Entry point
# =============================================================================


def _when(text: str) -> str:
    try:
        return store.parse_when(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="timeline.py",
        description="Per-user timeline of the PAMSignal events stored by the receiver.",
    )
    db_help = "SQLite file (default: $DB_PATH or ./pamsignal-events.db)"
    parser.add_argument("--db", help=db_help)
    parser.add_argument("--utc", action="store_true", help="show times in UTC")

    # Also accept --db and --utc after the command. SUPPRESS keeps a
    # subcommand from resetting a value given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=argparse.SUPPRESS, help=db_help)
    common.add_argument(
        "--utc",
        action="store_true",
        default=argparse.SUPPRESS,
        help="show times in UTC",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name: str, help_text: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, parents=[common], help=help_text)

    def window(p: argparse.ArgumentParser, default_since: str | None = "7d") -> None:
        p.add_argument("--host", help="only this server (host.hostname)")
        p.add_argument(
            "--since",
            type=_when,
            default=_when(default_since) if default_since else None,
            help=f"start: 7d, 12h, today, yesterday, 2026-11-24 09:00 (default: {default_since})",
        )
        p.add_argument("--until", type=_when, help="end, same formats (default: now)")

    p = command("users", "accounts that used the servers, most recent first")
    window(p)
    p.add_argument(
        "--all",
        action="store_true",
        help="also list accounts seen only in failed logins (scanners guessing names)",
    )

    command("hosts", "servers that have sent events")

    p = command("streams", "per daemon start: events received, missing, last heartbeat")
    p.add_argument("--host", help="only this server (host.hostname)")
    p.add_argument("--limit", type=int, default=50, help="gap runs to list")

    p = command("sessions", "logins with their sudo and su sessions nested")
    p.add_argument("--user", required=True)
    window(p)

    p = command("events", "every event involving the user, oldest first")
    p.add_argument("--user", required=True)
    window(p)
    p.add_argument("--limit", type=int, default=2000)

    p = command("prune", "delete events older than a cut-off")
    p.add_argument("--older-than", type=_when, required=True, help="e.g. 90d")
    return parser


COMMANDS = {
    "users": cmd_users,
    "hosts": cmd_hosts,
    "streams": cmd_streams,
    "sessions": cmd_sessions,
    "events": cmd_events,
    "prune": cmd_prune,
}


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    args = build_parser().parse_args(argv)
    path = Path(args.db or os.environ.get("DB_PATH") or DEFAULT_DB_PATH)
    if not path.exists():
        print(
            f"timeline.py: no database at {path} (set DB_PATH or --db)", file=sys.stderr
        )
        return 1
    readonly = args.command != "prune"
    try:
        conn = store.connect(path, readonly=readonly)
    except sqlite3.Error as exc:
        print(f"timeline.py: cannot open {path}: {exc}", file=sys.stderr)
        return 1
    try:
        return COMMANDS[args.command](conn, args, Clock(args.utc))
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
