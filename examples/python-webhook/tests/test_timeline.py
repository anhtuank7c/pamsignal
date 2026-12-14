"""Tests for the timeline.py investigation CLI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from test_store import alice_day, bob_sudo, payload, scanner

import store
import timeline


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "events.db"
    conn = store.connect(path)
    for p in alice_day() + bob_sudo() + scanner():
        store.record_event(conn, p)
    conn.close()
    return path


def run(db, capsys, *argv) -> str:
    assert timeline.main(["--db", str(db), "--utc", *argv]) == 0
    return capsys.readouterr().out


WINDOW = ["--since", "2026-12-11T00:00Z", "--until", "2026-12-12T00:00Z"]


def test_users(db, capsys):
    out = run(db, capsys, "users", *WINDOW)
    lines = out.splitlines()
    assert lines[0].split()[:3] == ["USER", "LAST", "SEEN"]
    names = [ln.split()[0] for ln in lines[1:]]
    assert names == ["alice", "bob"]  # alice logged out last
    assert "oracle" not in out


def test_users_all(db, capsys):
    assert "oracle" in run(db, capsys, "users", "--all", *WINDOW)


def test_sessions_tree(db, capsys):
    out = run(db, capsys, "sessions", "--user", "alice", *WINDOW)
    assert "Sessions for alice" in out
    assert "web-01" in out
    lines = [ln for ln in out.splitlines() if "->" in ln and "2026-12-11 0" in ln]
    assert "ssh login as alice from 203.0.113.7:51234 (publickey)" in lines[0]
    assert "1h12m" in lines[0]
    assert "+ sudo: alice -> root" in lines[1]
    assert "2m10s" in lines[1]
    assert "+ su: alice -> bob" in lines[2]


def test_sessions_for_root_lists_both_admins(db, capsys):
    out = run(db, capsys, "sessions", "--user", "root", *WINDOW)
    assert "sudo: alice -> root" in out
    assert "sudo: bob -> root" in out


def test_events(db, capsys):
    out = run(db, capsys, "events", "--user", "alice", *WINDOW)
    assert "logged in as alice over ssh from 203.0.113.7:51234 (publickey)" in out
    assert "sudo alice -> root started" in out
    assert "sudo alice -> root ended after 2m10s" in out
    assert "ssh session as alice closed after 1h12m" in out


def test_events_mark_alerts(db, capsys):
    out = run(db, capsys, "events", "--user", "oracle", *WINDOW)
    alert = next(ln for ln in out.splitlines() if "BRUTE FORCE" in ln)
    assert alert.startswith("!")
    assert "12 failed logins as oracle in 300s from 192.0.2.66" in alert


def test_events_limit_note(db, capsys):
    out = run(db, capsys, "events", "--user", "alice", "--limit", "2", *WINDOW)
    assert "stopped at --limit 2" in out


def test_empty_window(db, capsys):
    out = run(db, capsys, "events", "--user", "alice", "--since", "2027-01-01")
    assert "(none)" in out


def test_hosts(db, capsys):
    assert "web-01" in run(db, capsys, "hosts")


def test_prune(db, capsys):
    out = run(db, capsys, "prune", "--older-than", "2026-12-11T02:05:00Z")
    assert "Removed" in out
    conn = store.connect(db, readonly=True)
    try:
        oldest = conn.execute("SELECT MIN(ts) FROM events").fetchone()[0]
    finally:
        conn.close()
    assert oldest >= "2026-12-11T02:05:00Z"


def test_query_commands_do_not_write(db, capsys):
    before = db.stat().st_mtime_ns
    run(db, capsys, "events", "--user", "alice", *WINDOW)
    assert db.stat().st_mtime_ns == before


def test_missing_database(tmp_path, capsys):
    assert timeline.main(["--db", str(tmp_path / "nope.db"), "hosts"]) == 1
    assert "no database" in capsys.readouterr().err


def test_global_options_after_the_command(db, capsys):
    assert timeline.main(["hosts", "--db", str(db), "--utc"]) == 0
    assert "web-01" in capsys.readouterr().out
    assert timeline.build_parser().parse_args(["--utc", "hosts"]).utc is True
    assert timeline.build_parser().parse_args(["hosts"]).utc is False


def test_bad_time_is_a_usage_error(db):
    with pytest.raises(SystemExit) as exc:
        timeline.main(["--db", str(db), "events", "--user", "a", "--since", "soon"])
    assert exc.value.code == 2


def test_stored_control_characters_are_not_printed(tmp_path, capsys):
    # A database written by something other than store.record_event.
    path = tmp_path / "events.db"
    conn = store.connect(path)
    store.record_event(conn, payload("login_success", 0, user="eve"))
    conn.execute("UPDATE events SET host = 'web\x1b[31m-01'")
    conn.close()
    out = run(path, capsys, "events", "--user", "eve", *WINDOW)
    assert "\x1b" not in out


@pytest.mark.parametrize(
    "start,end,expected",
    [
        (0, 59, "59s"),
        (0, 130, "2m10s"),
        (0, 4320, "1h12m"),
        (0, 90000, "1d1h"),
        (10, 0, ""),
    ],
)
def test_duration(start, end, expected):
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    a = store.format_ts(t0 + timedelta(seconds=start))
    b = store.format_ts(t0 + timedelta(seconds=end))
    assert timeline.duration(a, b) == expected
