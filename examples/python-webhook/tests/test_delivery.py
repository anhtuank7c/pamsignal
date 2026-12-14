"""Delivery completeness: dedupe on event.id, sequence gaps, heartbeats.

With `webhook_delivery = journal` PAMSignal delivers at least once and
numbers every event within its stream (one daemon start); heartbeats carry
the last number handed out. See docs/alerts.md, "Reliable delivery".
"""

from __future__ import annotations

import sqlite3
from datetime import timedelta

import pytest
from test_api import API_TOKEN, SECRET, get, post
from test_store import T0, payload

import store
from app import app

STREAM = "5f0c3e2a9b8d4c1e8f7a6b5c4d3e9a21"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("API_TOKEN", API_TOKEN)
    return app.test_client()


def numbered(seq: int, host: str = "web-01", stream: str = STREAM) -> dict:
    """A login_failure as the journal forwarder sends it."""
    p = payload("login_failure", seq, user="root", ip="203.0.113.9", host=host)
    p["event"]["id"] = f"{stream[:8]}-{seq:016x}"
    p["event"]["sequence"] = seq
    p["pamsignal"]["stream"] = stream
    return p


def heartbeat(seconds: int, last: int, host: str = "web-01", stream: str = STREAM):
    p = payload("heartbeat", seconds, kind="state", host=host)
    p["event"]["id"] = f"{stream}-hb-{seconds:016x}"
    p["pamsignal"].update(stream=stream, last_sequence=last, heartbeat_sec=300)
    return p


@pytest.fixture
def conn(tmp_path):
    c = store.connect(tmp_path / "events.db")
    yield c
    c.close()


def put(conn, p, minutes: int = 60) -> dict:
    return store.store_event(conn, p, received_at=T0 + timedelta(minutes=minutes))


# --- Dedupe ---------------------------------------------------------------


def test_copy_with_same_event_id_is_stored_once(conn):
    first = put(conn, numbered(1))
    again = put(conn, numbered(1))
    assert first["duplicate"] is False
    assert again == {**first, "duplicate": True}
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_same_event_id_on_another_host_is_a_new_event(conn):
    put(conn, numbered(1))
    assert put(conn, numbered(1, host="db-01"))["duplicate"] is False
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_event_without_id_is_never_deduplicated(conn):
    p = payload("login_success", 0, user="alice")
    put(conn, p)
    assert put(conn, p)["duplicate"] is False
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_duplicate_session_event_does_not_touch_sessions(conn):
    p = payload("session_opened", 0, user="alice", service="sshd", pid=7)
    p["event"]["id"] = "abc-0001"
    put(conn, p)
    put(conn, p)
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1


def test_new_columns_are_cleaned(conn):
    p = numbered(3)
    p["event"]["id"] = "id\x1b[31m" + "x" * 400
    p["event"]["sequence"] = 0  # sequences start at 1
    p["pamsignal"]["stream"] = {"not": "text"}
    row = conn.execute(
        "SELECT event_id, stream, sequence FROM events WHERE id = ?",
        (put(conn, p)["id"],),
    ).fetchone()
    assert row["event_id"].startswith("id?[31m")
    assert len(row["event_id"]) == store.MAX_TEXT
    assert row["stream"] is None and row["sequence"] is None


# --- Gaps as events arrive ------------------------------------------------


def test_skipped_sequence_is_reported_on_arrival(conn):
    put(conn, numbered(1))
    put(conn, numbered(2))
    result = put(conn, numbered(5))
    assert (result["missing"], result["first_missing"]) == (2, 3)
    assert put(conn, numbered(6))["missing"] == 0


def test_heartbeat_beyond_highest_sequence_is_reported(conn):
    put(conn, numbered(1))
    result = put(conn, heartbeat(100, last=4))
    assert (result["missing"], result["first_missing"]) == (3, 2)
    assert put(conn, heartbeat(400, last=1))["missing"] == 0


def test_stream_without_sequences_reports_nothing(conn):
    # webhook_delivery = direct: heartbeats carry last_sequence, events no
    # sequence, so nothing can be counted.
    put(conn, payload("login_failure", 1, user="root"))
    assert put(conn, heartbeat(100, last=40))["missing"] == 0
    assert store.query_gaps(conn) == []
    assert store.query_streams(conn)[0]["missing"] == 0


def test_first_event_of_a_stream_is_not_a_gap(conn):
    # The receiver may have started after the daemon.
    assert put(conn, numbered(40))["missing"] == 0


# --- Streams and gaps when asked ------------------------------------------


def test_streams_count_received_and_missing(conn):
    for seq in (1, 2, 5, 6):
        put(conn, numbered(seq))
    put(conn, heartbeat(100, last=8))
    (s,) = store.query_streams(conn, now=T0 + timedelta(minutes=61))
    assert s["stream"] == STREAM
    assert (s["received"], s["min_sequence"], s["max_sequence"]) == (4, 1, 6)
    assert s["announced_sequence"] == 8
    assert s["missing"] == 4  # 3, 4, and 7, 8 at the tail
    assert s["heartbeat_sec"] == 300
    assert s["current"] is True
    assert s["heartbeat_overdue"] is False


def test_gaps_list_holes_and_the_tail(conn):
    for seq in (1, 2, 5, 6):
        put(conn, numbered(seq))
    put(conn, heartbeat(100, last=8))
    gaps = store.query_gaps(conn)
    assert [
        (g["kind"], g["first_sequence"], g["last_sequence"], g["missing"])
        for g in gaps
    ] == [("hole", 3, 4, 2), ("tail", 7, 8, 2)]
    assert gaps[0]["after"] == store.format_ts(T0 + timedelta(seconds=2))
    assert gaps[0]["before"] == store.format_ts(T0 + timedelta(seconds=5))
    assert gaps[1]["after"] == store.format_ts(T0 + timedelta(seconds=6))
    assert gaps[1]["before"] == store.format_ts(T0 + timedelta(seconds=100))


def test_late_copy_closes_the_hole(conn):
    for seq in (1, 3):
        put(conn, numbered(seq))
    assert len(store.query_gaps(conn)) == 1
    put(conn, numbered(2))
    assert store.query_gaps(conn) == []
    assert store.query_streams(conn)[0]["missing"] == 0


def test_restart_starts_a_new_stream(conn):
    other = "0b4c2f1e9a8d4c7b6e5f4a3b2c1d0e9f"
    for seq in (1, 2):
        put(conn, numbered(seq), minutes=60)
    for seq in (1, 3):
        put(conn, numbered(seq, stream=other), minutes=90)
    streams = store.query_streams(conn, host="web-01")
    assert [(s["stream"], s["current"], s["missing"]) for s in streams] == [
        (STREAM, False, 0),
        (other, True, 1),
    ]
    assert [g["stream"] for g in store.query_gaps(conn)] == [other]
    assert store.query_gaps(conn, stream=STREAM) == []


def test_overdue_only_for_the_current_stream(conn):
    put(conn, heartbeat(0, last=0), minutes=0)
    later = T0 + timedelta(seconds=2 * 300 + 1)
    (s,) = store.query_streams(conn, now=later)
    assert s["heartbeat_overdue"] is True
    assert store.query_streams(conn, now=T0 + timedelta(seconds=600))[0][
        "heartbeat_overdue"
    ] is False


def test_gap_filters_and_limit(conn):
    for seq in (1, 3, 5, 7):
        put(conn, numbered(seq))
    put(conn, numbered(1, host="db-01"))
    put(conn, numbered(9, host="db-01"))
    assert len(store.query_gaps(conn)) == 4
    assert len(store.query_gaps(conn, limit=2)) == 2
    assert [g["host"] for g in store.query_gaps(conn, host="db-01")] == ["db-01"]


# --- Schema upgrade ---------------------------------------------------------


def _v1_schema() -> str:
    columns = "".join(f",\n    {name:<15} {kind}" for name, kind in store._V2_COLUMNS)
    assert columns.replace(" ", "") in store._SCHEMA.replace(" ", "")
    v1 = store._SCHEMA
    for name, kind in store._V2_COLUMNS:
        v1 = v1.replace(f",\n    {name:<15} {kind}", "")
    return v1


def test_version_1_file_is_upgraded_in_place(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript(_v1_schema())
    old.execute(
        "INSERT INTO events (ts, received_at, host, action, raw) "
        "VALUES ('2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'web-01', 'x', '{}')"
    )
    old.execute("PRAGMA user_version = 1")
    old.commit()
    old.close()

    with pytest.raises(sqlite3.OperationalError, match="start the receiver"):
        store.connect(path, readonly=True)

    conn = store.connect(path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert conn.execute("SELECT event_id FROM events").fetchone()[0] is None
        put(conn, numbered(1))
        assert put(conn, numbered(1))["duplicate"] is True
    finally:
        conn.close()
    store.connect(path, readonly=True).close()


def test_new_file_has_version_2(conn):
    assert conn.execute("PRAGMA user_version").fetchone()[0] == store.SCHEMA_VERSION


# --- Webhook and API --------------------------------------------------------


def test_webhook_acknowledges_a_duplicate(client):
    assert post(client, numbered(1)).get_json()["message"] == "Event received"
    response = post(client, numbered(1))
    assert response.status_code == 200
    assert response.get_json()["message"] == "Duplicate ignored"


def test_api_streams_and_gaps(client):
    for seq in (1, 4):
        post(client, numbered(seq))
    post(client, numbered(1, host="db-01"))
    streams = get(client, "/api/streams?host=web-01").get_json()["streams"]
    assert [(s["host"], s["missing"]) for s in streams] == [("web-01", 2)]
    gaps = get(client, "/api/gaps").get_json()["gaps"]
    assert [(g["host"], g["first_sequence"], g["last_sequence"]) for g in gaps] == [
        ("web-01", 2, 3)
    ]
    assert get(client, "/api/gaps?host=db-01").get_json() == {"gaps": []}
    assert get(client, "/api/gaps?limit=x").status_code == 400
    assert get(client, "/api/streams", token="wrong").status_code == 401


def test_api_events_carry_the_new_fields(client):
    post(client, numbered(1))
    (event,) = get(client, "/api/events").get_json()["events"]
    assert event["event_id"] == numbered(1)["event"]["id"]
    assert (event["stream"], event["sequence"]) == (STREAM, 1)
