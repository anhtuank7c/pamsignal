"""Tests for store.py: normalization, session correlation and timeline queries.

Payload shapes follow docs/alerts.md (Custom webhook, ECS JSON). The scenario
used throughout: alice logs in over SSH to web-01, runs sudo to root, su to
bob, then logs out; bob runs sudo to root from his own login.
"""

from __future__ import annotations

import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

import store

T0 = datetime(2026, 12, 11, 2, 0, 0, tzinfo=timezone.utc)


def at(seconds: int) -> str:
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S+0000")


def payload(action: str, seconds: int, **fields) -> dict:
    """Build an ECS payload the way PAMSignal does."""
    p: dict = {
        "@timestamp": at(seconds),
        "event": {"action": action, "kind": fields.pop("kind", "event")},
        "host": {"hostname": fields.pop("host", "web-01")},
        "pamsignal": {},
    }
    if "user" in fields:
        p["user"] = {"name": fields.pop("user")}
    if "target" in fields:
        p.setdefault("user", {})["target"] = {"name": fields.pop("target")}
    if "service" in fields:
        p["service"] = {"name": fields.pop("service")}
    if "pid" in fields:
        p["process"] = {"pid": fields.pop("pid")}
    if "ip" in fields:
        p["source"] = {"ip": fields.pop("ip"), "port": fields.pop("port", 0)}
    p["pamsignal"].update(fields)
    return p


@pytest.fixture
def conn(tmp_path):
    c = store.connect(tmp_path / "events.db")
    yield c
    c.close()


def record(conn, *payloads):
    for p in payloads:
        store.record_event(conn, p, received_at=T0 + timedelta(hours=1))


def alice_day() -> list[dict]:
    return [
        payload("login_success", 0, user="alice", service="sshd", pid=100,
                ip="203.0.113.7", port=51234, auth_method="publickey"),
        payload("session_opened", 0, user="alice", service="sshd", pid=100),
        payload("session_opened", 60, user="root", service="sudo", pid=200, actor="alice"),
        payload("session_closed", 190, user="root", service="sudo", pid=200),
        payload("session_opened", 300, user="bob", service="su", pid=300, actor="alice"),
        payload("session_closed", 400, user="bob", service="su", pid=300),
        payload("session_closed", 4320, user="alice", service="sshd", pid=100),
    ]  # fmt: skip


def sessions(conn) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM sessions ORDER BY id")]


# =============================================================================
# Normalization
# =============================================================================


class TestNormalize:
    def test_flattens_login_payload(self):
        row = store.normalize(
            payload("login_success", 0, user="alice", service="sshd", pid=100,
                    ip="203.0.113.7", port=51234, auth_method="publickey"),
            T0,
        )  # fmt: skip
        assert row["ts"] == "2026-12-11T02:00:00Z"
        assert row["host"] == "web-01"
        assert row["action"] == "login_success"
        assert row["user_name"] == "alice"
        assert row["principal"] == "alice"
        assert row["source_ip"] == "203.0.113.7"
        assert row["source_port"] == 51234
        assert row["pid"] == 100
        assert row["auth_method"] == "publickey"

    def test_actor_is_the_principal(self):
        row = store.normalize(
            payload("session_opened", 0, user="root", service="sudo", actor="alice"), T0
        )
        assert row["user_name"] == "root"
        assert row["actor"] == "alice"
        assert row["principal"] == "alice"

    def test_local_brute_force_keeps_target(self):
        row = store.normalize(
            payload(
                "brute_force_detected", 0, user="alice", target="root", service="sudo"
            ),
            T0,
        )
        assert row["principal"] == "alice"
        assert row["target_user"] == "root"

    def test_timestamp_offset_is_converted_to_utc(self):
        p = payload("login_success", 0, user="a")
        p["@timestamp"] = "2026-12-11T09:00:00+0700"
        assert store.normalize(p, T0)["ts"] == "2026-12-11T02:00:00Z"

    @pytest.mark.parametrize("bad", [None, "", "yesterday", 12345, "x" * 100])
    def test_bad_timestamp_falls_back_to_receive_time(self, bad):
        p = payload("login_success", 0, user="a")
        p["@timestamp"] = bad
        received = T0 + timedelta(minutes=5)
        assert store.normalize(p, received)["ts"] == "2026-12-11T02:05:00Z"

    def test_control_characters_are_replaced(self):
        row = store.normalize(
            payload("login_success", 0, user="admin\nFAKE\x1b[31m\x7f"), T0
        )
        assert row["user_name"] == "admin?FAKE?[31m?"

    def test_long_values_are_capped(self):
        row = store.normalize(payload("login_success", 0, user="A" * 5000), T0)
        assert len(row["user_name"]) == store.MAX_TEXT

    def test_wrong_types_become_none(self):
        p = {
            "event": "not-an-object",
            "host": ["web-01"],
            "user": {"name": {"nested": 1}},
            "process": {"pid": "100"},
            "source": {"ip": "", "port": True},
            "pamsignal": None,
        }
        row = store.normalize(p, T0)
        assert row["action"] == "(unknown)"
        assert row["host"] == "(unknown)"
        assert row["user_name"] is None
        assert row["pid"] is None
        assert row["source_ip"] is None
        assert row["source_port"] is None

    def test_raw_payload_is_kept(self):
        p = payload("test_alert", 0)
        assert '"test_alert"' in store.normalize(p, T0)["raw"]


# =============================================================================
# Session correlation
# =============================================================================


class TestSessions:
    def test_ssh_login_becomes_one_session_with_source(self, conn):
        record(conn, *alice_day())
        ssh = sessions(conn)[0]
        assert ssh["service"] == "sshd"
        assert ssh["principal"] == "alice"
        assert ssh["source_ip"] == "203.0.113.7"
        assert ssh["source_port"] == 51234
        assert ssh["auth_method"] == "publickey"
        assert ssh["opened_at"] == "2026-12-11T02:00:00Z"
        assert ssh["closed_at"] == "2026-12-11T03:12:00Z"

    def test_sudo_and_su_nest_under_the_login(self, conn):
        record(conn, *alice_day())
        ssh, sudo, su = sessions(conn)
        assert sudo["parent_id"] == ssh["id"]
        assert su["parent_id"] == ssh["id"]
        assert sudo["principal"] == "alice"
        assert sudo["user_name"] == "root"
        assert sudo["closed_at"] == "2026-12-11T02:03:10Z"

    def test_close_event_is_filed_under_the_actor(self, conn):
        record(conn, *alice_day())
        close = conn.execute(
            "SELECT principal FROM events WHERE action = 'session_closed' AND service = 'sudo'"
        ).fetchone()
        assert close["principal"] == "alice"

    def test_close_before_open_is_merged(self, conn):
        # Two curl processes race: the close alert lands first.
        record(
            conn,
            payload("session_closed", 1, user="root", service="sudo", pid=200),
            payload(
                "session_opened", 0, user="root", service="sudo", pid=200, actor="alice"
            ),
        )
        rows = sessions(conn)
        assert len(rows) == 1
        assert rows[0]["opened_at"] == "2026-12-11T02:00:00Z"
        assert rows[0]["closed_at"] == "2026-12-11T02:00:01Z"
        assert rows[0]["principal"] == "alice"
        principals = {r[0] for r in conn.execute("SELECT principal FROM events")}
        assert principals == {"alice"}

    def test_session_before_login_alert_still_gets_source(self, conn):
        record(
            conn,
            payload("session_opened", 0, user="alice", service="sshd", pid=100),
            payload("login_success", 0, user="alice", service="sshd", pid=100,
                    ip="203.0.113.7", auth_method="password"),
        )  # fmt: skip
        assert sessions(conn)[0]["source_ip"] == "203.0.113.7"
        linked = conn.execute(
            "SELECT session_id FROM events WHERE action = 'login_success'"
        ).fetchone()
        assert linked["session_id"] == sessions(conn)[0]["id"]

    def test_login_far_from_session_is_not_linked(self, conn):
        record(
            conn,
            payload(
                "login_success", 0, user="alice", service="sshd", pid=100, ip="1.2.3.4"
            ),
            payload("session_opened", 3600, user="alice", service="sshd", pid=100),
        )
        assert sessions(conn)[0]["source_ip"] is None

    def test_pid_reuse_closes_the_newest_session(self, conn):
        record(
            conn,
            payload(
                "session_opened", 0, user="root", service="sudo", pid=200, actor="alice"
            ),
            payload("session_closed", 10, user="root", service="sudo", pid=200),
            payload(
                "session_opened", 100, user="root", service="sudo", pid=200, actor="bob"
            ),
            payload("session_closed", 110, user="root", service="sudo", pid=200),
        )
        first, second = sessions(conn)
        assert (first["principal"], first["closed_at"]) == (
            "alice",
            "2026-12-11T02:00:10Z",
        )
        assert (second["principal"], second["closed_at"]) == (
            "bob",
            "2026-12-11T02:01:50Z",
        )

    def test_sessions_on_different_hosts_do_not_mix(self, conn):
        record(
            conn,
            payload(
                "session_opened",
                0,
                user="alice",
                service="sshd",
                pid=100,
                host="web-01",
            ),
            payload(
                "session_closed",
                10,
                user="alice",
                service="sshd",
                pid=100,
                host="db-01",
            ),
        )
        web, db = sessions(conn)
        assert web["closed_at"] is None
        assert db["opened_at"] is None and db["host"] == "db-01"

    def test_sudo_without_actor_has_no_parent(self, conn):
        record(
            conn,
            payload("session_opened", 0, user="alice", service="sshd", pid=100),
            payload("session_opened", 5, user="root", service="sudo", pid=200),
        )
        assert sessions(conn)[1]["parent_id"] is None

    def test_sudo_after_logout_has_no_parent(self, conn):
        record(
            conn,
            payload("session_opened", 0, user="alice", service="sshd", pid=100),
            payload("session_closed", 10, user="alice", service="sshd", pid=100),
            payload(
                "session_opened",
                20,
                user="root",
                service="sudo",
                pid=200,
                actor="alice",
            ),
        )
        assert sessions(conn)[1]["parent_id"] is None

    def test_event_without_pid_is_stored_unlinked(self, conn):
        record(conn, payload("session_closed", 0, user="alice", service="sshd"))
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


# =============================================================================
# Queries
# =============================================================================


def bob_sudo() -> list[dict]:
    return [
        payload(
            "login_success", 500, user="bob", service="sshd", pid=500, ip="198.51.100.9"
        ),
        payload("session_opened", 500, user="bob", service="sshd", pid=500),
        payload(
            "session_opened", 510, user="root", service="sudo", pid=510, actor="bob"
        ),
        payload("session_closed", 520, user="root", service="sudo", pid=510),
    ]


def scanner() -> list[dict]:
    return [
        payload("login_failure", 600, user="oracle", service="sshd", ip="192.0.2.66"),
        payload("brute_force_detected", 610, user="oracle", ip="192.0.2.66",
                kind="alert", attempts=12, window_sec=300),
    ]  # fmt: skip


class TestQueries:
    def test_events_for_alice_are_hers_only(self, conn):
        record(conn, *alice_day(), *bob_sudo())
        events = store.query_events(conn, "alice")
        assert len(events) == 7
        assert all(e["principal"] == "alice" for e in events)
        assert [e["ts"] for e in events] == sorted(e["ts"] for e in events)
        assert "raw" not in events[0]

    def test_events_for_root_show_every_way_in(self, conn):
        record(conn, *alice_day(), *bob_sudo())
        events = store.query_events(conn, "root")
        actors = {(e["action"], e["principal"]) for e in events}
        assert ("session_opened", "alice") in actors
        assert ("session_opened", "bob") in actors

    def test_events_respect_host_and_window(self, conn):
        record(conn, *alice_day())
        record(
            conn,
            payload("login_success", 50, user="alice", service="sshd", host="db-01"),
        )
        assert {e["host"] for e in store.query_events(conn, "alice", host="db-01")} == {
            "db-01"
        }
        window = store.query_events(
            conn, "alice", since="2026-12-11T02:01:00Z", until="2026-12-11T02:06:00Z"
        )
        assert [e["action"] for e in window] == [
            "session_opened", "session_closed", "session_opened",
        ]  # fmt: skip

    def test_events_limit(self, conn):
        record(conn, *alice_day())
        assert len(store.query_events(conn, "alice", limit=2)) == 2

    def test_closed_event_carries_session_start(self, conn):
        record(conn, *alice_day())
        close = [
            e
            for e in store.query_events(conn, "alice")
            if e["action"] == "session_closed"
        ]
        assert close[0]["session_opened_at"] == "2026-12-11T02:01:00Z"

    def test_sessions_for_alice(self, conn):
        record(conn, *alice_day(), *bob_sudo())
        rows = store.query_sessions(conn, "alice")
        assert [(r["service"], r["user_name"]) for r in rows] == [
            ("sshd", "alice"), ("sudo", "root"), ("su", "bob"),
        ]  # fmt: skip

    def test_sessions_overlapping_window_include_long_login(self, conn):
        record(conn, *alice_day())
        rows = store.query_sessions(conn, "alice", since="2026-12-11T03:00:00Z")
        assert [r["service"] for r in rows] == ["sshd"]

    def test_users_skip_accounts_seen_only_in_failures(self, conn):
        record(conn, *alice_day(), *bob_sudo(), *scanner())
        users = {u["user"]: u for u in store.query_users(conn)}
        assert set(users) == {"alice", "bob"}
        assert users["alice"]["sudo"] == 1
        assert users["alice"]["su"] == 1
        assert users["alice"]["logins"] == 1
        assert users["bob"]["hosts"] == ["web-01"]
        assert users["bob"]["alerts"] == 0

    def test_user_counts_are_zero_not_null(self, conn):
        # PAMSignal always sends event.kind; a hand-made payload may not.
        bare = {"event": {"action": "login_success"}, "user": {"name": "eve"}}
        record(conn, bare)
        (eve,) = store.query_users(conn)
        assert (eve["logins"], eve["alerts"], eve["sudo"], eve["su"]) == (1, 0, 0, 0)

    def test_users_all_includes_scanned_names(self, conn):
        record(conn, *alice_day(), *scanner())
        users = {
            u["user"]: u for u in store.query_users(conn, include_failed_only=True)
        }
        assert users["oracle"]["failures"] == 1
        assert users["oracle"]["alerts"] == 1

    def test_hosts(self, conn):
        record(conn, *alice_day(), payload("test_alert", 0, host="db-01"))
        assert [h["host"] for h in store.query_hosts(conn)] == ["db-01", "web-01"]

    def test_user_value_is_a_bound_parameter(self, conn):
        record(conn, *alice_day())
        assert store.query_events(conn, "' OR 1=1 --") == []

    def test_prune_keeps_open_sessions(self, conn):
        record(
            conn,
            payload("session_opened", 0, user="alice", service="sshd", pid=100),
            payload(
                "session_opened",
                10,
                user="root",
                service="sudo",
                pid=200,
                actor="alice",
            ),
            payload("session_closed", 20, user="root", service="sudo", pid=200),
        )
        events, removed = store.prune(conn, "2026-12-11T03:00:00Z")
        assert (events, removed) == (3, 1)
        left = sessions(conn)
        assert [s["service"] for s in left] == ["sshd"]


# =============================================================================
# Time parsing
# =============================================================================

NOW = datetime(2026, 12, 11, 2, 0, 0, tzinfo=timezone.utc)


class TestParseWhen:
    @pytest.mark.parametrize(
        "text,expected",
        [
            ("now", "2026-12-11T02:00:00Z"),
            ("90m", "2026-12-11T00:30:00Z"),
            ("12h", "2026-12-10T14:00:00Z"),
            ("7d", "2026-12-04T02:00:00Z"),
            ("2w", "2026-11-27T02:00:00Z"),
            ("2026-11-24T09:00+07:00", "2026-11-24T02:00:00Z"),
            ("2026-11-24T09:00:00Z", "2026-11-24T09:00:00Z"),
            ("2026-11-24T09:00z", "2026-11-24T09:00:00Z"),
        ],
    )
    def test_formats(self, text, expected):
        assert store.parse_when(text, NOW) == expected

    def test_naive_time_is_local(self):
        local = datetime(2026, 11, 24, 9, 0).astimezone()
        assert store.parse_when("2026-11-24 09:00", NOW) == store.format_ts(local)

    def test_today_is_local_midnight(self):
        midnight = NOW.astimezone().replace(hour=0, minute=0, second=0, microsecond=0)
        assert store.parse_when("today", NOW) == store.format_ts(midnight)
        assert store.parse_when("yesterday", NOW) == store.format_ts(
            midnight - timedelta(days=1)
        )

    @pytest.mark.parametrize(
        "bad", ["", "Z", "soon", "7 days", "-1d", "1y", "2026-13-01"]
    )
    def test_rejects_garbage(self, bad):
        with pytest.raises(ValueError):
            store.parse_when(bad, NOW)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_new_database_is_owner_only(tmp_path):
    path = tmp_path / "events.db"
    store.connect(path).close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_database_symlink_is_refused(tmp_path):
    target = tmp_path / "elsewhere.db"
    link = tmp_path / "events.db"
    link.symlink_to(target)
    with pytest.raises(OSError):
        store.connect(link)
    assert not target.exists()


# =============================================================================
# Fleet-wide views
# =============================================================================


class TestFleetQueries:
    def test_feed_is_newest_first_and_pages(self, conn):
        record(conn, *alice_day(), *bob_sudo())
        page1, cursor = store.query_feed(conn, limit=4)
        assert len(page1) == 4 and cursor
        assert [e["ts"] for e in page1] == sorted(
            (e["ts"] for e in page1), reverse=True
        )
        page2, cursor2 = store.query_feed(conn, limit=4, cursor=cursor)
        page3, cursor3 = store.query_feed(conn, limit=4, cursor=cursor2)
        ids = [e["id"] for e in page1 + page2 + page3]
        assert len(ids) == len(set(ids)) == 11
        assert cursor3 is None

    def test_feed_pages_through_equal_timestamps(self, conn):
        same = [
            payload("login_failure", 0, user=f"u{i}", ip="192.0.2.1") for i in range(5)
        ]
        record(conn, *same)
        seen, cursor = [], None
        while True:
            page, cursor = store.query_feed(conn, limit=2, cursor=cursor)
            seen += [e["user_name"] for e in page]
            if not cursor:
                break
        assert sorted(seen) == [f"u{i}" for i in range(5)]

    @pytest.mark.parametrize(
        "bad", ["x", "2026-12-11T02:00:00Z", "2026-12-11T02:00:00Z|x", "1|2"]
    )
    def test_feed_rejects_bad_cursor(self, conn, bad):
        with pytest.raises(ValueError):
            store.query_feed(conn, cursor=bad)

    def test_feed_filters(self, conn):
        record(conn, *alice_day(), *bob_sudo(), *scanner())
        alerts, _ = store.query_feed(conn, kind="alert")
        assert [e["action"] for e in alerts] == ["brute_force_detected"]
        by_ip, _ = store.query_feed(conn, ip="192.0.2.66")
        assert {e["user_name"] for e in by_ip} == {"oracle"}
        sudo, _ = store.query_feed(conn, actions=["session_opened"], user="root")
        assert {e["principal"] for e in sudo} == {"alice", "bob"}
        assert store.query_feed(conn, host="db-01")[0] == []

    def test_get_event_returns_parsed_raw(self, conn):
        record(conn, *scanner())
        first = store.query_feed(conn)[0][-1]
        event = store.get_event(conn, first["id"])
        assert event["raw"]["event"]["action"] == "login_failure"
        assert store.get_event(conn, 99999) is None

    def test_open_sessions(self, conn):
        record(
            conn,
            *alice_day(),
            payload("session_opened", 5000, user="carol", service="sshd", pid=900),
        )
        rows = store.query_session_list(
            conn, open_only=True, since="2030-01-01T00:00:00Z"
        )
        assert [r["principal"] for r in rows] == ["carol"]
        assert store.query_hosts(conn)[0]["open_sessions"] == 1

    def test_session_list_newest_first(self, conn):
        record(conn, *alice_day(), *bob_sudo())
        rows = store.query_session_list(conn, user="root")
        assert [r["principal"] for r in rows] == ["bob", "alice"]

    def test_stats(self, conn):
        record(conn, *alice_day(), *bob_sudo(), *scanner())
        stats = store.query_stats(conn)
        t = stats["totals"]
        assert (t["logins"], t["failures"], t["sudo"], t["su"], t["alerts"]) == (
            2,
            1,
            2,
            1,
            1,
        )
        assert t["hosts"] == 1 and t["open_sessions"] == 1  # bob is still logged in
        assert [b["t"] for b in stats["series"]] == [
            "2026-12-11T02:00:00Z",
            "2026-12-11T03:00:00Z",
        ]
        assert stats["top_failed_sources"][0]["ip"] == "192.0.2.66"
        day = store.query_stats(conn, bucket="day")
        assert [b["t"] for b in day["series"]] == ["2026-12-11T00:00:00Z"]
        with pytest.raises(ValueError):
            store.query_stats(conn, bucket="week")

    def test_stats_on_empty_store(self, conn):
        stats = store.query_stats(conn)
        assert stats["totals"]["events"] == 0 and stats["totals"]["logins"] == 0
        assert stats["series"] == [] and stats["top_failed_sources"] == []

    def test_sources(self, conn):
        record(conn, *alice_day(), *scanner())
        record(conn, payload("login_failure", 700, user="admin", ip="192.0.2.66"))
        by_ip = {s["ip"]: s for s in store.query_sources(conn)}
        assert by_ip["192.0.2.66"]["accounts"] == ["admin", "oracle"]
        assert by_ip["192.0.2.66"]["failures"] == 2
        assert by_ip["203.0.113.7"]["logins"] == 1
        assert [s["ip"] for s in store.query_sources(conn, user="alice")] == [
            "203.0.113.7"
        ]

    def test_health(self, conn):
        assert store.health(conn)["events"] == 0
        record(conn, *scanner())
        h = store.health(conn)
        assert h["events"] == 2 and h["last_event"] == "2026-12-11T02:10:10Z"
