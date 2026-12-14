"""Tests for event storage on the webhook path and the read-only /api/ routes."""

from __future__ import annotations

import os

import pytest
from test_store import alice_day, bob_sudo, payload

import store
from app import app

SECRET = "test-secret"
API_TOKEN = "api-token"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("API_TOKEN", API_TOKEN)
    return app.test_client()


def post(client, body):
    return client.post(
        "/webhook/pamsignal", json=body, headers={"Authorization": f"Bearer {SECRET}"}
    )


def get(client, url, token=API_TOKEN):
    return client.get(url, headers={"Authorization": f"Bearer {token}"})


def stored_events() -> list[dict]:
    conn = store.connect(os.environ["DB_PATH"])
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id")]
    finally:
        conn.close()


class TestStorage:
    def test_accepted_event_is_stored(self, client):
        assert (
            post(client, payload("login_success", 0, user="alice")).status_code == 200
        )
        rows = stored_events()
        assert len(rows) == 1
        assert rows[0]["user_name"] == "alice"

    def test_rejected_requests_are_not_stored(self, client):
        client.post("/webhook/pamsignal", json=payload("login_success", 0, user="x"))
        post(client, {"event": {"action": "x"}})
        assert stored_events() == []

    def test_minimal_payload_is_stored(self, client):
        assert (
            post(client, {"event": {"action": "x"}, "pamsignal": {}}).status_code == 200
        )
        assert stored_events()[0]["host"] == "(unknown)"

    def test_storage_failure_answers_500(self, client, monkeypatch, tmp_path):
        # A directory cannot be opened as a database.
        monkeypatch.setenv("DB_PATH", str(tmp_path))
        response = post(client, payload("login_success", 0, user="alice"))
        assert response.status_code == 500
        assert "not stored" in response.get_json()["error"]


class TestApiAuth:
    def test_api_absent_without_token(self, client, monkeypatch):
        monkeypatch.delenv("API_TOKEN")
        response = get(client, "/api/users")
        assert response.status_code == 404
        assert response.get_json() == {"error": "Not Found"}

    @pytest.mark.parametrize("token", ["", "wrong", SECRET, API_TOKEN[:3]])
    def test_rejects_wrong_token(self, client, token):
        response = get(client, "/api/users", token=token)
        assert response.status_code == 401

    def test_webhook_secret_does_not_open_the_api(self, client):
        assert get(client, "/api/timeline?user=alice", token=SECRET).status_code == 401

    def test_api_token_does_not_open_the_webhook(self, client):
        response = client.post(
            "/webhook/pamsignal",
            json=payload("login_success", 0, user="x"),
            headers={"Authorization": f"Bearer {API_TOKEN}"},
        )
        assert response.status_code == 401

    def test_api_is_read_only(self, client):
        response = client.post(
            "/api/users", headers={"Authorization": f"Bearer {API_TOKEN}"}
        )
        assert response.status_code == 405


class TestApiQueries:
    @pytest.fixture(autouse=True)
    def _data(self, client):
        for p in alice_day() + bob_sudo():
            assert post(client, p).status_code == 200

    def test_timeline(self, client):
        body = get(client, "/api/timeline?user=alice&since=2026-12-01").get_json()
        assert body["user"] == "alice"
        assert len(body["events"]) == 7
        assert [s["service"] for s in body["sessions"]] == ["sshd", "sudo", "su"]
        assert body["sessions"][1]["parent_id"] == body["sessions"][0]["id"]

    def test_timeline_limit_and_host(self, client):
        body = get(
            client, "/api/timeline?user=alice&since=2026-12-01&limit=2"
        ).get_json()
        assert len(body["events"]) == 2
        body = get(
            client, "/api/timeline?user=alice&since=2026-12-01&host=db-01"
        ).get_json()
        assert body["events"] == [] and body["sessions"] == []

    def test_timeline_requires_user(self, client):
        response = get(client, "/api/timeline")
        assert response.status_code == 400
        assert "user is required" in response.get_json()["error"]

    @pytest.mark.parametrize("query", ["since=soon", "until=x", "limit=abc"])
    def test_timeline_rejects_bad_arguments(self, client, query):
        assert get(client, f"/api/timeline?user=alice&{query}").status_code == 400

    def test_users(self, client):
        body = get(client, "/api/users?since=2026-12-01").get_json()
        assert {u["user"] for u in body["users"]} == {"alice", "bob"}

    def test_default_window_is_seven_days(self, client):
        # The fixture data is dated 2026-12-11; whether it falls inside the
        # last 7 days depends on today's date, so only check the window shape.
        body = get(client, "/api/timeline?user=alice").get_json()
        assert body["since"] is not None and body["until"] is None

    def test_hosts(self, client):
        body = get(client, "/api/hosts").get_json()
        assert [h["host"] for h in body["hosts"]] == ["web-01"]


def test_non_ascii_token_is_rejected_not_crashed(client):
    # hmac.compare_digest raises TypeError on non-ASCII str; the receiver
    # compares bytes, so this is a plain 401 on both routes.
    headers = {"Authorization": "Bearer café"}
    assert client.get("/api/users", headers=headers).status_code == 401
    response = client.post(
        "/webhook/pamsignal",
        json=payload("login_success", 0, user="x"),
        headers=headers,
    )
    assert response.status_code == 401


class TestFleetApi:
    @pytest.fixture(autouse=True)
    def _data(self, client):
        from test_store import scanner

        for p in alice_day() + bob_sudo() + scanner():
            assert post(client, p).status_code == 200

    def test_health(self, client):
        body = get(client, "/api/health").get_json()
        assert body["api_version"] == 1 and body["backend"] == "python"
        assert body["events"] == 13

    def test_events_feed_and_cursor(self, client):
        body = get(client, "/api/events?since=2026-12-01&limit=5").get_json()
        assert len(body["events"]) == 5 and body["next_cursor"]
        nxt = get(
            client, f"/api/events?since=2026-12-01&limit=5&cursor={body['next_cursor']}"
        )
        assert nxt.status_code == 200
        assert not {e["id"] for e in body["events"]} & {
            e["id"] for e in nxt.get_json()["events"]
        }

    def test_events_filters(self, client):
        body = get(
            client,
            "/api/events?since=2026-12-01&action=login_success,login_failure&ip=192.0.2.66",
        ).get_json()
        assert [e["action"] for e in body["events"]] == ["login_failure"]
        body = get(client, "/api/events?since=2026-12-01&kind=alert").get_json()
        assert [e["action"] for e in body["events"]] == ["brute_force_detected"]

    @pytest.mark.parametrize(
        "query",
        [
            "cursor=nope",
            "limit=x",
            "since=bad",
            "action=" + ",".join(f"a{i}" for i in range(21)),
        ],
    )
    def test_events_bad_arguments(self, client, query):
        assert get(client, f"/api/events?{query}").status_code == 400

    def test_event_detail(self, client):
        first = get(client, "/api/events?since=2026-12-01&limit=1").get_json()[
            "events"
        ][0]
        body = get(client, f"/api/events/{first['id']}").get_json()
        assert body["event"]["raw"]["event"]["action"] == first["action"]
        assert get(client, "/api/events/999999").status_code == 404
        assert get(client, "/api/events/abc").status_code == 404

    def test_sessions(self, client):
        body = get(client, "/api/sessions?since=2026-12-01&user=root").get_json()
        assert [s["principal"] for s in body["sessions"]] == ["bob", "alice"]
        open_now = get(client, "/api/sessions?open=1").get_json()["sessions"]
        assert [(x["principal"], x["service"]) for x in open_now] == [("bob", "sshd")]

    def test_stats(self, client):
        body = get(client, "/api/stats?since=2026-12-01&bucket=day").get_json()
        assert body["bucket"] == "day" and body["totals"]["failures"] == 1
        assert get(client, "/api/stats?bucket=week").status_code == 400

    def test_sources(self, client):
        body = get(client, "/api/sources?since=2026-12-01").get_json()
        assert {s["ip"] for s in body["sources"]} == {
            "203.0.113.7",
            "198.51.100.9",
            "192.0.2.66",
        }

    @pytest.mark.parametrize(
        "path",
        [
            "/api/health",
            "/api/events",
            "/api/events/1",
            "/api/sessions",
            "/api/stats",
            "/api/sources",
        ],
    )
    def test_every_route_needs_the_token(self, client, path):
        assert get(client, path, token="wrong").status_code == 401


@pytest.mark.parametrize(
    "path",
    [
        "/api/events?since=999999d",
        "/api/events?cursor=2026-12-11T02:00:00Z|99999999999999999999",
        "/api/users?since=\u0667d",
    ],
)
def test_out_of_range_input_is_a_400(client, path):
    assert get(client, path).status_code == 400


def test_huge_event_id_is_a_404(client):
    assert get(client, "/api/events/99999999999999999999").status_code == 404


def test_service_filter(client):
    for p in alice_day() + bob_sudo():
        post(client, p)
    events = get(client, "/api/events?since=2026-12-01&service=sudo,su").get_json()[
        "events"
    ]
    assert {e["service"] for e in events} == {"sudo", "su"}
    sessions = get(client, "/api/sessions?since=2026-12-01&service=sudo").get_json()[
        "sessions"
    ]
    assert [(s["principal"], s["user_name"]) for s in sessions] == [
        ("bob", "root"),
        ("alice", "root"),
    ]
    too_many = ",".join(f"s{i}" for i in range(21))
    assert get(client, f"/api/sessions?service={too_many}").status_code == 400
