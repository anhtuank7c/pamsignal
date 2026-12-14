"""Shared pytest configuration: silence noisy app logging during tests."""

from __future__ import annotations

import logging

import pytest


@pytest.fixture(autouse=True)
def _quiet_test_env(monkeypatch, tmp_path):
    """Mark the env as 'test' so app.py skips its per-event print() calls,
    and give every test its own empty event database."""
    monkeypatch.setenv("FLASK_ENV", "test")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "events.db"))
    monkeypatch.delenv("API_TOKEN", raising=False)
    logging.getLogger("pamsignal-webhook").setLevel(logging.CRITICAL)
    yield
