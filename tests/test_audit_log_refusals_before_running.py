"""Requests turned away before any audit runs write no audit log line.

A request refused because the server is busy (503), because the address hit
the rate limit (429), or because the domain or selector is not valid (400)
runs nothing, and logging each one would let a single client write lines as
fast as it can send requests. The privacy page and CLAUDE.md say so, and the
web server's access log still records the status code of every request.

A request that joined an audit whose leader was refused as busy is the same
refusal: it used to log a line with status "error", error server_busy and
cached true, so a busy refusal counted as a failed audit only when someone
had joined it.
"""
import asyncio
import json
import logging
import os
import re
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server as server_module  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUSY = {
    "checks": [], "vendors": [],
    "error": "server_busy",
    "error_message": "Server is busy. Please try again in a moment.",
    "_http_status": 503,
}


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.entries = []

    def emit(self, record):
        try:
            self.entries.append(json.loads(record.getMessage()))
        except ValueError:
            pass


@pytest.fixture
def entries(monkeypatch):
    handler = _Capture()
    server_module.audit_logger.addHandler(handler)
    monkeypatch.setattr(server_module, "_cache", {})
    monkeypatch.setattr(server_module, "_active_audits", 0)
    server_module._rate_limits.clear()
    try:
        yield handler.entries
    finally:
        server_module.audit_logger.removeHandler(handler)


def _follow_a_busy_leader(cache_key):
    fut = asyncio.get_running_loop().create_future()
    fut.set_result(BUSY)
    return fut, False


@pytest.mark.parametrize("path", ["/api/audit", "/api/audit/x.example.com/pdf"])
def test_joining_a_leader_refused_as_busy_writes_no_line(monkeypatch, entries, path):
    monkeypatch.setattr(server_module, "RATE_LIMIT_MAX", 10_000)
    monkeypatch.setattr(server_module, "_preflight_dns_check", lambda d: None)
    monkeypatch.setattr(server_module, "_join_or_lead", _follow_a_busy_leader)
    resp = TestClient(server_module.app).get(path, params={"domain": "x.example.com"})
    assert resp.status_code == 503
    assert not [e for e in entries if e.get("error") == "server_busy"], entries
    assert entries == []


def test_the_privacy_page_says_which_refusals_are_not_logged():
    with open(os.path.join(REPO, "static", "privacy.html"), encoding="utf-8") as f:
        text = re.sub(r"\s+", " ", f.read())
    assert "server is busy" in text
    assert "rate limit" in text
    assert "write no line" in text


def test_claude_md_says_which_refusals_are_not_logged():
    with open(os.path.join(REPO, "CLAUDE.md"), encoding="utf-8") as f:
        text = re.sub(r"\s+", " ", f.read())
    assert "write no line" in text
