"""Busy and rate limited refusals write one throttled audit line.

A request refused because the server is busy (503) or because the address hit
the rate limit (429) writes a line with status "refused" and error
server_busy or rate_limited, so the log shows demand the site turned away.
Only the first such refusal per address and kind in a rate window is logged,
so one client sending as fast as it can writes one line a minute.

A request with an invalid domain (400) writes no line, and neither does a
request that joined an audit whose leader was refused as busy: the leader's
refusal is the one that counts.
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
    server_module._refusal_logged.clear()
    try:
        yield handler.entries
    finally:
        server_module.audit_logger.removeHandler(handler)
        server_module._refusal_logged.clear()
        server_module._rate_limits.clear()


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
    assert entries == []


@pytest.mark.parametrize("path,source", [
    ("/api/audit", "web"),
    ("/api/audit/x.example.com/pdf", "pdf"),
    ("/api/audit/stream", "sse"),
])
def test_rate_limited_requests_write_one_line_a_window(monkeypatch, entries, path, source):
    monkeypatch.setattr(server_module, "RATE_LIMIT_MAX", 0)
    client = TestClient(server_module.app)
    for _ in range(5):
        client.get(path, params={"domain": "x.example.com"})
    refused = [e for e in entries if e.get("status") == "refused"]
    assert len(refused) == 1, entries
    line = refused[0]
    assert line["error"] == "rate_limited"
    assert line["source"] == source
    assert line["domain"] == "x.example.com"
    assert line["checks"] == 0
    assert "ip" not in line and "client_ip" not in line


@pytest.mark.parametrize("path,source", [
    ("/api/audit", "web"),
    ("/api/audit/x.example.com/pdf", "pdf"),
    ("/api/audit/stream", "sse"),
])
def test_busy_refusals_write_one_line_a_window(monkeypatch, entries, path, source):
    monkeypatch.setattr(server_module, "RATE_LIMIT_MAX", 10_000)
    monkeypatch.setattr(server_module, "_active_audits", server_module._MAX_CONCURRENT_AUDITS)
    client = TestClient(server_module.app)
    for _ in range(3):
        client.get(path, params={"domain": "x.example.com"})
    refused = [e for e in entries if e.get("status") == "refused"]
    assert [(e["error"], e["source"]) for e in refused] == [("server_busy", source)], entries


def test_a_refusal_never_logs_an_invalid_domain_as_typed(entries):
    # Over HTTP an invalid domain is answered 400 before the rate limit, so
    # call the logger the way a refusal path would, with the raw value.
    from starlette.requests import Request
    request = Request({"type": "http", "method": "GET", "path": "/api/audit",
                       "headers": [], "query_string": b"", "client": ("192.0.2.5", 1)})
    server_module._log_refusal(request, "192.0.2.5", "not a domain <x>", None,
                               "web", "rate_limited")
    refused = [e for e in entries if e.get("status") == "refused"]
    assert [e["domain"] for e in refused] == [""]


def test_the_throttle_opens_again_after_the_window():
    server_module._refusal_logged.clear()
    try:
        assert server_module._should_log_refusal("192.0.2.1", "rate_limited", now=1000.0)
        assert not server_module._should_log_refusal("192.0.2.1", "rate_limited", now=1030.0)
        assert server_module._should_log_refusal("192.0.2.1", "server_busy", now=1030.0)
        assert server_module._should_log_refusal("192.0.2.2", "rate_limited", now=1030.0)
        window = server_module.RATE_LIMIT_WINDOW
        assert server_module._should_log_refusal("192.0.2.1", "rate_limited", now=1000.0 + window)
    finally:
        server_module._refusal_logged.clear()


def test_the_sweep_forgets_addresses_once_their_window_has_passed():
    server_module._refusal_logged.clear()
    server_module._refusal_logged["192.0.2.9|rate_limited"] = 1000.0
    server_module._sweep_ip_tables(now=1000.0 + server_module.RATE_LIMIT_WINDOW)
    assert server_module._refusal_logged == {}


def test_the_privacy_page_says_how_refusals_are_logged():
    with open(os.path.join(REPO, "static", "privacy.html"), encoding="utf-8") as f:
        text = re.sub(r"\s+", " ", f.read())
    assert "server is busy" in text
    assert "rate limit" in text
    assert "only the first such refusal from an address in any minute gets a line" in text


def test_claude_md_says_how_refusals_are_logged():
    with open(os.path.join(REPO, "CLAUDE.md"), encoding="utf-8") as f:
        text = re.sub(r"\s+", " ", f.read())
    assert "at most one per address and kind a minute" in text
