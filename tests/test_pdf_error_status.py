"""A server fault on the PDF endpoint is a 5xx however the request arrived.

A PDF request that joined an audit already running answered 400, a client
error, when that audit had crashed; the same crash answered 500 when the PDF
request ran the audit itself. Now a domain that does not exist is 400 and
everything else is 503 with Retry-After.
"""
import asyncio
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import server  # noqa: E402

D = "t.test"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server, "RATE_LIMIT_MAX", 10_000)
    monkeypatch.setattr(server, "_cache", {})
    monkeypatch.setattr(server, "_active_audits", 0)
    monkeypatch.setattr(server, "_log_audit", lambda *a, **k: None)
    monkeypatch.setattr(server, "_preflight_dns_check", lambda d: None)
    return TestClient(server.app)


def _joins(monkeypatch, payload):
    def _join(cache_key):
        fut = asyncio.get_running_loop().create_future()
        fut.set_result(payload)
        return fut, False
    monkeypatch.setattr(server, "_join_or_lead", _join)


@pytest.mark.parametrize("code, retry_after", [
    ("server_error", "60"), ("timeout", "60"), ("dns_broken", "60"), ("server_busy", "5")])
def test_a_pdf_that_joins_a_failed_audit_answers_503(client, monkeypatch, code, retry_after):
    _joins(monkeypatch, {"checks": [], "error": code,
                         "error_message": "Audit could not complete. Please try again."})
    resp = client.get(f"/api/audit/{D}/pdf")
    assert resp.status_code == 503, resp.text
    assert resp.headers["Retry-After"] == retry_after
    assert resp.headers["content-type"].startswith("text/plain")


def test_a_pdf_that_joins_a_refused_domain_answers_400(client, monkeypatch):
    _joins(monkeypatch, {"checks": [], "error": "domain_not_found", "_refused": True,
                         "error_message": "This domain does not exist in DNS."})
    resp = client.get(f"/api/audit/{D}/pdf")
    assert resp.status_code == 400
    assert "Retry-After" not in resp.headers


def test_a_pdf_whose_own_audit_crashes_answers_the_same_as_a_joined_one(client, monkeypatch):
    def _boom(*a, **k):
        raise RuntimeError("engine exploded")
    monkeypatch.setattr(server, "run_full_audit", _boom)
    alone = client.get(f"/api/audit/{D}/pdf")

    _joins(monkeypatch, {"checks": [], "vendors": [], "error": "server_error",
                         "error_message": "Audit could not complete. Please try again."})
    joined = client.get(f"/api/audit/{D}/pdf")

    assert (alone.status_code, alone.text, alone.headers["Retry-After"]) == \
           (joined.status_code, joined.text, joined.headers["Retry-After"])
    assert alone.status_code == 503
    assert "engine exploded" not in alone.text


def test_a_pdf_whose_own_audit_returns_an_error_answers_503(client, monkeypatch):
    monkeypatch.setattr(server, "run_full_audit", lambda *a, **k: {
        "domain": D, "checks": [], "error": "timeout", "error_message": "Took too long."})
    resp = client.get(f"/api/audit/{D}/pdf")
    assert (resp.status_code, resp.text) == (503, "Took too long.")
