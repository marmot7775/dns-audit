"""DKIM selector letter case does not split the cache or the in-flight join.

DNS names are case insensitive and the audit gives the same card for any
case (tests/test_selector_case.py), so google, Google and GOOGLE are one
audit with one cache key, domain:selector:scope, as CLAUDE.md gives it.
"""
import os
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server as server_module  # noqa: E402


def test_the_selector_is_lowercased():
    assert server_module._validate_selector(" Google ", "example.com") == "google"


def test_three_cases_of_one_selector_run_one_audit(monkeypatch):
    runs = []

    def _audit(domain, dkim_selector=None, scope=None, progress_callback=None, deadline=None):
        runs.append(dkim_selector)
        return {"domain": domain, "checks": [{"id": "dkim"}], "vendors": []}

    monkeypatch.setattr(server_module, "RATE_LIMIT_MAX", 10_000)
    monkeypatch.setattr(server_module, "_cache", {})
    monkeypatch.setattr(server_module, "_active_audits", 0)
    monkeypatch.setattr(server_module, "_preflight_dns_check", lambda d: None)
    monkeypatch.setattr(server_module, "run_full_audit", _audit)
    server_module._rate_limits.clear()

    client = TestClient(server_module.app)
    for selector in ("google", "Google", "GOOGLE"):
        resp = client.get("/api/audit", params={"domain": "example.com", "selector": selector})
        assert resp.status_code == 200

    assert runs == ["google"]
    assert list(server_module._cache) == ["example.com:google:complete"]
