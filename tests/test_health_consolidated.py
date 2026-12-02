import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient

import server as server_module

client = TestClient(server_module.app)


def test_undocumented_health_endpoint_removed():
    response = client.get("/health")
    assert response.status_code == 404


def test_api_health_verifies_dns_resolution(monkeypatch):
    calls = {}

    def _resolve(*args, **kwargs):
        calls["called"] = True

    monkeypatch.setattr(server_module.dns.resolver, "resolve", _resolve)
    monkeypatch.setattr(server_module, "_negative_lookup_probe", lambda: None)
    monkeypatch.setitem(server_module._negative_probe_cache, "expires", 0.0)

    response = client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    # A live count, so only its type is fixed.
    assert isinstance(body.pop("threads"), int)
    # Live audit log fields: the age depends on when a line was last written.
    age = body.pop("audit_log_age_s")
    assert age is None or isinstance(age, int)
    assert isinstance(body.pop("audit_log_write_errors"), int)
    assert body == {
        "status": "ok",
        "dns_resolution": "working",
        "negative_lookups": "ok",
        "thread_ceiling": server_module.AUDIT_THREAD_CEILING,
        "version": server_module.BUILD_SHA,
    }
    assert calls.get("called") is True
