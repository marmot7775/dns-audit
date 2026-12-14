"""The per-IP tables: what they hold, for how long, and who shares them.

The privacy page said an address is dropped once its 60 second window
empties. It stayed until that address called again or the process restarted,
in the audit table and in the usage-note table the page did not mention.
And step checks drew from the audit allowance, so walking a change set used
up the re-audit and the PDF the plan ends on.
"""
import asyncio
import os
import re
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import server  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IP = "198.51.100.77"
D = "t.test"


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def tables(monkeypatch):
    clock = {"now": 2_000_000.0}
    monkeypatch.setattr(server.time, "time", lambda: clock["now"])
    monkeypatch.setattr(server, "_rate_limits", server.defaultdict(list))
    monkeypatch.setattr(server, "_step_limits", server.defaultdict(list))
    monkeypatch.setattr(server, "_usage_hits", server.defaultdict(list))
    monkeypatch.setattr(server, "_cache", {})
    monkeypatch.setattr(server, "_active_audits", 0)
    monkeypatch.setattr(server, "_log_audit", lambda *a, **k: None)
    monkeypatch.setattr(server, "_preflight_dns_check", lambda d: None)
    monkeypatch.setattr(server, "run_full_audit", lambda *a, **k: {
        "domain": D, "checks": [{"name": "DMARC", "status": "pass"}], "vendors": []})
    monkeypatch.setattr(server.step_check, "check", lambda *a, **k: {"state": "live"})
    monkeypatch.setattr(server, "generate_pdf", lambda data, **k: b"%PDF-1.4")
    return TestClient(server.app, client=(IP, 50000)), clock


def _step(client):
    return client.get("/api/step-check", params={
        "domain": D, "host": f"_dmarc.{D}", "type": "TXT", "expect": "v=DMARC1; p=reject"})


# ------------------------------------------------------------------
# an address leaves memory when its window empties
# ------------------------------------------------------------------

def test_an_address_is_swept_once_its_window_has_emptied(tables):
    client, clock = tables
    assert client.get("/api/audit", params={"domain": D}).status_code == 200
    assert _step(client).status_code == 200
    assert client.post("/api/usage", content='{"tool": "header-decoder", "status": "pass"}').status_code == 204
    assert IP in server._rate_limits and IP in server._step_limits and IP in server._usage_hits

    # Still inside every window: the sweep keeps all three.
    clock["now"] += server.RATE_LIMIT_WINDOW - 1
    server._sweep_ip_tables()
    assert IP in server._rate_limits and IP in server._step_limits and IP in server._usage_hits

    # The 60 second windows have emptied; the hour has not.
    clock["now"] += 1
    server._sweep_ip_tables()
    assert IP not in server._rate_limits and IP not in server._step_limits
    assert IP in server._usage_hits

    clock["now"] += 3600
    server._sweep_ip_tables()
    assert not server._usage_hits


def test_the_sweep_drops_old_request_times_of_an_address_still_in_its_window(tables):
    client, clock = tables
    client.get("/api/audit", params={"domain": D})
    clock["now"] += 50
    client.get("/api/audit", params={"domain": D})
    clock["now"] += 20
    server._sweep_ip_tables()
    assert server._rate_limits[IP] == [clock["now"] - 20]


def test_a_visit_note_entry_is_swept_too(tables):
    client, clock = tables
    client.post("/api/usage", content='{"tool": "aprf-reader", "visit": true}')
    assert (IP, "visit") in server._usage_hits
    clock["now"] += 3600
    server._sweep_ip_tables()
    assert not server._usage_hits


def test_the_sweep_leaves_an_address_that_is_still_being_limited(tables):
    client, clock = tables
    for _ in range(server.RATE_LIMIT_MAX):
        client.get("/api/audit", params={"domain": D})
    clock["now"] += 30
    server._sweep_ip_tables()
    assert client.get("/api/audit", params={"domain": D}).status_code == 429


def test_the_sweep_runs_while_the_app_serves(monkeypatch):
    swept = []
    monkeypatch.setattr(server, "_IP_SWEEP_INTERVAL", 0.01)
    monkeypatch.setattr(server, "_sweep_ip_tables", lambda: swept.append(1))

    async def serve_briefly():
        async with server._lifespan(server.app):
            await asyncio.sleep(0.1)

    asyncio.run(serve_briefly())
    assert swept, "the app's lifespan never ran the sweep"
    assert server.app.router.lifespan_context is not None


def test_the_privacy_page_gives_the_sweep_timing_and_all_three_counts():
    assert (server.RATE_LIMIT_WINDOW, server._IP_SWEEP_INTERVAL, server._USAGE_WINDOW) == (60, 60, 3600), \
        "the privacy page states these numbers; change it in the same commit"
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", _read("static", "privacy.html")))
    assert "dropped once that window empties" not in text
    assert "within two minutes of your last audit" not in text
    for phrase in ("There are three counts", "from the last 60 seconds", "from the last hour",
                   "Once a minute the server deletes every request time that has fallen outside its window",
                   "and every address with none left",
                   # Every page sends a visit note since 2026-12-14, so an
                   # address is held for the notes' hour after any page view,
                   # and "within two minutes of your last audit" stopped
                   # being true.
                   "within an hour and a minute of the last page you opened here "
                   "or your last use of either tool"):
        assert phrase in text, phrase


# ------------------------------------------------------------------
# step checks have their own allowance
# ------------------------------------------------------------------

def test_walking_the_stepper_leaves_the_audit_and_the_pdf_available(tables):
    client, clock = tables
    assert [_step(client).status_code for _ in range(10)] == [200] * 10
    assert client.get("/api/audit", params={"domain": D}).status_code == 200
    assert client.get(f"/api/audit/{D}/pdf").status_code == 200


def test_step_checks_are_still_limited(tables):
    client, clock = tables
    codes = [_step(client).status_code for _ in range(server.STEP_CHECK_RATE_MAX + 1)]
    assert codes == [200] * server.STEP_CHECK_RATE_MAX + [429]
    # And using them up does not block an audit either.
    assert client.get("/api/audit", params={"domain": D}).status_code == 200


def test_audits_do_not_spend_the_step_check_allowance(tables):
    client, clock = tables
    for _ in range(server.RATE_LIMIT_MAX + 1):
        client.get("/api/audit", params={"domain": D})
    assert client.get("/api/audit", params={"domain": D}).status_code == 429
    assert _step(client).status_code == 200


def test_the_readme_and_module_docstring_name_every_public_api_route():
    readme = _read("README.md")
    api = readme[readme.index("## API"):] if "## API" in readme else readme
    routes = {r.path for r in server.app.routes if getattr(r, "path", "").startswith("/api/")}
    assert "/api/step-check" in routes
    for path in routes:
        assert path in api, f"README API section leaves out {path}"
        assert path in server.__doc__, f"server.py docstring leaves out {path}"
    assert f"{server.STEP_CHECK_RATE_MAX} per IP per minute" in api
