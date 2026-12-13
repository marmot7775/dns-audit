"""The five minute result cache must not hide a change the visitor is checking.

Three ways it did. "Run this audit again" after publishing a record replayed
the result from before the change. A result whose lookups did not complete
was pinned for five minutes, so "Run the audit again" answered Not checked
again. And a Certificate Transparency retry that answered left the cached
audit saying Not checked, which the PDF and a reload then repeated.

A rerun (fresh=1) gets a new audit once the cached result is
server.CACHE_SHORT_TTL old; an incomplete result is kept that long and no
longer; a CT retry that answers drops the cached audits it contradicts.
"""
import json
import os
import sys

import dns.exception
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import server  # noqa: E402
from conftest import FakeZone, fake_dns  # noqa: E402

DOMAIN = "t.test"
CT = "Certificate Transparency"


def _zone(dmarc=None):
    z = {
        DOMAIN: {"MX": [(10, f"mail.{DOMAIN}")], "NS": [f"ns1.{DOMAIN}", f"ns2.{DOMAIN}"],
                 "TXT": ["v=spf1 ip4:192.0.2.1 -all"]},
        f"mail.{DOMAIN}": {"A": ["192.0.2.1"]},
    }
    if dmarc:
        z[f"_dmarc.{DOMAIN}"] = {"TXT": [dmarc]}
    return FakeZone(z)


@pytest.fixture
def app(monkeypatch):
    """A client, a settable clock for the cache, and a count of audits run."""
    clock = {"now": 1_000_000.0}
    runs = []
    monkeypatch.setattr(server, "RATE_LIMIT_MAX", 10_000)
    monkeypatch.setattr(server, "_cache", {})
    monkeypatch.setattr(server, "_active_audits", 0)
    monkeypatch.setattr(server, "_log_audit", lambda *a, **k: None)
    monkeypatch.setattr(server, "_preflight_dns_check", lambda d: None)
    monkeypatch.setattr(server.time, "time", lambda: clock["now"])
    real = server.run_full_audit

    def counted(*a, **k):
        runs.append(a[0])
        return real(*a, **k)

    monkeypatch.setattr(server, "run_full_audit", counted)
    return TestClient(server.app), clock, runs


def _stream(client, **params):
    resp = client.get("/api/audit/stream", params={"domain": DOMAIN, **params})
    last = [line for line in resp.text.splitlines() if line.startswith("data: ")][-1]
    return json.loads(last[len("data: "):])


def _card(result, name):
    return next(c for c in result["checks"] if c["name"] == name)


# ------------------------------------------------------------------
# a rerun after a change
# ------------------------------------------------------------------

@pytest.mark.parametrize("via", ["stream", "json"])
def test_a_rerun_after_publishing_a_record_shows_the_record(app, via):
    client, clock, runs = app

    def ask(**params):
        if via == "stream":
            msg = _stream(client, scope="email_security", **params)
            return msg["result"], bool(msg.get("cached"))
        body = client.get("/api/audit", params={"domain": DOMAIN, "scope": "email_security",
                                                **params}).json()
        return body, bool(body.get("cached"))

    with fake_dns(_zone()):
        first, cached = ask()
    assert _card(first, "DMARC")["status"] == "fail" and not cached

    clock["now"] += 60
    with fake_dns(_zone(f"v=DMARC1; p=none; rua=mailto:dmarc@{DOMAIN}")):
        # Without the flag the cache still answers, and says it did.
        replay, cached = ask()
        assert cached and _card(replay, "DMARC")["status"] == "fail"
        # The rerun the page asks for reads DNS again.
        rerun, cached = ask(fresh="1")
    assert not cached
    assert _card(rerun, "DMARC")["status"] != "fail"
    assert len(runs) == 2

    # The new result replaced the old one for everybody, the PDF included.
    with fake_dns(_zone(f"v=DMARC1; p=none; rua=mailto:dmarc@{DOMAIN}")):
        again, cached = ask()
    assert cached and _card(again, "DMARC")["status"] != "fail"


def test_a_rerun_cannot_be_used_to_audit_one_domain_over_and_over(app):
    client, clock, runs = app
    with fake_dns(_zone()):
        client.get("/api/audit", params={"domain": DOMAIN, "scope": "dmarc"})
        for _ in range(5):
            clock["now"] += 1
            body = client.get("/api/audit", params={"domain": DOMAIN, "scope": "dmarc",
                                                    "fresh": "1"}).json()
            assert body["cached"] is True
        assert len(runs) == 1
        # Old enough: one new run, and the floor starts again from it.
        clock["now"] += server.CACHE_SHORT_TTL
        assert "cached" not in client.get("/api/audit", params={
            "domain": DOMAIN, "scope": "dmarc", "fresh": "1"}).json()
        clock["now"] += 1
        assert client.get("/api/audit", params={
            "domain": DOMAIN, "scope": "dmarc", "fresh": "1"}).json()["cached"] is True
    assert len(runs) == 2


def test_a_rerun_still_spends_a_rate_limit_slot(app, monkeypatch):
    client, clock, runs = app
    monkeypatch.setattr(server, "RATE_LIMIT_MAX", 2)
    monkeypatch.setattr(server, "_rate_limits", server.defaultdict(list))
    with fake_dns(_zone()):
        codes = [client.get("/api/audit", params={"domain": DOMAIN, "scope": "dmarc",
                                                  "fresh": "1"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


# ------------------------------------------------------------------
# an incomplete result
# ------------------------------------------------------------------

def _broken_zone():
    z = _zone(f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}")
    for name, rtype in ((DOMAIN, "TXT"), (DOMAIN, "MX"), (f"_dmarc.{DOMAIN}", "TXT")):
        z.fail(name, rtype, dns.exception.Timeout())
    return z


def test_a_result_with_essential_cards_not_checked_is_kept_only_briefly(app):
    client, clock, runs = app
    params = {"domain": DOMAIN, "scope": "deliverability"}
    with fake_dns(_broken_zone()):
        first = client.get("/api/audit", params=params).json()
    assert _card(first, "DMARC")["status"] == "unavailable"

    with fake_dns(_zone(f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}")):
        # Inside the short window the answer is the cached one: a burst of
        # reloads does not become a burst of audits.
        clock["now"] += server.CACHE_SHORT_TTL - 1
        assert client.get("/api/audit", params=params).json().get("cached") is True
        # Past it, DNS has recovered and the plain rerun says so.
        clock["now"] += 2
        second = client.get("/api/audit", params=params).json()
    assert "cached" not in second
    assert _card(second, "DMARC")["status"] == "pass"
    assert len(runs) == 2


def test_a_complete_result_keeps_the_full_five_minutes(app):
    client, clock, runs = app
    params = {"domain": DOMAIN, "scope": "deliverability"}
    with fake_dns(_zone(f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}")):
        client.get("/api/audit", params=params)
        clock["now"] += server.CACHE_TTL - 1
        assert client.get("/api/audit", params=params).json()["cached"] is True
    assert len(runs) == 1


def test_an_optional_card_not_checked_does_not_shorten_the_cache():
    result = {"checks": [{"name": "DMARC", "status": "pass"},
                         {"name": CT, "status": "unavailable"}]}
    assert not server._result_is_incomplete(result)
    for name in ("DMARC", "SPF", "DKIM", "MX Records", "Nameservers"):
        assert server._result_is_incomplete({"checks": [{"name": name, "status": "unavailable"}]})
    # DKIM with no selector found is the normal answer, not a failed lookup.
    assert not server._result_is_incomplete({"checks": [
        {"name": "DKIM", "status": "unavailable", "unavailable_kind": "not_enumerable"}]})


def test_the_pdf_endpoint_does_not_cache_an_error(app, monkeypatch):
    client, clock, runs = app
    monkeypatch.setattr(server, "run_full_audit", lambda *a, **k: {
        "domain": DOMAIN, "checks": [], "error": "timeout", "error_message": "x"})
    client.get(f"/api/audit/{DOMAIN}/pdf")
    assert server._cache == {}


# ------------------------------------------------------------------
# a Certificate Transparency retry that answers
# ------------------------------------------------------------------

CERTS = [{"id": i, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": DOMAIN,
          "name_value": DOMAIN, "not_before": "2026-10-01T00:00:00",
          "not_after": "2027-10-01T00:00:00", "serial_number": f"0{i}"} for i in (1, 2)]


@pytest.fixture
def ct_memory():
    import audit_engine
    for table in (audit_engine._ct_cache, audit_engine._ct_timeout_cache):
        table.pop(DOMAIN, None)
    yield
    for table in (audit_engine._ct_cache, audit_engine._ct_timeout_cache):
        table.pop(DOMAIN, None)


def test_after_a_ct_retry_answers_a_reload_and_the_pdf_agree_with_it(app, ct_memory, monkeypatch):
    client, clock, runs = app
    zone = _zone(f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}")
    params = {"domain": DOMAIN, "scope": "dns_security"}
    with fake_dns(zone, ct_certs=None):
        first = client.get("/api/audit", params=params).json()
        client.get("/api/audit", params={"domain": DOMAIN, "scope": "dmarc"})
    assert _card(first, CT)["status"] == "unavailable"

    seen = {}
    monkeypatch.setattr(server, "generate_pdf",
                        lambda data, **k: seen.update(data=data) or b"%PDF-1.4")
    with fake_dns(zone, ct_certs=CERTS):
        retried = client.get("/api/ct", params={"domain": DOMAIN}).json()
        assert retried["status"] != "unavailable", retried
        # An audit with no CT card is not touched.
        assert f"{DOMAIN}::dmarc" in server._cache
        reload = client.get("/api/audit", params=params).json()
        assert client.get(f"/api/audit/{DOMAIN}/pdf", params={"scope": "dns_security"}).status_code == 200
    assert _card(reload, CT)["status"] == retried["status"]
    assert _card(seen["data"], CT)["status"] == retried["status"]


def test_a_ct_retry_that_fails_again_leaves_the_cached_audit(app, ct_memory):
    client, clock, runs = app
    zone = _zone(f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}")
    params = {"domain": DOMAIN, "scope": "dns_security"}
    with fake_dns(zone, ct_certs=None):
        client.get("/api/audit", params=params)
        assert client.get("/api/ct", params={"domain": DOMAIN}).json()["status"] == "unavailable"
        assert client.get("/api/audit", params=params).json()["cached"] is True
    assert len(runs) == 1
