"""/api/domain-age: the registration date the Header Decoder's new-domain
warning reads (2026-12-20). RDAP answers are stubbed; nothing here touches
the network.
"""
import os
import sys
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import rdap_age
import server

BOOT = {"services": [[["com", "net"], ["https://rdap.verisign.example/com/v1/"]],
                     [["uk"], ["http://insecure.example/", "https://rdap.nominet.example/"]]]}


class _R:
    def __init__(self, status=200, body=None, location=None):
        self.status_code = status
        self._body = body
        self.headers = {"Location": location} if location else {}
        self.content = b"x" * 100

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


def _fake(answers):
    seen = []

    def fetch(url, timeout, headers):
        seen.append(url)
        if url == rdap_age.BOOTSTRAP_URL:
            return _R(body=BOOT)
        a = answers.get(url)
        return a if isinstance(a, _R) else _R(status=404)
    return fetch, seen


@pytest.fixture(autouse=True)
def _fresh():
    rdap_age._bootstrap.clear()
    rdap_age._bootstrap_at = 0.0
    rdap_age._results.clear()
    server._usage_hits.clear()
    yield


def _reg(date):
    return _R(body={"objectClassName": "domain", "events": [{"eventAction": "last changed", "eventDate": "2026-12-01T00:00:00Z"},
                                                           {"eventAction": "registration", "eventDate": date}]})


def test_the_registration_event_gives_the_date_for_the_registered_domain():
    fetch, seen = _fake({"https://rdap.verisign.example/com/v1/domain/shop-example.com": _reg("2026-12-14T08:30:00Z")})
    with patch.object(rdap_age, "_safe_fetch", fetch):
        out = rdap_age.lookup("mail.shop-example.com")
    assert out == {"domain": "shop-example.com", "registered": "2026-12-14", "status": "ok"}
    assert seen[-1].endswith("/domain/shop-example.com")


def test_a_zone_offset_is_read_as_utc():
    fetch, _ = _fake({"https://rdap.verisign.example/com/v1/domain/late.com": _reg("2026-12-14T23:30:00-05:00")})
    with patch.object(rdap_age, "_safe_fetch", fetch):
        assert rdap_age.lookup("late.com")["registered"] == "2026-12-15"


def test_only_an_https_server_from_the_bootstrap_is_used():
    fetch, seen = _fake({"https://rdap.nominet.example/domain/shop.co.uk": _reg("2020-01-02T00:00:00Z")})
    with patch.object(rdap_age, "_safe_fetch", fetch):
        assert rdap_age.lookup("shop.co.uk")["registered"] == "2020-01-02"
    assert not any(u.startswith("http://") for u in seen)


def test_one_https_redirect_is_followed():
    fetch, _ = _fake({"https://rdap.verisign.example/com/v1/domain/moved.com": _R(status=302, location="https://other.example/domain/moved.com"),
                      "https://other.example/domain/moved.com": _reg("2019-05-05T00:00:00Z")})
    with patch.object(rdap_age, "_safe_fetch", fetch):
        assert rdap_age.lookup("moved.com")["registered"] == "2019-05-05"


@pytest.mark.parametrize("domain,answers", [
    ("nordap.de", {}),  # TLD not in the bootstrap
    ("gone.com", {}),  # 404
    ("noevent.com", {"https://rdap.verisign.example/com/v1/domain/noevent.com": _R(body={"events": []})}),
    ("baddate.com", {"https://rdap.verisign.example/com/v1/domain/baddate.com": _reg("not a date")}),
    ("notjson.com", {"https://rdap.verisign.example/com/v1/domain/notjson.com": _R(body=None)}),
])
def test_anything_short_of_a_clean_date_is_unavailable(domain, answers):
    fetch, _ = _fake(answers)
    with patch.object(rdap_age, "_safe_fetch", fetch):
        out = rdap_age.lookup(domain)
    assert out["registered"] is None and out["status"] == "unavailable"


def test_a_result_is_cached():
    fetch, seen = _fake({"https://rdap.verisign.example/com/v1/domain/once.com": _reg("2026-01-01T00:00:00Z")})
    with patch.object(rdap_age, "_safe_fetch", fetch):
        rdap_age.lookup("once.com")
        n = len(seen)
        rdap_age.lookup("www.once.com")
    assert len(seen) == n


def test_the_endpoint_lets_only_the_header_decoder_read_it_across_origins():
    client = TestClient(server.app)
    with patch.object(rdap_age, "lookup", return_value={"domain": "shop.com", "registered": "2026-12-14", "status": "ok"}):
        ok = client.get("/api/domain-age", params={"domain": "shop.com"}, headers={"Origin": "https://headers.dns-audit.com"})
        other = client.get("/api/domain-age", params={"domain": "shop.com"}, headers={"Origin": "https://evil.example"})
    assert ok.status_code == 200 and ok.json()["registered"] == "2026-12-14"
    assert ok.headers["access-control-allow-origin"] == "https://headers.dns-audit.com"
    assert "access-control-allow-origin" not in other.headers


def test_the_endpoint_refuses_a_name_that_is_not_a_domain():
    r = TestClient(server.app).get("/api/domain-age", params={"domain": "not a domain"}, headers={"Origin": "https://headers.dns-audit.com"})
    assert r.status_code == 400
    assert r.headers["access-control-allow-origin"] == "https://headers.dns-audit.com"


def test_the_endpoint_is_rate_limited_per_hour():
    client = TestClient(server.app)
    with patch.object(rdap_age, "lookup", return_value={"domain": "shop.com", "registered": None, "status": "unavailable"}), \
         patch.object(server, "_DOMAIN_AGE_PER_HOUR", 2):
        codes = [client.get("/api/domain-age", params={"domain": "shop.com"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_the_minute_sweep_clears_domain_age_counts():
    with patch.object(rdap_age, "lookup", return_value={"domain": "shop.com", "registered": None, "status": "unavailable"}):
        TestClient(server.app).get("/api/domain-age", params={"domain": "shop.com"})
    assert any(isinstance(k, tuple) and k[1] == "domain-age" for k in server._usage_hits)
    import time
    server._sweep_ip_tables(time.time() + server._USAGE_WINDOW + 1)
    assert not server._usage_hits
