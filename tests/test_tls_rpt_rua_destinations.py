"""A TLS-RPT record is judged by the destinations a report can reach.

RFC 8460 section 3: tlsrpt-rua = "rua=" tlsrpt-uri *("," tlsrpt-uri), so rua
carries at least one URI. An empty rua passed as "Reports to 0 destinations",
and a destination the check itself rejected was still counted and given the
green "Report delivery configured" line.
"""
import pytest

DOMAIN = "t.test"


def _card(audit, record):
    zone = {
        DOMAIN: {"MX": [(10, f"mail.{DOMAIN}")], "NS": [f"ns1.{DOMAIN}", f"ns2.{DOMAIN}"]},
        f"mail.{DOMAIN}": {"A": ["192.0.2.1"]},
        f"_smtp._tls.{DOMAIN}": {"TXT": [record]},
    }
    result = audit(zone, DOMAIN, scope="email_security")
    return next(c for c in result["checks"] if c["name"] == "TLS-RPT")


def _texts(card, kind):
    return [d["text"] for d in card["details"] if d["type"] == kind]


@pytest.mark.parametrize("record", [
    "v=TLSRPTv1; rua=",
    "v=TLSRPTv1; rua=,",
    "v=TLSRPTv1; rua= , ;",
])
def test_an_empty_rua_fails(audit, record):
    card = _card(audit, record)
    assert card["status"] == "fail", card["verdict"]
    assert card["verdict"] == "rua lists no destination"
    assert "0 destinations" not in card["verdict"]
    assert not _texts(card, "good")
    assert _texts(card, "error")
    assert card["fix"]
    assert "is configured" not in card["explanation"]


def test_a_record_without_rua_does_not_report_to_zero_destinations(audit):
    card = _card(audit, "v=TLSRPTv1;")
    assert card["status"] == "fail"
    assert "0 destinations" not in card["verdict"]


@pytest.mark.parametrize("record", [
    f"v=TLSRPTv1; rua=tls@{DOMAIN}",
    "v=TLSRPTv1; rua=mailto:a b@t..test",
    "v=TLSRPTv1; rua=mailto:a@t..test",
    "v=TLSRPTv1; rua=mailto:a@.t.test",
    "v=TLSRPTv1; rua=mailto:a b@t.test",
    "v=TLSRPTv1; rua=mailto:@t.test",
    "v=TLSRPTv1; rua=https://",
])
def test_an_undeliverable_destination_is_not_counted(audit, record):
    card = _card(audit, record)
    assert card["status"] == "fail", card["verdict"]
    assert card["verdict"] == "No usable report destination"
    assert not any("Report delivery configured" in t for t in _texts(card, "good"))
    assert _texts(card, "error")


def test_a_bad_destination_beside_a_good_one_counts_only_the_good_one(audit):
    card = _card(audit, f"v=TLSRPTv1; rua=mailto:tls@{DOMAIN},tls2@{DOMAIN}")
    assert card["status"] == "fail"
    assert card["verdict"] == "Reports to 1 destination"
    assert _texts(card, "good") == ["Report delivery configured (1 destination)"]
    assert f"tls2@{DOMAIN}" not in card["explanation"]


@pytest.mark.parametrize("record,count", [
    (f"v=TLSRPTv1; rua=mailto:tls@{DOMAIN}", 1),
    (f"v=TLSRPTv1; rua=mailto:tls@{DOMAIN} , https://reports.example/v1/tlsrpt", 2),
    (f"v=TLSRPTv1; rua=MAILTO:tls+inbound@mail.{DOMAIN}", 1),
])
def test_valid_destinations_still_pass(audit, record, count):
    card = _card(audit, record)
    assert card["status"] == "pass", card["details"]
    assert card["verdict"] == f"Reports to {count} destination{'s' if count != 1 else ''}"
