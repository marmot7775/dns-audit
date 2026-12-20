"""MTA-STS and TLS-RPT records must open with their version tag.

RFC 8461 section 3.1 (sts-text-record = sts-version 1*(sts-sep sts-field))
and RFC 8460 section 3 (tlsrpt-record = tlsrpt-version 1*(field-delim
tlsrpt-field)) both put the version tag first, so senders discard a record
that has it anywhere else. That is a published record that is ignored, not
nothing published: "No TXT record found" sent the operator looking for a
record they can see in their zone.

The other tags are written with no room for whitespace either: %s"id=" and
%s"rua=". A sender that follows the grammar finds no id or rua in
"id = abc", so the record is warned about, like an id tag in capitals.
"""
from conftest import FakeZone

D = "t.test"
POLICY = f"version: STSv1\nmode: enforce\nmx: mail.{D}\nmax_age: 604800\n"


def _zone(sts=None, rpt=None):
    records = {
        D: {"MX": [(10, f"mail.{D}")], "TXT": ["v=spf1 mx -all"], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]},
        f"mail.{D}": {"A": ["203.0.113.25"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:r@{D}"]},
        f"mta-sts.{D}": {"A": ["203.0.113.80"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    }
    records[f"_mta-sts.{D}"] = {"TXT": [sts or "v=STSv1; id=abc"]}
    records[f"_smtp._tls.{D}"] = {"TXT": [rpt or f"v=TLSRPTv1; rua=mailto:tls@{D}"]}
    return FakeZone(records)


def _card(result, name):
    return next(c for c in result["checks"] if c["name"] == name)


def _all_text(card):
    return " ".join([card.get("verdict") or "", card.get("explanation") or "",
                     card.get("fix") or ""] + [d["text"] for d in card["details"]])


def test_mta_sts_record_with_version_not_first_is_malformed_not_absent(audit):
    result = audit(_zone(sts="id=abc; v=STSv1"), D, mta_sts_policy=POLICY)
    card = _card(result, "MTA-STS")
    assert card["status"] == "fail", card["verdict"]
    text = _all_text(card)
    assert "No TXT record found" not in text
    assert "first" in text


def test_tls_rpt_record_with_version_not_first_is_malformed_not_absent(audit):
    result = audit(_zone(rpt=f"rua=mailto:tls@{D}; v=TLSRPTv1"), D, mta_sts_policy=POLICY)
    card = _card(result, "TLS-RPT")
    assert card["status"] == "fail", card["verdict"]
    text = _all_text(card)
    assert "No TXT record" not in text
    assert "first" in text


def test_whitespace_around_the_id_equals_sign_is_warned(audit):
    result = audit(_zone(sts="v=STSv1; id = abc"), D, mta_sts_policy=POLICY)
    card = _card(result, "MTA-STS")
    assert card["status"] == "warn", card["verdict"]
    assert "whitespace" in _all_text(card) or "space" in _all_text(card)


def test_whitespace_around_the_rua_equals_sign_is_warned(audit):
    result = audit(_zone(rpt=f"v=TLSRPTv1; rua = mailto:tls@{D}"), D, mta_sts_policy=POLICY)
    card = _card(result, "TLS-RPT")
    assert card["status"] == "warn", card["verdict"]
    assert "space" in _all_text(card)


def test_well_formed_records_still_pass(audit):
    result = audit(_zone(), D, mta_sts_policy=POLICY)
    assert _card(result, "MTA-STS")["status"] == "pass"
    assert _card(result, "TLS-RPT")["status"] == "pass"
