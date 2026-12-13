"""CAA property values are judged, not only the presence of an issue tag.

RFC 8659 section 4.1: a CA must not issue when the record set carries a
critical property with a tag it does not understand. Section 4.2: the issuer
in an issue or issuewild value is a domain name, so a URL names no CA.
Section 4.4: iodef takes a URL, so a bare address sends no report. The card
passed all three because an issue tag was present.
"""
import pytest

DOMAIN = "t.test"


def _caa(audit, caa):
    zone = {
        DOMAIN: {"MX": [(10, f"mail.{DOMAIN}")], "NS": [f"ns1.{DOMAIN}", f"ns2.{DOMAIN}"],
                 "CAA": caa},
        f"mail.{DOMAIN}": {"A": ["192.0.2.1"]},
    }
    result = audit(zone, DOMAIN, scope="dns_security")
    return next(c for c in result["checks"] if c["name"] == "CAA")


def _texts(card, kind):
    return [d["text"] for d in card["details"] if d["type"] == kind]


def test_an_unknown_critical_tag_is_not_a_pass(audit):
    card = _caa(audit, [(0, "issue", "letsencrypt.org"), (128, "futuretag", "x")])
    assert card["status"] == "warn", card["verdict"]
    assert card["verdict"] == "A critical tag blocks issuance"
    assert card["fix"]
    assert any("futuretag" in t for t in _texts(card, "warning"))


def test_a_critical_flag_on_a_standard_tag_passes(audit):
    card = _caa(audit, [(128, "issue", "letsencrypt.org")])
    assert card["status"] == "pass", card["details"]


@pytest.mark.parametrize("value", [
    "https://letsencrypt.org/",
    "%%%",
    "letsencrypt.org.",
    "lets encrypt.org",
    "-letsencrypt.org",
])
def test_an_issuer_that_is_not_a_domain_name_fails(audit, value):
    card = _caa(audit, [(0, "issue", value)])
    assert card["status"] == "fail", card["verdict"]
    assert value in card["verdict"]
    assert not any(value in t for t in _texts(card, "good"))
    assert any(value in t for t in _texts(card, "error"))
    assert card["fix"]
    # A value that names no CA is not a deliberate lockdown.
    assert not any("deliberate" in d["text"] for d in card["details"])


def test_a_bad_issuer_beside_a_good_one_still_fails_and_keeps_the_good_one(audit):
    card = _caa(audit, [(0, "issue", "letsencrypt.org"), (0, "issue", "https://pki.goog")])
    assert card["status"] == "fail"
    assert _texts(card, "good")[0] == "Authorized CA: letsencrypt.org"


def test_a_bad_wildcard_issuer_fails(audit):
    card = _caa(audit, [(0, "issue", "letsencrypt.org"), (0, "issuewild", "http://x")])
    assert card["status"] == "fail"
    assert not any("Wildcard CA" in t for t in _texts(card, "good"))


@pytest.mark.parametrize("value", [
    "letsencrypt.org",
    "letsencrypt.org; validationmethods=dns-01",
    " letsencrypt.org ;accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1",
    "xn--caf-dma.example",
    ";",
    "",
])
def test_valid_issue_values_pass(audit, value):
    card = _caa(audit, [(0, "issue", value)])
    assert card["status"] == "pass", card["details"]


def test_iodef_without_a_scheme_is_not_a_green_line(audit):
    card = _caa(audit, [(0, "issue", "letsencrypt.org"), (0, "iodef", f"security@{DOMAIN}")])
    assert card["status"] == "warn", card["verdict"]
    assert not any("Violation reports" in t for t in _texts(card, "good"))
    assert not any("Complete CAA configuration" in t for t in _texts(card, "good"))
    assert any(f"security@{DOMAIN}" in t for t in _texts(card, "warning"))
    assert f"mailto:security@{DOMAIN}" in card["fix"]


@pytest.mark.parametrize("value", [
    f"mailto:security@{DOMAIN}", "https://iodef.example/report", "HTTP://iodef.example/",
])
def test_iodef_with_a_scheme_passes(audit, value):
    card = _caa(audit, [(0, "issue", "letsencrypt.org"), (0, "iodef", value)])
    assert card["status"] == "pass", card["details"]
    assert f"Violation reports: {value}" in _texts(card, "good")


def test_a_bad_issuer_is_not_described_as_a_semicolon_lockdown(audit):
    card = _caa(audit, [(0, "issue", "https://letsencrypt.org/")])
    assert not any('issue ";"' in d["text"] for d in card["details"])
