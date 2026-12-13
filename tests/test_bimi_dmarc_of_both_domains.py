"""BIMI reads the DMARC records of the author domain and its organizational domain.

draft-brand-indicators-for-message-identification-14 section 7.1: no BIMI
processing when the DMARC policy of the Author Domain or the Author
Organizational Domain is p=none (step 7), when either record carries sp=none
(step 8), or when either is p=quarantine with a pct other than 100 (step 9).
Section 7.2 step 6: with no record at the author domain the client queries
the organizational domain. Section 4.3.1 and 7.5: a record with empty l= and
a= declines BIMI, which needs no DMARC policy at all.

The card looked only at the audited name's effective policy and its own pct,
so it was green in cases where no receiver may show the logo.
"""
import checks_extra

ORG = "t.test"
SUB = f"sub.{ORG}"
SVG = ('<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" '
       'width="96" height="96" viewBox="0 0 96 96"><title>Example</title><rect width="100" height="100"/></svg>')


def _bimi_record(name):
    return f"v=BIMI1; l=https://{name}/logo.svg;"


def _zone(dmarc, bimi):
    zone = {
        ORG: {"MX": [(10, f"mail.{ORG}")], "NS": [f"ns1.{ORG}", f"ns2.{ORG}"],
              "A": ["192.0.2.10"], "TXT": ["v=spf1 mx -all"]},
        SUB: {"A": ["192.0.2.11"], "MX": [(10, f"mail.{ORG}")], "TXT": ["v=spf1 mx -all"]},
        f"mail.{ORG}": {"A": ["192.0.2.1"]},
    }
    for name, record in dmarc.items():
        zone[f"_dmarc.{name}"] = {"TXT": [record]}
    for name, record in bimi.items():
        zone[f"default._bimi.{name}"] = {"TXT": [record]}
    return zone


def _card(audit, domain, dmarc, bimi):
    result = audit(_zone(dmarc, bimi), domain, scope="email_security", bimi_logo=SVG)
    return next(c for c in result["checks"] if c["name"] == "BIMI")


def _warnings(card):
    return [d["text"] for d in card["details"] if d["type"] == "warning"]


def test_an_enforcing_apex_with_no_blocking_tag_passes(audit):
    card = _card(audit, ORG, {ORG: "v=DMARC1; p=reject; sp=quarantine; pct=100"},
                 {ORG: _bimi_record(ORG)})
    assert card["status"] == "pass", card["details"]


def test_sp_none_on_the_apex_is_not_a_pass(audit):
    card = _card(audit, ORG, {ORG: "v=DMARC1; p=reject; sp=none"}, {ORG: _bimi_record(ORG)})
    assert card["status"] == "warn", card["details"]
    assert any("sp=none" in t and ORG in t for t in _warnings(card)), card["details"]
    assert "sp" in card["fix"]


def test_a_subdomain_under_an_organizational_p_none_is_not_a_pass(audit):
    card = _card(audit, SUB,
                 {SUB: "v=DMARC1; p=reject", ORG: "v=DMARC1; p=none"},
                 {SUB: _bimi_record(SUB)})
    assert card["status"] == "warn", card["details"]
    assert any("p=none" in t and f"_dmarc.{ORG}" in t for t in _warnings(card)), card["details"]


def test_an_inherited_sp_reject_over_p_none_is_not_a_pass(audit):
    card = _card(audit, SUB, {ORG: "v=DMARC1; p=none; sp=reject"}, {SUB: _bimi_record(SUB)})
    assert card["status"] == "warn", card["details"]
    assert any("p=none" in t and f"_dmarc.{ORG}" in t for t in _warnings(card)), card["details"]


def test_an_inherited_pct_below_100_is_not_a_pass(audit):
    card = _card(audit, SUB, {ORG: "v=DMARC1; p=quarantine; pct=20"}, {SUB: _bimi_record(SUB)})
    assert card["status"] == "warn", card["details"]
    assert any("pct=20" in t for t in _warnings(card)), card["details"]


def test_a_subdomain_under_an_enforcing_organizational_domain_passes(audit):
    card = _card(audit, SUB,
                 {SUB: "v=DMARC1; p=reject", ORG: "v=DMARC1; p=quarantine; sp=reject"},
                 {SUB: _bimi_record(SUB)})
    assert card["status"] == "pass", card["details"]


def test_each_blocking_tag_is_said_once(audit):
    card = _card(audit, ORG, {ORG: "v=DMARC1; p=none; sp=none"}, {ORG: _bimi_record(ORG)})
    texts = " ".join(_warnings(card))
    assert texts.count("sp=none") == 1, _warnings(card)
    assert card["status"] == "warn"


def test_a_subdomain_without_a_record_reads_the_organizational_domains(audit):
    card = _card(audit, SUB, {ORG: "v=DMARC1; p=reject"}, {ORG: _bimi_record(ORG)})
    assert card["status"] == "pass", (card["verdict"], card["details"])
    assert card["record"] == _bimi_record(ORG)
    assert any(f"default._bimi.{ORG}" in d["text"] and "organizational domain" in d["text"]
               for d in card["details"]), card["details"]


def test_a_subdomains_own_record_is_not_replaced_by_the_organizational_one(audit):
    card = _card(audit, SUB, {ORG: "v=DMARC1; p=reject"},
                 {SUB: _bimi_record(SUB), ORG: _bimi_record(ORG)})
    assert card["record"] == _bimi_record(SUB)
    assert not any("organizational domain" in d["text"] for d in card["details"])


def test_no_record_at_either_name_is_still_absent(audit):
    card = _card(audit, SUB, {ORG: "v=DMARC1; p=reject"}, {})
    assert card["status"] == "absent"


def _raw_declination(monkeypatch, record, **overrides):
    monkeypatch.setattr(checks_extra, "_lookup_txt", lambda *a, **kw: [record])
    monkeypatch.setattr(checks_extra, "REQUESTS_AVAILABLE", False)
    return checks_extra.check_bimi("t.test", **overrides)


def test_a_declination_record_has_no_dmarc_prerequisite(monkeypatch):
    for overrides in (
        {"dmarc_found_override": False, "dmarc_enforcing_override": False},
        {"dmarc_found_override": True, "dmarc_enforcing_override": False,
         "dmarc_policy_override": "none"},
        {"dmarc_found_override": True, "dmarc_enforcing_override": True,
         "dmarc_pct_override": 20},
        {"dmarc_found_override": True, "dmarc_enforcing_override": True,
         "dmarc_blockers_override": [("t.test", "sp", "none")]},
    ):
        raw = _raw_declination(monkeypatch, "v=BIMI1; l=; a=;", **overrides)
        assert raw["declined"] is True
        said = " ".join(f"{i['issue']} {i.get('fix') or ''}" for i in raw["issues"])
        assert "DMARC" not in said, said
        assert not [i for i in raw["issues"] if i["severity"] in ("error", "warning")], raw["issues"]


def test_a_declination_under_no_dmarc_is_never_red(audit):
    card = _card(audit, ORG, {}, {ORG: "v=BIMI1; l=; a=;"})
    assert card["status"] == "absent", card["details"]
    assert card["pill_label"] == "Declined"
    assert card["fix"] is None


def test_an_inherited_declination_names_the_record_that_declines(audit):
    card = _card(audit, SUB, {ORG: "v=DMARC1; p=reject"}, {ORG: "v=BIMI1; l=; a=;"})
    assert card["pill_label"] == "Declined"
    assert f"default._bimi.{ORG}<" in card["explanation"]
    assert f"default._bimi.{SUB}<" not in card["explanation"]


def test_a_record_with_a_logo_still_needs_dmarc(audit):
    card = _card(audit, ORG, {}, {ORG: _bimi_record(ORG)})
    assert card["status"] == "fail"
