"""A subdomain inheriting a record is graded on that record's reporting and tags.

The record that applies to mail.t.test is the one at _dmarc.t.test. Its
missing or unauthorized rua, and an invalid sp, warn at the organizational
domain and gave the subdomain a green card with no row naming the fix. RFC
9990 section 4 checks an external destination against the domain the policy
came from, and RFC 9989 section 4.7 makes an invalid sp fall back.
"""
from conftest import FakeZone

D = "t.test"
SUB = f"mail.{D}"
VENDOR = {"vendor.test": {"MX": [(10, "mx.vendor.test")]}}


def _zone(dmarc, extra=None):
    r = {
        D: {"NS": [f"ns1.{D}", f"ns2.{D}"], "A": ["192.0.2.9"],
            "TXT": ["v=spf1 mx -all"], "MX": [(10, f"mx.{D}")]},
        f"mx.{D}": {"A": ["203.0.113.11"]},
        f"ns1.{D}": {"A": ["203.0.113.21"]}, f"ns2.{D}": {"A": ["203.0.113.22"]},
        f"_dmarc.{D}": {"TXT": [dmarc]},
        SUB: {"MX": [(10, f"mx.{D}")], "TXT": ["v=spf1 mx -all"], "A": ["192.0.2.8"]},
    }
    r.update(extra or {})
    return FakeZone(r)


def _card(res):
    return next(c for c in res["checks"] if c["name"] == "DMARC")


def _rows(res):
    return [i for i in res["security_roadmap"]["items"] if i.get("protocol") == "DMARC"]


def test_inherited_record_without_rua_is_amber_with_a_row_at_the_parent(audit):
    res = audit(_zone("v=DMARC1; p=reject"), SUB)
    card = _card(res)
    assert card["status"] == "warn", card["verdict"]
    rows = [i for i in _rows(res) if i["action"] == "Add aggregate reporting (rua=)"]
    assert rows, [i["action"] for i in _rows(res)]
    assert rows[0].get("host") == f"_dmarc.{D}"


def test_inherited_record_with_rua_still_passes(audit):
    res = audit(_zone(f"v=DMARC1; p=reject; rua=mailto:d@{D}"), SUB)
    assert _card(res)["status"] == "pass"


def test_inherited_unauthorized_rua_is_amber(audit):
    res = audit(_zone("v=DMARC1; p=reject; rua=mailto:d@vendor.test", VENDOR), SUB)
    card = _card(res)
    assert card["status"] == "warn", card["verdict"]
    surface = {v["name"]: v for v in card["attack_surface"]["vectors"]}
    rep = surface.get("Reporting Intelligence")
    assert rep is None or rep["status"] != "protected", rep


def test_inherited_rua_authorized_by_the_parent_name_passes(audit):
    extra = dict(VENDOR)
    extra[f"{D}._report._dmarc.vendor.test"] = {"TXT": ["v=DMARC1"]}
    res = audit(_zone("v=DMARC1; p=reject; rua=mailto:d@vendor.test", extra), SUB)
    assert _card(res)["status"] == "pass"


def test_inherited_invalid_sp_gets_the_named_row_at_the_parent(audit):
    res = audit(_zone(f"v=DMARC1; p=reject; sp=bogus; rua=mailto:d@{D}"), SUB)
    rows = [i for i in _rows(res) if "sp=bogus" in i["action"]]
    assert rows, [i["action"] for i in _rows(res)]
    assert rows[0]["priority"] in ("critical", "high")
    assert rows[0].get("host") == f"_dmarc.{D}"
