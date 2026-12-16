"""t=y with pct below 100, and t=y on an inherited policy (RFC 9989 section 4.7).

RFC 9989 receivers ignore pct and apply one level below the published policy
when t=y is set; RFC 7489 receivers ignore t and apply pct (RFC 7489 section
6.6.4). The card said "will be rejected" for a subdomain inheriting
p=reject; t=y, and for p=reject; pct=50; t=y it said RFC 9989 receivers
reject all failing mail.
"""
import pytest

from test_dmarc_weak_tags_grade_warn import ORG, RUA, SUB, _dmarc, _zone


def _text(card):
    return " ".join([card.get("verdict") or "", card.get("explanation") or ""]
                    + [d.get("text", "") for d in card.get("details", [])])


def test_inherited_reject_with_t_y_says_rfc9989_receivers_quarantine(audit):
    card = _dmarc(audit(_zone(f"v=DMARC1; p=reject; t=y; {RUA}", sub=True), SUB,
                        scope="complete"))
    assert card["status"] == "warn"
    assert card["verdict"] == (f"Inherited: reject with t=y (from {ORG}, "
                               "RFC 9989 receivers quarantine instead)")
    assert "will be rejected" not in card["explanation"]
    assert "receivers on RFC 9989 quarantine" in card["explanation"]
    assert "ignore t and reject them" in card["explanation"]


def test_inherited_quarantine_with_t_y_says_rfc9989_receivers_take_no_action(audit):
    card = _dmarc(audit(_zone(f"v=DMARC1; p=quarantine; t=y; {RUA}", sub=True), SUB,
                        scope="complete"))
    assert card["verdict"].startswith("Inherited: quarantine with t=y")
    assert "routed to the spam folder" not in card["explanation"]
    assert "take no action" in card["explanation"]


def test_inherited_reject_without_t_keeps_its_wording(audit):
    card = _dmarc(audit(_zone(f"v=DMARC1; p=reject; {RUA}", sub=True), SUB,
                        scope="complete"))
    assert card["verdict"] == f"Inherited: reject (from {ORG})"
    assert "will be rejected" in card["explanation"]


@pytest.mark.parametrize("record,verdict,seven", [
    (f"v=DMARC1; p=reject; pct=50; t=y; {RUA}",
     "p=reject with pct=50 and t=y (RFC 9989 receivers quarantine instead)",
     "reject 50% of them and quarantine the rest"),
    (f"v=DMARC1; p=quarantine; pct=50; t=y; {RUA}",
     "p=quarantine with pct=50 and t=y (RFC 9989 receivers take no action)",
     "quarantine 50% of them and leave the rest to local filtering"),
    (f"v=DMARC1; p=reject; pct=0; t=y; {RUA}",
     "p=reject with pct=0 and t=y (RFC 9989 receivers quarantine instead)",
     "quarantine all of them"),
])
def test_t_y_with_pct_below_100_states_both_receiver_populations(audit, record, verdict, seven):
    card = _dmarc(audit(_zone(record), ORG, scope="complete"))
    assert card["status"] == "warn"
    assert card["verdict"] == verdict
    assert "t=y is set" in card["explanation"]
    assert seven in card["explanation"], card["explanation"]
    text = _text(card)
    assert "RFC 9989 receivers ignore pct and reject all" not in text
    assert "ignore pct and quarantine all of them, because pct is removed" not in text


def test_pct_row_without_t_keeps_its_wording(audit):
    card = _dmarc(audit(_zone(f"v=DMARC1; p=reject; pct=50; {RUA}"), ORG, scope="complete"))
    assert "RFC 9989 receivers ignore pct and reject all of them" in _text(card)
    assert card["verdict"].startswith("p=reject with pct=50 (")


def test_inherited_t_y_with_parent_pct_names_the_rfc7489_split(audit):
    card = _dmarc(audit(_zone(f"v=DMARC1; p=reject; t=y; pct=20; {RUA}", sub=True), SUB,
                        scope="complete"))
    assert ("ignore t but apply pct=20 to those messages: they reject 20% of them "
            "and quarantine the rest") in card["explanation"], card["explanation"]


@pytest.mark.parametrize("pct", ["50", "0"])
def test_attack_surface_does_not_say_rfc9989_rejects_under_t_y(audit, pct):
    card = _dmarc(audit(_zone(f"v=DMARC1; p=reject; pct={pct}; t=y; {RUA}"), ORG,
                        scope="complete"))
    v1 = next(v for v in card["attack_surface"]["vectors"]
              if v["name"] == "Direct Domain Spoofing")
    assert "reject all of it" not in v1["detail"], v1["detail"]
    assert "t=y is set" in v1["detail"]
