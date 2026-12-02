"""A report address is its own step, ahead of any move to enforcement.

proton.me (p=quarantine, no rua) on 2026-11-28 got one change set step that
added rua, raised p to reject and added np=quarantine. Two things were
wrong. The reports that should decide the move to reject cannot exist
before the record that asks for them, so the step that adds rua has to keep
the published policy. And np=quarantine under p=reject gives made-up
subdomains a weaker policy than the domain's own.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import plan_records  # noqa: E402
from plan_records import build_change_set, record  # noqa: E402

D = "example.test"
HOST = f"_dmarc.{D}"
BASE = "v=DMARC1; p=quarantine"
RUA = plan_records.rua_placeholder(D)


def _edit(base, set_tags, remove=()):
    return plan_records.edit_tag_list(base, set_tags, remove)


EDITORS = {"dmarc": _edit, "tags": plan_records.edit_tag_list}


def _row(action, set_tags, priority="high", optional=False, enforcing=False):
    return {"protocol": "DMARC", "priority": priority, "optional": optional, "action": action,
            "records": [record("replace", "TXT", HOST, _edit(BASE, set_tags),
                               enforcing=enforcing,
                               edit={"kind": "dmarc", "base": BASE, "set": dict(set_tags),
                                     "remove": []})]}


def _rows(enforce_first=False):
    rua = _row("Add aggregate reporting (rua=)", {"rua": RUA})
    reject = _row("Move to p=reject", {"p": "reject"}, enforcing=True)
    np_row = _row("Consider adding an explicit np= tag", {"np": "quarantine"},
                  priority="low", optional=True)
    return [reject, rua, np_row] if enforce_first else [rua, reject, np_row]


def _dmarc(change_set):
    return [e for e in change_set["entries"] if e["host"] == HOST]


def test_the_report_address_goes_out_alone_at_the_published_policy():
    first, second = _dmarc(build_change_set(_rows(), EDITORS, domain=D))
    tags = dict(plan_records.parse_tags(first["value"]))
    assert tags["p"] == "quarantine"
    assert tags["rua"] == RUA
    assert "enforcing" not in first
    assert second["enforcing"] is True
    assert first["step"] < second["step"]


def test_the_enforcing_step_keeps_the_report_address():
    _, second = _dmarc(build_change_set(_rows(), EDITORS, domain=D))
    tags = dict(plan_records.parse_tags(second["value"]))
    assert tags["p"] == "reject"
    assert tags["rua"] == RUA


def test_np_is_never_weaker_than_p():
    for entry in _dmarc(build_change_set(_rows(), EDITORS, domain=D)):
        levels = plan_records.policy_levels(entry["value"])
        assert levels[2] >= levels[0], entry["value"]


def test_plan_order_does_not_put_enforcement_first():
    first, second = _dmarc(build_change_set(_rows(enforce_first=True), EDITORS, domain=D))
    assert dict(plan_records.parse_tags(first["value"]))["p"] == "quarantine"
    assert dict(plan_records.parse_tags(second["value"]))["p"] == "reject"
    assert dict(plan_records.parse_tags(second["value"]))["rua"] == RUA


def test_edits_that_do_not_enforce_still_fold_into_one_step():
    rows = [_row("Add aggregate reporting (rua=)", {"rua": RUA}),
            _row("Set adkim", {"adkim": "s"})]
    [only] = _dmarc(build_change_set(rows, EDITORS, domain=D))
    tags = dict(plan_records.parse_tags(only["value"]))
    assert tags["rua"] == RUA and tags["adkim"] == "s" and tags["p"] == "quarantine"
