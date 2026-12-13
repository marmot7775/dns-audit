"""A Records to change note describes the value printed beside it.

For a record with pct=50 the change set folds "Remove the tag RFC 9989
retired: pct" and the optional np row into one step. The folded value has
no pct, and the note carried over from the np row still said "This record
keeps pct=50 as published". The page and the PDF both printed it.
"""
import plan_records
from test_dmarc_testing_flag_summary import DOMAIN, _zone

RUA = f"rua=mailto:dmarc@{DOMAIN}"


def _dmarc_steps(result):
    return [e for e in result["security_roadmap"]["change_set"]["entries"]
            if e["protocol"] == "DMARC" and e.get("value")]


def test_step_that_drops_pct_does_not_say_it_keeps_it(audit):
    result = audit(_zone(f"v=DMARC1; p=quarantine; pct=50; {RUA}"), DOMAIN)
    steps = _dmarc_steps(result)
    assert steps
    for step in steps:
        has_pct = "pct" in dict(plan_records.parse_tags(step["value"]))
        notes = " ".join(step["notes"])
        if has_pct:
            assert "drops pct" not in notes
        else:
            assert "keeps pct" not in notes, step
            assert "drops pct=50" in notes, step
            assert "all" in notes


def test_plan_row_that_keeps_pct_still_says_so(audit):
    result = audit(_zone(f"v=DMARC1; p=quarantine; pct=50; {RUA}"), DOMAIN)
    row = next(i for i in result["security_roadmap"]["items"]
               if i["protocol"] == "DMARC" and "np=" in i["action"])
    assert "pct=50" in row["record"]
    assert "keeps pct=50" in row["host_note"]


def test_note_is_only_reworded_never_lost():
    kept = plan_records.pct_kept_note(50)
    items = [
        {"protocol": "DMARC", "priority": "medium", "action": "Remove pct",
         "records": [plan_records.record(
             "replace", "TXT", "_dmarc.t.test", "v=DMARC1; p=quarantine",
             edit={"kind": "dmarc", "base": "v=DMARC1; p=quarantine; pct=50",
                   "set": {}, "remove": ["pct"]})]},
        {"protocol": "DMARC", "priority": "low", "action": "Add np",
         "records": [plan_records.record(
             "replace", "TXT", "_dmarc.t.test", "v=DMARC1; p=quarantine; np=quarantine; pct=50",
             note=f"Made at the parent. {kept}",
             edit={"kind": "dmarc", "base": "v=DMARC1; p=quarantine; pct=50",
                   "set": {"np": "quarantine"}, "remove": []})]},
    ]

    def edit(base, set_tags, remove):
        tags = [(k, v) for k, v in plan_records.parse_tags(base) if k not in remove]
        return "; ".join(f"{k}={v}" for k, v in tags + list(set_tags.items()))

    entry = plan_records.build_change_set(items, {"dmarc": edit}, "t.test")["entries"][0]
    assert "pct" not in entry["value"]
    assert entry["notes"][0] == "Made at the parent."
    assert entry["notes"][-1] == plan_records.pct_dropped_note(50)


def test_step_that_keeps_pct_keeps_its_note():
    kept = plan_records.pct_kept_note(50)
    items = [{"protocol": "DMARC", "priority": "low", "action": "Add np",
              "records": [plan_records.record(
                  "replace", "TXT", "_dmarc.t.test",
                  "v=DMARC1; p=quarantine; np=quarantine; pct=50", note=kept,
                  edit={"kind": "dmarc", "base": "v=DMARC1; p=quarantine; pct=50",
                        "set": {"np": "quarantine"}, "remove": []})]}]
    entry = plan_records.build_change_set(
        items, {"dmarc": lambda b, s, r: "v=DMARC1; p=quarantine; np=quarantine; pct=50"},
        "t.test")["entries"][0]
    assert entry["notes"] == [kept]
