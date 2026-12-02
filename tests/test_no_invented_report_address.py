"""No record the audit offers carries a report address nobody confirmed.

posteo.de (2026-11-28) was offered rua=mailto:dmarc-reports@posteo.de by the
record builder and the migration path, a mailbox that may not exist or may
belong to someone else; the change set already used the marked placeholder,
so the same audit offered two different addresses. Every builder now uses
the placeholder, which the page and the PDF flag until it is replaced.

proton.me's record has fo=1 and no ruf=. fo only shapes failure reports, so
the target record leaves it out, and the change list now says so instead of
dropping it silently.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import plan_records  # noqa: E402
from result_transformer import _build_migration_path, _build_record_builder  # noqa: E402

D = "example.com"
PLACEHOLDER = plan_records.rua_placeholder(D)


def test_the_first_record_uses_the_placeholder():
    result = _build_record_builder({}, "", "", None, [], domain=D)
    assert result["recommended_record"] == f"v=DMARC1; p=none; rua={PLACEHOLDER}"
    assert any(c["tag"] == "rua" and c["value"] == PLACEHOLDER for c in result["changes"])


def test_the_fix_mode_target_uses_the_placeholder():
    tags = {"v": "DMARC1", "p": "quarantine"}
    result = _build_record_builder(tags, "quarantine", "attention", "v=DMARC1; p=quarantine",
                                   [], domain=D)
    assert "dmarc-reports@" not in result["recommended_record"]
    assert PLACEHOLDER in result["recommended_record"]


def test_the_migration_path_uses_the_placeholder():
    path = _build_migration_path({"v": "DMARC1", "p": "none"}, "none", "attention", domain=D)
    blob = repr(path)
    assert "dmarc-reports@" not in blob
    assert PLACEHOLDER in blob


def test_a_dropped_fo_is_listed():
    tags = {"v": "DMARC1", "p": "quarantine", "fo": "1"}
    result = _build_record_builder(tags, "quarantine", "attention",
                                   "v=DMARC1; p=quarantine; fo=1", [], domain=D)
    assert "fo=" not in result["recommended_record"]
    fo = [c for c in result["changes"] if c["tag"] == "fo"]
    assert fo and fo[0]["action"] == "removed" and fo[0]["old"] == "1"
