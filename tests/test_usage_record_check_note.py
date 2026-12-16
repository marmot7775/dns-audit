"""
The note the APRF Report Reader sends after its record check.

The check looks a typed domain up from the visitor's browser, so without a
note its use was invisible. The note says how the check ended, as one word
from a closed set, and must never carry the domain that was typed.
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import re
from pathlib import Path

import pytest

from server import _APRF_CHECK_STATUSES, _usage_entry

PRIVACY = (Path(__file__).parent.parent / "static" / "privacy.html").read_text(encoding="utf-8")


@pytest.mark.parametrize("status", sorted(_APRF_CHECK_STATUSES))
def test_a_check_note_is_the_tool_the_flag_and_one_word(status):
    assert _usage_entry({"tool": "aprf-reader", "check": True, "status": status}) == {
        "tool": "aprf-reader", "check": True, "status": status}


def test_a_check_note_keeps_the_linking_host_and_drops_everything_else():
    entry = _usage_entry({"tool": "aprf-reader", "check": True, "status": "published", "ref": "Example.org",
                          "domain": "client.example", "selector": "s1", "record": "v=APRFv1; rua=mailto:a@client.example",
                          "sample": True, "reports": 3, "streams": 1, "warnings": 0, "skips": {"encrypted": 1}})
    assert entry == {"tool": "aprf-reader", "check": True, "status": "published", "ref": "example.org"}


@pytest.mark.parametrize("status", ["ok", "partial", "error", "pass", "", None, 1, ["none"], "PUBLISHED"])
def test_a_check_note_with_any_other_status_is_refused(status):
    assert _usage_entry({"tool": "aprf-reader", "check": True, "status": status}) is None


@pytest.mark.parametrize("check", ["true", 1, None, False])
def test_only_the_literal_true_makes_a_check_note(check):
    # Without the flag it is a read note, and a read note needs its counts
    assert _usage_entry({"tool": "aprf-reader", "check": check, "status": "published"}) is None


def test_the_header_decoder_sends_no_check_note():
    assert _usage_entry({"tool": "header-decoder", "check": True, "status": "published"}) is None


def test_a_read_note_is_unchanged():
    note = {"tool": "aprf-reader", "status": "ok", "reports": 2, "streams": 1, "warnings": 0}
    assert _usage_entry(note) == note


def test_the_privacy_page_names_the_check_note_and_every_word_it_can_hold():
    start = PRIVACY.index("From the APRF Report Reader's record check")
    line = PRIVACY[start:PRIVACY.index("</li>", start)]
    for status in _APRF_CHECK_STATUSES:
        assert status in line, status
    assert "Not the domain you typed" in line


def test_the_privacy_page_says_where_the_browser_lookups_go():
    section = PRIVACY[PRIVACY.index("The APRF Report Reader and Header Decoder"):PRIVACY.index("<h2>", PRIVACY.index("The APRF Report Reader and Header Decoder") + 10)]
    # Matched as a sentence, not as a host inside a URL
    assert re.search(r"Cloudflare's public DNS service at cloudflare-dns\.com, not to this server", section)
    assert "only when you press its button" in section
    assert "Cloudflare sees your IP address and the names asked for" in section
