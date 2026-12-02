"""Doc 41: the contact alias appears in the footers, and in no other tracked
file. Report copy part 1 (Doc 99) took it out of the results note: app.js
is not an HTML response, so Cloudflare never obfuscates an address there.

The alias is assembled from pieces so this file does not itself contain it.
docs/history/doc-41.md is an extra file: the doc is saved verbatim and names
the alias it asks for. Doc 51 added SECURITY.md as a private reporting
channel, and docs/history/doc-51.md names it for the same reason, as does
docs/history/doc-88.md, which adds a mailbox note to the privacy page.
"""
import os
import re
import subprocess

import test_no_personal_email_in_repo as guard

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALIAS = "dns" + "@" + "dns-audit" + ".com"
LINKEDIN = "https://www.linkedin.com/in/neilanuskiewicz/"

FOOTER_FILES = [
    "static/index.html",
    "static/about.html",
    "static/privacy.html",
    "static/404.html",
    "static/articles/dane.html",
    "static/articles/dmarcbis.html",
    "static/articles/dnssec.html",
    "static/articles/spf-lookups.html",
    "static/articles/p-reject.html",
    "static/articles/postmaster-tools.html",
    "static/articles/aprf.html",
    "static/articles/index.html",
]
SITE_FILES = FOOTER_FILES
OTHER_FILES = [
    "SECURITY.md",
    "docs/history/doc-41.md",
    "docs/history/doc-51.md",
    "docs/history/doc-88.md",
    "docs/history/doc-90.md",
    "docs/history/doc-99.md",
    "docs/site-chrome.html",  # Doc 105: the canonical footer
]


def _read(rel):
    with open(os.path.join(REPO_ROOT, rel), encoding="utf-8", errors="ignore") as f:
        return f.read()


def _tracked_files():
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO_ROOT, check=True, capture_output=True
    ).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def test_alias_is_in_every_footer():
    for rel in FOOTER_FILES:
        block = re.search(r'<p class="footer-attribution">.*?</p>', _read(rel), re.DOTALL)
        assert block, rel
        assert f'<a href="mailto:{ALIAS}" class="footer-link">Email {ALIAS}</a>' in block.group(0), rel
        assert f'href="{LINKEDIN}"' in block.group(0), rel


def test_the_results_note_links_to_linkedin_only():
    src = _read("static/app.js")
    start = src.index("function _renderContactNote(failCount, warnCount, unavailableCount, sendsMail)")
    body = src[start:src.index("\n}\n", start)]
    assert "if (failCount > 0 || warnCount > 0)" in body
    # Doc 90: a clean audit of a domain that sends mail gets its own note.
    assert "} else if (sendsMail && !unavailableCount) {" in body
    assert "No problems found in this domain's DNS." in body
    assert "I'm Neil Anuskiewicz, and I built this audit. I fix findings like these for clients. " in body
    assert " with the domain, and I'll tell you whether it needs me or an hour of your own time." in body
    # A domain that declares it sends no mail never gets the clean note.
    caller = src[src.index("const sendsMail"):src.index("_renderContactNote(failCount, warnCount, unavailableCount, sendsMail);")]
    for signal in ("defensive_dns", "'null_mx'", "'null_spf'"):
        assert signal in caller, signal
    assert ALIAS not in body and "mailto:" not in body
    assert f'<a href="{LINKEDIN}" target="_blank" rel="noopener">Message me on LinkedIn</a>' in body


def test_alias_appears_in_no_other_tracked_file():
    holders = []
    for rel in _tracked_files():
        full = os.path.join(REPO_ROOT, rel)
        if os.path.isfile(full) and ALIAS in _read(rel):
            holders.append(rel)
    assert sorted(holders) == sorted(SITE_FILES + OTHER_FILES), holders


def test_personal_address_guard_still_passes():
    guard.test_no_personal_email_address_in_any_tracked_file()
