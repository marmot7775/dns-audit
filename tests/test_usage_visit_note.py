"""
Visit notes from the sister tools.

A tool page sends one note when it opens, so a visitor who reads nothing
still shows in the log. The note carries the tool and the linking host and
nothing else; any other field is dropped, never logged.
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

import server as server_module

_usage_entry = server_module._usage_entry


@pytest.mark.parametrize("tool", ["aprf-reader", "header-decoder"])
def test_visit_note_needs_no_counts_or_status(tool):
    assert _usage_entry({"tool": tool, "visit": True}) == {"tool": tool, "visit": True}


def test_visit_note_keeps_the_linking_host():
    entry = _usage_entry({"tool": "aprf-reader", "visit": True, "ref": "Dns-Audit.com"})
    assert entry == {"tool": "aprf-reader", "ref": "dns-audit.com", "visit": True}


def test_visit_note_drops_every_other_field():
    entry = _usage_entry({"tool": "aprf-reader", "visit": True, "sample": True, "reports": 5,
                          "domains": ["example.com"], "status": "ok", "extra": "x" * 50})
    assert entry == {"tool": "aprf-reader", "visit": True}


def test_visit_note_for_an_unknown_tool_is_refused():
    assert _usage_entry({"tool": "other", "visit": True}) is None


@pytest.mark.parametrize("visit", ["true", 1, None, False])
def test_only_a_true_visit_flag_counts(visit):
    # Anything but true falls through to the use checks, which this bare note fails
    assert _usage_entry({"tool": "aprf-reader", "visit": visit}) is None


def test_visits_do_not_consume_the_read_allowance(monkeypatch):
    server_module._usage_hits.clear()
    monkeypatch.setattr(server_module, "_USAGE_VISITS_PER_HOUR", 2)
    monkeypatch.setattr(server_module, "_USAGE_PER_HOUR", 2)
    ip = "203.0.113.9"
    assert [server_module._usage_allowed(ip, visit=True) for _ in range(3)] == [True, True, False]
    assert server_module._usage_allowed(ip) and server_module._usage_allowed(ip)
    assert not server_module._usage_allowed(ip)
    server_module._usage_hits.clear()


# ------------------------------------------------------------------
# This site's own pages (2026-12-14)
# ------------------------------------------------------------------
# An audit's Referer is always this site, so the host that sent a visitor
# here was never in the log, and a reader who ran no audit left no line.

def test_a_site_page_sends_a_visit_note_with_its_page_and_linking_host():
    entry = _usage_entry({"tool": "dns-audit", "visit": True,
                          "page": "/articles/dmarcbis", "ref": "News.Example.com"})
    assert entry == {"tool": "dns-audit", "ref": "news.example.com", "visit": True,
                     "page": "/articles/dmarcbis"}


@pytest.mark.parametrize("sent,kept", [("/", "/"), ("/about/", "/about"),
                                       ("/articles/", "/articles"), ("/privacy", "/privacy")])
def test_the_page_is_kept_without_its_trailing_slash(sent, kept):
    assert _usage_entry({"tool": "dns-audit", "visit": True, "page": sent})["page"] == kept


@pytest.mark.parametrize("page", ["/account/reset?token=abc", "/articles/no-such-article",
                                  "/Users/someone/private", "", None, 7, ["/"]])
def test_a_path_this_site_does_not_serve_is_never_written(page):
    # The 404 page sends whatever was typed. The visit still counts.
    assert _usage_entry({"tool": "dns-audit", "visit": True, "page": page}) == {
        "tool": "dns-audit", "visit": True}


def test_every_article_file_is_a_page_the_note_may_name():
    articles = os.path.join(os.path.dirname(__file__), "..", "static", "articles")
    slugs = {f[:-5] for f in os.listdir(articles) if f.endswith(".html") and f != "index.html"}
    assert slugs and {f"/articles/{s}" for s in slugs} <= server_module._visit_pages()


def test_this_site_sends_visits_only():
    # An audit writes its own line; a use note from the site has no meaning.
    assert _usage_entry({"tool": "dns-audit", "status": "pass"}) is None


@pytest.mark.parametrize("tool", ["aprf-reader", "header-decoder"])
def test_a_sister_tool_visit_carries_no_page(tool):
    assert _usage_entry({"tool": tool, "visit": True, "page": "/"}) == {"tool": tool, "visit": True}


def test_every_page_loads_the_script_that_sends_the_note():
    static = os.path.join(os.path.dirname(__file__), "..", "static")
    theme = open(os.path.join(static, "theme.js"), encoding="utf-8").read()
    assert "tool: 'dns-audit', visit: true" in theme and "'/api/usage'" in theme
    pages = [os.path.join(d, f) for d, _, fs in os.walk(static) for f in fs if f.endswith(".html")]
    assert len(pages) >= 10
    for page in pages:
        assert "/static/theme.js?v=" in open(page, encoding="utf-8").read(), page
