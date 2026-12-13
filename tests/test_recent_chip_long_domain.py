"""A long name in the Recent list does not make the page scroll sideways.

The chip is a .tag with white-space: nowrap. With no maximum width, a name
of 42 characters or more widened the document at 320px, and the list is
kept in localStorage, so the home page stayed broken on every later visit.
The chip now cuts its label with an ellipsis and keeps the whole name in
its title.
"""
import json

import pytest

import test_ui_consistency_a11y as ui

browser = ui.browser

LONG = "a-very-long-tenant-name-for-a-hosted-shop.eu-central-1.customers.platform-hosting.example.com"
MEASURE = """() => {
    const chip = document.querySelector('.recent-audits-list .tag');
    const s = document.scrollingElement;
    const r = chip.getBoundingClientRect();
    return {scroll: s.scrollWidth, client: s.clientWidth, right: r.right, height: r.height,
            title: chip.title, name: chip.getAttribute('aria-label') || chip.textContent.trim()};
}"""


@pytest.mark.parametrize("width", [320, 390])
def test_long_recent_domain_stays_inside_the_page(browser, width):
    ctx = browser.new_context(viewport={"width": width, "height": 800})
    recent = json.dumps([{"domain": LONG, "timestamp": 1}, {"domain": "example.com", "timestamp": 2}])
    ctx.add_init_script(f"try{{localStorage.setItem('recentAudits', {json.dumps(recent)})}}catch(e){{}}")
    page = ctx.new_page()
    try:
        page.route("**/*", ui._serve)
        page.goto("http://dns-audit.test/")
        page.wait_for_selector(".recent-audits-list .tag", state="visible")
        m = page.evaluate(MEASURE)
        assert m["scroll"] <= m["client"], m
        assert m["right"] <= width, m
        # The whole name is still there to read, and for a screen reader.
        assert m["title"] == LONG and m["name"] == LONG, m
        # The cut does not clip the letters: the chip keeps a line's height.
        assert m["height"] >= 20, m
    finally:
        ctx.close()
