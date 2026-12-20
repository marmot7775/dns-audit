"""Phone layout, reduced motion, touch targets and keyboard focus.

- Card titles at 320 wide: the long nowrap "Optional, not set up" pill
  squeezed the title beside it to 75px and clipped it with an ellipsis. At
  360 and narrower the pill now sits under the title, the chevron stays on
  the first line.
- Reduced motion: the global rule shortened animations but kept their
  delays, and the staggered SPF and tree-walk steps fill backwards, so a
  step stayed invisible for up to 1.4s.
- Tag buttons (article filters, Recent chips): the hit area grew only in
  height, so "All" was 31px wide.
- Run Audit: the button was disabled while it held focus, and a browser
  blurs a disabled button, so focus fell to the page body.
"""
import copy
import json

import pytest

import test_ui_consistency_a11y as ui

browser = ui.browser
fixture_result = ui.fixture_result


@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize("width", [320, 360, 390])
def test_card_titles_are_never_squeezed_or_cut(browser, fixture_result, theme, width):  
    ctx, page, errors = ui._page(browser, theme, width)
    try:
        ui._render(page, fixture_result)
        titles = page.evaluate("""() => [...document.querySelectorAll('.result-title')].map(t => {
            const cs = getComputedStyle(t);
            const chev = t.parentElement.querySelector('.result-chevron').getBoundingClientRect();
            return {text: t.textContent, width: t.getBoundingClientRect().width,
                    clipped: t.scrollWidth > t.clientWidth + 1, ellipsis: cs.textOverflow,
                    chevronOnFirstLine: chev.top < t.getBoundingClientRect().bottom};
        })""")
        # The fixture publishes none of the optional protocols, so the long
        # pill is on several cards.
        assert any("MTA-STS" in t["text"] for t in titles)
        for t in titles:
            assert t["width"] >= 120, t
            assert not t["clipped"], t
            assert t["chevronOnFirstLine"], t
            if width <= 360:
                assert t["ellipsis"] != "ellipsis", t
        assert page.evaluate("document.scrollingElement.scrollWidth") <= width
        assert errors == []
    finally:
        ctx.close()


# A long SPF chain: the last step's delay is 1.4s (0.15s a step in app.js).
LONG_CHAIN = """() => {
    const host = document.getElementById('results-section');
    host.insertAdjacentHTML('afterbegin',
        '<div class="se-animated" id="probe-chain">' +
        [0, 0.7, 1.4].map(d => '<div class="se-step" data-anim-delay="' + d + 's">step</div>').join('') +
        '</div>');
    applyDeferredStyles(document.getElementById('probe-chain'));
}"""

HIDDEN = """() => [...document.querySelectorAll('#probe-chain .se-step')]
    .filter(e => parseFloat(getComputedStyle(e).opacity) < 0.99).length"""


@pytest.mark.parametrize("reduced", [True, False])
def test_reduced_motion_shows_staggered_steps_at_once(browser, fixture_result, reduced):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900},
                              reduced_motion="reduce" if reduced else "no-preference")
    page = ctx.new_page()
    try:
        page.route("**/*", ui._serve)
        page.goto("http://dns-audit.test/")
        page.evaluate("d => { renderResults(d); setTechOpen(true); }", fixture_result)
        page.wait_for_selector("#results-list .result-card", state="visible")
        page.evaluate(LONG_CHAIN)
        page.wait_for_timeout(100)
        hidden = page.evaluate(HIDDEN)
        if reduced:
            assert hidden == 0
            delays = page.evaluate("""() => [...document.querySelectorAll('[data-anim-delay], [data-line-delay]')]
                .map(e => getComputedStyle(e).animationDelay)""")
            assert set(delays) == {"0s"}, delays
        else:
            # Without the setting the stagger is still there.
            assert hidden >= 2
    finally:
        ctx.close()


HIT = """sel => [...document.querySelectorAll(sel)].map(e => {
    const r = e.getBoundingClientRect();
    const after = getComputedStyle(e, '::after');
    return {text: e.textContent.trim(), width: r.width, hitHeight: parseFloat(after.height)};
})"""


@pytest.mark.parametrize("width", [320, 375])
def test_article_filters_are_44px_wide_targets(browser, width):
    ctx, page, errors = ui._page(browser, "dark", width, path="/articles/")
    try:
        page.wait_for_selector(".articles-filter", state="visible")
        boxes = page.evaluate(HIT, ".articles-filter")
        assert any(b["text"] == "All" for b in boxes)
        for b in boxes:
            assert b["width"] >= 44 and b["hitHeight"] >= 44, b
        assert errors == []
    finally:
        ctx.close()


@pytest.mark.parametrize("width", [320, 375])
def test_recent_chips_are_44px_wide_targets_that_do_not_overlap(browser, width):
    ctx = browser.new_context(viewport={"width": width, "height": 800})
    recent = json.dumps([{"domain": d, "timestamp": i} for i, d in enumerate(
        ["a.io", "x.co", "example.com", "example.org", "example.net", "b.io", "longer-name.example"])])
    ctx.add_init_script(f"try{{localStorage.setItem('recentAudits', {json.dumps(recent)})}}catch(e){{}}")
    page = ctx.new_page()
    try:
        page.route("**/*", ui._serve)
        page.goto("http://dns-audit.test/")
        page.wait_for_selector(".recent-audits-list .tag", state="visible")
        boxes = page.evaluate(HIT, ".recent-audits-list .tag")
        for b in boxes:
            assert b["width"] >= 44 and b["hitHeight"] >= 44, b
        # Wrapped rows sit far enough apart that the 44px areas stay apart.
        rows = sorted({round(r) for r in page.evaluate(
            "() => [...document.querySelectorAll('.recent-audits-list .tag')].map(e => e.getBoundingClientRect().top)")})
        assert len(rows) > 1, "the list wraps at this width"
        tag_h = page.evaluate("document.querySelector('.recent-audits-list .tag').getBoundingClientRect().height")
        for a, b in zip(rows, rows[1:]):
            assert b - a >= 44 - 1, (rows, tag_h)
    finally:
        ctx.close()


def _stub_stream(page, fixture_result, hold):
    def handler(route):
        if hold:
            return  # never answers: the audit stays in flight
        result = copy.deepcopy(fixture_result)
        msg = {"done": True, "result": result}
        route.fulfill(status=200, content_type="text/event-stream", body=f"data: {json.dumps(msg)}\n\n")
    page.route("**/api/audit/stream*", handler)


@pytest.mark.parametrize("key", ["Enter", "Space"])
def test_run_audit_from_the_keyboard_keeps_focus_on_the_button(browser, fixture_result, key):
    ctx, page, errors = ui._page(browser, "dark", 1280)
    try:
        _stub_stream(page, fixture_result, hold=False)
        page.fill("#domain-input", fixture_result["domain"])
        page.focus("#audit-btn")
        page.keyboard.press(key)
        page.wait_for_selector("#results-list .result-card", state="attached")
        page.wait_for_selector("#results-section", state="visible")
        page.wait_for_function("!auditInFlight && !document.getElementById('audit-btn').hasAttribute('aria-disabled')")
        assert page.evaluate("document.activeElement.id") == "audit-btn"
        assert errors == []
    finally:
        ctx.close()


def test_run_audit_stays_focused_and_refuses_a_second_run_while_busy(browser, fixture_result):
    ctx, page, errors = ui._page(browser, "dark", 1280)
    try:
        calls = []
        page.route("**/api/audit/stream*", lambda route: calls.append(route.request.url))
        page.fill("#domain-input", fixture_result["domain"])
        page.focus("#audit-btn")
        page.keyboard.press("Enter")
        page.wait_for_function("auditInFlight")
        assert page.evaluate("document.activeElement.id") == "audit-btn"
        assert page.get_attribute("#audit-btn", "aria-disabled") == "true"
        page.keyboard.press("Enter")
        page.wait_for_timeout(200)
        assert len(calls) == 1, calls
    finally:
        ctx.close()
