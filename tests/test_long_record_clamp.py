"""Long published records start trimmed to three lines with a Show full toggle.

A short record shows no toggle. The toggle opens the record without folding
the card, survives the Certificate Transparency card swap, works at phone
width and stays out of print, where the whole record shows.
"""
import copy
import json

import test_ui_consistency_a11y as ui

_page, _render = ui._page, ui._render
browser = ui.browser
fixture_result = ui.fixture_result

DKIM = "#check-dkim"
DMARC = "#check-dmarc"
CT = "#check-certificate-transparency"
STATE = """sel => {
    const card = document.querySelector(sel);
    const text = card.querySelector('.record-text');
    const btn = card.querySelector('[data-toggle-clamp]');
    return {clamped: text.classList.contains('is-clamped'), hidden: btn.hidden,
            expanded: btn.getAttribute('aria-expanded'), label: btn.textContent.trim(),
            controls: btn.getAttribute('aria-controls'), id: text.id,
            height: text.getBoundingClientRect().height,
            cardOpen: card.classList.contains('expanded'),
            btnHeight: btn.getBoundingClientRect().height};
}"""


def _open(page, sel):
    page.evaluate("setCardExpanded(document.querySelector('%s'), true)" % sel)
    page.evaluate("document.fonts.ready")
    page.wait_for_timeout(100)


def _state(page, sel):
    return page.evaluate(STATE, sel)


def test_ids_are_unique_and_paired(browser, fixture_result):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, fixture_result)
        pairs = page.evaluate("""() => [...document.querySelectorAll('[data-clamp-target]')].map(t => [
            t.id, t.closest('.record-block').querySelector('[data-toggle-clamp]').getAttribute('aria-controls')])""")
        assert pairs
        ids = [i for i, _ in pairs]
        assert len(set(ids)) == len(ids)
        assert all(i == c for i, c in pairs)
        assert not errors
    finally:
        ctx.close()


def test_short_record_has_no_toggle_long_record_starts_trimmed(browser, fixture_result):
    ctx, page, errors = _page(browser, "light", 1280)
    try:
        _render(page, fixture_result)
        _open(page, DMARC)
        _open(page, DKIM)
        short, long_ = _state(page, DMARC), _state(page, DKIM)
        assert short["hidden"] and not short["clamped"]
        assert not long_["hidden"] and long_["clamped"]
        assert long_["expanded"] == "false" and long_["label"] == "Show full"
        assert not errors
    finally:
        ctx.close()


def test_toggle_opens_and_trims_without_folding_the_card(browser, fixture_result):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, fixture_result)
        _open(page, DKIM)
        trimmed = _state(page, DKIM)["height"]
        page.click(DKIM + " [data-toggle-clamp]")
        opened = _state(page, DKIM)
        assert opened["cardOpen"] and not opened["clamped"]
        assert opened["expanded"] == "true" and opened["label"] == "Show less"
        assert opened["height"] > trimmed * 1.5
        page.click(DKIM + " [data-toggle-clamp]")
        again = _state(page, DKIM)
        assert again["cardOpen"] and again["clamped"] and again["expanded"] == "false"
        assert abs(again["height"] - trimmed) < 1
        # A width change keeps a record the reader opened open
        page.click(DKIM + " [data-toggle-clamp]")
        page.set_viewport_size({"width": 900, "height": 900})
        page.wait_for_timeout(300)
        assert _state(page, DKIM)["expanded"] == "true"
        assert not errors
    finally:
        ctx.close()


def test_copy_still_copies_the_whole_record_once(browser, fixture_result):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        page.evaluate("""() => { window._copies = [];
            // The test origin is plain http, which has no clipboard
            Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
                writeText: t => { window._copies.push(t); return Promise.resolve(); }}}); }""")
        _render(page, fixture_result)
        _open(page, DKIM)
        page.click(DKIM + " .record-block .copy-btn")
        page.wait_for_timeout(100)
        copies = page.evaluate("window._copies")
        record = next(c for c in fixture_result["checks"] if c["name"] == "DKIM")["record"]
        assert len(copies) == 1
        assert "Show full" not in copies[0]
        assert copies[0].replace("\n", "").startswith(record.replace("\n", "")[:40])
        assert _state(page, DKIM)["cardOpen"]
        assert not errors
    finally:
        ctx.close()


def test_rebuilt_card_gets_a_working_toggle(browser, fixture_result):
    data = copy.deepcopy(fixture_result)
    card = copy.deepcopy(next(c for c in data["checks"] if c["name"] == "Certificate Transparency"))
    card.update(status="pass", pill_label="Pass", verdict="No unexpected certificates",
                record=" ".join(f"crt-{i:03d}.doc48.test issued by Example CA" for i in range(40)))
    ctx, page, errors = _page(browser, "dark", 1280)
    page.route("**/api/ct*", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(card)))
    try:
        _render(page, data)
        page.evaluate("setCardExpanded(document.querySelector('%s'), true)" % CT)
        page.evaluate("retryCt(lastAuditData, false)")
        page.wait_for_selector(CT + " [data-toggle-clamp]:not([hidden])")
        s = _state(page, CT)
        assert s["clamped"] and s["controls"] == s["id"]
        page.click(CT + " [data-toggle-clamp]")
        assert _state(page, CT)["expanded"] == "true"
        assert not errors
    finally:
        ctx.close()


def test_phone_width_toggle_is_a_44px_target(browser, fixture_result):
    ctx, page, errors = _page(browser, "light", 375)
    try:
        _render(page, fixture_result)
        _open(page, DKIM)
        s = _state(page, DKIM)
        assert not s["hidden"] and s["btnHeight"] >= 44
        assert not errors
    finally:
        ctx.close()


def test_print_shows_the_whole_record_and_no_toggle(browser, fixture_result):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, fixture_result)
        _open(page, DKIM)
        page.emulate_media(media="print")
        shown = page.evaluate("""sel => {
            const card = document.querySelector(sel);
            const text = card.querySelector('.record-text');
            return {btn: getComputedStyle(card.querySelector('[data-toggle-clamp]')).display,
                    overflow: getComputedStyle(text).overflow,
                    full: text.scrollHeight <= text.clientHeight + 1 || getComputedStyle(text).display === 'inline'};
        }""", DKIM)
        assert shown["btn"] == "none"
        assert shown["overflow"] == "visible" and shown["full"]
        assert not errors
    finally:
        ctx.close()
