"""Three controls that were under the 44px touch target on a phone.

CLAUDE.md: all touch targets 44px minimum on mobile. The Share menu's
options were 37px tall, the error card's Try Again button 33px, and the
stepper's "my reports show every sender passing" checkbox is 24px itself;
its label wraps it and is the 44px target, which the last test pins.
"""
import pytest

import test_ui_consistency_a11y as ui

_page, _render = ui._page, ui._render
browser = ui.browser
fixture_result = ui.fixture_result

BOX = "sel => [...document.querySelectorAll(sel)].map(e => { const r = e.getBoundingClientRect(); return [r.width, r.height]; })"


@pytest.mark.parametrize("width", [320, 390])
def test_share_menu_options_are_44px_tall(browser, fixture_result, width):
    ctx, page, errors = _page(browser, "dark", width)
    try:
        _render(page, fixture_result, open_checks=False)
        page.click("#share-btn")
        page.wait_for_selector("#share-dropdown .share-option", state="visible")
        boxes = page.evaluate(BOX, "#share-dropdown .share-option")
        assert len(boxes) == 4
        assert all(round(h, 1) >= 44 for _w, h in boxes), boxes
        assert errors == []
    finally:
        ctx.close()


@pytest.mark.parametrize("width", [320, 390])
def test_error_card_try_again_is_44px_tall(browser, width):
    ctx, page, errors = _page(browser, "dark", width)
    try:
        page.evaluate("showError('The DNS servers returned an error.')")
        boxes = page.evaluate(BOX, "#retry-btn")
        assert boxes and boxes[0][1] >= 44 and boxes[0][0] >= 44, boxes
    finally:
        ctx.close()


@pytest.mark.parametrize("width", [320, 390])
def test_stepper_confirm_box_has_a_44px_target(browser, fixture_result, width):
    ctx, page, errors = _page(browser, "dark", width)
    try:
        _render(page, fixture_result, open_checks=False)
        page.wait_for_selector("[data-rtc-confirm]", state="visible")
        # The label is the target: it wraps the box, so a tap anywhere on it
        # ticks the box.
        m = page.evaluate("""() => {
            const box = document.querySelector('[data-rtc-confirm]');
            const label = box.closest('label');
            label.scrollIntoView({block: 'center', behavior: 'instant'});
            const r = label.getBoundingClientRect(), b = box.getBoundingClientRect();
            // 22px above and below the middle of the box still lands on the label.
            const cx = b.left + b.width / 2, cy = b.top + b.height / 2;
            const hits = [-21, 21].map(dy => label.contains(document.elementFromPoint(cx, cy + dy)));
            return {height: r.height, width: r.width, hits};
        }""")
        assert m["height"] >= 44 and m["width"] >= 44, m
        assert m["hits"] == [True, True], m
        page.click(".rtc-confirm span")
        assert page.is_checked("[data-rtc-confirm]")
    finally:
        ctx.close()
