"""The common questions show on a first visit and step aside under a result;
the guides stay, as cards, below the result."""
import test_ui_consistency_a11y as ui

_page, _render = ui._page, ui._render
browser = ui.browser
fixture_result = ui.fixture_result


def test_faq_shows_first_and_hides_under_a_result(browser, fixture_result):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        assert page.is_visible(".home-faq") and page.is_visible(".home-sample")
        _render(page, fixture_result, open_checks=False)
        assert not page.is_visible(".home-faq")
        assert not page.is_visible(".home-sample")
        assert page.is_visible(".home-guides")
        page.evaluate("hideResults()")
        assert page.is_visible(".home-faq")
        assert not errors
    finally:
        ctx.close()


def test_each_guide_card_is_one_44px_target(browser):
    ctx, page, errors = _page(browser, "light", 390)
    try:
        cards = []
        for card in page.locator(".guide-card").all():
            card.scroll_into_view_if_needed()
            page.wait_for_timeout(250)  # the page scrolls smoothly
            cards.append(card.evaluate("""c => {
                const r = c.getBoundingClientRect();
                return {h: r.height, hitsLink: document.elementFromPoint(r.right - 8, r.bottom - 8) === c.querySelector('a')};
            }"""))
        assert len(cards) == 7
        assert all(c["h"] >= 44 and c["hitsLink"] for c in cards)
        assert not errors
    finally:
        ctx.close()
