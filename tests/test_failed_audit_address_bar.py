"""After a failed audit the address bar names the domain on screen.

README: the address bar carries the domain, scope and DKIM selector of the
result on screen. An audit that failed left the previous domain's link in
place, so a reload or a copied link showed another domain's result under
the error for this one.
"""
import json

import test_ui_consistency_a11y as ui

_page = ui._page
browser = ui.browser
fixture_result = ui.fixture_result


def _stream(result_for):
    """Answer /api/audit/stream from a dict of domain -> result or error text."""
    from urllib.parse import parse_qs, urlparse

    seen = []

    def handler(route):
        q = parse_qs(urlparse(route.request.url).query)
        domain = q["domain"][0]
        seen.append({k: v[0] for k, v in q.items()})
        answer = result_for[domain]
        msg = {"error": answer} if isinstance(answer, str) else {"done": True, "result": answer}
        route.fulfill(status=200, content_type="text/event-stream", body=f"data: {json.dumps(msg)}\n\n")

    return handler, seen


def test_failed_audit_puts_its_own_domain_in_the_address_bar(browser, fixture_result):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        handler, _seen = _stream({
            "doc48.test": fixture_result,
            "servfail.test": "The DNS servers for 'servfail.test' returned an error (SERVFAIL or REFUSED)",
        })
        page.route("**/api/audit/stream*", handler)
        page.fill("#domain-input", "doc48.test")
        page.press("#domain-input", "Enter")
        page.wait_for_function("new URLSearchParams(location.search).get('d') === 'doc48.test'")
        assert "doc48.test" in page.title()

        page.fill("#domain-input", "servfail.test")
        page.press("#domain-input", "Enter")
        page.wait_for_selector(".error-title")
        assert "servfail.test" in page.text_content(".error-message")
        url = page.evaluate("Object.fromEntries(new URLSearchParams(location.search))")
        assert url.get("d") == "servfail.test", url
        assert "doc48.test" not in page.url
        assert "doc48.test" not in page.title()
    finally:
        ctx.close()


def test_failed_first_audit_from_a_link_keeps_the_link(browser):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        handler, seen = _stream({"servfail.test": "The DNS servers returned an error."})
        page.route("**/api/audit/stream*", handler)
        page.goto("http://dns-audit.test/?d=servfail.test&scope=senders")
        page.wait_for_selector(".error-title")
        url = page.evaluate("Object.fromEntries(new URLSearchParams(location.search))")
        assert url == {"d": "servfail.test", "scope": "senders"}, url
        assert seen[-1].get("scope") == "senders"
    finally:
        ctx.close()
