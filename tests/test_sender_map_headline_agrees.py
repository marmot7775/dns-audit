"""The headline and the closing note agree with the Sender Map.

On Who sends as you the map can show services that need setup (a required
DKIM record missing) while no card fails and the plan is empty. The headline
then ended "Nothing to fix." and the page closed with "No problems found in
this domain's DNS", right around a map whose legend said "Needs setup".
"""
import copy

from test_sender_map_visual import MAP, _item, _page, _render, _svc, browser, senders_data  # noqa: F401


def _quiet(data, sendermap=MAP):
    """Every card passing and nothing in the plan: only the map has work."""
    d = copy.deepcopy(data)
    for c in d["checks"]:
        c["status"] = "pass"
    d["security_roadmap"]["items"] = []
    d["security_roadmap"].pop("change_set", None)
    d["defensive_dns"] = False
    d["defensive_signals"] = []
    d["sendermap"] = copy.deepcopy(sendermap)
    return d


READ = """() => {
    const note = document.getElementById('results-contact-note');
    return {subline: (document.querySelector('#executive-summary .es-subline') || {}).textContent || '',
            jumps: [...document.querySelectorAll('#executive-summary [data-smap-jump]')].map(b => b.textContent),
            note: note.classList.contains('is-hidden') ? '' : note.textContent,
            legend: document.querySelector('.smap-legend').textContent};
}"""


def test_headline_counts_the_services_that_need_setup(browser, senders_data):  # noqa: F811
    two = copy.deepcopy(MAP)
    two["services"].append(_svc("SendGrid", "Configured", "sender", [],
                                [_item("dkim", "required", "missing", "CNAME at s1._domainkey.doc44.test")]))
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, _quiet(senders_data, two), open_checks=False)
        m = page.evaluate(READ)
        assert "Needs setup (2)" in m["legend"]
        assert "Nothing to fix" not in m["subline"], m
        assert "2 services need setup" in m["jumps"], m
        assert "No problems found" not in m["note"], m
        assert "If you'd like help with these changes" in m["note"], m
        assert not errors, errors
    finally:
        ctx.close()


def test_the_count_opens_the_first_service_that_needs_setup(browser, senders_data):  # noqa: F811
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, _quiet(senders_data), open_checks=False)
        # The MAP fixture also has one risk on Mailchimp's own record and one
        # warning no service claims.
        jumps = page.evaluate(READ)["jumps"]
        assert jumps[0] == "1 service needs setup", jumps
        page.click(".smap-node:has-text('Google Workspace')")
        page.click("#executive-summary [data-smap-jump='missing']")
        assert page.get_attribute(".smap-node:has-text('Mailchimp')", "aria-pressed") == "true"
        assert "Mailchimp" in page.text_content("#smap-detail")
        assert not errors, errors
    finally:
        ctx.close()


def test_a_map_with_nothing_to_do_still_says_nothing_to_fix(browser, senders_data):  # noqa: F811
    done = copy.deepcopy(MAP)
    done["findings"] = []
    done["services"] = [s for s in done["services"] if s["name"] != "Mailchimp"]
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, _quiet(senders_data, done), open_checks=False)
        m = page.evaluate(READ)
        assert "Nothing to fix." in m["subline"] and m["jumps"] == [], m
        assert "No problems found in this domain's DNS." in m["note"], m
    finally:
        ctx.close()


def test_other_scopes_do_not_count_a_map_they_do_not_draw(browser, senders_data):  # noqa: F811
    d = _quiet(senders_data)
    d["scope"] = "deliverability"
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, d, open_checks=False)
        assert page.query_selector("#executive-summary [data-smap-jump]") is None
        assert "Nothing to fix." in page.text_content("#executive-summary .es-subline")
    finally:
        ctx.close()
