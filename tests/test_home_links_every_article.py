"""The home page links to every article.

Search Console listed two articles as crawled but not indexed while the
home page, the strongest page on the site, linked to none of them. A new
article left off the home page fails here.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from server import _SITE_PAGES

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


def _guides():
    with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f:
        page = f.read()
    section = re.search(r'<section class="home-guides"[^>]*>(.*?)</section>', page, re.S)
    assert section, "home page has no guides section"
    return set(re.findall(r'href="(/articles/[^"]+)"', section.group(1)))


def test_home_page_links_every_article():
    articles = {p["loc"] for p in _SITE_PAGES
                if p["loc"].startswith("/articles/") and p["loc"] != "/articles/"}
    assert articles
    assert _guides() == articles


def test_guides_come_after_the_faq():
    with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f:
        page = f.read()
    main = page[page.index("<main"):page.index("</main>")]
    assert main.index('class="home-faq"') < main.index('class="home-guides"')
