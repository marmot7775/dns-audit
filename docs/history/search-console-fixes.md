# Search Console fixes

Source: Google Search Console, page indexing report for dns-audit.com,
Dec 16, 2026. Written and applied against main at 5dee453.

1. /articles/dnssec and /articles/dane were Crawled, currently not
   indexed. The home page linked to no article directly. Added a Guides
   section after the FAQ linking all seven articles, kept out of the FAQ
   so the FAQPage JSON-LD test still holds, and out of the shared footer.
   tests/test_home_links_every_article.py fails if an article in
   _SITE_PAGES is missing from it.
2. /SECURITY.md answered 404; an old home page and a Product Hunt listing
   linked it. It now 301s to /security.
