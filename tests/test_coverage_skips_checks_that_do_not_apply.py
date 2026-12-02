"""Protocol coverage counts only the checks that apply to the domain.

example.com publishes a null MX, a null SPF record and p=reject. Five of the
nine cards say "Does not apply" (DKIM, MTA-STS, TLS-RPT, BIMI, DANE), yet
the ring read 3/9 on 2026-11-28, as if the domain had six gaps to close.
A check that does not apply leaves the denominator, the same way a lookup
that never completed does.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_verdict_names_broken_records import _zone  # noqa: E402

PROTOCOLS = ("DMARC", "SPF", "DKIM", "MTA-STS", "TLS-RPT", "DANE", "DNSSEC", "BIMI", "CAA")


def test_null_mail_domain_counts_only_checks_that_apply(audit):
    domain = "no-mail.test"
    result = audit(_zone("v=DMARC1; p=reject; sp=reject", "v=spf1 -all",
                         domain=domain, null_mx=True), domain)

    cards = {c["name"]: c for c in result["checks"] if c["name"] in PROTOCOLS}
    applies = [n for n, c in cards.items()
               if c["status"] != "unavailable" and c.get("pill_label") != "Does not apply"]
    not_applicable = [n for n, c in cards.items() if c.get("pill_label") == "Does not apply"]
    assert not_applicable, "the fixture should waive the mail checks"

    pc = result["executive_summary"]["protocol_coverage"]
    assert pc["total"] == len(applies)
    assert pc["configured"] == sum(1 for n in applies if cards[n].get("configured"))
