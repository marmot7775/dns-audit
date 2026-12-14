"""A name that is a CNAME to a target that does not exist is not a typo.

The resolver answers NXDOMAIN for it, because the lookup follows the alias
and the target is gone. The preflight said "This domain does not exist in
DNS. Verify the spelling and try again." about a name that is published.
It still refuses, since nothing can be read there, and now says why.
"""
import os
import sys

import dns.message
import dns.name
import dns.resolver

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import server

ALIAS = "members.example.test"
TARGET = "gone.host.example.net"


def _nxdomain(qname, answer_lines=""):
    response = dns.message.from_text(
        f"id 1\nopcode QUERY\nrcode NXDOMAIN\nflags QR RD RA\n"
        f";QUESTION\n{qname}. IN SOA\n;ANSWER\n{answer_lines}")
    name = dns.name.from_text(qname)
    return dns.resolver.NXDOMAIN(qnames=[name], responses={name: response})


def _raises(monkeypatch, exc):
    def _resolve(self, *args, **kwargs):
        raise exc
    # On the class, as tests/test_pdf_refuses_nonexistent_domains.py does: a
    # patch on the instance is restored as an instance attribute, which then
    # hides every later patch of the class.
    monkeypatch.setattr(server._preflight_resolver.__class__, "resolve", _resolve,
                        raising=False)


def test_a_dangling_alias_is_named_as_one(monkeypatch):
    _raises(monkeypatch, _nxdomain(ALIAS, f"{ALIAS}. 300 IN CNAME {TARGET}.\n"))
    err = server._preflight_dns_check(ALIAS)
    assert err["error"] == "domain_not_found"
    assert f"'{ALIAS}' is an alias (CNAME) for '{TARGET}'" in err["error_message"]
    assert "Verify the spelling" not in err["error_message"]


def test_a_name_that_is_not_published_keeps_the_spelling_message(monkeypatch):
    _raises(monkeypatch, _nxdomain(ALIAS))
    err = server._preflight_dns_check(ALIAS)
    assert err["error_message"] == (
        "This domain does not exist in DNS. Verify the spelling and try again.")


def test_an_nxdomain_with_no_responses_keeps_the_spelling_message(monkeypatch):
    _raises(monkeypatch, dns.resolver.NXDOMAIN())
    err = server._preflight_dns_check(ALIAS)
    assert "Verify the spelling" in err["error_message"]
