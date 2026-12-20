"""Every resolver the audit asks is named where the domain's destinations are listed.

AUDIT_NAMESERVERS sets the plain resolver only. The DNSSEC check always asks
fixed validating public resolvers, and its broken-signature probe asks two
servers directly, whatever the setting says. The README (outbound line and
env table), the startup log line and the privacy page name them all, and the
privacy page also names the queries sent straight to the domain's own
nameservers and to its parent zone's.
"""
import os
import re

import audit_engine
import dns_tools

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        return re.sub(r"\s+", " ", f.read())


FIXED = sorted(set(dns_tools._DNSSEC_NAMESERVERS) | set(audit_engine.DNSSEC_PROBE_NAMESERVERS))


def test_the_probe_uses_the_named_constants():
    assert audit_engine.DNSSEC_PROBE_NAMESERVERS == ("9.9.9.9", "8.8.4.4")


def test_the_readme_outbound_line_names_every_fixed_resolver():
    readme = _read("README.md")
    with open(os.path.join(REPO, "README.md"), encoding="utf-8") as f:
        outbound = next(ln for ln in f if "Outbound traffic is DNS" in ln)
    for ip in FIXED:
        assert ip in outbound, ip
    row = next(ln for ln in readme.split("|") if "The nameservers the audit queries" in ln)
    assert "DNSSEC" in row


def test_the_privacy_page_names_every_fixed_resolver_and_the_direct_queries():
    text = _read("static", "privacy.html")
    for ip in FIXED:
        assert ip in text, ip
    assert "own nameservers" in text
    assert "parent zone" in text


def test_the_startup_line_names_the_fixed_resolvers():
    source = _read("server.py")
    assert "DNSSEC_PROBE_NAMESERVERS" in source and "_DNSSEC_NAMESERVERS" in source
