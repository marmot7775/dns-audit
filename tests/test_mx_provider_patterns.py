"""MX provider fingerprints credit only hosts the provider runs.

A provider match changes the verdict: the single-MX warning is waived with
"Major providers like X handle redundancy internally". Three patterns matched
names the provider does not run as a mail service: any amazonaws.com name
(an EC2 instance's public DNS name is one self-run server, not Amazon SES),
any name with ".hostinger." in the middle, and any cloudflare.net name.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import FakeZone  # noqa: E402
from mx_check import _detect_provider  # noqa: E402

D = "t.test"


@pytest.mark.parametrize("host", [
    "ec2-192-0-2-7.compute-1.amazonaws.com",
    "ec2-192-0-2-7.eu-west-1.compute.amazonaws.com",
    "mybucket.s3.amazonaws.com",
    "mx.hostinger.evil.test",
    "mail.customer.cloudflare.net",
    "ip-192-0-2-7.ip.secureserver.net",
    "aspmx.l.google.com.evil.test",
])
def test_names_a_provider_does_not_run_get_no_label(host):
    assert _detect_provider(host) is None


@pytest.mark.parametrize("host, provider", [
    ("inbound-smtp.us-east-1.amazonaws.com", "Amazon SES"),
    ("inbound-smtp.eu-west-1.amazonaws.com.", "Amazon SES"),
    ("mx1.hostinger.com", "Hostinger"),
    ("mx2.hostinger.in", "Hostinger"),
    ("mx1.hostinger.co.uk", "Hostinger"),
    ("route1.mx.cloudflare.net", "Cloudflare Email Routing"),
    ("smtp.secureserver.net", "GoDaddy"),
    ("mailstore1.europe.secureserver.net", "GoDaddy"),
    ("aspmx.l.google.com", "Google Workspace"),
])
def test_real_provider_hosts_keep_their_label(host, provider):
    assert _detect_provider(host) == provider


@pytest.mark.parametrize("host", [
    "ec2-192-0-2-7.compute-1.amazonaws.com",
    "mx.hostinger.evil.test",
    "mail.customer.cloudflare.net",
])
def test_single_self_run_mx_keeps_the_single_mx_warning(audit, host):
    zone = FakeZone({
        D: {"MX": [(10, host)], "TXT": ["v=spf1 mx -all"], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]},
        host: {"A": ["203.0.113.7"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:r@{D}"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    })
    result = audit(zone, D, scope="senders")
    card = next(c for c in result["checks"] if c["name"] == "MX Records")

    assert card["status"] == "warn"
    assert card["verdict"] == "Single MX host"
    assert "handle redundancy internally" not in card["explanation"]
    assert not card.get("providers")
