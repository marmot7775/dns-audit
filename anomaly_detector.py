"""
anomaly_detector.py -- cross-check anomaly detection for DNS security audits.

Examines raw audit results across multiple checks to surface patterns that no
single check can catch on its own. Results appear in the "What's Unusual?"
section of the audit report.
"""

from typing import List, Optional

from dkim_formatter import _is_ed25519


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}


def _dmarc_tag(record: Optional[str], tag: str) -> str:
    """One tag's value from a DMARC record, lowercased; empty when absent."""
    for part in (record or "").split(";"):
        key, _, value = part.partition("=")
        if key.strip().lower() == tag:
            return value.strip().lower()
    return ""


def detect_anomalies(raw_results: dict, has_mx: bool, is_defensive: bool = False, tree_walk: Optional[dict] = None) -> list:
    """
    Detect cross-check anomalies from raw audit results.

    Args:
        raw_results: Raw output dict from the audit engine, keyed by check name.
        has_mx: Whether the domain has MX records.
        is_defensive: Whether the domain is a non-mail domain with defensive DNS.
        tree_walk: Tree walk result for inherited DMARC policy detection.

    Returns:
        List of anomaly dicts sorted by severity (critical, high, medium).
        Each dict has keys: title, description, severity, recommendation.
    """
    anomalies: List[dict] = []

    # Defensive DNS domains (SPF -all, DMARC reject, no mail) are intentionally
    # configured to not send or receive email. Email-related anomalies do not apply.
    if is_defensive:
        # Only check non-email anomalies (nameservers, DNSSEC)
        for anomaly in (
            _single_nameserver_anomaly(raw_results.get("nameservers") or {}, mail=False),
            _dnssec_chain_anomaly(raw_results.get("dnssec") or {}),
        ):
            if anomaly:
                anomalies.append(anomaly)
        anomalies.sort(key=lambda a: _SEVERITY_ORDER.get(a.get("severity") or "medium", 2))
        return anomalies

    dmarc = raw_results.get("dmarc") or {}
    spf = raw_results.get("spf") or {}
    dkim = raw_results.get("dkim") or {}
    mta_sts = raw_results.get("mta_sts") or {}
    tls_rpt = raw_results.get("tls_rpt") or {}
    bimi = raw_results.get("bimi") or {}
    nameservers_raw = raw_results.get("nameservers") or {}
    dnssec = raw_results.get("dnssec") or {}
    # The audited domain, for fix text that would otherwise print a placeholder.
    domain = dmarc.get("domain") or spf.get("domain") or raw_results.get("domain") or ""

    # Determine effective DMARC policy, including inherited from org domain
    _dmarc_inherited = not dmarc.get("record") and dmarc.get("is_subdomain") and dmarc.get("inherited_policy")
    if _dmarc_inherited:
        dmarc_policy = dmarc["inherited_policy"].lower()
    else:
        dmarc_policy = (dmarc.get("policy") or "").lower()
    dmarc_enforced = dmarc_policy in ("quarantine", "reject")
    dmarc_present = bool(dmarc.get("record") or dmarc.get("policy") or _dmarc_inherited)

    # 1. DMARC enforcement without SPF
    # spf.get("status") == "unavailable" means the SPF lookup did not
    # complete, so an empty record field says nothing about the domain.
    #
    # Not on a name with no MX: the SPF plan row already tells it to publish
    # null SPF, and this used to tell the same name to publish
    # "v=spf1 include:your-esp.com ~all" beside it. And "SPF alignment can
    # never pass" is only true under aspf=s. With relaxed alignment an
    # envelope sender at another name under the same organizational domain
    # aligns (RFC 7489 section 3.1.2), so mail.github.com can pass on a
    # github.com MAIL FROM.
    if dmarc_present and dmarc_enforced and has_mx and spf.get("status") != "unavailable":
        spf_record = spf.get("record") or spf.get("raw_record")
        if not spf_record:
            _aspf = _dmarc_tag(dmarc.get("record") or dmarc.get("inherited_record"), "aspf")
            if _aspf == "s":
                description = (
                    "DMARC is set to {} but no SPF record was found, and aspf=s requires "
                    "the envelope sender to be this exact name. SPF alignment cannot pass, "
                    "so every message relies on DKIM to satisfy DMARC."
                ).format(dmarc_policy)
            else:
                description = (
                    "DMARC is set to {} but no SPF record was found. Mail that uses this "
                    "name as the envelope sender gets no SPF result, so it relies on DKIM, "
                    "or on an envelope sender elsewhere under the organizational domain, "
                    "which relaxed alignment accepts."
                ).format(dmarc_policy)
            anomalies.append({
                "title": "DMARC enforcement without SPF",
                "description": description,
                "severity": "high",
                "recommendation": (
                    "Publish an SPF record (e.g. \"v=spf1 include:your-esp.com ~all\") "
                    "so that SPF alignment is available as a second DMARC pass mechanism."
                ),
            })

    # 2. DKIM anomaly: only flag when DKIM keys ARE found but have issues.
    # Not detecting keys is not an anomaly -- DKIM selectors are not publicly
    # enumerable, so absence from our test list means nothing.
    if dmarc_present and dmarc_enforced and has_mx:
        pass  # DKIM absence is not an anomaly: selectors are not publicly enumerable

    # 3. (removed) SPF near the lookup limit. The plan row covers it, and a
    # count near the limit is not unusual, so it is not an anomaly.

    # 4. MTA-STS without TLS-RPT
    if mta_sts:
        mta_sts_txt = mta_sts.get("txt_record") or mta_sts.get("record")
        tls_rpt_record = tls_rpt.get("record") or tls_rpt.get("txt_record")
        # An unread TLS-RPT lookup says nothing about whether one exists.
        # The text follows the policy mode (RFC 8461 section 5): only
        # enforce refuses delivery, testing delivers anyway and exists to
        # collect reports, none is no policy at all. With no mode read (the
        # policy file could not be fetched or parsed) nothing is claimed.
        _sts_mode = mta_sts.get("policy_mode")
        _recommendation = (
            "Add a TLS-RPT record (_smtp._tls.<domain> TXT "
            f"\"v=TLSRPTv1; rua=mailto:tls-reports@{domain}\") "
            "so that sending servers can report TLS negotiation failures."
        )
        if (mta_sts_txt and not tls_rpt_record
                and tls_rpt.get("status") != "unavailable"
                and _sts_mode == "enforce"):
            anomalies.append({
                "title": "MTA-STS configured without TLS-RPT",
                "description": (
                    "MTA-STS enforces TLS for inbound delivery, but without TLS-RPT "
                    "you have no visibility into failures. If a sending server cannot "
                    "establish TLS, delivery fails and you will not know unless senders report it."
                ),
                "severity": "medium",
                "recommendation": _recommendation,
            })
        elif (mta_sts_txt and not tls_rpt_record
                and tls_rpt.get("status") != "unavailable"
                and _sts_mode == "testing"):
            anomalies.append({
                "title": "MTA-STS in testing mode without TLS-RPT",
                "description": (
                    "MTA-STS testing mode exists to collect reports: mail that fails "
                    "the policy is delivered anyway, and senders report the failure "
                    "through TLS-RPT. With no TLS-RPT record no reports arrive, so "
                    "the test tells you nothing about whether enforce mode is safe."
                ),
                "severity": "medium",
                "recommendation": _recommendation,
            })

    # 5. BIMI without strong DMARC
    if bimi:
        bimi_record = bimi.get("record") or bimi.get("txt_record")
        # Not when the DMARC policy was never read: an unavailable lookup
        # leaves the policy empty, which is not p=none.
        dmarc_unread = (dmarc.get("status") == "unavailable"
                        or dmarc.get("inheritance_lookup_failed"))
        if bimi_record and not dmarc_enforced and not dmarc_unread:
            anomalies.append({
                "title": "BIMI record without DMARC enforcement",
                "description": (
                    "A BIMI record is published but DMARC policy is \"{}\", "
                    "not quarantine or reject. Mail clients will not display the "
                    "BIMI logo because DMARC enforcement is required."
                ).format(dmarc_policy or "none"),
                # Medium at most. The logo does not display, which is the
                # cost, and no security property is weakened by it.
                "severity": "medium",
                "recommendation": (
                    "Set DMARC policy to at least quarantine (p=quarantine) "
                    "before expecting mail clients to honour the BIMI logo."
                ),
            })

    # 6. Mixed DKIM key strengths
    if dkim:
        found_selectors = dkim.get("found_selectors") or []
        key_bits = []
        for k in found_selectors:
            # An Ed25519 key is 256 bits by definition and is not weak. The
            # comparison below is an RSA modulus threshold, so a key type
            # that is not RSA has no business in the set at all.
            if _is_ed25519(k, k.get("key_analysis") or {}):
                continue
            bits = k.get("key_size") or k.get("key_bits") or k.get("bits")
            if bits is not None:
                try:
                    key_bits.append(int(bits))
                except (TypeError, ValueError):
                    pass
        if key_bits:
            strong = [b for b in key_bits if b >= 2048]
            weak = [b for b in key_bits if 0 < b < 2048]
            if strong and weak:
                anomalies.append({
                    "title": "Mixed DKIM key strengths",
                    "description": (
                        "Some DKIM selectors use 2048-bit (or larger) keys while "
                        "others use {}-bit keys. Weak selectors undermine the "
                        "security of your DKIM setup."
                    ).format(min(weak)),
                    "severity": "medium",
                    "recommendation": (
                        "Rotate all DKIM keys to 2048-bit RSA (or Ed25519) and "
                        "retire any selectors with keys smaller than 2048 bits."
                    ),
                })

    # 7. Single nameserver
    anomaly = _single_nameserver_anomaly(nameservers_raw, mail=True)
    if anomaly:
        anomalies.append(anomaly)

    # 8. Parked domain with MX
    if has_mx and dmarc_present:
        spf_record = spf.get("record") or spf.get("raw_record") or ""
        spf_is_null = "v=spf1 -all" in spf_record or spf_record.strip() == "v=spf1 -all"

        found_selectors = dkim.get("found_selectors") or []
        no_dkim = not found_selectors

        if dmarc_policy == "reject" and no_dkim and spf_is_null:
            anomalies.append({
                "title": "Parked domain with live MX records",
                "description": (
                    "The domain is configured to reject all mail (null SPF, "
                    "no DKIM, DMARC reject) but still has MX records pointing "
                    "somewhere. This is a potential misconfiguration or "
                    "subdomain takeover risk."
                ),
                "severity": "medium",
                "recommendation": (
                    "Remove the MX records if this domain does not receive "
                    "mail, or verify that the MX targets are under your control "
                    "and that the security policy is intentional."
                ),
            })

    # 9. DMARC reporting to unauthorized destinations
    if dmarc_present:
        report_destinations = dmarc.get("report_destinations") or []
        unauthorized = [
            d for d in report_destinations
            if isinstance(d, dict) and d.get("authorized") is False
        ]
        if unauthorized:
            dest_list = ", ".join(
                d.get("address") or d.get("email") or "unknown"
                for d in unauthorized
            )
            anomalies.append({
                "title": "DMARC reports sent to unauthorized destinations",
                "description": (
                    "DMARC aggregate or forensic reports are addressed to {} "
                    "that {} not published the required "
                    "authorization record: {}. Those reports will be silently "
                    "dropped by compliant receivers."
                ).format("destinations" if len(unauthorized) != 1 else "a destination",
                         "have" if len(unauthorized) != 1 else "has", dest_list),
                # Medium, like the other amber findings: receivers still
                # apply the record and only the reports are lost, and the
                # DMARC card grades it warn since 2026-10-25.
                "severity": "medium",
                "recommendation": (
                    "For each third-party report address, the destination domain "
                    "must publish a TXT record at "
                    f"{domain}._report._dmarc.<destination-domain> "
                    "containing \"v=DMARC1\" to authorize receipt."
                ),
            })

    # 10. DNSSEC broken chain
    anomaly = _dnssec_chain_anomaly(dnssec)
    if anomaly:
        anomalies.append(anomaly)

    anomalies.sort(key=lambda a: _SEVERITY_ORDER.get(a.get("severity") or "medium", 2))
    return anomalies


def _single_nameserver_anomaly(nameservers_raw: dict, mail: bool) -> Optional[dict]:
    """One nameserver is a single point of failure for the whole domain.

    mail names mail delivery among what goes offline; a defensive domain
    receives none, so its text leaves it out.
    """
    if not nameservers_raw:
        return None
    ns_count = nameservers_raw.get("ns_count", 0)
    nameservers = nameservers_raw.get("nameservers") or []
    if not (ns_count == 1 or (isinstance(nameservers, list) and len(nameservers) == 1)):
        return None
    affected = (
        "including mail delivery, web, and all DNS-dependent services."
        if mail else "including web and all DNS-dependent services."
    )
    return {
        "title": "Single nameserver",
        "description": (
            "Only one nameserver was found. If it becomes unreachable, "
            "the entire domain goes offline, " + affected
        ),
        "severity": "high",
        "recommendation": (
            "Add at least one secondary nameserver on a different "
            "network and provider to eliminate this single point of "
            "failure."
        ),
    }


def _dnssec_chain_anomaly(dnssec: dict) -> Optional[dict]:
    """DNSKEY published while the DS at the parent does not match it."""
    if not dnssec:
        return None
    has_dnskey = bool(dnssec.get("has_dnssec") or dnssec.get("has_dnskey"))
    if not (has_dnskey and dnssec.get("chain_valid") is False):
        return None
    return {
        "title": "DNSSEC chain broken",
        "description": (
            "DNSKEY records are published but the DS record at the "
            "parent zone does not match, breaking the DNSSEC chain of "
            "trust. DNSSEC-validating resolvers will return SERVFAIL "
            "for all queries to this domain."
        ),
        "severity": "critical",
        "recommendation": (
            "Update the DS record at your domain registrar to match "
            "the current DNSKEY, or disable DNSSEC at the registrar "
            "until the mismatch is resolved."
        ),
    }
