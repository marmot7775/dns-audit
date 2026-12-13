"""
DKIM key record parsing and key strength analysis.

parse_dkim_tags() is the one parser for a key record. analyze_dkim_key_strength()
grades a selector's key for audit_engine, result_transformer and
spf_intelligence; dkim_record_problems() reads the tags that change what a
receiver does with the key.
"""

from typing import Any, Dict, List, Optional, Tuple
import base64
import re

# RFC 8463 section 3: the Ed25519 public key is 32 raw bytes. Some generators
# publish the 44-byte DER SubjectPublicKeyInfo wrapper around it instead.
ED25519_RAW_LEN = 32
ED25519_SPKI_LEN = 44

# The SPKI wrapper is a fixed 12-byte header, so it is checked rather than
# assumed from the length. Any 32 bytes is a well-formed raw Ed25519 point and
# there is nothing further to verify without curve arithmetic, but 44 bytes is
# a structured encoding, and accepting the length alone graded 44 bytes of
# zeroes as a healthy 256-bit key. That is the same defect this branch was
# hardened for once already: a length, like a k= tag, is a claim about what
# follows.
#
#   30 2a                 SEQUENCE, 42 bytes
#      30 05              SEQUENCE, 5 bytes (AlgorithmIdentifier)
#         06 03 2b 65 70  OID 1.3.101.112, id-Ed25519 (RFC 8410 section 3)
#      03 21 00           BIT STRING, 33 bytes, 0 unused
#         <32 key bytes>
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _decode_rsa_key_bits(b64_data: str) -> Optional[int]:
    """Decode an RSA SubjectPublicKeyInfo DER blob and return the modulus bit length.

    Every declared ASN.1 length is checked against the bytes actually
    present. A DER length header is a claim, not a guarantee: a TXT value
    truncated by a DNS provider still carries the original header, so
    trusting mod_len alone reports a 60-character fragment of a 2048-bit key
    as a healthy 2048-bit key while every signature it made fails.
    """
    try:
        raw = base64.b64decode(b64_data)
    except Exception:
        return None

    try:
        if raw[0] != 0x30:
            return None
        idx = 1
        idx, _ = _asn1_length(raw, idx)

        # Skip algorithm identifier SEQUENCE
        if raw[idx] != 0x30:
            return None
        idx += 1
        idx, algo_len = _asn1_length(raw, idx)
        if idx + algo_len > len(raw):
            return None
        idx += algo_len

        # BIT STRING
        if raw[idx] != 0x03:
            return None
        idx += 1
        idx, bs_len = _asn1_length(raw, idx)
        if idx + bs_len > len(raw):
            return None
        idx += 1  # skip unused-bits byte

        # Inner SEQUENCE
        if raw[idx] != 0x30:
            return None
        idx += 1
        idx, seq_len = _asn1_length(raw, idx)
        if idx + seq_len > len(raw):
            return None

        # First INTEGER = modulus
        if raw[idx] != 0x02:
            return None
        idx += 1
        idx, mod_len = _asn1_length(raw, idx)
        if idx + mod_len > len(raw):
            return None

        # Leading zero byte for positive integers
        if raw[idx] == 0x00:
            mod_len -= 1

        if mod_len <= 0:
            return None

        return mod_len * 8
    except (IndexError, ValueError):
        return None


def _asn1_length(data: bytes, idx: int) -> Tuple[int, int]:
    if idx >= len(data):
        raise ValueError("Truncated ASN.1 data")
    b = data[idx]
    if b < 0x80:
        return idx + 1, b
    num_bytes = b & 0x7F
    if idx + 1 + num_bytes > len(data):
        raise ValueError("Truncated ASN.1 length")
    length = int.from_bytes(data[idx + 1: idx + 1 + num_bytes], "big")
    return idx + 1 + num_bytes, length


def parse_dkim_tags(dkim_record: str) -> List[Tuple[str, str]]:
    """The key record as an ordered list of (tag, value) pairs.

    The one parser for a DKIM key record. Split on ';' and then on the first
    '=', per RFC 6376 section 3.2. Order and repeats are kept, because v= must
    come first and a repeated tag invalidates the whole record. Tag names are
    kept as published: section 3.2 says tags are case sensitive, so "P=" is
    not "p=". Values are stripped of surrounding whitespace only.
    """
    tags = []
    for part in (dkim_record or "").split(";"):
        key, sep, value = part.partition("=")
        key = key.strip()
        if sep and key:
            tags.append((key, value.strip()))
    return tags


def _tag_value(dkim_record: str, tag: str) -> Optional[str]:
    """Return a tag's first value lowercased, or None when the tag is absent.

    A substring test for "k=ed25519" also matched the string appearing inside
    some other tag's value, e.g. a note tag.
    """
    for key, value in parse_dkim_tags(dkim_record):
        if key == tag:
            return value.lower()
    return None


def _extract_p_tag(dkim_record: str) -> Optional[str]:
    """Return the p= value with all whitespace stripped, or None if absent.

    Section 3.6.1 permits folding whitespace inside the base64 and long keys
    are routinely published folded, so a regex that stops at the first space
    silently truncates a valid key and it fails to decode.
    """
    for key, value in parse_dkim_tags(dkim_record):
        if key == "p":
            return re.sub(r"\s+", "", value)
    return None


def _is_ed25519(sel: dict, key_analysis: dict) -> bool:
    """Key type from the normalized field, falling back to the k= tag."""
    key_type = sel.get("key_type") or key_analysis.get("key_type") or ""
    if "ed25519" in str(key_type).lower():
        return True
    # Selector dicts assembled elsewhere may carry only the raw record.
    return _tag_value(str(sel.get("record") or ""), "k") == "ed25519"


# RFC 6376 section 3.6.1 defines rsa; RFC 8463 adds ed25519.
KNOWN_KEY_TYPES = ("rsa", "ed25519")

# RFC 6376 section 3.6.1: p= is a base64string (section 2.10), letters, digits,
# "+" and "/" with up to two "=" of padding. Checked after the folding
# whitespace is removed. Section 6.1.2 step 5: a key record that does not
# adhere to the format MUST be ignored (PERMFAIL, key syntax error).
_BASE64_KEY = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_QUOTE_CHARS = "\"'\u201c\u201d\u2018\u2019"

# RFC 8301 section 3.2: verifiers MUST NOT consider signatures using RSA keys
# of less than 1024 bits as valid.
MIN_RSA_BITS = 1024


# More than one key record at one selector name. Said on the named-selector
# path and by discovery alike.
DKIM_MULTIPLE_KEYS_TEXT = (
    "{n} TXT records at {fqdn} carry a p= tag. "
    "Receivers pick one and the choice is not yours to make, so "
    "a signature made with the other key can fail. This audit "
    "graded one of them. Publish one key per selector and "
    "give a rotating key its own selector name."
)


def dkim_key_records(txts: List[str]) -> List[str]:
    """The TXT strings at a selector name that are DKIM key records.

    Chosen with parse_dkim_tags, not a substring test for "p=": section 3.2
    allows whitespace around the "=", and a verification token that ends in
    base64 padding, or a DMARC record, contains "p=" without being a key. A
    key record carries a p tag, and its v=, when present, names DKIM. A v= that
    is some other DKIM spelling (dkim1, DKIM2) stays a candidate so the card
    can say what is wrong with it. A key receivers can use sorts first, so a
    broken record published beside a working one does not hide it.
    """
    records = []
    for txt in txts:
        tags = parse_dkim_tags(txt)
        names = [k for k, _ in tags]
        if "p" not in names:
            continue
        version = next((v for k, v in tags if k == "v"), None)
        if version is not None and not version.lower().startswith("dkim"):
            continue
        records.append(txt)
    return sorted(records, key=lambda r: not dkim_key_usable(r))


def dkim_key_usable(dkim_record: str) -> bool:
    """True when a receiver can verify a signature against this key record.

    The one test behind every "does this domain have working DKIM" answer
    (card, resilience, DMARC evaluation, summary, vendor panel), so a key the
    card fails cannot count as a DKIM path anywhere else. Not usable: a
    revoked, missing or unreadable p=, an RSA key under 1024 bits (RFC 8301
    section 3.2), and the record settings that make receivers discard or
    ignore the key (dkim_record_problems: a repeated tag, a wrong v=, an
    unknown k=, an s= without email, an h= without sha256).
    """
    analysis = analyze_dkim_key_strength(dkim_record)
    if analysis["status"] == "invalid":
        return False
    if analysis["key_type"] == "RSA" and 0 < analysis["key_bits"] < MIN_RSA_BITS:
        return False
    problems = dkim_record_problems(dkim_record)
    return not (problems["duplicate_tags"]
                or problems["bad_version"] is not None
                or problems["unknown_key_type"] is not None
                or problems["excludes_email"] is not None
                or problems["hashes"] is not None)


def dkim_record_problems(dkim_record: str) -> Dict:
    """Key record settings that change what a receiver does with the key.

    Read from parse_dkim_tags, so every check sees the same tags. Keys:
      duplicate_tags  tag names published more than once (section 3.2: the
                      entire tag list is then invalid)
      bad_version     the v= value when it is not exactly DKIM1 (section
                      3.6.1: such a record is discarded; the comparison is
                      a string comparison, so "dkim1" is not DKIM1)
      version_not_first  v= is present but is not the first tag
      unknown_key_type   the k= value when it is not rsa or ed25519
                      (section 3.6.1: unrecognized key types are ignored)
      excludes_email  the s= value when it lists neither email nor *
                      (section 3.6.1: a verifier ignores the record)
      test_mode       t= includes the y flag
      hashes          the h= value when it lists no sha256 (RFC 8301)
    Key type and service type names are compared case insensitively, so a
    record is not failed over "RSA" or "Email" alone.
    """
    tags = parse_dkim_tags(dkim_record)
    names = [k for k, _ in tags]
    first: Dict[str, str] = {}
    for k, v in tags:
        first.setdefault(k, v)

    problems: Dict[str, Any] = {
        "duplicate_tags": sorted({k for k in names if names.count(k) > 1}, key=names.index),
        "bad_version": None,
        "version_not_first": False,
        "unknown_key_type": None,
        "excludes_email": None,
        "test_mode": False,
        "hashes": None,
    }
    if "v" in first:
        if first["v"] != "DKIM1":
            problems["bad_version"] = first["v"]
        if names[0] != "v":
            problems["version_not_first"] = True
    if "k" in first and first["k"].lower() not in KNOWN_KEY_TYPES:
        problems["unknown_key_type"] = first["k"]
    if "s" in first:
        services = [s.strip().lower() for s in first["s"].split(":")]
        if "email" not in services and "*" not in services:
            problems["excludes_email"] = first["s"]
    if "t" in first:
        problems["test_mode"] = "y" in [f.strip().lower() for f in first["t"].split(":")]
    if "h" in first and "sha256" not in [a.strip().lower() for a in first["h"].split(":")]:
        problems["hashes"] = first["h"]
    return problems


def analyze_dkim_key_strength(dkim_record: str) -> Dict:
    """
    Analyze DKIM key strength and return security assessment.

    Returns:
        dict with key_type, key_bits, status, warning, reason

    'reason' qualifies a status of 'invalid', which covers three distinct
    conditions: 'no_key' (no p= tag at all), 'revoked' (an empty p=, which is
    the only one that actually means revocation) and 'undecodable' (a p= that
    will not parse as a public key). Callers select their explanation on this
    rather than assuming a revocation. A fourth reason, 'malformed', is a p=
    with characters base64 does not have: junk inside the key, or quotation
    marks published as part of the value.
    """
    result = {
        'key_type': 'Unknown',
        'key_bits': 0,
        'status': 'unknown',
        'warning': None,
        'reason': None
    }

    # Extract public key data first (may be empty). Per RFC 6376 §3.6.1, an
    # empty p= means the key is REVOKED -- this must be checked before the
    # Ed25519 shortcut below, which otherwise returns 'strong' without ever
    # looking at whether the key was revoked.
    key_data = _extract_p_tag(dkim_record)
    if key_data is None:
        result['status'] = 'invalid'
        result['reason'] = 'no_key'
        result['warning'] = 'No public key found'
        return result

    if not key_data:
        result['status'] = 'invalid'
        result['reason'] = 'revoked'
        result['warning'] = 'Empty public key (p=): this key is revoked'
        return result

    # base64.b64decode drops characters outside the alphabet unless told to
    # validate, so a key with junk in it, or one published with its quotation
    # marks as data, decoded to a healthy 2048-bit key. A receiver that follows
    # section 6.1.2 ignores the record.
    if not _BASE64_KEY.fullmatch(key_data):
        result['status'] = 'invalid'
        result['reason'] = 'malformed'
        _whole = (dkim_record or "").strip()
        if _whole[:1] in _QUOTE_CHARS or _whole[-1:] in _QUOTE_CHARS:
            result['warning'] = (
                'The record is published with quotation marks as part of its '
                'value, so receivers cannot read the key. Remove the quotation '
                'marks from the value at your DNS host'
            )
        else:
            _bad = sorted(set(re.sub(r"[A-Za-z0-9+/=]", "", key_data)))
            result['warning'] = (
                'The p= value has characters a DKIM key cannot contain'
                + (f" ({' '.join(_bad[:5])})" if _bad else " (an = sign inside the key)")
                + ', so receivers ignore the key. Republish it exactly as your '
                'email provider gives it'
            )
        return result

    # Check Ed25519 (all records have a non-empty p= at this point).
    #
    # The key data is decoded, not assumed. Returning 256 bits on the presence
    # of the k= tag alone graded four bytes of junk as a healthy key, which is
    # the same defect the RSA path was fixed for: a DER length header, or here a
    # k= tag, is a claim about what follows, not a guarantee. RFC 8463 section 3
    # publishes the Ed25519 public key as the 32 raw bytes; some generators
    # publish the 44-byte SPKI wrapper instead, so both are accepted, the
    # wrapper on its actual header rather than on its length.
    if _tag_value(dkim_record, 'k') == 'ed25519':
        result['key_type'] = 'Ed25519'
        try:
            raw_bytes = base64.b64decode(key_data, validate=False)
        except Exception:
            raw_bytes = b''
        if len(raw_bytes) == ED25519_RAW_LEN or (
            len(raw_bytes) == ED25519_SPKI_LEN
            and raw_bytes.startswith(ED25519_SPKI_PREFIX)
        ):
            result['key_bits'] = 256
            result['status'] = 'strong'
            return result
        # A record that says ed25519 but carries RSA key data is a type
        # mismatch, not an odd size.
        rsa_bits = _decode_rsa_key_bits(key_data)
        result['status'] = 'invalid'
        result['reason'] = 'undecodable'
        if rsa_bits:
            result['warning'] = (
                f'Record says k=ed25519 but the key data is a {rsa_bits}-bit RSA key'
            )
        elif len(raw_bytes) == ED25519_SPKI_LEN:
            result['warning'] = (
                'Not a valid Ed25519 public key: 44 bytes, but not the DER '
                'SubjectPublicKeyInfo wrapper for id-Ed25519'
            )
        else:
            result['warning'] = (
                f'Not a valid Ed25519 public key ({len(raw_bytes)} bytes, '
                f'expected {ED25519_RAW_LEN} raw or {ED25519_SPKI_LEN} SPKI)'
            )
        return result

    # RSA (default key type per RFC 6376)
    result['key_type'] = 'RSA'

    # Decode the DER SubjectPublicKeyInfo to get the real modulus bit
    # length. Guessing from base64 string length is unreliable: a real
    # 1024-bit key's SPKI is 216 base64 chars, not ~172.
    key_bits = _decode_rsa_key_bits(key_data)
    if key_bits is None:
        result['status'] = 'invalid'
        result['reason'] = 'undecodable'
        result['warning'] = 'Could not decode RSA public key'
        return result

    result['key_bits'] = key_bits
    if key_bits < 2048:
        result['status'] = 'weak'
        result['warning'] = f'{key_bits}-bit RSA key, upgrade to 2048-bit'
    else:
        result['status'] = 'strong'

    return result
