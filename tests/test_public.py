"""Public tests for CRL freshness and revocation checks."""

import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from crlfresh import (
    check_freshness,
    check_signature,
    crl_batch,
    is_revoked,
    parse_crl,
)

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
THIS_UPDATE = datetime(2026, 11, 20, 0, 0, tzinfo=timezone.utc)
NEXT_UPDATE = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)
ISSUER = "CN=Demo CA,O=Example"
OTHER_ISSUER = "CN=Other CA,O=Example"
KEY = "public-test-key"
POLICY = {"max_staleness": timedelta(days=45), "issuer_key": KEY}


def _stamp(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_crl(
    issuer=ISSUER,
    this_update=THIS_UPDATE,
    next_update=NEXT_UPDATE,
    entries=(),
    key=KEY,
):
    lines = [
        "ISSUER=" + issuer,
        "THIS_UPDATE=" + _stamp(this_update),
    ]
    if next_update is not None:
        lines.append("NEXT_UPDATE=" + _stamp(next_update))
    for serial, entry_issuer in entries:
        lines.append("REVOKED=" + serial + "|" + entry_issuer)
    body = "\n".join(lines)
    signature = hmac.new(
        key.encode("utf-8"), body.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return body + "\nSIGNATURE=" + signature


def test_parse_crl_exposes_utc_times_and_entries():
    crl = parse_crl(_make_crl(entries=[("0A1B2C", ISSUER)]))

    assert crl["issuer"] == ISSUER
    assert crl["this_update"] == THIS_UPDATE
    assert crl["next_update"] == NEXT_UPDATE
    assert crl["entries"] == [{"serial": "0A1B2C", "issuer": ISSUER}]
    assert crl["signature"]


def test_signature_check_rejects_wrong_key():
    crl = parse_crl(_make_crl(entries=[("0A1B2C", ISSUER)]))

    assert check_signature(crl, KEY) is True
    assert check_signature(crl, "wrong-key") is False


def test_freshness_check_rejects_stale_crl():
    stale = parse_crl(
        _make_crl(
            this_update=NOW - timedelta(days=10),
            next_update=NOW - timedelta(days=1),
        )
    )
    fresh = parse_crl(
        _make_crl(
            this_update=NOW - timedelta(days=3),
            next_update=NOW + timedelta(days=10),
        )
    )

    assert check_freshness(stale, NOW, POLICY) is False
    assert check_freshness(fresh, NOW, POLICY) is True


def test_revocation_requires_matching_issuer():
    crl = parse_crl(_make_crl(entries=[("ABC123", ISSUER)]))

    assert is_revoked(crl, {"serial": "ABC123", "issuer": ISSUER}) is True
    assert (
        is_revoked(crl, {"serial": "ABC123", "issuer": OTHER_ISSUER}) is False
    )
    assert is_revoked(crl, {"serial": "FFFFFF", "issuer": ISSUER}) is False


def test_batch_keeps_certificates_independent():
    first = parse_crl(_make_crl(entries=[("DDDD44", ISSUER)]))
    second = parse_crl(_make_crl(entries=[("BBBB22", ISSUER)]))
    items = [
        {
            "crl": first,
            "cert": {"serial": "AAAA11", "issuer": ISSUER},
        },
        {
            "crl": second,
            "cert": {"serial": "BBBB22", "issuer": ISSUER},
        },
    ]

    report = crl_batch(items, NOW, POLICY)

    assert report["results"][0]["status"] == "good"
    assert report["results"][1]["status"] == "revoked"
    assert report["revoked"] == 1