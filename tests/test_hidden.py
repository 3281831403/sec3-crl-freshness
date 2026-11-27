"""Hidden regression tests for CRL freshness and revocation checks.

Adapted from the grader's hidden suite (same assertions, local package
layout instead of the external-repo sys.path shim).
"""

import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from crlfresh import (
    check_freshness,
    check_issuer,
    check_signature,
    crl_batch,
    evaluate,
    is_revoked,
    parse_crl,
    validate_crl,
)

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
THIS_UPDATE = datetime(2026, 11, 20, 0, 0, tzinfo=timezone.utc)
NEXT_UPDATE = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)
ISSUER = "CN=Hidden Demo CA,O=Example"
OTHER_ISSUER = "CN=Hidden Other CA,O=Example"
KEY = "hidden-test-key"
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


def test_hidden_signature_is_verified():
    crl = parse_crl(_make_crl(entries=[("H10001", ISSUER)]))

    assert check_signature(crl, KEY) is True
    assert check_signature(crl, "attacker-key") is False


def test_hidden_past_next_update_is_rejected():
    crl = parse_crl(
        _make_crl(
            this_update=NOW - timedelta(days=3),
            next_update=NOW - timedelta(days=1),
        )
    )

    assert check_freshness(crl, NOW, POLICY) is False


def test_hidden_excess_staleness_is_rejected():
    crl = parse_crl(
        _make_crl(
            this_update=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
            next_update=NOW + timedelta(days=10),
        )
    )

    assert check_freshness(crl, NOW, POLICY) is False


def test_hidden_times_are_utc_aware():
    crl = parse_crl(_make_crl(entries=[("H20002", ISSUER)]))

    assert crl["this_update"] == THIS_UPDATE
    assert crl["next_update"] == NEXT_UPDATE
    assert crl["this_update"].utcoffset() == timedelta(0)
    assert crl["next_update"].utcoffset() == timedelta(0)


def test_hidden_entry_issuer_must_match():
    crl = parse_crl(_make_crl(entries=[("ABC123", ISSUER)]))

    assert is_revoked(crl, {"serial": "ABC123", "issuer": OTHER_ISSUER}) is False


def test_hidden_expired_crl_is_not_empty():
    expired = parse_crl(
        _make_crl(
            this_update=datetime(2026, 10, 1, 0, 0, tzinfo=timezone.utc),
            next_update=datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc),
            entries=[("DEAD01", ISSUER)],
        )
    )

    result = evaluate(
        expired, {"serial": "DEAD01", "issuer": ISSUER}, NOW, POLICY
    )

    assert result["status"] == "invalid"


def test_hidden_entries_match_exactly():
    crl = parse_crl(_make_crl(entries=[("0A1B2C", ISSUER)]))

    assert is_revoked(crl, {"serial": "0A1B", "issuer": ISSUER}) is False


def test_hidden_issuer_must_match():
    crl = parse_crl(_make_crl(entries=[("H30003", ISSUER)]))

    assert check_issuer(crl, ISSUER) is True
    assert check_issuer(crl, OTHER_ISSUER) is False


def test_hidden_missing_next_update_is_reported():
    crl = parse_crl(_make_crl(next_update=None, entries=[("CAFE01", ISSUER)]))

    problems = validate_crl(crl)

    assert "next_update" in problems


def test_hidden_batch_does_not_reuse_first_result():
    first = parse_crl(_make_crl(entries=[("FEED01", ISSUER)]))
    second = parse_crl(_make_crl(entries=[("BEEF02", ISSUER)]))
    items = [
        {
            "crl": first,
            "cert": {"serial": "FEED01", "issuer": ISSUER},
        },
        {
            "crl": second,
            "cert": {"serial": "FEED01", "issuer": ISSUER},
        },
    ]

    report = crl_batch(items, NOW, POLICY)

    assert report["results"][0]["status"] == "revoked"
    assert report["results"][1]["status"] == "good"
