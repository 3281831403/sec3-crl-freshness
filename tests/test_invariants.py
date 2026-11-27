"""Invariant and edge-case tests for CRL freshness/revocation checks.

The two invariants under test:

1. a stale/expired CRL is always rejected (never treated as an empty list);
2. an entry whose serial does not match exactly never hits a certificate.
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


# --- Invariant 1: stale lists are always rejected ---------------------------


def test_expired_crl_is_invalid_even_when_cert_is_revoked():
    # The cert really is listed, but the list expired yesterday: the
    # revocation must not be trusted and the verdict is invalid, not good.
    raw = _make_crl(
        this_update=NOW - timedelta(days=10),
        next_update=NOW - timedelta(days=1),
        entries=[("DEAD", ISSUER)],
    )
    crl = parse_crl(raw)

    verdict = evaluate(crl, {"serial": "DEAD", "issuer": ISSUER}, NOW, POLICY)

    assert verdict["status"] == "invalid"
    assert verdict["revoked"] is False
    assert verdict["reason"] == "expired"


def test_age_beyond_max_staleness_is_rejected_even_if_next_update_future():
    raw = _make_crl(
        this_update=NOW - timedelta(days=60),
        next_update=NOW + timedelta(days=30),
    )
    crl = parse_crl(raw)

    assert check_freshness(crl, NOW, POLICY) is False
    verdict = evaluate(crl, {"serial": "AA", "issuer": ISSUER}, NOW, POLICY)
    assert verdict["status"] == "invalid"
    assert verdict["reason"] == "stale"


def test_next_update_equal_to_now_is_rejected():
    raw = _make_crl(
        this_update=NOW - timedelta(days=1),
        next_update=NOW,
    )
    crl = parse_crl(raw)
    assert check_freshness(crl, NOW, POLICY) is False


def test_tampered_body_fails_signature():
    raw = _make_crl(entries=[("AB12", ISSUER)])
    crl = parse_crl(raw)
    # Tamper with the signed content after parsing.
    crl["raw"] = crl["raw"].replace("CN=Demo CA", "CN=Evil CA")
    assert check_signature(crl, KEY) is False
    verdict = evaluate(crl, {"serial": "AB12", "issuer": ISSUER}, NOW, POLICY)
    assert verdict["status"] == "invalid"
    assert verdict["reason"] == "signature"


def test_wrong_issuer_crl_is_invalid():
    raw = _make_crl(issuer=OTHER_ISSUER, entries=[("AB12", OTHER_ISSUER)])
    crl = parse_crl(raw)
    assert check_issuer(crl, ISSUER) is False
    verdict = evaluate(crl, {"serial": "AB12", "issuer": ISSUER}, NOW, POLICY)
    assert verdict["status"] == "invalid"
    assert verdict["reason"] == "issuer"


def test_structural_problem_codes_cover_all_fields():
    # Missing issuer, unparseable times, and a revoked record without an
    # entry issuer are all structural defects.
    crl = parse_crl(
        "ISSUER=\nTHIS_UPDATE=not-a-time\nREVOKED=ABC123\n"
    )
    assert validate_crl(crl) == ["entries", "issuer", "next_update", "this_update"]
    assert evaluate(crl, {"serial": "X", "issuer": ISSUER}, NOW, POLICY)[
        "status"
    ] == "invalid"


def test_empty_entry_list_is_structurally_valid():
    crl = parse_crl(_make_crl())
    assert validate_crl(crl) == []
    verdict = evaluate(crl, {"serial": "01", "issuer": ISSUER}, NOW, POLICY)
    assert verdict["status"] == "good"


# --- Invariant 2: non-matching serials never hit ----------------------------


def test_substring_serial_does_not_match():
    crl = parse_crl(_make_crl(entries=[("0A1B2C", ISSUER)]))
    # Prefix and superstring of a listed serial must both miss.
    assert is_revoked(crl, {"serial": "0A1B", "issuer": ISSUER}) is False
    assert is_revoked(crl, {"serial": "0A1B2CFF", "issuer": ISSUER}) is False
    # Exact match still works, case-insensitively.
    assert is_revoked(crl, {"serial": "0a1b2c", "issuer": ISSUER}) is True


def test_same_serial_different_issuer_does_not_match():
    crl = parse_crl(_make_crl(entries=[("ABC123", OTHER_ISSUER)]))
    assert is_revoked(crl, {"serial": "ABC123", "issuer": ISSUER}) is False


def test_malformed_revoked_line_without_issuer_never_matches():
    raw = (
        "ISSUER=" + ISSUER
        + "\nTHIS_UPDATE=" + _stamp(THIS_UPDATE)
        + "\nNEXT_UPDATE=" + _stamp(NEXT_UPDATE)
        + "\nREVOKED=ABC123\n"
    )
    signature = hmac.new(
        KEY.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    crl = parse_crl(raw + "SIGNATURE=" + signature)

    assert is_revoked(crl, {"serial": "ABC123", "issuer": ISSUER}) is False


# --- Batch independence ------------------------------------------------------


def test_batch_evaluates_each_pair_independently():
    stale = parse_crl(
        _make_crl(
            this_update=NOW - timedelta(days=90),
            next_update=NOW - timedelta(days=1),
            entries=[("1111", ISSUER)],
        )
    )
    good = parse_crl(_make_crl())
    revoked = parse_crl(_make_crl(entries=[("2222", ISSUER)]))
    items = [
        {"crl": stale, "cert": {"serial": "1111", "issuer": ISSUER}},
        {"crl": good, "cert": {"serial": "3333", "issuer": ISSUER}},
        {"crl": revoked, "cert": {"serial": "2222", "issuer": ISSUER}},
    ]

    report = crl_batch(items, NOW, POLICY)

    statuses = [r["status"] for r in report["results"]]
    assert statuses == ["invalid", "good", "revoked"]
    assert report["revoked"] == 1
    assert report["invalid"] == 1
    assert [r["serial"] for r in report["results"]] == ["1111", "3333", "2222"]
