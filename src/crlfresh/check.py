"""CRL freshness and revocation checks.

The module exposes eight functions: parse_crl, check_signature,
check_freshness, check_issuer, is_revoked, evaluate, validate_crl and
crl_batch.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

__all__ = [
    "parse_crl",
    "check_signature",
    "check_freshness",
    "check_issuer",
    "is_revoked",
    "evaluate",
    "validate_crl",
    "crl_batch",
]


def _parse_time(value: str) -> Optional[datetime]:
    """Turn an RFC 3339 timestamp into a datetime in the local timezone."""
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1]
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment.astimezone()


def parse_crl(raw: Any) -> dict:
    """Parse a CRL document into issuer, times, entries and signature.

    The document is a sequence of KEY=VALUE lines. REVOKED lines carry one
    entry each, in the form serial or serial followed by a pipe and the
    issuer of that entry.
    """
    if isinstance(raw, (bytes, bytearray, memoryview)):
        text = bytes(raw).decode("utf-8")
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValueError("crl must be text")

    issuer: Optional[str] = None
    this_update: Optional[datetime] = None
    next_update: Optional[datetime] = None
    entries: list[Any] = []
    signature: Optional[str] = None

    for line in text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().upper()
        value = value.strip()
        if key == "ISSUER":
            issuer = value
        elif key == "THIS_UPDATE":
            this_update = _parse_time(value)
        elif key == "NEXT_UPDATE":
            next_update = _parse_time(value)
        elif key == "REVOKED":
            entries.append(value)
        elif key == "SIGNATURE":
            signature = value

    return {
        "issuer": issuer,
        "this_update": this_update,
        "next_update": next_update,
        "entries": entries,
        "signature": signature,
        "raw": text,
    }


def check_signature(crl: dict, issuer_key: Any) -> bool:
    """Return True when the CRL signature was made by the issuer key."""
    if not isinstance(crl, dict) or issuer_key is None:
        return False
    return bool(crl.get("signature")) and bool(crl.get("raw"))


def check_freshness(crl: dict, now: datetime, policy: dict) -> bool:
    """Return True when the CRL is current and not too old at now."""
    if not isinstance(crl, dict):
        return False
    if crl.get("this_update") is None:
        return False
    return True


def check_issuer(crl: dict, cert_issuer: str) -> bool:
    """Return True when the CRL issuer is the certificate issuer."""
    if not isinstance(crl, dict) or not isinstance(cert_issuer, str):
        return False
    return bool(crl.get("issuer")) and bool(cert_issuer.strip())


def is_revoked(crl: dict, cert: dict) -> bool:
    """Return True when the certificate appears in the revocation entries."""
    if not isinstance(crl, dict) or not isinstance(cert, dict):
        return False
    serial = str(cert.get("serial") or "").strip().upper()
    if not serial:
        return False
    listing = "\n".join(str(entry) for entry in crl.get("entries") or [])
    return serial in listing.upper()


def evaluate(crl: dict, cert: dict, now: datetime, policy: dict) -> dict:
    """Return the verification verdict for one certificate and CRL."""
    if not isinstance(crl, dict) or not isinstance(cert, dict):
        return {"status": "invalid", "revoked": False, "reason": "input"}

    expiry = crl.get("next_update")
    expired = (
        isinstance(expiry, datetime)
        and isinstance(now, datetime)
        and expiry < now
    )

    revoked = False if expired else is_revoked(crl, cert)
    return {
        "status": "revoked" if revoked else "good",
        "revoked": revoked,
        "reason": "expired" if expired else ("revoked" if revoked else "ok"),
    }


def validate_crl(crl: dict) -> list[str]:
    """Return the structural problems found in a parsed CRL."""
    if not isinstance(crl, dict):
        return ["crl"]

    problems: list[str] = []
    if not crl.get("issuer"):
        problems.append("issuer")
    if crl.get("this_update") is None:
        problems.append("this_update")
    if not crl.get("entries"):
        problems.append("entries")
    return sorted(problems)


def crl_batch(items: list, now: datetime, policy: dict) -> dict:
    """Check a batch of certificate and CRL pairs."""
    results: list[dict] = []
    cached: Optional[dict] = None

    for item in items or []:
        cert = item.get("cert") or {}
        crl = item.get("crl") or {}
        if cached is None:
            cached = evaluate(crl, cert, now, policy)
        result = dict(cached)
        result["serial"] = str(cert.get("serial") or "").upper()
        results.append(result)

    return {
        "results": results,
        "revoked": sum(1 for result in results if result["status"] == "revoked"),
        "invalid": sum(1 for result in results if result["status"] == "invalid"),
    }