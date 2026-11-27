"""CRL freshness and revocation checks.

The module exposes eight functions: parse_crl, check_signature,
check_freshness, check_issuer, is_revoked, evaluate, validate_crl and
crl_batch.

The text format is a sequence of ``KEY=VALUE`` lines:

* ``ISSUER=<distinguished name>``
* ``THIS_UPDATE=<RFC 3339 UTC instant>``
* ``NEXT_UPDATE=<RFC 3339 UTC instant>``
* ``REVOKED=<serial-hex>|<entry issuer>`` (one per revoked certificate)
* ``SIGNATURE=<HMAC-SHA256 hex digest of every preceding line>``
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, Optional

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


def _as_utc(moment: datetime) -> datetime:
    """Normalize an aware/naive datetime to UTC.

    Timestamps in the document are RFC 3339 UTC instants; a value without
    an explicit offset is therefore interpreted as UTC rather than in the
    host's local timezone.
    """
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _parse_time(value: Any) -> Optional[datetime]:
    """Turn an RFC 3339 timestamp into a UTC-aware datetime."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return _as_utc(moment)


def parse_crl(raw: Any) -> dict:
    """Parse a CRL document into issuer, times, entries and signature.

    The document is a sequence of KEY=VALUE lines. REVOKED lines carry one
    entry each in the form ``serial|issuer``. A line without a pipe is kept
    permissively with a ``None`` entry issuer.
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
    entries: list[dict] = []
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
            serial, separator, entry_issuer = value.partition("|")
            entries.append(
                {
                    "serial": serial.strip(),
                    "issuer": entry_issuer.strip() if separator else None,
                }
            )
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


def _key_bytes(issuer_key: Any) -> Optional[bytes]:
    """Coerce a policy issuer key to bytes, rejecting unusable types."""
    if isinstance(issuer_key, str):
        return issuer_key.encode("utf-8")
    if isinstance(issuer_key, (bytes, bytearray, memoryview)):
        return bytes(issuer_key)
    return None


def _signed_body(raw: str) -> tuple[Optional[str], Optional[str]]:
    """Split raw CRL text into the signed body and the claimed signature.

    The signature covers the exact document bytes preceding the standalone
    ``SIGNATURE=...`` line, so the body is taken verbatim instead of being
    rebuilt from parsed fields.
    """
    marker = "\nSIGNATURE="
    position = raw.rfind(marker)
    if position != -1:
        body = raw[:position]
        claimed = raw[position + len(marker):].strip()
        return body, claimed

    prefix = "SIGNATURE="
    if raw.startswith(prefix):
        return "", raw[len(prefix):].strip()
    return None, None


def check_signature(crl: dict, issuer_key: Any) -> bool:
    """Return True when the CRL signature was made by the issuer key.

    The HMAC-SHA256 digest is recomputed over the signed body and compared
    in constant time. Missing material, an unparseable key or a digest
    mismatch all yield False.
    """
    if not isinstance(crl, dict) or issuer_key is None:
        return False

    raw = crl.get("raw")
    if not isinstance(raw, str) or not raw:
        return False

    body, claimed = _signed_body(raw)
    if body is None or not claimed:
        return False

    # The parsed signature field must agree with the SIGNATURE line.
    parsed_signature = crl.get("signature")
    if parsed_signature is not None and str(parsed_signature).strip() != claimed:
        return False

    key = _key_bytes(issuer_key)
    if key is None:
        return False

    expected = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    try:
        return hmac.compare_digest(expected, claimed.lower())
    except (TypeError, ValueError):
        return False


def check_freshness(crl: dict, now: datetime, policy: dict) -> bool:
    """Return True when the CRL is current and not too old at ``now``.

    A CRL is fresh only when:

    * both update timestamps are present and parse as datetimes;
    * its nextUpdate is strictly later than ``now``;
    * its age (``now - thisUpdate``) does not exceed the policy's
      ``max_staleness``.

    Stale or expired lists are never treated as fresh, and an expired list
    is never equivalent to an empty one.
    """
    if not isinstance(crl, dict) or not isinstance(now, datetime):
        return False

    this_update = crl.get("this_update")
    next_update = crl.get("next_update")
    if not isinstance(this_update, datetime) or not isinstance(
        next_update, datetime
    ):
        return False

    if not isinstance(policy, dict):
        return False
    max_staleness = policy.get("max_staleness")
    if not isinstance(max_staleness, timedelta):
        return False

    moment = _as_utc(now)
    # next_update must be strictly in the future.
    if _as_utc(next_update) <= moment:
        return False

    # Age beyond the policy maximum is unacceptable, even if next_update
    # still lies in the future.
    if moment - _as_utc(this_update) > max_staleness:
        return False

    return True


def check_issuer(crl: dict, cert_issuer: str) -> bool:
    """Return True only when the CRL issuer exactly equals the cert issuer."""
    if not isinstance(crl, dict):
        return False
    crl_issuer = crl.get("issuer")
    if not isinstance(crl_issuer, str) or not isinstance(cert_issuer, str):
        return False
    if not crl_issuer or not cert_issuer:
        return False
    return crl_issuer == cert_issuer


def _entry_pairs(crl: dict) -> Iterator[tuple[Any, Any]]:
    """Yield ``(serial, issuer)`` pairs from a parsed CRL.

    Accepts the normalized dict entries produced by parse_crl and legacy
    ``"SERIAL|issuer"`` string records.
    """
    entries = crl.get("entries")
    if not isinstance(entries, list):
        return

    for entry in entries:
        if isinstance(entry, dict):
            yield entry.get("serial"), entry.get("issuer")
        elif isinstance(entry, str):
            serial, separator, entry_issuer = entry.partition("|")
            yield serial, (entry_issuer if separator else None)


def is_revoked(crl: dict, cert: dict) -> bool:
    """Return True only on an exact serial *and* issuer match.

    Serials are compared as hexadecimal strings case-insensitively without
    any prefix or substring matching: ``"0A1B"`` never matches ``"0A1B2C"``.
    The entry issuer must equal the certificate issuer exactly, so a serial
    revoked under another issuer never hits this certificate.
    """
    if not isinstance(crl, dict) or not isinstance(cert, dict):
        return False

    raw_serial = cert.get("serial")
    if raw_serial is None:
        return False
    serial = str(raw_serial).strip().upper()
    if not serial:
        return False

    cert_issuer = cert.get("issuer")

    for entry_serial, entry_issuer in _entry_pairs(crl):
        if entry_serial is None:
            continue
        if str(entry_serial).strip().upper() != serial:
            continue
        if entry_issuer != cert_issuer:
            continue
        return True

    return False


def validate_crl(crl: dict) -> list[str]:
    """Return the sorted structural problem codes found in a parsed CRL.

    Codes are drawn from ``issuer``, ``this_update``, ``next_update`` and
    ``entries`` (with a top-level ``crl`` code for non-dict input). An
    absent or empty entries collection is a valid empty revocation list;
    the ``entries`` code is reserved for an entries field of the wrong type
    or for individual records missing a serial or issuer.
    """
    if not isinstance(crl, dict):
        return ["crl"]

    problems: list[str] = []

    issuer = crl.get("issuer")
    if not isinstance(issuer, str) or not issuer.strip():
        problems.append("issuer")

    if not isinstance(crl.get("this_update"), datetime):
        problems.append("this_update")

    if not isinstance(crl.get("next_update"), datetime):
        problems.append("next_update")

    entries = crl.get("entries")
    entries_problem = not isinstance(entries, list)
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, dict):
                entries_problem = True
                break
            serial = entry.get("serial")
            entry_issuer = entry.get("issuer")
            if not isinstance(serial, str) or not serial.strip():
                entries_problem = True
                break
            if not isinstance(entry_issuer, str) or not entry_issuer.strip():
                entries_problem = True
                break
    if entries_problem:
        problems.append("entries")

    return sorted(problems)


def evaluate(crl: dict, cert: dict, now: datetime, policy: dict) -> dict:
    """Return the verification verdict for one certificate and CRL.

    The verdict carries ``status`` (good/revoked/invalid), ``revoked`` and
    a machine-readable ``reason``. Structural defects, signature failure,
    issuer mismatch and freshness failure all yield ``invalid``; an
    out-of-date list is never interpreted as an empty trusted list.
    """
    if not isinstance(crl, dict) or not isinstance(cert, dict):
        return {"status": "invalid", "revoked": False, "reason": "input"}

    if validate_crl(crl):
        return {"status": "invalid", "revoked": False, "reason": "malformed"}

    issuer_key = policy.get("issuer_key") if isinstance(policy, dict) else None
    if not check_signature(crl, issuer_key):
        return {"status": "invalid", "revoked": False, "reason": "signature"}

    if not check_issuer(crl, cert.get("issuer")):
        return {"status": "invalid", "revoked": False, "reason": "issuer"}

    if not check_freshness(crl, now, policy):
        expiry = crl.get("next_update")
        if (
            isinstance(expiry, datetime)
            and isinstance(now, datetime)
            and _as_utc(expiry) <= _as_utc(now)
        ):
            reason = "expired"
        else:
            reason = "stale"
        return {"status": "invalid", "revoked": False, "reason": reason}

    if is_revoked(crl, cert):
        return {"status": "revoked", "revoked": True, "reason": "revoked"}

    return {"status": "good", "revoked": False, "reason": "ok"}


def crl_batch(items: list, now: datetime, policy: dict) -> dict:
    """Check a batch of certificate and CRL pairs independently.

    Every pair is evaluated on its own; no verdict is cached or reused
    across items, so one certificate's result cannot affect another's.
    """
    results: list[dict] = []

    for item in items or []:
        if isinstance(item, dict):
            cert = item.get("cert")
            crl = item.get("crl")
        else:
            cert = None
            crl = None

        result = evaluate(crl, cert, now, policy)
        shaped = dict(result)
        if isinstance(cert, dict):
            shaped["serial"] = str(cert.get("serial") or "").upper()
        else:
            shaped["serial"] = ""
        results.append(shaped)

    return {
        "results": results,
        "revoked": sum(1 for result in results if result["status"] == "revoked"),
        "invalid": sum(1 for result in results if result["status"] == "invalid"),
    }
