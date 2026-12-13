"""Deterministic canonical JSON serialization and SHA-256 content addressing.

Uses sorted keys and compact UTF-8 separators (compatible with RFC 8785 for
plain strings, integers, booleans, arrays, and objects) with zero external
dependencies.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_bytes(obj: Any) -> bytes:
    """Return deterministic UTF-8 canonical JSON bytes for an object."""
    text = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def content_digest(obj: Any) -> str:
    """Return prefixed SHA-256 digest of the canonical JSON representation."""
    h = hashlib.sha256(canonical_bytes(obj)).hexdigest()
    return f"sha256:{h}"


def seal_record(record: dict[str, Any]) -> dict[str, Any]:
    """Attach a deterministic record_digest covering all fields except record_digest."""
    body = {k: v for k, v in record.items() if k != "record_digest"}
    sealed = dict(body)
    sealed["record_digest"] = content_digest(body)
    return sealed


def verify_sealed_record(record: dict[str, Any]) -> tuple[bool, str]:
    """Verify that record_digest matches canonical SHA-256 of the record body."""
    stored = record.get("record_digest")
    if not isinstance(stored, str) or not stored.startswith("sha256:"):
        return False, "missing_or_invalid_record_digest"
    body = {k: v for k, v in record.items() if k != "record_digest"}
    calc = content_digest(body)
    if calc != stored:
        return False, f"digest_mismatch:expected={stored}:computed={calc}"
    return True, "ok"
