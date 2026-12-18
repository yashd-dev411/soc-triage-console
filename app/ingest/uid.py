"""Stable identifiers for raw records."""

from __future__ import annotations

import hashlib


def event_uid(client_slug: str, kind: str, timestamp: str, raw: str) -> str:
    payload = "\x1f".join((client_slug.strip().lower(), kind, timestamp, raw.strip()))
    return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()
