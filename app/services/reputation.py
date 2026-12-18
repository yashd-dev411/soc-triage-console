"""Local IP reputation list (seeded from data/ip_reputation.csv)."""

from __future__ import annotations

import csv
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session as OrmSession

from app.models import IpReputation

VALID_VERDICTS = {"malicious", "suspicious", "benign", "unknown"}


def import_reputation_csv(db: OrmSession, path: str | Path) -> int:
    file = Path(path)
    if not file.exists():
        return 0
    imported = 0
    with file.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"ip", "verdict", "category", "note"}
        if not reader.fieldnames or not required.issubset({name.strip() for name in reader.fieldnames}):
            raise ValueError(f"{file} must have columns: ip, verdict, category, note")
        for row in reader:
            ip = (row.get("ip") or "").strip()
            verdict = (row.get("verdict") or "unknown").strip().lower()
            if not ip or verdict not in VALID_VERDICTS:
                continue
            existing = db.scalar(select(IpReputation).where(IpReputation.ip == ip))
            if existing is None:
                db.add(
                    IpReputation(
                        ip=ip,
                        verdict=verdict,
                        category=(row.get("category") or "").strip()[:80],
                        note=(row.get("note") or "").strip()[:1000],
                    )
                )
                imported += 1
    db.flush()
    return imported


def ensure_reputation_seeded(db: OrmSession, path: str | Path) -> int:
    count = db.scalar(select(func.count(IpReputation.id))) or 0
    if count:
        return 0
    return import_reputation_csv(db, path)
