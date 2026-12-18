"""Load the bundled sample bundle into the database (idempotent)."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.ingest.rules import load_rules
from app.ingest.service import IngestError, IngestResult, get_or_create_client, ingest_text
from app.models import Alert, Client
from app.services.cases import open_cases_for_alerts
from app.services.reputation import ensure_reputation_seeded


class SampleError(RuntimeError):
    pass


def load_sample(
    settings: Settings,
    factory: sessionmaker,
    directory: str | Path | None = None,
    actor: str = "sample-loader",
) -> dict:
    sample_dir = Path(directory or (settings.root / "data" / "sample")).resolve()
    manifest_path = sample_dir / "manifest.json"
    if not manifest_path.exists():
        raise SampleError(
            f"Sample manifest not found at {manifest_path}. Run "
            "'python -m app.cli generate-sample' first."
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SampleError(f"Sample manifest is not valid JSON: {exc}") from exc
    if manifest.get("version") != 1:
        raise SampleError("Unsupported sample manifest version.")
    clients = manifest.get("clients") or []
    if not clients:
        raise SampleError("Sample manifest contains no clients.")

    rules = load_rules(settings.config.rules.dir)
    results: list[dict] = []
    errors: list[dict] = []
    total_new = 0
    alert_ids: list[int] = []

    with factory() as db:
        ensure_reputation_seeded(db, settings.root / "data" / "ip_reputation.csv")
        db.commit()
        for client_entry in clients:
            try:
                client = get_or_create_client(
                    db, client_entry["name"], client_entry.get("slug")
                )
            except (IngestError, KeyError) as exc:
                errors.append({"client": client_entry.get("slug", "?"), "error": str(exc)})
                continue
            if not client.note and client_entry.get("note"):
                client.note = str(client_entry["note"])[:2000]
            db.commit()
            for file_entry in client_entry.get("files") or []:
                rel = file_entry.get("path", "")
                kind = file_entry.get("kind", "")
                path = (sample_dir / rel).resolve()
                if not str(path).startswith(str(sample_dir)):
                    errors.append({"file": rel, "error": "path escapes the sample directory"})
                    continue
                if not path.exists():
                    errors.append({"file": rel, "error": "file is missing"})
                    continue
                try:
                    text = path.read_text(encoding="utf-8")
                    result: IngestResult = ingest_text(
                        db,
                        settings,
                        client,
                        kind,
                        name_of(rel),
                        text,
                        actor=actor,
                        rules=rules,
                    )
                    db.commit()
                    total_new += result.events_new
                    alert_ids.extend(result.alert_ids)
                    results.append(
                        {
                            "file": rel,
                            "kind": kind,
                            "status": result.status,
                            "seen": result.events_seen,
                            "new": result.events_new,
                            "skipped": result.events_skipped,
                            "errors": result.parse_errors,
                            "alerts": len(result.alert_ids),
                        }
                    )
                except Exception as exc:
                    db.rollback()
                    errors.append({"file": rel, "error": f"{type(exc).__name__}: {exc}"[:300]})

        case_ids: list[int] = []
        if alert_ids:
            alerts = list(db.scalars(select(Alert).where(Alert.id.in_(alert_ids))))
            case_ids = [case.id for case in open_cases_for_alerts(db, alerts)]
            db.commit()

    return {
        "manifest": manifest,
        "clients": [client.get("name") for client in clients],
        "files": results,
        "errors": errors,
        "events_new": total_new,
        "alert_ids": alert_ids,
        "case_ids": case_ids,
    }


def name_of(path: str) -> str:
    return Path(path).name
