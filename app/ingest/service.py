"""Ingestion: parse a file, store events, evaluate rules, record the run."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as OrmSession

from app.config import Settings
from app.ingest.linux import parse_linux
from app.ingest.rules import AlertDraft, Rule, RuleError, evaluate_rules, load_rules
from app.ingest.types import ParseOutcome
from app.ingest.uid import event_uid
from app.ingest.windows import parse_windows
from app.models import Alert, Client, Event, IngestRun, Source
from app.timeutil import utcnow

KINDS: dict[str, str] = {
    "linux_auth": "Linux auth.log",
    "linux_syslog": "Linux syslog",
    "windows_security_json": "Windows Security (JSON)",
    "windows_security_xml": "Windows Security (XML)",
}


class IngestError(Exception):
    pass


@dataclass(slots=True)
class IngestResult:
    run_id: int
    source_id: int
    status: str
    events_seen: int = 0
    events_new: int = 0
    events_skipped: int = 0
    parse_errors: int = 0
    alert_ids: list[int] = field(default_factory=list)
    error_samples: list[dict] = field(default_factory=list)
    first_event_ts: datetime | None = None
    last_event_ts: datetime | None = None
    error_message: str = ""


def get_or_create_client(db: OrmSession, name: str, slug: str | None = None) -> Client:
    from app.models import Client
    from app.security import normalise_username

    clean_name = " ".join((name or "").split())[:120]
    if not clean_name:
        raise IngestError("Client name is required.")
    if slug:
        clean_slug = normalise_username(slug)
    else:
        candidate = "".join(ch if ch.isalnum() else "-" for ch in clean_name.lower()).strip("-")
        clean_slug = normalise_username(candidate[:40]) if len(candidate) >= 3 else ""
        if not clean_slug:
            raise IngestError("Give the client a short slug (3-40 letters or digits).")
    client = db.scalar(select(Client).where(Client.slug == clean_slug))
    if client is None:
        client = Client(name=clean_name, slug=clean_slug)
        db.add(client)
        db.flush()
    return client


def parse_text(settings: Settings, kind: str, text: str) -> ParseOutcome:
    if kind in {"linux_auth", "linux_syslog"}:
        return parse_linux(text, settings.tz, settings.config.ingest.assume_year)
    if kind == "windows_security_json":
        return parse_windows(text, settings.tz)
    if kind == "windows_security_xml":
        return parse_windows(text, settings.tz)
    raise IngestError(f"Unsupported file kind {kind!r}. Choose one of: {', '.join(KINDS)}.")


def ingest_text(
    db: OrmSession,
    settings: Settings,
    client: Client,
    kind: str,
    filename: str,
    text: str,
    actor: str = "",
    rules: list[Rule] | None = None,
) -> IngestResult:
    if kind not in KINDS:
        raise IngestError(f"Unsupported file kind {kind!r}.")
    clean_name = Path(filename or "upload.log").name[:160] or "upload.log"
    if len(text.encode("utf-8", "replace")) > settings.config.ingest.upload_max_mb * 1024 * 1024:
        raise IngestError(f"File is larger than the {settings.config.ingest.upload_max_mb} MB limit.")

    if rules is None:
        rules = load_rules(settings.config.rules.dir)

    source = db.scalar(
        select(Source).where(
            Source.client_id == client.id, Source.name == clean_name, Source.kind == kind
        )
    )
    if source is None:
        source = Source(client_id=client.id, name=clean_name, kind=kind)
        db.add(source)
        db.flush()

    run = IngestRun(
        client_id=client.id,
        source_id=source.id,
        filename=clean_name,
        kind=kind,
        status="running",
        actor=actor[:120],
    )
    db.add(run)
    db.flush()

    outcome = parse_text(settings, kind, text)
    result = IngestResult(run_id=run.id, source_id=source.id, status="ok")
    result.events_seen = len(outcome.events)
    result.parse_errors = len(outcome.errors)
    result.error_samples = outcome.errors[:5]

    if not outcome.events:
        run.status = "failed" if outcome.errors else "ok"
        run.events_seen = 0
        run.parse_errors = len(outcome.errors)
        run.error_samples = outcome.errors[:5]
        run.finished_at = utcnow()
        result.status = run.status
        result.error_message = (
            outcome.errors[0].get("error", "No records found in the file.")
            if outcome.errors
            else "The file contained no log records."
        )
        return result

    timestamps = [event.ts for event in outcome.events]
    result.first_event_ts = min(timestamps)
    result.last_event_ts = max(timestamps)

    existing = _existing_uids(db, client.id, outcome.events, kind)
    new_events: list[Event] = []
    seen: set[str] = set()
    for parsed in outcome.events:
        uid = event_uid(client.slug, kind, parsed.ts.isoformat(), parsed.raw)
        if uid in existing or uid in seen:
            result.events_skipped += 1
            continue
        seen.add(uid)
        new_events.append(
            Event(
                client_id=client.id,
                source_id=source.id,
                event_uid=uid,
                ts=parsed.ts,
                host=parsed.host[:160],
                user_name=parsed.user[:160],
                source_ip=parsed.source_ip.lower()[:64],
                event_code=parsed.event_code[:80],
                category=parsed.category[:40],
                process_name=parsed.process_name[:400],
                parent_process=parsed.parent_process[:400],
                command_line=parsed.command_line,
                group_name=parsed.group_name[:160],
                message=parsed.message,
                raw=parsed.raw,
                data=parsed.data,
            )
        )
    db.add_all(new_events)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise IngestError("Could not store events; the file may have been ingested concurrently.")

    result.events_new = len(new_events)

    drafts = evaluate_rules(db, client.id, rules, [event.id for event in new_events])
    result.alert_ids = _store_alerts(db, client.id, drafts, source.id)

    source.event_count = (source.event_count or 0) + result.events_seen
    source.last_ingested_at = utcnow()
    if result.first_event_ts and (source.first_event_ts is None or result.first_event_ts < source.first_event_ts):
        source.first_event_ts = result.first_event_ts
    if result.last_event_ts and (source.last_event_ts is None or result.last_event_ts > source.last_event_ts):
        source.last_event_ts = result.last_event_ts

    run.events_seen = result.events_seen
    run.events_new = result.events_new
    run.events_skipped = result.events_skipped
    run.parse_errors = result.parse_errors
    run.error_samples = result.error_samples
    run.alerts_created = len(result.alert_ids)
    run.status = "partial" if outcome.errors else "ok"
    run.finished_at = utcnow()
    result.status = run.status
    return result


def _existing_uids(db: OrmSession, client_id: int, events, kind: str) -> set[str]:
    uids = [event_uid(_client_slug(db, client_id), kind, event.ts.isoformat(), event.raw) for event in events]
    found: set[str] = set()
    for start in range(0, len(uids), 400):
        chunk = uids[start : start + 400]
        rows = db.scalars(
            select(Event.event_uid).where(Event.client_id == client_id, Event.event_uid.in_(chunk))
        )
        found.update(rows)
    return found


def _client_slug(db: OrmSession, client_id: int) -> str:
    from app.models import Client

    client = db.get(Client, client_id)
    if client is None:
        raise IngestError("Client not found.")
    return client.slug


def _store_alerts(db: OrmSession, client_id: int, drafts: list[AlertDraft], source_id: int) -> list[int]:
    created: list[int] = []
    for draft in drafts:
        fingerprint = draft.fingerprint(draft.rule.window_minutes)
        if db.scalar(select(Alert.id).where(Alert.fingerprint == fingerprint)):
            continue
        if draft.rule.type != "match":
            overlap = db.scalar(
                select(Alert.id).where(
                    Alert.client_id == client_id,
                    Alert.rule_id == draft.rule.id,
                    Alert.group_key == draft.group_key,
                    Alert.last_seen >= draft.first_seen,
                    Alert.first_seen <= draft.last_seen,
                )
            )
            if overlap:
                continue
        alert = Alert(
            client_id=client_id,
            rule_id=draft.rule.id,
            title=draft.rule.title,
            description=draft.rule.description,
            severity=draft.rule.severity,
            status="new",
            group_key=draft.group_key[:240],
            fingerprint=fingerprint,
            first_seen=draft.first_seen,
            last_seen=draft.last_seen,
            evidence_event_ids=sorted(set(draft.evidence_ids)),
            details={
                "rule_type": draft.rule.type,
                "tags": draft.rule.tags,
                "recommendation": draft.rule.recommendation,
                "logsource": draft.rule.logsource,
                "group_by": draft.rule.group_by,
                "source_id": source_id,
            },
        )
        db.add(alert)
        db.flush()
        created.append(alert.id)
    return created
