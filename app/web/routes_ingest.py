"""Upload new log files and load the bundled sample bundle."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from sqlalchemy import select

from app.ingest.rules import RuleError, load_rules
from app.ingest.service import KINDS, IngestError, get_or_create_client, ingest_text
from app.models import Alert, Client, IngestRun, Source
from app.services.cases import open_cases_for_alerts
from app.services.sample import SampleError, load_sample
from app.services.triage import triage_case
from app.web.helpers import checked_form, flash_redirect, form_str
from app.web.sessions import require_user
from app.web.templating import render

router = APIRouter()

MAX_AUTO_TRIAGE = 25


def _recent_runs(db) -> list:
    return list(
        db.execute(
            select(IngestRun, Client.name, Source.name)
            .join(Client, IngestRun.client_id == Client.id)
            .join(Source, IngestRun.source_id == Source.id)
            .order_by(IngestRun.started_at.desc())
            .limit(15)
        )
    )


@router.get("/ingest")
async def ingest_page(request: Request):
    require_user(request)
    settings = request.app.state.settings
    with request.app.state.session_factory() as db:
        clients = list(db.scalars(select(Client).order_by(Client.name)))
        runs = _recent_runs(db)
    sample_manifest = settings.root / "data" / "sample" / "manifest.json"
    return render(
        request,
        "ingest.html",
        {
            "clients": clients,
            "kinds": KINDS,
            "runs": runs,
            "sample_available": sample_manifest.exists(),
            "max_upload_mb": settings.config.ingest.upload_max_mb,
            "auto_triage": settings.config.ingest.auto_triage,
        },
    )


@router.post("/ingest")
async def ingest_upload(request: Request, background_tasks: BackgroundTasks):
    user = require_user(request)
    settings = request.app.state.settings
    form = await checked_form(request)
    kind = form_str(form, "kind", 60)
    client_choice = form_str(form, "client_id", 30)
    filename = ""
    try:
        rules = load_rules(settings.config.rules.dir)
    except RuleError as exc:
        return flash_redirect(request, "/ingest", f"Rule pack error: {exc}", "err")
    if kind not in KINDS:
        return flash_redirect(request, "/ingest", "Choose a supported file type.", "err")

    upload = form.get("file")
    if upload is None or isinstance(upload, str) or not getattr(upload, "filename", ""):
        return flash_redirect(request, "/ingest", "Choose a log file to upload.", "err")
    filename = Path(upload.filename).name[:200]
    limit = settings.config.ingest.upload_max_mb * 1024 * 1024
    payload = await upload.read(limit + 1)
    if len(payload) > limit:
        return flash_redirect(
            request, "/ingest", f"File is larger than the {settings.config.ingest.upload_max_mb} MB limit.", "err"
        )
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        return flash_redirect(request, "/ingest", "File is not valid UTF-8 text.", "err")

    try:
        with request.app.state.session_factory() as db:
            if client_choice == "new":
                name = form_str(form, "new_client_name", 120)
                slug = form_str(form, "new_client_slug", 40) or None
                if not name:
                    raise IngestError("Give the new client a name.")
                client = get_or_create_client(db, name, slug)
            else:
                if not client_choice.isdigit():
                    raise IngestError("Choose a client.")
                client = db.get(Client, int(client_choice))
                if client is None:
                    raise IngestError("That client does not exist.")
            result = ingest_text(
                db, settings, client, kind, filename, text, actor=user.username, rules=rules
            )
            db.commit()
            alerts = list(
                db.scalars(select(Alert).where(Alert.id.in_(result.alert_ids)))
            )
            new_cases = open_cases_for_alerts(db, alerts) if alerts else []
            db.commit()
    except IngestError as exc:
        return flash_redirect(request, "/ingest", str(exc), "err")

    triaged = 0
    if settings.config.ingest.auto_triage:
        for case in new_cases[:MAX_AUTO_TRIAGE]:
            background_tasks.add_task(
                triage_case, settings, request.app.state.session_factory, case.id, "auto"
            )
            triaged += 1

    message = (
        f"{filename}: {result.events_new} new events, {result.events_skipped} duplicates skipped, "
        f"{result.parse_errors} parse issues, {len(result.alert_ids)} new detections."
    )
    if result.error_message:
        message += f" {result.error_message}"
        return flash_redirect(request, "/ingest", message, "err")
    if triaged:
        message += f" Triage queued for {triaged} case(s)."
    return flash_redirect(request, "/ingest", message, "ok" if result.status == "ok" else "warn")


@router.post("/ingest/sample")
async def ingest_sample(request: Request, background_tasks: BackgroundTasks):
    user = require_user(request)
    settings = request.app.state.settings
    await checked_form(request)
    try:
        result = load_sample(settings, request.app.state.session_factory, actor=user.username)
    except SampleError as exc:
        return flash_redirect(request, "/ingest", str(exc), "err")
    with request.app.state.session_factory() as db:
        alerts = list(db.scalars(select(Alert).where(Alert.id.in_(result["alert_ids"]))))
        cases = open_cases_for_alerts(db, alerts) if alerts else []
        db.commit()
    triaged = 0
    if settings.config.ingest.auto_triage:
        for case in cases[:MAX_AUTO_TRIAGE]:
            background_tasks.add_task(
                triage_case, settings, request.app.state.session_factory, case.id, "auto"
            )
            triaged += 1
    message = (
        f"Sample bundle: {result['events_new']} new events and {len(result['alert_ids'])} new detections "
        f"across {len(result['clients'])} clients"
    )
    if result["errors"]:
        message += f"; {len(result['errors'])} file errors (see the table below)"
    if triaged:
        message += f". Triage queued for {triaged} case(s)."
    kind = "ok" if not result["errors"] else "warn"
    return flash_redirect(request, "/ingest", message, kind)
