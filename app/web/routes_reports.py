"""Daily client reports: list, generate and download."""

from __future__ import annotations

from datetime import date

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from sqlalchemy import select

from app.models import Client, Report
from app.services.reporting import generate_for_day, report_path
from app.timeutil import local_today
from app.web.helpers import checked_form, flash_redirect, form_str
from app.web.sessions import require_user
from app.web.templating import render

router = APIRouter()


def _parse_day(raw: str) -> date | None:
    try:
        return date.fromisoformat(raw) if raw else None
    except ValueError:
        return None


@router.get("/reports")
async def reports_page(request: Request):
    require_user(request)
    settings = request.app.state.settings
    day = _parse_day(request.query_params.get("day", "")) or local_today(settings.tz)
    with request.app.state.session_factory() as db:
        clients = list(db.scalars(select(Client).order_by(Client.name)))
        rows = list(
            db.execute(
                select(Report, Client)
                .join(Client, Client.id == Report.client_id)
                .order_by(Report.day.desc(), Client.name)
                .limit(60)
            ).all()
        )
    return render(
        request,
        "reports.html",
        {
            "client_rows": clients,
            "rows": rows,
            "day": day,
            "day_iso": day.isoformat(),
            "today_iso": local_today(settings.tz).isoformat(),
            "timezone_name": settings.config.app.timezone,
        },
    )


@router.post("/reports/generate")
async def reports_generate(request: Request):
    user = require_user(request)
    form = await checked_form(request)
    settings = request.app.state.settings
    day = _parse_day(form_str(form, "day", 10)) or local_today(settings.tz)
    client_id = form_str(form, "client_id", 20)
    with request.app.state.session_factory() as db:
        client = None
        if client_id and client_id != "all":
            client = db.get(Client, int(client_id)) if client_id.isdigit() else None
            if client is None:
                raise HTTPException(404, "Client not found.")
        results = generate_for_day(db, settings, day=day, client=client, generated_by=user.username)
    ok = [item.name for item, report, error in results if report is not None]
    failed = [(item.name, error) for item, report, error in results if error]
    if failed:
        message = f"Generated {len(ok)} report(s); failed for " + ", ".join(
            f"{name} ({error})" for name, error in failed
        )
    else:
        message = f"Generated {len(ok)} report(s) for {day.isoformat()}."
    return flash_redirect(request, f"/reports?day={day.isoformat()}", message, "err" if failed else "ok")


@router.get("/reports/{report_id}")
async def report_open(request: Request, report_id: int):
    """Open the generated HTML in the browser."""
    require_user(request)
    settings = request.app.state.settings
    with request.app.state.session_factory() as db:
        report = db.get(Report, report_id)
        if report is None:
            raise HTTPException(404, "Report not found.")
        path = report_path(settings, report)
    if not path.exists():
        raise HTTPException(404, "Report file is missing on disk.")
    return FileResponse(path, media_type="text/html", headers={"Content-Disposition": "inline"})


@router.get("/reports/{report_id}/file")
async def report_download(request: Request, report_id: int):
    """Download the same file as an attachment."""
    require_user(request)
    settings = request.app.state.settings
    with request.app.state.session_factory() as db:
        report = db.get(Report, report_id)
        if report is None:
            raise HTTPException(404, "Report not found.")
        client = db.get(Client, report.client_id)
        path = report_path(settings, report)
        filename = f"{client.slug if client else 'client'}-{report.day.isoformat()}.html"
    if not path.exists():
        raise HTTPException(404, "Report file is missing on disk.")
    return FileResponse(path, media_type="text/html", filename=filename)
