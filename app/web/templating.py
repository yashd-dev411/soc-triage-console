"""Jinja templates, filters and shared render helpers."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.templating import Jinja2Templates
from starlette.responses import HTMLResponse

from app import __version__, asset_v
from app.config import Settings
from app.services.cases import REASON_LABELS, VERDICT_LABELS
from app.timeutil import fmt_local, human_duration, to_local

TEMPLATES_DIR = None


def make_templates(settings: Settings) -> Jinja2Templates:
    directory = Path(__file__).resolve().parent.parent / "templates"
    templates = Jinja2Templates(directory=str(directory))

    def localtime(value, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
        if isinstance(value, str):
            from app.timeutil import parse_iso

            value = parse_iso(value)
        return fmt_local(value, settings.tz, fmt)

    def localdate(value) -> str:
        return localtime(value, "%Y-%m-%d")

    def ago(value) -> str:
        if value is None:
            return "—"
        from app.timeutil import as_utc

        delta = as_utc(datetime.now()) - as_utc(value)
        seconds = int(delta.total_seconds())
        if seconds < 0:
            seconds = 0
        if seconds < 60:
            return f"{seconds}s ago"
        if seconds < 3600:
            return f"{seconds // 60}m ago"
        if seconds < 86400:
            return f"{seconds // 3600}h ago"
        return f"{seconds // 86400}d ago"

    def pct(value) -> str:
        if value is None:
            return "—"
        return f"{float(value) * 100:.0f}%"

    def severity_class(value: str | None) -> str:
        return f"sev-{(value or 'low').lower()}"

    def verdict_label(value: str | None) -> str:
        return VERDICT_LABELS.get(value or "", "Not set")

    def verdict_class(value: str | None) -> str:
        return {
            "true_positive": "verdict-tp",
            "false_positive": "verdict-fp",
            "needs_investigation": "verdict-ni",
        }.get(value or "", "verdict-none")

    def state_label(value: str | None) -> str:
        return {
            "pending": "Not triaged",
            "running": "Triage running",
            "triaged": "Agent triaged",
            "untriaged": "Agent could not triage",
            "error": "Triage error",
        }.get(value or "", value or "")

    def reason_label(value: str | None) -> str:
        return REASON_LABELS.get(value or "", value or "—")

    def run_status_class(value: str | None) -> str:
        return {
            "ok": "run-ok",
            "succeeded": "run-ok",
            "partial": "run-warn",
            "failed": "run-fail",
            "timeout": "run-fail",
            "fallback": "run-warn",
            "running": "run-run",
        }.get(value or "", "")

    def jsonpretty(value: Any) -> str:
        import json

        try:
            return json.dumps(value, indent=2, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            return str(value)

    def cents(value: float | int) -> str:
        return human_duration(value)

    templates.env.filters.update(
        {
            "localtime": localtime,
            "localdate": localdate,
            "ago": ago,
            "pct": pct,
            "severity_class": severity_class,
            "verdict_label": verdict_label,
            "verdict_class": verdict_class,
            "state_label": state_label,
            "reason_label": reason_label,
            "run_status_class": run_status_class,
            "jsonpretty": jsonpretty,
            "human_duration": human_duration,
            "localtime_input": lambda value: localtime(value, "%Y-%m-%dT%H:%M"),
        }
    )
    templates.env.globals.update(
        {
            "APP_VERSION": __version__,
            "asset_v": asset_v,
            "localtime": localtime,
            "localdate": localdate,
            "ago": ago,
            "pct": pct,
            "severity_class": severity_class,
            "verdict_label": verdict_label,
            "verdict_class": verdict_class,
            "state_label": state_label,
            "reason_label": reason_label,
            "run_status_class": run_status_class,
            "jsonpretty": jsonpretty,
            "human_duration": human_duration,
        }
    )
    return templates


def nav_counts(request: Request) -> dict:
    """Open-case counts for the sidebar badge; empty when the DB is unreadable."""
    from sqlalchemy import func, select

    from app.models import Case

    try:
        with request.app.state.session_factory() as db:
            open_cases = db.scalar(
                select(func.count(Case.id)).where(Case.status == "open")
            )
    except Exception:  # pragma: no cover - badge is decoration, page still renders
        return {}
    return {"open_cases": int(open_cases or 0)}


def render(
    request: Request,
    template: str,
    context: dict | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    from app.web.sessions import csrf_token, current_user, pop_flash

    settings: Settings = request.app.state.settings
    data = dict(context or {})
    data.setdefault("request", request)
    data.setdefault("user", current_user(request))
    data.setdefault("app_name", settings.config.app.name)
    data.setdefault("csrf_token", csrf_token(request))
    data.setdefault("timezone_name", settings.config.app.timezone)
    data.setdefault("is_local_only", settings.is_local_only)
    data.setdefault("model_enabled", settings.config.model.enabled)
    flash = pop_flash(request)
    data.setdefault("flash", flash)
    data.setdefault("current_path", request.url.path)
    data.setdefault("nav_counts", nav_counts(request))
    return request.app.state.templates.TemplateResponse(
        request, template, data, status_code=status_code
    )
