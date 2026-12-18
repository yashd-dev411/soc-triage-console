"""Health checks and workspace settings (admin only)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select

from app import __version__
from app.agent.llm import ModelClient
from app.models import AgentRun, Alert, Case, Client, Event, IngestRun, Report, User
from app.security import InvalidUsername, WeakPassword, hash_password, normalise_username
from app.timeutil import fmt_local, utcnow
from app.web.helpers import checked_form, flash_redirect, form_str
from app.web.sessions import require_admin, require_user
from app.web.templating import render

router = APIRouter()


@router.get("/health")
async def health_page(request: Request):
    require_user(request)
    settings = request.app.state.settings
    counts = {}
    with request.app.state.session_factory() as db:
        for label, model in (
            ("clients", Client),
            ("events", Event),
            ("alerts", Alert),
            ("cases", Case),
            ("reports", Report),
            ("ingest_runs", IngestRun),
            ("agent_runs", AgentRun),
            ("users", User),
        ):
            counts[label] = int(db.scalar(select(func.count(model.id))) or 0)
        db_ok = True
        db_error = ""
        try:
            db.execute(select(1))
        except Exception as exc:
            db_ok = False
            db_error = str(exc)
    probe = getattr(request.app.state, "model_probe", None)
    return render(
        request,
        "health.html",
        {
            "counts": counts,
            "db_ok": db_ok,
            "db_error": db_error,
            "probe": probe,
            "model": settings.config.model,
            "config_path": str(settings.path),
            "config_source": settings.path.name,
            "version": __version__,
            "is_local_only": settings.is_local_only,
            "host": settings.config.app.host,
            "port": settings.config.app.port,
            "database_url": settings.config.database.url,
            "reports_dir": settings.config.reports.dir,
            "rules_dir": settings.config.rules.dir,
            "started_at": getattr(request.app.state, "started_at", None),
            "now": utcnow(),
            "timezone_name": settings.config.app.timezone,
            "max_upload_mb": settings.config.ingest.upload_max_mb,
        },
    )


@router.post("/health/check-model")
async def health_check_model(request: Request):
    require_user(request)
    await checked_form(request)
    settings = request.app.state.settings
    probe = ModelClient(settings).health()
    probe["checked_at"] = fmt_local(utcnow(), settings.tz)
    request.app.state.model_probe = probe
    if probe.get("ok"):
        message = "Model endpoint answered"
        if probe.get("models"):
            message += ": " + ", ".join(probe["models"][:3])
    else:
        message = "Model endpoint unavailable: " + str(probe.get("error", "unknown error"))
    return flash_redirect(request, "/health", message, "ok" if probe.get("ok") else "err")


@router.get("/settings")
async def settings_page(request: Request):
    require_admin(request)
    settings = request.app.state.settings
    with request.app.state.session_factory() as db:
        users = list(db.scalars(select(User).order_by(User.username)))
    return render(
        request,
        "settings.html",
        {
            "config": settings.public_dict(),
            "config_path": str(settings.path),
            "users": users,
            "timezone_name": settings.config.app.timezone,
        },
    )


@router.post("/settings/users")
async def settings_add_user(request: Request):
    actor = require_admin(request)
    form = await checked_form(request)
    username_raw = form_str(form, "username", 80)
    display = form_str(form, "display_name", 120) or username_raw
    role = form_str(form, "role", 20) or "analyst"
    password = form_str(form, "password", 200)
    try:
        username = normalise_username(username_raw)
        if role not in {"analyst", "admin"}:
            raise ValueError("Role must be analyst or admin.")
        password_hash = hash_password(password)
    except (InvalidUsername, WeakPassword, ValueError) as exc:
        return flash_redirect(request, "/settings", str(exc), "err")
    with request.app.state.session_factory() as db:
        existing = db.scalar(select(User).where(User.username == username))
        if existing is not None:
            return flash_redirect(request, "/settings", f"User {username} already exists.", "err")
        db.add(User(username=username, display_name=display, role=role, password_hash=password_hash))
        db.commit()
    del actor
    return flash_redirect(request, "/settings", f"Created user {username}.", "ok")


@router.post("/settings/users/{user_id}/toggle")
async def settings_toggle_user(request: Request, user_id: int):
    actor = require_admin(request)
    await checked_form(request)
    with request.app.state.session_factory() as db:
        user = db.get(User, user_id)
        if user is None:
            raise HTTPException(404, "User not found.")
        if user.id == actor.id:
            return flash_redirect(request, "/settings", "You cannot deactivate your own account.", "err")
        user.is_active = not user.is_active
        db.commit()
        state = "activated" if user.is_active else "deactivated"
        name = user.username
    return flash_redirect(request, "/settings", f"User {name} {state}.", "ok")


@router.post("/settings/users/password")
async def settings_reset_password(request: Request):
    require_admin(request)
    form = await checked_form(request)
    user_id = form_str(form, "user_id", 20)
    password = form_str(form, "password", 200)
    if not user_id.isdigit():
        return flash_redirect(request, "/settings", "Choose a user to reset.", "err")
    try:
        password_hash = hash_password(password)
    except WeakPassword as exc:
        return flash_redirect(request, "/settings", str(exc), "err")
    with request.app.state.session_factory() as db:
        user = db.get(User, int(user_id))
        if user is None:
            raise HTTPException(404, "User not found.")
        user.password_hash = password_hash
        db.commit()
        name = user.username
    return flash_redirect(request, "/settings", f"Password reset for {name}.", "ok")
