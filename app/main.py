"""Application factory: config, database, middleware and routes."""

from __future__ import annotations

import logging
import logging.handlers
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import __version__
from app.config import ConfigError, Settings, load_config
from app.db import init_db, make_engine, make_session_factory
from app.web.sessions import AdminRequired, CsrfFailure, LoginRequired, session_middleware
from app.web.templating import make_templates

logger = logging.getLogger(__name__)


def configure_logging(settings: Settings) -> None:
    level = getattr(logging, settings.config.app.log_level, logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    for handler in list(root.handlers):
        root.removeHandler(handler)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    root.addHandler(console)
    log_path = settings.config.logging.file
    if settings.config.logging.max_bytes > 0:
        file_handler = logging.handlers.RotatingFileHandler(
            log_path,
            maxBytes=settings.config.logging.max_bytes,
            backupCount=settings.config.logging.backups,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)


def create_app(settings: Settings | None = None) -> FastAPI:
    try:
        settings = settings or load_config()
    except ConfigError as exc:
        raise RuntimeError(str(exc)) from exc

    configure_logging(settings)
    engine = make_engine(settings.config.database.url)
    init_db(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        from app.services.reputation import ensure_reputation_seeded

        with app.state.session_factory() as db:
            seeded = ensure_reputation_seeded(db, settings.root / "data" / "ip_reputation.csv")
            db.commit()
        if seeded:
            logger.info("Seeded %d local reputation entries.", seeded)
        logger.info(
            "%s %s ready on http://%s:%d (timezone %s)",
            settings.config.app.name,
            __version__,
            settings.config.app.host,
            settings.config.app.port,
            settings.config.app.timezone,
        )
        yield

    app = FastAPI(
        title=settings.config.app.name,
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = make_session_factory(engine)
    app.state.templates = make_templates(settings)

    @app.middleware("http")
    async def request_middleware(request: Request, call_next):
        started = time.monotonic()
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("Unhandled error on %s %s", request.method, request.url.path)
            raise
        if not request.url.path.startswith("/static"):
            duration = int((time.monotonic() - started) * 1000)
            user = getattr(request.state, "user", None)
            logger.info(
                "%s %s -> %s (%d ms)%s",
                request.method,
                request.url.path,
                response.status_code,
                duration,
                f" user={user.username}" if user else "",
            )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        return response

    @app.middleware("http")
    async def session_middleware_wrapper(request: Request, call_next):
        return await session_middleware(request, call_next)

    from app.web.routes_alerts import router as alerts_router
    from app.web.routes_auth import router as auth_router
    from app.web.routes_cases import router as cases_router
    from app.web.routes_dash import router as dash_router
    from app.web.routes_ingest import router as ingest_router
    from app.web.routes_reports import router as reports_router
    from app.web.routes_system import router as system_router

    app.include_router(auth_router)
    app.include_router(dash_router)
    app.include_router(alerts_router)
    app.include_router(cases_router)
    app.include_router(ingest_router)
    app.include_router(reports_router)
    app.include_router(system_router)

    @app.exception_handler(LoginRequired)
    async def login_required_handler(request: Request, exc: LoginRequired):
        target = f"/login?next={exc.next_path}"
        return RedirectResponse(target, status_code=303)

    @app.exception_handler(AdminRequired)
    async def admin_required_handler(request: Request, exc: AdminRequired):
        return render_error(request, 403, "Administrator sign-in required", "This page is restricted to administrators.")

    @app.exception_handler(CsrfFailure)
    async def csrf_failure_handler(request: Request, exc: CsrfFailure):
        return render_error(request, 400, "Form expired", "The security token for this form was missing or stale. Go back, reload the page and try again.")

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        if request.url.path == "/healthz":
            return JSONResponse({"status": "error"}, status_code=exc.status_code)
        titles = {404: "Page not found", 403: "Not allowed", 405: "Method not allowed"}
        return render_error(
            request,
            exc.status_code,
            titles.get(exc.status_code, "Error"),
            exc.detail if isinstance(exc.detail, str) else "The request could not be completed.",
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
        return render_error(
            request,
            500,
            "Something went wrong",
            "The console logged the error. Check logs/soc.log for details.",
        )

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        from sqlalchemy import text

        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            database = "ok"
        except Exception as exc:
            logger.error("Health check database failure: %s", exc)
            database = "error"
        return JSONResponse(
            {
                "status": "ok" if database == "ok" else "degraded",
                "database": database,
                "model_configured": settings.config.model.enabled,
                "version": __version__,
            }
        )

    app.mount("/static", StaticFiles(directory=str(settings.root / "app" / "static")), name="static")
    return app


def render_error(request: Request, status_code: int, title: str, detail: str):
    from app.web.templating import render

    return render(
        request,
        "error.html",
        {"title": title, "detail": detail, "status_code": status_code},
        status_code=status_code,
    )
