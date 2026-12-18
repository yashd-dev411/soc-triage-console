"""Server-side sessions, authentication and CSRF protection."""

from __future__ import annotations

from datetime import timedelta
from urllib.parse import quote

from fastapi import Request
from sqlalchemy.orm import Session as OrmSession

from app.models import LoginSession, User
from app.security import hash_token, new_token, tokens_equal
from app.timeutil import utcnow

COOKIE_NAME = "soc_session"


class LoginRequired(Exception):
    def __init__(self, next_path: str = "/"):
        self.next_path = next_path


class AdminRequired(Exception):
    pass


class CsrfFailure(Exception):
    pass


def _session_length(request: Request) -> int:
    return int(request.app.state.settings.config.app.session_hours)


def _load_user(db: OrmSession, user_id: int | None) -> User | None:
    if not user_id:
        return None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        return None
    return user


async def session_middleware(request: Request, call_next):
    if request.url.path.startswith("/static/"):
        return await call_next(request)

    factory = request.app.state.session_factory
    original_token = request.cookies.get(COOKIE_NAME)
    token = original_token
    row: LoginSession | None = None
    user: User | None = None

    with factory() as db:
        if token:
            row = db.get(LoginSession, hash_token(token))
            if row is not None and row.expires_at <= utcnow():
                db.delete(row)
                db.commit()
                row = None
        if row is None:
            token = new_token()
            row = LoginSession(
                token_hash=hash_token(token),
                csrf=new_token(),
                expires_at=utcnow() + timedelta(hours=_session_length(request)),
            )
            db.add(row)
            db.commit()
        user = _load_user(db, row.user_id)
        if row.user_id and user is None:
            row.user_id = None
            db.commit()
        elif row.expires_at - utcnow() < timedelta(hours=_session_length(request) / 2):
            row.expires_at = utcnow() + timedelta(hours=_session_length(request))
            db.commit()

    request.state.session_row = row
    request.state.session_token = token
    request.state.user = user
    request.state.flash = ""

    response = await call_next(request)

    if request.state.session_token != original_token:
        if request.state.session_token is None:
            response.delete_cookie(COOKIE_NAME, path="/")
        else:
            response.set_cookie(
                COOKIE_NAME,
                request.state.session_token,
                max_age=_session_length(request) * 3600,
                httponly=True,
                samesite="lax",
                secure=bool(request.app.state.settings.config.app.secure_cookies),
                path="/",
            )
    return response


def current_user(request: Request) -> User | None:
    return getattr(request.state, "user", None)


def require_user(request: Request) -> User:
    user = current_user(request)
    if user is None:
        path = request.url.path
        if request.url.query:
            path += "?" + request.url.query
        raise LoginRequired(quote(path, safe="/?=&"))
    return user


def require_admin(request: Request) -> User:
    user = require_user(request)
    if user.role != "admin":
        raise AdminRequired()
    return user


def csrf_token(request: Request) -> str:
    row = getattr(request.state, "session_row", None)
    return row.csrf if row else ""


def verify_csrf(request: Request, submitted: str | None) -> None:
    row = getattr(request.state, "session_row", None)
    if row is None or not tokens_equal(row.csrf, submitted):
        raise CsrfFailure()


def rotate_session(request: Request, user: User | None) -> None:
    """Create a fresh session (new id and CSRF token) after privilege changes."""
    factory = request.app.state.session_factory
    old_token = getattr(request.state, "session_token", None)
    with factory() as db:
        if old_token:
            old = db.get(LoginSession, hash_token(old_token))
            if old is not None:
                db.delete(old)
                db.flush()
        token = new_token()
        row = LoginSession(
            token_hash=hash_token(token),
            csrf=new_token(),
            user_id=user.id if user else None,
            expires_at=utcnow() + timedelta(hours=_session_length(request)),
        )
        db.add(row)
        db.commit()
    request.state.session_token = token
    request.state.session_row = row
    request.state.user = user


def end_session(request: Request) -> None:
    """Log out and leave a fresh anonymous session (so the login form has a CSRF token)."""
    rotate_session(request, None)


def set_flash(request: Request, message: str, kind: str = "ok") -> None:
    row = getattr(request.state, "session_row", None)
    if row is None:
        return
    payload = f"{kind}:{message}"[:900]
    factory = request.app.state.session_factory
    with factory() as db:
        stored = db.get(LoginSession, row.token_hash)
        if stored is not None:
            stored.flash = payload
            db.commit()
            row.flash = payload


def pop_flash(request: Request) -> tuple[str, str] | None:
    row = getattr(request.state, "session_row", None)
    if row is None or not row.flash:
        return None
    kind, _, message = row.flash.partition(":")
    factory = request.app.state.session_factory
    with factory() as db:
        stored = db.get(LoginSession, row.token_hash)
        if stored is not None:
            stored.flash = ""
            db.commit()
    row.flash = ""
    return kind, message


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"
