"""Sign-in, first-run setup and sign-out."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select

from app.security import (
    InvalidUsername,
    WeakPassword,
    hash_password,
    login_limiter,
    normalise_username,
    verify_password,
)
from app.timeutil import utcnow
from app.web.helpers import flash_redirect, form_str, parse_page
from app.web.sessions import (
    COOKIE_NAME,
    client_ip,
    current_user,
    end_session,
    rotate_session,
    verify_csrf,
)
from app.web.templating import render

router = APIRouter()


def _user_count(request: Request) -> int:
    from app.models import User

    with request.app.state.session_factory() as db:
        return int(db.scalar(select(func.count(User.id))) or 0)


@router.get("/setup")
async def setup_page(request: Request):
    if _user_count(request) > 0:
        return RedirectResponse("/login", status_code=303)
    return render(request, "setup.html", {"min_password": 12})


@router.post("/setup")
async def setup_submit(request: Request):
    from app.models import User

    if _user_count(request) > 0:
        return flash_redirect(request, "/login", "Setup is already complete. Sign in instead.", "err")
    form = await request.form()
    verify_csrf(request, form.get("csrf_token"))
    username = form_str(form, "username", 80)
    display = form_str(form, "display_name", 120)
    password = form_str(form, "password", 200)
    confirm = form_str(form, "confirm", 200)
    try:
        clean_username = normalise_username(username)
        if password != confirm:
            raise WeakPassword("The two passwords do not match.")
        password_hash = hash_password(password)
    except (InvalidUsername, WeakPassword) as exc:
        return render(
            request,
            "setup.html",
            {"min_password": 12, "error": str(exc), "form": {"username": username, "display_name": display}},
            status_code=400,
        )
    with request.app.state.session_factory() as db:
        user = User(
            username=clean_username,
            display_name=display or clean_username,
            password_hash=password_hash,
            role="admin",
        )
        db.add(user)
        db.commit()
    rotate_session(request, None)
    return flash_redirect(
        request,
        "/login",
        "Administrator account created. Sign in to continue.",
    )


@router.get("/login")
async def login_page(request: Request):
    if _user_count(request) == 0:
        return RedirectResponse("/setup", status_code=303)
    if require_user_or_none(request) is not None:
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", {"next": parse_page(request, "next")})


def require_user_or_none(request: Request):
    return current_user(request)


@router.post("/login")
async def login_submit(request: Request):
    from app.models import User

    form = await request.form()
    verify_csrf(request, form.get("csrf_token"))
    username = form_str(form, "username", 80).lower()
    password = form_str(form, "password", 200)
    next_path = parse_page(request, "next", form=form)
    limiter_key = f"{username}|{client_ip(request)}"

    if login_limiter.blocked(limiter_key):
        return render(
            request,
            "login.html",
            {
                "error": "Too many failed attempts. Wait 10 minutes before trying again.",
                "next": next_path,
            },
            status_code=429,
        )

    with request.app.state.session_factory() as db:
        user = db.scalar(select(User).where(User.username == username))
        if user is None or not verify_password(password, user.password_hash):
            login_limiter.record_failure(limiter_key)
            return render(
                request,
                "login.html",
                {
                    "error": "Incorrect username or password.",
                    "next": next_path,
                    "form": {"username": username},
                },
                status_code=401,
            )
        if not user.is_active:
            return render(
                request,
                "login.html",
                {"error": "This account is deactivated. Ask an administrator.", "next": next_path},
                status_code=403,
            )
        user.last_login_at = utcnow()
        db.commit()
        login_limiter.reset(limiter_key)
        rotate_session(request, user)

    return flash_redirect(
        request,
        next_path or "/",
        f"Welcome back, {user.display_name or user.username}.",
    )


@router.post("/logout")
async def logout(request: Request):
    form = await request.form()
    verify_csrf(request, form.get("csrf_token"))
    end_session(request)
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE_NAME, path="/")
    return response
