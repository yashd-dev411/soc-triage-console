"""Shared route helpers: forms, pagination, flash redirects."""

from __future__ import annotations

from typing import Any

from fastapi import Request
from starlette.responses import RedirectResponse

from app.web.sessions import set_flash, verify_csrf


def form_str(form, name: str, limit: int = 200, default: str = "") -> str:
    value = form.get(name, default)
    if value is None:
        return default
    if not isinstance(value, str):
        value = str(value)
    return value.strip()[:limit]


def form_int(form, name: str, default: int | None = None) -> int | None:
    raw = form.get(name)
    if raw in (None, ""):
        return default
    try:
        return int(str(raw))
    except (TypeError, ValueError):
        return None


def form_bool(form, name: str) -> bool:
    value = form.get(name)
    return value in ("on", "1", "true", "yes")


async def checked_form(request: Request) -> dict:
    """Read a form and verify its CSRF token, raising CsrfFailure on mismatch."""
    form = await request.form()
    verify_csrf(request, form.get("csrf_token"))
    return dict(form)


def parse_page(request: Request, name: str = "page", form: dict | None = None) -> str | None:
    source: Any = form if form is not None else request.query_params
    raw = source.get(name)
    if raw in (None, "", "/"):
        return None
    return str(raw)


def page_number(request: Request, per_page: int = 25) -> int:
    try:
        page = int(request.query_params.get("page", "1"))
    except (TypeError, ValueError):
        page = 1
    return max(1, page)


def flash_redirect(request: Request, url: str, message: str, kind: str = "ok") -> RedirectResponse:
    set_flash(request, message, kind)
    return RedirectResponse(url, status_code=303)


def query_string(**params: Any) -> str:
    from urllib.parse import urlencode

    clean = {key: value for key, value in params.items() if value not in (None, "", "all")}
    return ("?" + urlencode(clean)) if clean else ""


def pagination_context(page: int, per_page: int, total: int) -> dict:
    pages = max(1, -(-total // per_page))
    return {
        "page": page,
        "per_page": per_page,
        "total": total,
        "pages": pages,
        "has_prev": page > 1,
        "has_next": page < pages,
    }


def page_link_prefix(**params: Any) -> str:
    """Query prefix that keeps the current filters when paging."""
    from urllib.parse import urlencode

    clean = {key: value for key, value in params.items() if value not in (None, "", "any", "all")}
    if clean.get("status") == "open":
        clean.pop("status")
    return ("?" + urlencode(clean) + "&") if clean else "?"

