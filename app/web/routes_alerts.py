"""Detection queue and alert evidence."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, or_, select

from app.config import SEVERITIES
from app.models import Alert, Case, Client, Event
from app.services.cases import open_case_for_alert
from app.web.helpers import (
    checked_form,
    flash_redirect,
    form_int,
    form_str,
    page_number,
    pagination_context,
    page_link_prefix,
)
from app.web.sessions import require_user
from app.web.templating import render

router = APIRouter()


def _alert_filters(request: Request) -> dict:
    severity = request.query_params.get("severity", "")
    client_id = request.query_params.get("client", "")
    query = request.query_params.get("q", "").strip()[:120]
    return {
        "severity": severity if severity in SEVERITIES else "",
        "client": int(client_id) if client_id.isdigit() else None,
        "q": query,
    }


@router.get("/alerts")
async def alert_list(request: Request):
    require_user(request)
    filters = _alert_filters(request)
    page = page_number(request, 30)
    per_page = 30
    with request.app.state.session_factory() as db:
        stmt = select(Alert, Client.name).join(Client, Alert.client_id == Client.id)
        count_stmt = select(func.count(Alert.id)).join(Client, Alert.client_id == Client.id)
        if filters["severity"]:
            stmt = stmt.where(Alert.severity == filters["severity"])
            count_stmt = count_stmt.where(Alert.severity == filters["severity"])
        if filters["client"]:
            stmt = stmt.where(Alert.client_id == filters["client"])
            count_stmt = count_stmt.where(Alert.client_id == filters["client"])
        if filters["q"]:
            pattern = f"%{filters['q'].lower()}%"
            condition = or_(
                func.lower(Alert.title).like(pattern),
                func.lower(Alert.rule_id).like(pattern),
                func.lower(Alert.group_key).like(pattern),
            )
            stmt = stmt.where(condition)
            count_stmt = count_stmt.where(condition)
        total = int(db.scalar(count_stmt) or 0)
        rows = list(
            db.execute(
                stmt.order_by(Alert.last_seen.desc(), Alert.id.desc())
                .offset((page - 1) * per_page)
                .limit(per_page)
            )
        )
        clients = list(db.scalars(select(Client).order_by(Client.name)))
    return render(
        request,
        "alerts.html",
        {
            "rows": rows,
            "clients": clients,
            "filters": filters,
            "pagination": pagination_context(page, per_page, total),
            "page_query": page_link_prefix(
                severity=filters["severity"], client=filters["client"], q=filters["q"]
            ),
        },
    )


@router.get("/alerts/{alert_id}")
async def alert_detail(request: Request, alert_id: int):
    require_user(request)
    with request.app.state.session_factory() as db:
        alert = db.get(Alert, alert_id)
        if alert is None:
            raise HTTPException(404, "Detection not found.")
        client = db.get(Client, alert.client_id)
        case_row = db.execute(
            select(Case.id, Case.ref, Case.status, Case.triage_state).where(
                Case.alert_id == alert.id
            )
        ).first()
        evidence = list(
            db.scalars(
                select(Event)
                .where(Event.id.in_(alert.evidence_event_ids or []))
                .order_by(Event.ts.asc())
            )
        )
    return render(
        request,
        "alert_detail.html",
        {
            "alert": alert,
            "client": client,
            "case": case_row,
            "evidence": evidence,
        },
    )


@router.post("/alerts/{alert_id}/open")
async def alert_open_case(request: Request, alert_id: int):
    user = require_user(request)
    await checked_form(request)
    with request.app.state.session_factory() as db:
        alert = db.get(Alert, alert_id)
        if alert is None:
            raise HTTPException(404, "Detection not found.")
        case = db.scalar(select(Case).where(Case.alert_id == alert.id))
        if case is None:
            case = open_case_for_alert(db, alert)
            db.commit()
    return flash_redirect(request, f"/cases/{case.id}", f"Case {case.ref} opened.")
