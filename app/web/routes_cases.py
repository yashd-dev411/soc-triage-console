"""Case queue, detail, workflow actions and agent traces."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from sqlalchemy import case as sql_case, func, or_, select

from app.config import CLOSE_REASONS, SEVERITIES, VERDICTS
from app.models import (
    AgentRun,
    AgentStep,
    Alert,
    Case,
    CaseEvent,
    Client,
    Comment,
    Event,
    Source,
    User,
)
from app.services.cases import (
    REASON_LABELS,
    VERDICT_LABELS,
    accept_suggestion,
    add_comment,
    assign_case,
    close_case,
    get_case,
    override_verdict,
    reopen_case,
)
from app.services.triage import triage_case
from app.web.helpers import (
    checked_form,
    flash_redirect,
    form_str,
    page_link_prefix,
    page_number,
    pagination_context,
)
from app.web.sessions import require_user
from app.web.templating import render

router = APIRouter()

SEVERITY_RANK = sql_case(
    (Case.severity == "critical", 0),
    (Case.severity == "high", 1),
    (Case.severity == "medium", 2),
    else_=3,
)

AUDIT_LABELS = {
    "opened": "Case opened",
    "assigned": "Assigned",
    "unassigned": "Unassigned",
    "triaged": "Agent triage complete",
    "triage_failed": "Agent unavailable",
    "triage_fallback": "Fallback triage",
    "triage_error": "Triage error",
    "verdict_accepted": "Agent verdict accepted",
    "verdict_overridden": "Verdict overridden",
    "commented": "Comment added",
    "closed": "Case closed",
    "reopened": "Case reopened",
}


def _filters(request: Request) -> dict:
    status = request.query_params.get("status", "open")
    state = request.query_params.get("state", "")
    verdict = request.query_params.get("verdict", "")
    severity = request.query_params.get("severity", "")
    assignee = request.query_params.get("assignee", "")
    client_id = request.query_params.get("client", "")
    query = request.query_params.get("q", "").strip()[:120]
    return {
        "status": status if status in {"open", "closed", "all"} else "open",
        "state": state,
        "verdict": verdict if verdict in VERDICTS else "",
        "severity": severity if severity in SEVERITIES else "",
        "assignee": assignee if assignee in {"me", "unassigned", "any"} else "any",
        "client": int(client_id) if client_id.isdigit() else None,
        "q": query,
    }


@router.get("/cases")
async def case_list(request: Request):
    user = require_user(request)
    filters = _filters(request)
    page = page_number(request, 25)
    per_page = 25
    with request.app.state.session_factory() as db:
        stmt = (
            select(Case, Client.name, User.display_name)
            .join(Client, Case.client_id == Client.id)
            .outerjoin(User, Case.assignee_id == User.id)
        )
        count_stmt = select(func.count(Case.id)).join(Client, Case.client_id == Client.id)
        conditions = []
        if filters["status"] != "all":
            conditions.append(Case.status == filters["status"])
        if filters["state"]:
            conditions.append(Case.triage_state == filters["state"])
        if filters["verdict"]:
            conditions.append(Case.verdict == filters["verdict"])
        if filters["severity"]:
            conditions.append(Case.severity == filters["severity"])
        if filters["client"]:
            conditions.append(Case.client_id == filters["client"])
        if filters["assignee"] == "me":
            conditions.append(Case.assignee_id == user.id)
        elif filters["assignee"] == "unassigned":
            conditions.append(Case.assignee_id.is_(None))
        if filters["q"]:
            pattern = f"%{filters['q'].lower()}%"
            conditions.append(
                or_(
                    func.lower(Case.title).like(pattern),
                    func.lower(Case.ref).like(pattern),
                    func.lower(Case.summary).like(pattern),
                )
            )
        for condition in conditions:
            stmt = stmt.where(condition)
            count_stmt = count_stmt.where(condition)
        total = int(db.scalar(count_stmt) or 0)
        rows = list(
            db.execute(
                stmt.order_by(SEVERITY_RANK, Case.updated_at.desc())
                .offset((page - 1) * per_page)
                .limit(per_page)
            )
        )
        clients = list(db.scalars(select(Client).order_by(Client.name)))
    return render(
        request,
        "cases.html",
        {
            "rows": rows,
            "clients": clients,
            "filters": filters,
            "pagination": pagination_context(page, per_page, total),
            "page_query": page_link_prefix(
                status=filters["status"],
                state=filters["state"],
                verdict=filters["verdict"],
                severity=filters["severity"],
                assignee=filters["assignee"],
                client=filters["client"],
                q=filters["q"],
            ),
            "verdicts": VERDICTS,
            "states": ["pending", "running", "triaged", "untriaged", "error"],
            "verdict_labels": VERDICT_LABELS,
        },
    )


@router.get("/cases/{case_id}")
async def case_detail(request: Request, case_id: int):
    require_user(request)
    settings = request.app.state.settings
    with request.app.state.session_factory() as db:
        case = db.get(Case, case_id)
        if case is None:
            raise HTTPException(404, "Case not found.")
        alert = db.get(Alert, case.alert_id)
        client = db.get(Client, case.client_id)
        evidence = list(
            db.scalars(
                select(Event)
                .where(Event.id.in_((alert.evidence_event_ids if alert else []) or []))
                .order_by(Event.ts.asc())
            )
        )
        latest_run = db.get(AgentRun, case.last_run_id) if case.last_run_id else None
        cited_ids: list[int] = []
        if latest_run and latest_run.conclusion:
            cited_ids = list(latest_run.conclusion.get("evidence_event_ids") or [])
        runs = list(
            db.execute(
                select(AgentRun, func.count(AgentStep.id))
                .outerjoin(AgentStep, AgentStep.run_id == AgentRun.id)
                .where(AgentRun.case_id == case.id)
                .group_by(AgentRun.id)
                .order_by(AgentRun.started_at.desc())
            )
        )
        users = list(
            db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.username))
        )
        comments = list(
            db.scalars(
                select(Comment)
                .where(Comment.case_id == case.id)
                .order_by(Comment.created_at.asc())
            )
        )
        audit = list(
            db.scalars(
                select(CaseEvent)
                .where(CaseEvent.case_id == case.id)
                .order_by(CaseEvent.created_at.desc())
                .limit(40)
            )
        )
    return render(
        request,
        "case_detail.html",
        {
            "case": case,
            "alert": alert,
            "client": client,
            "evidence": evidence,
            "cited_ids": cited_ids,
            "latest_run": latest_run,
            "runs": runs,
            "users": users,
            "comments": comments,
            "audit": audit,
            "audit_labels": AUDIT_LABELS,
            "verdicts": VERDICTS,
            "verdict_labels": VERDICT_LABELS,
            "close_reasons": CLOSE_REASONS,
            "reason_labels": REASON_LABELS,
            "confidence_review_below": settings.config.triage.confidence_review_below,
        },
    )


@router.post("/cases/{case_id}/accept")
async def case_accept(request: Request, case_id: int):
    user = require_user(request)
    form = await checked_form(request)
    note = form_str(form, "note", 2000)
    with request.app.state.session_factory() as db:
        case = get_case(db, case_id)
        try:
            accept_suggestion(db, case, user, note)
        except ValueError as exc:
            return flash_redirect(request, f"/cases/{case_id}", str(exc), "err")
        db.commit()
    return flash_redirect(request, f"/cases/{case_id}", "Agent verdict accepted.")


@router.post("/cases/{case_id}/override")
async def case_override(request: Request, case_id: int):
    user = require_user(request)
    form = await checked_form(request)
    verdict = form_str(form, "verdict", 40)
    note = form_str(form, "note", 4000)
    with request.app.state.session_factory() as db:
        case = get_case(db, case_id)
        try:
            override_verdict(db, case, user, verdict, note)
        except ValueError as exc:
            return flash_redirect(request, f"/cases/{case_id}", str(exc), "err")
        db.commit()
    return flash_redirect(request, f"/cases/{case_id}", "Verdict overridden by analyst.")


@router.post("/cases/{case_id}/assign")
async def case_assign(request: Request, case_id: int):
    user = require_user(request)
    form = await checked_form(request)
    choice = form_str(form, "assignee", 40)
    with request.app.state.session_factory() as db:
        case = get_case(db, case_id)
        assignee: User | None = None
        if choice == "me":
            assignee = user
        elif choice:
            assignee = db.get(User, int(choice)) if choice.isdigit() else None
            if assignee is None:
                return flash_redirect(request, f"/cases/{case_id}", "That analyst was not found.", "err")
        assign_case(db, case, user, assignee)
        db.commit()
    return flash_redirect(request, f"/cases/{case_id}", "Assignment updated.")


@router.post("/cases/{case_id}/comment")
async def case_comment(request: Request, case_id: int):
    user = require_user(request)
    form = await checked_form(request)
    body = form_str(form, "body", 4000)
    with request.app.state.session_factory() as db:
        case = get_case(db, case_id)
        try:
            add_comment(db, case, user, body)
        except ValueError as exc:
            return flash_redirect(request, f"/cases/{case_id}", str(exc), "err")
        db.commit()
    return flash_redirect(request, f"/cases/{case_id}", "Comment added.")


@router.post("/cases/{case_id}/close")
async def case_close(request: Request, case_id: int):
    user = require_user(request)
    form = await checked_form(request)
    verdict = form_str(form, "verdict", 40)
    reason = form_str(form, "reason", 40)
    note = form_str(form, "note", 4000)
    with request.app.state.session_factory() as db:
        case = get_case(db, case_id)
        try:
            close_case(db, case, user, verdict, reason, note)
        except ValueError as exc:
            return flash_redirect(request, f"/cases/{case_id}", str(exc), "err")
        db.commit()
    return flash_redirect(request, f"/cases/{case_id}", f"Case closed ({case.ref}).")


@router.post("/cases/{case_id}/reopen")
async def case_reopen(request: Request, case_id: int):
    user = require_user(request)
    form = await checked_form(request)
    note = form_str(form, "note", 2000)
    with request.app.state.session_factory() as db:
        case = get_case(db, case_id)
        try:
            reopen_case(db, case, user, note)
        except ValueError as exc:
            return flash_redirect(request, f"/cases/{case_id}", str(exc), "err")
        db.commit()
    return flash_redirect(request, f"/cases/{case_id}", "Case reopened.")


@router.post("/cases/{case_id}/triage")
async def case_triage(request: Request, case_id: int, background_tasks: BackgroundTasks):
    require_user(request)
    form = await checked_form(request)
    mode = form_str(form, "mode", 20, "auto")
    if mode not in {"auto", "fallback"}:
        mode = "auto"
    settings = request.app.state.settings
    factory = request.app.state.session_factory
    with request.app.state.session_factory() as db:
        case = get_case(db, case_id)
        if case.status == "closed":
            return flash_redirect(request, f"/cases/{case_id}", "Reopen the case before triaging.", "err")
        if case.triage_state == "running":
            return flash_redirect(request, f"/cases/{case_id}", "Triage is already running.", "err")
    background_tasks.add_task(triage_case, settings, factory, case_id, mode)
    return flash_redirect(
        request,
        f"/cases/{case_id}",
        "Triage started. Refresh in a moment to see the result."
        if mode == "auto"
        else "Fallback triage started.",
    )


@router.get("/runs/{run_id}")
async def run_detail(request: Request, run_id: int):
    require_user(request)
    with request.app.state.session_factory() as db:
        run = db.get(AgentRun, run_id)
        if run is None:
            raise HTTPException(404, "Agent run not found.")
        case = db.get(Case, run.case_id)
        client = db.get(Client, case.client_id) if case else None
        steps = list(
            db.scalars(
                select(AgentStep)
                .where(AgentStep.run_id == run.id)
                .order_by(AgentStep.seq.asc())
            )
        )
    return render(
        request,
        "run_detail.html",
        {"run": run, "case": case, "client": client, "steps": steps},
    )


@router.get("/events/{event_id}")
async def event_detail(request: Request, event_id: int):
    require_user(request)
    with request.app.state.session_factory() as db:
        event = db.get(Event, event_id)
        if event is None:
            raise HTTPException(404, "Event not found.")
        client = db.get(Client, event.client_id)
        source = db.get(Source, event.source_id)
        nearby = list(
            db.scalars(
                select(Event)
                .where(
                    Event.source_id == event.source_id,
                    Event.id != event.id,
                    Event.ts >= event.ts - timedelta(minutes=10),
                    Event.ts <= event.ts + timedelta(minutes=10),
                )
                .order_by(Event.ts.asc(), Event.id.asc())
                .limit(12)
            )
        )
    return render(
        request,
        "event_detail.html",
        {
            "event": event,
            "client": client,
            "source": source,
            "nearby": nearby,
        },
    )
