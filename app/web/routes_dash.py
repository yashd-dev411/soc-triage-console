"""Dashboard."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Request
from sqlalchemy import and_, case as sql_case, func, select

from app.models import Alert, Case, Client, IngestRun, Source, User
from app.timeutil import utcnow
from app.web.helpers import page_number
from app.web.sessions import require_user
from app.web.templating import render

router = APIRouter()

SEVERITY_RANK = sql_case(
    (Case.severity == "critical", 0),
    (Case.severity == "high", 1),
    (Case.severity == "medium", 2),
    else_=3,
)

TRIAGE_ACTION_LABELS = {
    "pending": "Queued",
    "running": "Running",
    "untriaged": "Needs review",
    "error": "Triage error",
    "triaged": "Triaged",
}


@router.get("/")
async def dashboard(request: Request):
    user = require_user(request)
    settings = request.app.state.settings
    since = utcnow() - timedelta(hours=24)
    with request.app.state.session_factory() as db:
        open_cases = int(db.scalar(select(func.count(Case.id)).where(Case.status == "open")) or 0)
        untriaged = int(
            db.scalar(
                select(func.count(Case.id)).where(
                    Case.status == "open",
                    Case.triage_state.in_(["pending", "running", "untriaged", "error"]),
                )
            )
            or 0
        )
        high_open = int(
            db.scalar(
                select(func.count(Case.id)).where(
                    Case.status == "open", Case.severity.in_(["critical", "high"])
                )
            )
            or 0
        )
        closed_24h = int(
            db.scalar(
                select(func.count(Case.id)).where(
                    Case.status == "closed", Case.closed_at >= since
                )
            )
            or 0
        )
        alerts_24h = int(
            db.scalar(select(func.count(Alert.id)).where(Alert.first_seen >= since)) or 0
        )
        attention = list(
            db.execute(
                select(Case, Client.name, User.display_name)
                .join(Client, Case.client_id == Client.id)
                .outerjoin(User, Case.assignee_id == User.id)
                .where(Case.status == "open")
                .order_by(SEVERITY_RANK, Case.created_at.desc())
                .limit(7)
            )
        )
        recent_alerts = list(
            db.execute(
                select(Alert, Client.name)
                .join(Client, Alert.client_id == Client.id)
                .order_by(Alert.last_seen.desc())
                .limit(6)
            )
        )
        clients = list(
            db.execute(
                select(
                    Client,
                    func.count(Case.id).filter(Case.status == "open"),
                    func.count(Case.id).filter(
                        and_(Case.status == "open", Case.triage_state != "triaged")
                    ),
                )
                .outerjoin(Case, Case.client_id == Client.id)
                .group_by(Client.id)
                .order_by(Client.name)
            )
        )
        ingest_runs = list(
            db.execute(
                select(IngestRun, Client.name)
                .join(Client, IngestRun.client_id == Client.id)
                .order_by(IngestRun.started_at.desc())
                .limit(5)
            )
        )
        last_ingest = ingest_runs[0] if ingest_runs else None
    return render(
        request,
        "dashboard.html",
        {
            "counts": {
                "open_cases": open_cases,
                "untriaged": untriaged,
                "high_open": high_open,
                "closed_24h": closed_24h,
                "alerts_24h": alerts_24h,
            },
            "attention": attention,
            "recent_alerts": recent_alerts,
            "clients": clients,
            "ingest_runs": ingest_runs,
            "last_ingest": last_ingest,
            "model_enabled": settings.config.model.enabled,
            "triage_labels": TRIAGE_ACTION_LABELS,
        },
    )
