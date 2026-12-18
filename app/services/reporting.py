"""Daily client reports: one self-contained HTML file per client per day."""

from __future__ import annotations

import logging
from datetime import date, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session as OrmSession

from app import __version__, asset_v
from app.config import Settings
from app.models import AgentRun, Alert, Case, Client, Comment, Event, Report
from app.services.cases import VERDICT_LABELS
from app.timeutil import fmt_local, local_day_bounds, local_today, utcnow

logger = logging.getLogger(__name__)

SEVERITIES = ("critical", "high", "medium", "low")
TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"


class ReportError(RuntimeError):
    pass


def _environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["num"] = lambda value: f"{int(value):,}"
    env.globals["asset_v"] = asset_v
    return env


def report_path(settings: Settings, report: Report) -> Path:
    path = Path(report.path)
    return path if path.is_absolute() else (settings.root / path).resolve()


def _stored_path(settings: Settings, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(settings.root))
    except ValueError:
        return str(path.resolve())


def _day_bounds(day: date, settings: Settings) -> tuple[datetime, datetime]:
    return local_day_bounds(day, settings.tz)


def collect_day(db: OrmSession, settings: Settings, client: Client, day: date) -> dict:
    start, end = _day_bounds(day, settings)
    tz = settings.tz

    events = int(
        db.scalar(
            select(func.count(Event.id)).where(
                Event.client_id == client.id, Event.ts >= start, Event.ts <= end
            )
        )
        or 0
    )
    alerts = list(
        db.execute(
            select(Alert)
            .where(Alert.client_id == client.id, Alert.first_seen >= start, Alert.first_seen <= end)
            .order_by(Alert.severity, Alert.first_seen)
        ).scalars()
    )
    severity_counts = {name: 0 for name in SEVERITIES}
    for alert in alerts:
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1

    case_rows = list(
        db.execute(
            select(Case)
            .where(
                Case.client_id == client.id,
                or_(
                    and_(Case.created_at >= start, Case.created_at <= end),
                    and_(Case.closed_at >= start, Case.closed_at <= end),
                ),
            )
            .order_by(Case.created_at)
        ).scalars()
    )
    open_cases = int(
        db.scalar(
            select(func.count(Case.id)).where(Case.client_id == client.id, Case.status == "open")
        )
        or 0
    )
    case_by_alert = {}
    if case_rows:
        case_by_alert = {case.alert_id: case for case in case_rows}
    all_cases_for_alerts = {
        case.alert_id: case
        for case in db.execute(
            select(Case).where(Case.client_id == client.id, Case.alert_id.in_([a.id for a in alerts]))
        ).scalars()
    }
    case_by_alert.update(all_cases_for_alerts)

    verdict_counts = {"true_positive": 0, "false_positive": 0, "needs_investigation": 0}
    for case in set(case_by_alert.values()):
        if case.verdict in verdict_counts:
            verdict_counts[case.verdict] += 1

    confidences = [
        case.suggested_confidence
        for case in set(case_by_alert.values())
        if case.suggested_confidence is not None
    ]
    avg_confidence = round(sum(confidences) / len(confidences), 2) if confidences else None

    case_ids = [case.id for case in set(case_by_alert.values())]
    runs = []
    if case_ids:
        runs = list(
            db.execute(
                select(AgentRun, Case)
                .join(Case, Case.id == AgentRun.case_id)
                .where(
                    AgentRun.case_id.in_(case_ids),
                    AgentRun.started_at >= start,
                    AgentRun.started_at <= end,
                )
                .order_by(AgentRun.started_at)
            ).all()
        )
    comments = []
    if case_ids:
        comments = list(
            db.execute(
                select(Comment, Case)
                .join(Case, Case.id == Comment.case_id)
                .where(
                    Comment.case_id.in_(case_ids),
                    Comment.created_at >= start,
                    Comment.created_at <= end,
                )
                .order_by(Comment.created_at)
            ).all()
        )

    alert_rows = []
    for alert in alerts:
        case = case_by_alert.get(alert.id)
        alert_rows.append(
            {
                "title": alert.title,
                "rule_id": alert.rule_id,
                "severity": alert.severity,
                "first_seen": fmt_local(alert.first_seen, tz),
                "last_seen": fmt_local(alert.last_seen, tz),
                "case_ref": case.ref if case else "—",
                "case_status": case.status if case else "—",
                "verdict": case.verdict if case else None,
                "verdict_label": VERDICT_LABELS.get(case.verdict, "Open") if case else "Open",
                "confidence": case.suggested_confidence if case else None,
            }
        )

    triaged = sum(1 for alert in alerts if (case_by_alert.get(alert.id) and case_by_alert[alert.id].triage_state == "triaged"))
    return {
        "day": day,
        "day_label": day.strftime("%d %B %Y"),
        "generated_at": fmt_local(utcnow(), tz, "%d %B %Y %H:%M"),
        "events": events,
        "alert_rows": alert_rows,
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "case_rows": [
            {
                "ref": case.ref,
                "title": case.title,
                "severity": case.severity,
                "status": case.status,
                "triage_state": case.triage_state,
                "verdict": case.verdict,
                "verdict_label": VERDICT_LABELS.get(case.verdict, "Pending"),
                "confidence": case.suggested_confidence,
                "summary": case.summary,
                "close_reason": case.close_reason,
            }
            for case in sorted(set(case_by_alert.values()), key=lambda c: c.created_at)
        ],
        "open_cases": open_cases,
        "verdict_counts": verdict_counts,
        "verdict_labels": VERDICT_LABELS,
        "avg_confidence": avg_confidence,
        "triaged": triaged,
        "coverage": round(triaged / len(alerts), 2) if alerts else None,
        "runs": [
            {
                "case_ref": case.ref,
                "mode": run.mode,
                "status": run.status,
                "model": run.model,
                "tool_calls": run.tool_calls,
                "duration_ms": run.duration_ms,
                "tokens": run.total_tokens,
            }
            for run, case in runs
        ],
        "comments": [
            {"case_ref": case.ref, "author": comment.author, "body": comment.body, "at": fmt_local(comment.created_at, tz)}
            for comment, case in comments
        ],
        "start_local": fmt_local(start, tz, "%d %b %Y %H:%M"),
        "end_local": fmt_local(end, tz, "%d %b %Y %H:%M"),
        "timezone_name": settings.config.app.timezone,
        "client": client,
        "app_name": settings.config.app.name,
        "version": __version__,
    }


def generate_daily_report(
    db: OrmSession,
    settings: Settings,
    client: Client,
    day: date | None = None,
    generated_by: str = "system",
) -> Report:
    day = day or local_today(settings.tz)
    data = collect_day(db, settings, client, day)
    html = _environment().get_template("report_template.html").render(**data)
    out_dir = Path(settings.config.reports.dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{client.slug}-{day.isoformat()}.html"
    path = out_dir / filename
    path.write_text(html, encoding="utf-8")

    report = db.scalar(
        select(Report).where(Report.client_id == client.id, Report.day == day)
    )
    if report is None:
        report = Report(client_id=client.id, day=day, path=_stored_path(settings, path))
        db.add(report)
    report.path = _stored_path(settings, path)
    report.generated_by = generated_by[:120]
    report.created_at = utcnow()
    db.flush()
    logger.info("Wrote daily report %s", path)
    return report


def generate_for_day(
    db: OrmSession,
    settings: Settings,
    day: date | None = None,
    client: Client | None = None,
    generated_by: str = "system",
) -> list[tuple[Client, Report | None, str]]:
    day = day or local_today(settings.tz)
    clients = [client] if client else list(db.execute(select(Client).order_by(Client.name)).scalars())
    results: list[tuple[Client, Report | None, str]] = []
    for item in clients:
        try:
            report = generate_daily_report(db, settings, item, day, generated_by)
            db.commit()
            results.append((item, report, ""))
        except Exception as exc:  # one client must not block the others
            db.rollback()
            logger.exception("Report generation failed for %s", item.slug)
            results.append((item, None, str(exc)))
    return results
