"""Case lifecycle: open, assign, verdicts, comments and closure."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession

from app.config import CLOSE_REASONS, VERDICTS
from app.models import Alert, Case, CaseEvent, Comment, User
from app.timeutil import utcnow

VERDICT_LABELS = {
    "true_positive": "True positive",
    "false_positive": "False positive",
    "needs_investigation": "Needs investigation",
}
REASON_LABELS = {
    "confirmed_incident": "Confirmed incident",
    "benign_activity": "Benign or authorised activity",
    "duplicate": "Duplicate",
    "insufficient_evidence": "Insufficient evidence",
    "escalated": "Escalated",
    "other": "Other",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class CaseError(ValueError):
    pass


def record_case_event(
    db: OrmSession,
    case: Case,
    actor: User | None,
    action: str,
    *,
    field: str = "",
    from_value: str = "",
    to_value: str = "",
    note: str = "",
) -> CaseEvent:
    event = CaseEvent(
        case_id=case.id,
        actor=(actor.display_name or actor.username) if actor else "system",
        actor_id=actor.id if actor else None,
        action=action,
        field=field,
        from_value=from_value,
        to_value=to_value,
        note=note[:4000],
    )
    db.add(event)
    case.updated_at = utcnow()
    return event


def open_case_for_alert(db: OrmSession, alert: Alert) -> Case:
    existing = db.scalar(select(Case).where(Case.alert_id == alert.id))
    if existing is not None:
        return existing
    case = Case(
        ref="pending",
        client_id=alert.client_id,
        alert_id=alert.id,
        title=alert.title,
        severity=alert.severity,
        status="open",
        triage_state="pending",
    )
    db.add(case)
    db.flush()
    case.ref = f"CASE-{case.id:05d}"
    record_case_event(db, case, None, "opened", note=f"Created from alert {alert.id}.")
    alert.status = "linked"
    db.flush()
    return case


def open_cases_for_alerts(db: OrmSession, alerts: list[Alert]) -> list[Case]:
    return [open_case_for_alert(db, alert) for alert in alerts]


def get_case(db: OrmSession, case_id: int) -> Case:
    case = db.get(Case, case_id)
    if case is None:
        raise CaseError("Case not found.")
    return case


def assign_case(db: OrmSession, case: Case, actor: User, assignee: User | None) -> None:
    if case.status == "closed":
        raise CaseError("Reopen the case before changing its assignee.")
    previous = case.assignee_id
    if previous == (assignee.id if assignee else None):
        return
    case.assignee_id = assignee.id if assignee else None
    record_case_event(
        db,
        case,
        actor,
        "assigned" if assignee else "unassigned",
        field="assignee_id",
        from_value=str(previous or ""),
        to_value=str(assignee.id if assignee else ""),
        note=(assignee.display_name or assignee.username) if assignee else "",
    )
    case.updated_at = utcnow()


def accept_suggestion(db: OrmSession, case: Case, actor: User, note: str = "") -> None:
    if case.status == "closed":
        raise CaseError("Reopen the case before recording a verdict.")
    if not case.suggested_verdict:
        raise CaseError("There is no agent suggestion to accept yet.")
    previous = case.verdict or ""
    case.verdict = case.suggested_verdict
    case.verdict_source = "agent"
    case.verdict_note = note[:2000]
    record_case_event(
        db,
        case,
        actor,
        "verdict_accepted",
        field="verdict",
        from_value=previous,
        to_value=case.verdict,
        note=note,
    )
    case.updated_at = utcnow()


def override_verdict(db: OrmSession, case: Case, actor: User, verdict: str, note: str) -> None:
    if case.status == "closed":
        raise CaseError("Reopen the case before recording a verdict.")
    if verdict not in VERDICTS:
        raise CaseError("Choose a valid verdict.")
    if not note.strip():
        raise CaseError("A note is required when overriding the agent's suggestion.")
    previous = case.verdict or ""
    case.verdict = verdict
    case.verdict_source = "analyst"
    case.verdict_note = note[:2000]
    record_case_event(
        db,
        case,
        actor,
        "verdict_overridden",
        field="verdict",
        from_value=previous,
        to_value=verdict,
        note=note,
    )
    case.updated_at = utcnow()


def add_comment(db: OrmSession, case: Case, actor: User, body: str) -> Comment:
    text = body.strip()
    if not text:
        raise CaseError("Comment cannot be empty.")
    if len(text) > 4000:
        raise CaseError("Comment is too long (maximum 4000 characters).")
    comment = Comment(
        case_id=case.id,
        author_id=actor.id,
        author=actor.display_name or actor.username,
        body=text,
    )
    db.add(comment)
    record_case_event(db, case, actor, "commented", note=text[:500])
    case.updated_at = utcnow()
    return comment


def close_case(
    db: OrmSession,
    case: Case,
    actor: User,
    verdict: str,
    reason: str,
    note: str,
) -> None:
    if verdict not in VERDICTS:
        raise CaseError("Choose a valid verdict before closing.")
    if reason not in CLOSE_REASONS:
        raise CaseError("Choose a valid close reason.")
    if reason in {"benign_activity", "duplicate", "other", "insufficient_evidence"} and not note.strip():
        raise CaseError("Add a short note explaining this close reason.")
    previous = case.verdict or ""
    case.verdict = verdict
    case.verdict_source = "analyst_close" if previous != verdict else case.verdict_source
    case.close_reason = reason
    case.close_note = note[:4000]
    case.status = "closed"
    case.closed_at = utcnow()
    case.updated_at = utcnow()
    record_case_event(
        db,
        case,
        actor,
        "closed",
        field="status",
        from_value="open",
        to_value="closed",
        note=f"{REASON_LABELS[reason]}" + (f": {note}" if note else ""),
    )


def reopen_case(db: OrmSession, case: Case, actor: User, note: str = "") -> None:
    if case.status == "open":
        raise CaseError("This case is already open.")
    case.status = "open"
    case.closed_at = None
    case.close_reason = None
    case.close_note = ""
    case.updated_at = utcnow()
    record_case_event(
        db,
        case,
        actor,
        "reopened",
        field="status",
        from_value="closed",
        to_value="open",
        note=note[:2000],
    )
