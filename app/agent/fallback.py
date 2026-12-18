"""Deterministic fallback used when no model is reachable.

It never pretends to be the model: the run is marked ``fallback``, the case stays
``untriaged``, and the note is built only from rule metadata, local reputation and
event ids. The analyst still gets a useful starting point.
"""

from __future__ import annotations

import ipaddress
import time
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession

from app.config import Settings
from app.models import AgentRun, AgentStep, Alert, Case, Client, Event, IpReputation
from app.timeutil import utcnow

TRUE_POSITIVE_RULES = {
    "lnx-ssh-bruteforce-success": (0.85, "A burst of failed SSH passwords was followed by a successful login."),
    "win-bruteforce-success": (0.85, "A burst of failed Windows logons was followed by a successful logon."),
    "win-admin-group-add": (0.8, "An account was added to the local Administrators group."),
    "lnx-new-sudo-user": (0.8, "An account was added to a privileged Linux group."),
    "win-suspicious-powershell": (0.75, "PowerShell ran with encoded, hidden or download-capable arguments."),
    "win-audit-log-cleared": (0.9, "The Windows Security audit log was cleared."),
}


def build_fallback_conclusion(
    db: OrmSession, settings: Settings, case: Case, alert: Alert, client: Client
) -> dict:
    evidence = list(
        db.scalars(
            select(Event)
            .where(Event.id.in_(alert.evidence_event_ids or []), Event.client_id == client.id)
            .order_by(Event.ts.asc())
        )
    )
    evidence_ids = [event.id for event in evidence[:12]]
    citation = ", ".join(f"#{event_id}" for event_id in evidence_ids) or "(none)"

    ip_value = None
    try:
        ip_value = str(ipaddress.ip_address(alert.group_key))
    except ValueError:
        ip_value = None
    reputation = None
    if ip_value:
        reputation = db.scalar(select(IpReputation).where(IpReputation.ip == ip_value))

    prior_count = db.scalar(
        select(Case.id)
        .join(Alert, Case.alert_id == Alert.id)
        .where(
            Case.client_id == client.id,
            Case.id != case.id,
            Alert.rule_id == alert.rule_id,
            Alert.group_key == alert.group_key,
        )
        .limit(1)
    )
    prior_note = (
        " An earlier case exists for the same rule and group; check it before deciding."
        if prior_count
        else ""
    )

    verdict = "needs_investigation"
    confidence = 0.35
    reason = "The rule fired, but this fallback cannot weigh the surrounding context reliably."

    if alert.rule_id in TRUE_POSITIVE_RULES:
        confidence, reason = TRUE_POSITIVE_RULES[alert.rule_id]
        verdict = "true_positive"
    elif alert.rule_id in {"win-failed-logon-threshold", "lnx-ssh-failure-threshold"}:
        if reputation and reputation.verdict in {"benign", "internal_scanner"}:
            verdict = "false_positive"
            confidence = 0.8
            reason = (
                f"The source {ip_value or alert.group_key} is listed as "
                f"{reputation.category or reputation.verdict}"
                + (f": {reputation.note}" if reputation.note else "")
                + "."
            )
        elif reputation and reputation.verdict in {"malicious", "suspicious"}:
            verdict = "true_positive"
            confidence = 0.75
            reason = (
                f"The source {ip_value or alert.group_key} is listed as "
                f"{reputation.category or reputation.verdict}"
                + (f": {reputation.note}" if reputation.note else "")
                + "."
            )
        else:
            reason = (
                "Repeated authentication failures are suspicious, but the source is not in the "
                "local reputation list; confirm whether it is an authorised scanner or service."
            )
    elif alert.rule_id == "win-suspicious-service-install":
        reason = "A service was installed from a user-writable path; the binary and installer account need checking."

    if reputation and reputation.verdict in {"malicious", "suspicious"} and verdict != "false_positive":
        reason += (
            f" The source {ip_value} is listed in the local reputation list as "
            f"{reputation.category or reputation.verdict}"
            + (f": {reputation.note}" if reputation.note else "")
            + "."
        )

    summary = (
        f"Model unavailable; deterministic evidence summary, not a model judgement. "
        f"Rule '{alert.rule_id}' fired on evidence events {citation}. {reason}{prior_note} "
        "Confirm the cited lines before accepting or closing."
    )
    actions = []
    recommendation = (alert.details or {}).get("recommendation", "")
    if recommendation:
        actions.append(recommendation)
    actions.append("Check the cited evidence lines and confirm the source and account owner.")
    return {
        "verdict": verdict,
        "confidence": confidence,
        "summary": summary[:2000],
        "evidence_event_ids": evidence_ids,
        "recommended_actions": actions[:5],
        "mitre_techniques": list((alert.details or {}).get("tags") or [])[:6],
        "fallback": True,
    }


def record_fallback_run(
    db: OrmSession,
    settings: Settings,
    case: Case,
    alert: Alert,
    client: Client,
    reason: str,
) -> tuple[AgentRun, dict]:
    started = time.monotonic()
    run = AgentRun(
        case_id=case.id,
        mode="fallback",
        status="fallback",
        model="deterministic-fallback",
        endpoint="not used",
        started_at=utcnow(),
    )
    db.add(run)
    db.commit()
    try:
        conclusion = build_fallback_conclusion(db, settings, case, alert, client)
        run.conclusion = conclusion
        run.duration_ms = int((time.monotonic() - started) * 1000)
        run.finished_at = utcnow()
        step = AgentStep(
            run_id=run.id,
            seq=1,
            kind="notice",
            name="fallback",
            content=conclusion["summary"],
            payload={"reason": reason[:1000], "conclusion": conclusion},
        )
        db.add(step)
        db.commit()
        return run, conclusion
    except Exception:
        run.status = "failed"
        run.error = "Fallback summary could not be generated."
        run.finished_at = utcnow()
        db.commit()
        raise
