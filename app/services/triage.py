"""Triage orchestration: model run, failure handling and fallback."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

from sqlalchemy.orm import Session as OrmSession, sessionmaker

from app.agent.fallback import record_fallback_run
from app.agent.llm import ModelError
from app.agent.loop import AgentFailure, AgentTimeout, run_model_triage
from app.config import Settings
from app.models import AgentRun, Alert, Case, Client
from app.services.cases import record_case_event
from app.timeutil import utcnow

logger = logging.getLogger(__name__)


class TriageError(RuntimeError):
    pass


@dataclass(slots=True)
class TriageOutcome:
    case_id: int
    triage_state: str
    verdict: str | None
    confidence: float | None
    run_id: int | None
    mode: str
    error: str = ""


def triage_case(
    settings: Settings,
    factory: sessionmaker,
    case_id: int,
    mode: str = "auto",
) -> TriageOutcome:
    """Triage one case. ``mode`` is auto, model or fallback."""
    if mode not in {"auto", "model", "fallback"}:
        raise TriageError(f"Unknown triage mode {mode!r}.")

    with factory() as db:
        case = db.get(Case, case_id)
        if case is None:
            raise TriageError(f"Case {case_id} does not exist.")
        if case.status == "closed":
            raise TriageError("Reopen the case before running triage.")
        alert = db.get(Alert, case.alert_id)
        client = db.get(Client, case.client_id)
        if alert is None or client is None:
            raise TriageError("The case is missing its alert or client record.")

        case.triage_state = "running"
        case.updated_at = utcnow()
        db.commit()

        model_ready = settings.config.model.enabled and mode != "fallback"
        if not model_ready:
            reason = (
                "Triage mode was set to fallback."
                if mode == "fallback"
                else "No model endpoint is configured (model.base_url is empty)."
            )
            return _finish_fallback(db, settings, case, alert, client, reason)

        run = AgentRun(
            case_id=case.id,
            mode="model",
            status="running",
            model=settings.config.model.name,
            endpoint=settings.config.model.base_url,
            started_at=utcnow(),
        )
        db.add(run)
        db.commit()
        started = time.monotonic()
        try:
            conclusion = run_model_triage(db, settings, case, alert, client, run)
        except Exception as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            run.status = "timeout" if isinstance(exc, AgentTimeout) else "failed"
            run.error = f"{type(exc).__name__}: {exc}"[:4000]
            run.duration_ms = elapsed
            run.finished_at = utcnow()
            db.commit()
            logger.warning("Triage failed for case %s: %s", case.ref, exc)
            reason = f"The model run failed: {run.error}"
            outcome = _finish_fallback(db, settings, case, alert, client, reason)
            outcome.run_id = run.id
            return outcome

        elapsed = int((time.monotonic() - started) * 1000)
        run.status = "succeeded"
        run.conclusion = conclusion
        run.duration_ms = elapsed
        run.finished_at = utcnow()
        _apply_suggestion(db, case, conclusion, run.id)
        case.triage_state = "triaged"
        record_case_event(
            db,
            case,
            None,
            "triaged",
            note=(
                f"{conclusion['verdict']} at {conclusion['confidence']:.0%} confidence "
                f"by the model ({run.total_tokens} tokens, {elapsed} ms)."
            ),
        )
        db.commit()
        return TriageOutcome(
            case_id=case.id,
            triage_state="triaged",
            verdict=conclusion["verdict"],
            confidence=conclusion["confidence"],
            run_id=run.id,
            mode="model",
        )


def _finish_fallback(
    db: OrmSession,
    settings: Settings,
    case: Case,
    alert: Alert,
    client: Client,
    reason: str,
) -> TriageOutcome:
    try:
        run, conclusion = record_fallback_run(db, settings, case, alert, client, reason)
    except Exception as exc:
        logger.exception("Fallback triage failed for case %s", case.ref)
        case.triage_state = "error"
        case.summary = (
            "Automated triage could not complete and the deterministic fallback also failed. "
            "Review the evidence manually."
        )
        case.updated_at = utcnow()
        record_case_event(db, case, None, "triage_error", note=str(exc)[:1000])
        db.commit()
        return TriageOutcome(
            case_id=case.id,
            triage_state="error",
            verdict=None,
            confidence=None,
            run_id=None,
            mode="fallback",
            error=str(exc),
        )

    _apply_suggestion(db, case, conclusion, run.id)
    case.triage_state = "untriaged"
    action = "triage_failed" if reason.startswith("The model run failed") else "triage_fallback"
    record_case_event(
        db,
        case,
        None,
        action,
        note=(reason[:1200] + f" Deterministic suggestion: {conclusion['verdict']} "
              f"at {conclusion['confidence']:.0%}."),
    )
    db.commit()
    return TriageOutcome(
        case_id=case.id,
        triage_state="untriaged",
        verdict=conclusion["verdict"],
        confidence=conclusion["confidence"],
        run_id=run.id,
        mode="fallback",
    )


def _apply_suggestion(db: OrmSession, case: Case, conclusion: dict, run_id: int) -> None:
    case.suggested_verdict = conclusion["verdict"]
    case.suggested_confidence = conclusion["confidence"]
    case.summary = conclusion["summary"]
    case.last_run_id = run_id
    case.updated_at = utcnow()
