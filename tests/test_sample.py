"""End-to-end sample bundle: ingest, detection, triage and reporting."""

from __future__ import annotations

from sqlalchemy import func, select

from app.models import Alert, Case, Client, Event, Report
from app.services.reporting import generate_daily_report
from app.services.sample import load_sample
from app.services.triage import triage_case
from app.timeutil import to_local


def test_sample_bundle_ingests_and_opens_cases(settings, factory):
    result = load_sample(settings, factory, actor="pytest")
    assert result["events_new"] == 20000
    assert result["errors"] == []
    assert len(result["alert_ids"]) == 7
    assert len(result["case_ids"]) == 7
    with factory() as db:
        assert db.scalar(select(func.count(Event.id))) == 20000
        assert db.scalar(select(func.count(Case.id))) == 7
        refs = list(db.scalars(select(Case.ref).order_by(Case.ref)))
    assert refs[0].startswith("CASE-")


def test_sample_load_is_idempotent(settings, factory):
    load_sample(settings, factory, actor="pytest")
    second = load_sample(settings, factory, actor="pytest")
    assert second["events_new"] == 0
    with factory() as db:
        assert db.scalar(select(func.count(Event.id))) == 20000
        assert db.scalar(select(func.count(Alert.id))) == 7


def test_fallback_triage_solves_the_benign_scanner(settings, factory):
    load_sample(settings, factory, actor="pytest")
    with factory() as db:
        alert = db.scalar(select(Alert).where(Alert.rule_id == "win-failed-logon-threshold"))
        case = db.scalar(select(Case).where(Case.alert_id == alert.id))
        case_id = case.id
    outcome = triage_case(settings, factory, case_id, mode="fallback")
    # The fallback is a suggestion, so the case stays in the human review queue.
    assert outcome.triage_state == "untriaged"
    assert outcome.mode == "fallback"
    assert outcome.verdict == "false_positive"
    with factory() as db:
        case = db.get(Case, case_id)
        assert case.suggested_verdict == "false_positive"
        assert 0.5 <= case.suggested_confidence <= 0.95
        assert "scanner" in (case.summary or "").lower() or "scan" in (case.summary or "").lower()


def test_daily_report_covers_the_sample_day(settings, factory):
    load_sample(settings, factory, actor="pytest")
    with factory() as db:
        alert = db.scalars(select(Alert).order_by(Alert.id)).first()
        northwind = db.scalar(select(Client).where(Client.slug == "northwind"))
        day = to_local(alert.first_seen, settings.tz).date()
        report = generate_daily_report(db, settings, northwind, day, generated_by="pytest")
        db.commit()
        path = settings.root / report.path
        assert path.exists()
        html = path.read_text(encoding="utf-8")
        report.day = day
        stored = db.get(Report, report.id)
        assert stored is not None
    assert "Northwind" in html
    assert "Detections by severity" in html
    assert "CASE-" in html
