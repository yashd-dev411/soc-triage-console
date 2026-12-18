"""Web console: authentication, CSRF, case workflow and reports."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select

from app.models import Alert, Case, Event, Report, Source
from app.services.cases import open_case_for_alert
from tests.conftest import PASSWORD, csrf_from


def seed_alert_and_case(factory, slug: str = "web-client") -> tuple[int, int]:
    with factory() as db:
        from app.ingest.service import get_or_create_client

        client = get_or_create_client(db, "Web Test Client", slug)
        db.commit()
        source = Source(client_id=client.id, name="auth.log", kind="linux_auth")
        db.add(source)
        db.commit()
        event = Event(
            client_id=client.id,
            source_id=source.id,
            ts=datetime(2026, 12, 10, 18, 48, tzinfo=timezone.utc).replace(tzinfo=None),
            event_uid=f"{slug}-e1",
            raw="Dec 10 18:48:22 nw-web01 sshd[1]: Failed password for invalid user admin from 198.51.100.9 port 40000 ssh2",
            host="nw-web01",
            user_name="admin",
            source_ip="198.51.100.9",
            category="auth",
            line_no=1,
        )
        db.add(event)
        db.commit()
        alert = Alert(
            client_id=client.id,
            rule_id="lnx-ssh-bruteforce-success",
            title="SSH brute force followed by a successful login",
            description="Six failures then a success.",
            severity="high",
            group_key="198.51.100.9",
            fingerprint=f"{slug}-fp",
            first_seen=event.ts,
            last_seen=event.ts,
            evidence_event_ids=[event.id],
            details={"failed_logons": 6},
        )
        db.add(alert)
        db.commit()
        case = open_case_for_alert(db, alert)
        case.suggested_verdict = "true_positive"
        case.suggested_confidence = 0.86
        case.summary = "Six failed passwords from 198.51.100.9, then a successful deploy login."
        case.triage_state = "triaged"
        db.commit()
        return case.id, alert.id


def test_anonymous_visitors_are_sent_to_login(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login")


def test_login_sets_a_session_and_dashboard_renders(logged_in):
    page = logged_in.get("/")
    assert page.status_code == 200
    assert "Security operations" in page.text
    assert "Sign out" in page.text


def test_login_without_csrf_is_refused(client):
    response = client.post(
        "/login",
        data={"username": "analyst", "password": PASSWORD},
        follow_redirects=False,
    )
    assert response.status_code in (400, 403)


def test_wrong_password_is_rejected_without_a_session(client):
    page = client.get("/login")
    token = csrf_from(page.text)
    response = client.post(
        "/login",
        data={"username": "analyst", "password": "wrong-password-here", "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code in (200, 401)
    assert "Incorrect username or password" in response.text
    assert client.get("/", follow_redirects=False).status_code == 303


def test_case_page_shows_agent_evidence_and_trace_link(logged_in, factory):
    case_id, _ = seed_alert_and_case(factory)
    page = logged_in.get(f"/cases/{case_id}")
    assert page.status_code == 200
    assert "Agent assessment" in page.text
    assert "SSH brute force" in page.text
    assert "cited by the agent" not in page.text  # evidence is cited only after a run


def test_accepting_the_suggestion_records_a_verdict(logged_in, factory):
    case_id, _ = seed_alert_and_case(factory)
    page = logged_in.get(f"/cases/{case_id}")
    token = csrf_from(page.text)
    response = logged_in.post(
        f"/cases/{case_id}/accept",
        data={"csrf_token": token, "note": "validated by phone with the client"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    with factory() as db:
        case = db.get(Case, case_id)
        assert case.verdict == "true_positive"
        assert case.verdict_source == "agent"
    detail = logged_in.get(f"/cases/{case_id}")
    assert "Accepted" in detail.text or "accepted" in detail.text


def test_post_without_csrf_is_refused(logged_in, factory):
    case_id, _ = seed_alert_and_case(factory)
    response = logged_in.post(f"/cases/{case_id}/accept", data={"note": "x"}, follow_redirects=False)
    assert response.status_code in (400, 403)


def test_override_requires_a_reason(logged_in, factory):
    case_id, _ = seed_alert_and_case(factory)
    page = logged_in.get(f"/cases/{case_id}")
    token = csrf_from(page.text)
    response = logged_in.post(
        f"/cases/{case_id}/override",
        data={"csrf_token": token, "verdict": "false_positive", "note": ""},
        follow_redirects=False,
    )
    assert response.status_code == 303
    with factory() as db:
        assert db.get(Case, case_id).verdict is None


def test_report_generation_writes_a_file_and_lists_it(logged_in, factory, settings):
    seed_alert_and_case(factory)
    page = logged_in.get("/reports")
    token = csrf_from(page.text)
    response = logged_in.post(
        "/reports/generate",
        data={"csrf_token": token, "day": "2026-12-10", "client_id": "all"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    with factory() as db:
        report = db.scalar(select(Report))
        assert report is not None
        assert report.day.isoformat() == "2026-12-10"
        path = (settings.root / report.path).resolve()
        assert path.exists()
        html = path.read_text(encoding="utf-8")
        assert "Web Test Client" in html
        assert "daily security report" in html
        report_id = report.id
    view = logged_in.get(f"/reports/{report_id}")
    assert view.status_code == 200
    assert "daily security report" in view.text


def test_health_page_reports_database_and_model(logged_in):
    page = logged_in.get("/health")
    assert page.status_code == 200
    assert "System health" in page.text
    assert "Connected" in page.text


def test_ingest_page_loads(logged_in):
    page = logged_in.get("/ingest")
    assert page.status_code == 200
    assert "Load sample events" in page.text
