"""Detection rules: thresholds, sequences, narrowing and deduplication."""

from __future__ import annotations

from sqlalchemy import func, select

from app.ingest.rules import load_rules
from app.ingest.service import get_or_create_client, ingest_text
from app.models import Alert, Event

RULES = load_rules("data/rules")


def linux_fail(i: int, ip: str = "198.51.100.9", user: str = "admin") -> str:
    minute = 10 + (i % 10)
    second = (i // 10) * 20
    return f"Dec 10 18:{minute:02d}:{second:02d} nw-web01 sshd[10{i}]: Failed password for invalid user {user} from {ip} port {40000 + i} ssh2"


def linux_ok(ip: str = "198.51.100.9", user: str = "deploy") -> str:
    return f"Dec 10 18:30:00 nw-web01 sshd[2000]: Accepted password for {user} from {ip} port 42000 ssh2"


def win_json(event_id: int, ip: str, user: str = "administrator", when: str = "2026-12-10T18:00:00Z", extra: str = "") -> str:
    return (
        '{"TimeCreated":"%s","EventID":%d,"Computer":"RIV-FS01","TargetUserName":"%s",'
        '"IpAddress":"%s","Message":"event" %s}'
        % (when, event_id, user, ip, extra)
    )


def ingest(settings, factory, name: str, kind: str, text: str, filename: str = "test.log"):
    with factory() as db:
        client = get_or_create_client(db, name)
        db.commit()
        result = ingest_text(db, settings, client, kind, filename, text, actor="pytest", rules=RULES)
        db.commit()
        alerts = list(db.scalars(select(Alert).where(Alert.client_id == client.id)))
        return result, alerts


def test_bruteforce_then_success_raises_one_sequence_alert(settings, factory):
    text = "\n".join([linux_fail(i) for i in range(6)] + [linux_ok()])
    result, alerts = ingest(settings, factory, "Rule Test A", "linux_auth", text)
    assert result.events_new == 7
    ids = [alert.rule_id for alert in alerts]
    assert "lnx-ssh-bruteforce-success" in ids
    alert = next(alert for alert in alerts if alert.rule_id == "lnx-ssh-bruteforce-success")
    assert alert.severity == "high"
    assert len(alert.evidence_event_ids) >= 6


def test_failures_without_success_do_not_raise_the_sequence(settings, factory):
    text = "\n".join(linux_fail(i) for i in range(6))
    _, alerts = ingest(settings, factory, "Rule Test B", "linux_auth", text)
    assert alerts == []


def test_threshold_needs_fifteen_failures_in_ten_minutes(settings, factory):
    text = "\n".join(linux_fail(i, ip="203.0.113.5") for i in range(15))
    _, alerts = ingest(settings, factory, "Rule Test C", "linux_auth", text)
    assert [alert.rule_id for alert in alerts] == ["lnx-ssh-failure-threshold"]


def test_windows_threshold_alerts_and_stops_there(settings, factory):
    lines = [win_json(4625, "10.30.9.9", when=f"2026-12-10T18:{i:02d}:00Z") for i in range(12)]
    _, alerts = ingest(settings, factory, "Rule Test D", "windows_security_json", "\n".join(lines))
    assert [alert.rule_id for alert in alerts] == ["win-failed-logon-threshold"]
    assert len(alerts[0].evidence_event_ids) == 10


def test_admin_group_add_alerts_but_other_groups_do_not(settings, factory):
    added = win_json(4732, "10.30.9.9", user="Administrators", extra=',"MemberName":"svc-admin"')
    other = win_json(4732, "10.30.9.9", user="Remote Desktop Users", extra=',"MemberName":"svc-admin"', when="2026-12-10T18:05:00Z")
    _, alerts = ingest(settings, factory, "Rule Test E", "windows_security_json", added + "\n" + other)
    assert [alert.rule_id for alert in alerts] == ["win-admin-group-add"]
    assert len(alerts[0].evidence_event_ids) == 1


def test_powershell_rule_needs_suspicious_arguments(settings, factory):
    encoded = win_json(
        4688,
        "10.30.9.9",
        extra=',"NewProcessName":"C:\\\\Windows\\\\System32\\\\powershell.exe","CommandLine":"powershell.exe -enc SQBFAFgA","ParentProcessName":"WINWORD.EXE"',
    )
    benign = win_json(
        4688,
        "10.30.9.9",
        extra=',"NewProcessName":"C:\\\\Windows\\\\System32\\\\powershell.exe","CommandLine":"powershell.exe -File backup.ps1"',
        when="2026-12-10T18:06:00Z",
    )
    _, alerts = ingest(settings, factory, "Rule Test F", "windows_security_json", encoded + "\n" + benign)
    assert [alert.rule_id for alert in alerts] == ["win-suspicious-powershell"]


def test_audit_log_clear_is_critical(settings, factory):
    line = win_json(1102, "10.30.9.9", extra=',"SubjectUserName":"it-admin"')
    _, alerts = ingest(settings, factory, "Rule Test G", "windows_security_json", line)
    assert alerts[0].rule_id == "win-audit-log-cleared"
    assert alerts[0].severity == "critical"


def test_reingesting_the_same_text_is_deduplicated(settings, factory):
    text = "\n".join(linux_fail(i) for i in range(3))
    first, _ = ingest(settings, factory, "Rule Test H", "linux_auth", text)
    assert first.events_new == 3
    with factory() as db:
        client = get_or_create_client(db, "Rule Test H")
        db.commit()
        second = ingest_text(db, settings, client, "linux_auth", "test.log", text, rules=RULES)
        db.commit()
        total = db.scalar(
            select(func.count(Event.id)).where(Event.client_id == client.id)
        )
    assert second.events_new == 0
    assert second.events_skipped == 3
    assert total == 3
