"""Parsers turn raw endpoint lines into normalised events."""

from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

from app.ingest.linux import parse_linux
from app.ingest.windows import parse_windows

TZ = ZoneInfo("Asia/Kolkata")


def test_linux_ssh_failure_is_parsed():
    line = "Dec 10 18:48:22 nw-web01 sshd[3235]: Failed password for invalid user admin from 10.20.7.51 port 42373 ssh2"
    outcome = parse_linux(line, TZ, assume_year=2026)
    assert outcome.ok
    event = outcome.events[0]
    assert event.host == "nw-web01"
    assert event.user == "admin"
    assert event.source_ip == "10.20.7.51"
    assert event.category == "auth"
    assert event.ts.year == 2026
    assert event.ts.month == 12 and event.ts.day == 10


def test_linux_sudo_and_useradd_carry_command():
    sudo = "Dec 10 19:02:03 nw-db01 sudo:  deploy : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/apt update"
    useradd = "Dec 10 19:04:11 nw-db01 useradd[991]: new user: name=svc-backup, UID=1002, GID=1002"
    events = parse_linux(sudo + "\n" + useradd, TZ, assume_year=2026).events
    assert len(events) == 2
    assert events[0].user == "deploy"
    assert "apt update" in events[0].command_line
    assert events[1].user == "svc-backup"
    assert events[1].category == "account"


def test_linux_garbage_becomes_an_error_not_an_event():
    outcome = parse_linux("this is not a syslog line", TZ)
    assert outcome.events == []
    assert outcome.errors


def test_windows_json_event_is_parsed():
    line = (
        '{"TimeCreated":"2026-12-11T02:15:04.1234567Z","EventID":4625,'
        '"Computer":"RIV-FS01","TargetUserName":"administrator","IpAddress":"10.30.4.77",'
        '"Message":"An account failed to log on."}'
    )
    outcome = parse_windows(line, TZ)
    assert outcome.ok
    event = outcome.events[0]
    assert event.event_code == "4625"
    assert event.category == "auth"
    assert event.host == "RIV-FS01"
    assert event.source_ip == "10.30.4.77"
    assert event.ts.year == 2026


def test_windows_powershell_fields_are_kept():
    line = (
        '{"TimeCreated":"2026-12-11T02:20:00Z","EventID":4688,"Computer":"RIV-WS07",'
        '"NewProcessName":"C:\\\\Windows\\\\System32\\\\powershell.exe",'
        '"CommandLine":"powershell.exe -enc SQBFAFgA","ParentProcessName":"WINWORD.EXE",'
        '"SubjectUserName":"a.singh"}'
    )
    event = parse_windows(line, TZ).events[0]
    assert event.event_code == "4688"
    assert event.category == "process"
    assert event.process_name.endswith("powershell.exe")
    assert "SQBFAFgA" in event.command_line
    assert event.parent_process == "WINWORD.EXE"


def test_windows_accepts_utc_iso_without_fraction():
    line = '{"TimeCreated":"2026-12-11T02:20:00Z","EventID":1102,"Computer":"RIV-DC01","Message":"audit log cleared"}'
    event = parse_windows(line, TZ).events[0]
    assert event.ts == datetime(2026, 12, 11, 2, 20)
