"""Parser for Linux auth.log / syslog lines (RFC 3164 style, no year in the line)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from app.ingest.types import ParsedEvent, ParseOutcome

HEAD_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

SSH_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+"
)
SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port \d+"
)
SSH_DISCONNECT_RE = re.compile(r"(?:Disconnected|Connection closed by)(?: authenticating)? user (?P<user>\S+)")
SUDO_COMMAND_RE = re.compile(r"^\s*(?P<user>[^\s:]+)\s*:.*?COMMAND=(?P<cmd>.+)$")
SUDO_SESSION_RE = re.compile(r"session opened for user (?P<user>\S+)")
USERADD_RE = re.compile(r"new user: name=(?P<user>[^,\s]+)")
USERMOD_GROUP_RE = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
PASSWD_RE = re.compile(r"password changed for (?P<user>\S+)")
SU_RE = re.compile(r"Successful su for (?P<user>\S+) by (?P<actor>\S+)")
PAM_SESSION_RE = re.compile(r"session opened for user (?P<user>\S+)")

MONTHS = {
    name: index
    for index, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
    )
}
TS_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) (?P<day>\d{1,2}) (?P<time>\d{1,2}:\d{2}:\d{2})$")


def _timestamp(text: str, tz: ZoneInfo, assume_year: int, now_utc: datetime) -> datetime | None:
    match = TS_RE.match(" ".join(text.split()))
    if not match:
        return None
    month = MONTHS.get(match.group("mon"))
    if not month:
        return None
    hour, minute, second = (int(part) for part in match.group("time").split(":"))
    local_now = now_utc.replace(tzinfo=timezone.utc).astimezone(tz)
    year = assume_year or local_now.year
    try:
        local = datetime(year, month, int(match.group("day")), hour, minute, second, tzinfo=tz)
    except ValueError:
        return None
    if local > local_now + timedelta(days=1):
        try:
            local = local.replace(year=year - 1)
        except ValueError:
            return None
    return local.astimezone(timezone.utc).replace(tzinfo=None)


def parse_linux(text: str, tz: ZoneInfo, assume_year: int = 0, now_utc: datetime | None = None) -> ParseOutcome:
    now_utc = now_utc or datetime.now(timezone.utc).replace(tzinfo=None)
    outcome = ParseOutcome()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            event = _parse_line(line, line_no, tz, assume_year, now_utc)
        except Exception as exc:  # parsers must never take the ingest job down
            outcome.errors.append({"line": line_no, "error": f"{type(exc).__name__}: {exc}"[:300]})
            continue
        if event is None:
            outcome.errors.append({"line": line_no, "error": "unrecognised syslog line"})
            continue
        outcome.events.append(event)
    return outcome


def _parse_line(
    line: str, line_no: int, tz: ZoneInfo, assume_year: int, now_utc: datetime
) -> ParsedEvent | None:
    match = HEAD_RE.match(line)
    if not match:
        return None
    ts = _timestamp(match.group("ts"), tz, assume_year, now_utc)
    if ts is None:
        return None
    message = match.group("msg")
    proc = match.group("proc")
    host = match.group("host")
    data: dict = {"process": proc}
    if match.group("pid"):
        data["pid"] = match.group("pid")

    base = ParsedEvent(ts=ts, raw=line, host=host, message=message.strip(), data=data)
    base.event_code = f"{proc}.message"
    base.category = "log"
    base.process_name = proc

    if proc == "sshd":
        base.category = "auth"
        for pattern, code in (
            (SSH_FAILED_RE, "sshd.failed_password"),
            (SSH_ACCEPTED_RE, "sshd.accepted_password"),
            (SSH_INVALID_RE, "sshd.invalid_user"),
        ):
            found = pattern.search(message)
            if found:
                base.event_code = code
                base.user = found.group("user")
                base.source_ip = found.group("ip")
                return base
        found = SSH_DISCONNECT_RE.search(message)
        if found:
            base.event_code = "sshd.disconnect"
            base.user = found.group("user")
            return base
        if "Connection reset by" in message or "Received disconnect" in message:
            base.event_code = "sshd.disconnect"
        return base

    if proc == "sudo":
        base.category = "auth"
        found = SUDO_COMMAND_RE.search(message)
        if found:
            base.event_code = "sudo.command"
            base.user = found.group("user")
            base.command_line = found.group("cmd").strip()
            return base
        found = SUDO_SESSION_RE.search(message)
        if found:
            base.event_code = "sudo.session_opened"
            base.user = found.group("user")
            return base
        base.event_code = "sudo.message"
        return base

    if proc == "useradd":
        base.category = "account"
        base.event_code = "useradd.new_user"
        found = USERADD_RE.search(message)
        if found:
            base.user = found.group("user")
        return base

    if proc == "usermod":
        base.category = "account"
        base.event_code = "usermod.change"
        found = USERMOD_GROUP_RE.search(message)
        if found:
            base.event_code = "usermod.add_to_group"
            base.user = found.group("user")
            base.group_name = found.group("group")
        return base

    if proc in {"passwd", "chpasswd"}:
        base.category = "account"
        base.event_code = "passwd.changed"
        found = PASSWD_RE.search(message)
        if found:
            base.user = found.group("user")
        return base

    if proc == "su":
        base.category = "auth"
        base.event_code = "su.session"
        found = SU_RE.search(message)
        if found:
            base.user = found.group("user")
            base.data["actor"] = found.group("actor")
        return base

    if proc in {"cron", "CRON", "anacron"}:
        base.event_code = "cron.session"
        base.category = "log"
        found = PAM_SESSION_RE.search(message)
        if found:
            base.user = found.group("user")
        return base

    if proc == "systemd" or proc == "systemd-logind":
        base.event_code = f"{proc}.event"
        return base

    if proc == "kernel":
        base.event_code = "kernel.message"
        return base

    found = PAM_SESSION_RE.search(message)
    if found:
        base.category = "auth"
        base.event_code = "pam.session_opened"
        base.user = found.group("user")
    return base
