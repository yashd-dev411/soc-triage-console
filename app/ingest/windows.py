"""Parser for Windows Security event exports.

Accepts JSON Lines, a JSON array/object export, or XML (wevtutil / Event Viewer
"Save all events as XML"). The Windows agent is not required.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo

from app.ingest.types import ParsedEvent, ParseOutcome

CATEGORY = {
    "4624": "auth",
    "4625": "auth",
    "4634": "auth",
    "4647": "auth",
    "4648": "auth",
    "4672": "privilege",
    "4688": "process",
    "4689": "process",
    "4720": "account",
    "4722": "account",
    "4724": "account",
    "4725": "account",
    "4726": "account",
    "4732": "account",
    "4733": "account",
    "4738": "account",
    "4740": "account",
    "1102": "audit",
    "104": "audit",
    "7045": "service",
    "4697": "service",
}

ISO_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[T ](?P<time>\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?(?P<zone>Z|[+-]\d{2}:?\d{2})?$"
)
US_RE = re.compile(r"^\d{1,2}/\d{1,2}/\d{4}")


def parse_windows(
    text: str, tz: ZoneInfo, now_utc: datetime | None = None
) -> ParseOutcome:
    now_utc = now_utc or datetime.now(timezone.utc).replace(tzinfo=None)
    body = text.lstrip("\ufeff").strip()
    if not body:
        return ParseOutcome()
    if body.startswith("<"):
        return _parse_xml(body, tz, now_utc)
    return _parse_json(text.lstrip("\ufeff"), tz, now_utc)


def _parse_json(text: str, tz: ZoneInfo, now_utc: datetime) -> ParseOutcome:
    outcome = ParseOutcome()
    records: list[tuple[int | None, Any, str]] = []
    whole: Any = None
    try:
        whole = json.loads(text)
    except json.JSONDecodeError:
        whole = None

    if whole is not None:
        for record in _iter_records(whole):
            records.append((None, record, json.dumps(record, ensure_ascii=False, sort_keys=True)))
    else:
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                outcome.errors.append({"line": line_no, "error": f"invalid JSON: {exc.msg}"})
                continue
            for record in _iter_records(parsed):
                records.append((line_no, record, line.strip()))

    for index, (line_no, record, raw) in enumerate(records):
        try:
            outcome.events.append(_normalise(record, raw, tz, now_utc))
        except ValueError as exc:
            outcome.errors.append({"line": line_no or index + 1, "error": str(exc)[:300]})
        except Exception as exc:
            outcome.errors.append(
                {"line": line_no or index + 1, "error": f"{type(exc).__name__}: {exc}"[:300]}
            )
    return outcome


def _iter_records(value: Any) -> Iterable[dict]:
    if isinstance(value, list):
        for item in value:
            yield from _iter_records(item)
        return
    if not isinstance(value, dict):
        return
    for key in ("Events", "events", "Records", "records"):
        if isinstance(value.get(key), list):
            yield from _iter_records(value[key])
            return
    if isinstance(value.get("Event"), dict):
        yield from _iter_records(value["Event"])
        return
    yield value


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_xml(text: str, tz: ZoneInfo, now_utc: datetime) -> ParseOutcome:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return ParseOutcome(errors=[{"line": 1, "error": "DTD/entities are not accepted in XML uploads"}])
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return ParseOutcome(errors=[{"line": 1, "error": f"invalid XML: {exc}"}])
    elements = [root] if _local(root.tag) == "Event" else [
        element for element in root.iter() if _local(element.tag) == "Event"
    ]
    if not elements:
        return ParseOutcome(errors=[{"line": 1, "error": "no <Event> elements found"}])

    outcome = ParseOutcome()
    for index, element in enumerate(elements, start=1):
        raw = ET.tostring(element, encoding="unicode")
        try:
            record = _xml_record(element)
            outcome.events.append(_normalise(record, raw, tz, now_utc))
        except ValueError as exc:
            outcome.errors.append({"line": index, "error": str(exc)[:300]})
        except Exception as exc:
            outcome.errors.append({"line": index, "error": f"{type(exc).__name__}: {exc}"[:300]})
    return outcome


def _xml_record(element: ET.Element) -> dict:
    record: dict = {}
    system = next((child for child in element if _local(child.tag) == "System"), None)
    if system is not None:
        sys_map: dict = {}
        for child in system:
            name = _local(child.tag)
            if name == "EventID":
                sys_map["EventID"] = (child.text or "").strip()
            elif name == "TimeCreated":
                sys_map["TimeCreated"] = child.attrib.get("SystemTime", (child.text or "").strip())
            elif name == "Computer":
                sys_map["Computer"] = (child.text or "").strip()
            elif name == "Channel":
                sys_map["Channel"] = (child.text or "").strip()
            elif name == "Provider":
                sys_map["ProviderName"] = child.attrib.get("Name", "")
        record["System"] = sys_map
    event_data: dict = {}
    for section_name in ("EventData", "UserData"):
        section = next((child for child in element if _local(child.tag) == section_name), None)
        if section is None:
            continue
        for child in section.iter():
            if child is section:
                continue
            name = child.attrib.get("Name")
            if not name:
                continue
            event_data[name] = (child.text or "").strip()
    record["EventData"] = event_data
    return record


def _ci_get(mapping: dict | None, *names: str, default: str = "") -> str:
    if not mapping:
        return default
    lowered = {str(key).lower(): value for key, value in mapping.items()}
    for name in names:
        if name.lower() in lowered:
            return _scalar(lowered[name.lower()])
    return default


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        for key in ("#text", "Value", "value", "Name", "name"):
            if key in value:
                return _scalar(value[key])
        return json.dumps(value, ensure_ascii=False)[:2000]
    if isinstance(value, list):
        return "; ".join(_scalar(item) for item in value)[:2000]
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _event_data_map(record: dict) -> dict:
    container = record.get("EventData") or record.get("eventdata") or {}
    data: dict = {}
    if isinstance(container, dict):
        if isinstance(container.get("Data"), list):
            for item in container["Data"]:
                if isinstance(item, dict):
                    name = item.get("Name") or item.get("@Name") or item.get("name")
                    if name:
                        data[str(name)] = _scalar(item.get("Value", item.get("#text", item.get("@text", ""))))
        else:
            for key, value in container.items():
                if str(key).startswith("@"):
                    continue
                data[str(key)] = _scalar(value)
    elif isinstance(container, list):
        for item in container:
            if not isinstance(item, dict):
                continue
            name = item.get("Name") or item.get("@Name") or item.get("name")
            if name:
                data[str(name)] = _scalar(item.get("Value", item.get("#text", item.get("@text", ""))))
    return data


def _windows_time(value: Any, tz: ZoneInfo) -> datetime:
    if isinstance(value, dict):
        value = value.get("SystemTime") or value.get("#text") or value.get("value")
    text = str(value or "").strip()
    if not text:
        raise ValueError("event has no timestamp")
    if text.isdigit():
        number = int(text)
        seconds = number / 1000 if number > 10**11 else number
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"invalid epoch timestamp {text!r}") from exc

    match = ISO_RE.match(text)
    if match:
        fraction = (match.group("frac") or "")[:6].ljust(6, "0")
        zone = match.group("zone") or ""
        if zone == "Z":
            zone = "+00:00"
        elif zone and ":" not in zone:
            zone = zone[:3] + ":" + zone[3:]
        iso = f"{match.group('date')}T{match.group('time')}.{fraction}{zone}"
        try:
            parsed = datetime.fromisoformat(iso)
        except ValueError as exc:
            raise ValueError(f"invalid timestamp {text!r}") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=tz)
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)

    for pattern in ("%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, pattern)
            return parsed.replace(tzinfo=tz).astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp {text!r}")


def _normalise(record: dict, raw: str, tz: ZoneInfo, now_utc: datetime) -> ParsedEvent:
    system = record.get("System") or record.get("system") or {}
    event_data = _event_data_map(record)
    event_id_raw = _ci_get(record, "EventID", "event_id") or _ci_get(system, "EventID", "EventId")
    event_id = event_id_raw.strip()
    if event_id.endswith(".0"):
        event_id = event_id[:-2]
    if not event_id:
        raise ValueError("event has no EventID")
    ts_raw = (
        _ci_get(record, "TimeCreated", "time_created", "@timestamp", "Timestamp")
        or _ci_get(system, "TimeCreated", "TimeCreated")
    )
    ts = _windows_time(ts_raw, tz)

    host = _ci_get(system, "Computer", "computer") or _ci_get(record, "Computer", "computer")
    provider = _ci_get(system, "ProviderName", "Provider") or _ci_get(record, "ProviderName", "Provider")
    channel = _ci_get(system, "Channel") or _ci_get(record, "Channel")

    def field(*names: str) -> str:
        value = _ci_get(event_data, *names)
        if value:
            return value
        return _ci_get(record, *names)

    user = ""
    group = ""
    process = ""
    parent = ""
    command = ""
    source_ip = field("IpAddress", "SourceIp", "ClientAddress")
    logon_type = field("LogonType")

    if event_id in {"4624", "4625"}:
        user = field("TargetUserName", "TargetUser") or field("SubjectUserName")
    elif event_id in {"4634", "4647"}:
        user = field("TargetUserName") or field("SubjectUserName")
    elif event_id == "4688":
        user = field("SubjectUserName", "TargetUserName")
        process = field("NewProcessName", "Image", "ProcessName")
        parent = field("ParentProcessName", "CreatorProcessName")
        command = field("CommandLine", "ProcessCommandLine")
    elif event_id == "4672":
        user = field("SubjectUserName", "TargetUserName")
    elif event_id == "4720":
        user = field("TargetUserName")
    elif event_id in {"4722", "4724", "4725", "4726", "4738", "4740"}:
        user = field("TargetUserName")
    elif event_id in {"4732", "4733"}:
        user = field("MemberName")
        group = field("TargetUserName", "GroupName")
    elif event_id in {"1102", "104"}:
        user = field("SubjectUserName")
    elif event_id in {"7045", "4697"}:
        user = field("SubjectUserName", "AccountName")
        process = field("ServiceName", "ServiceFileName")
        command = field("ImagePath", "ServiceFileName")
    else:
        user = field("TargetUserName", "SubjectUserName", "MemberName")

    if source_ip in {"-", "::1", "127.0.0.1", "localhost"}:
        source_ip = "" if source_ip == "-" else source_ip

    data = {
        key: value
        for key, value in event_data.items()
        if value not in {"", None}
    }
    data["provider"] = provider
    data["channel"] = channel
    data["event_id"] = event_id
    if logon_type:
        data["logon_type"] = logon_type
    if provider and "Microsoft-Windows-Security-Auditing" not in provider:
        data["provider_hint"] = "non-security provider"

    event = ParsedEvent(
        ts=ts,
        raw=raw,
        host=host,
        user=user,
        source_ip=source_ip,
        event_code=event_id,
        category=CATEGORY.get(event_id, "log"),
        process_name=process,
        parent_process=parent,
        command_line=command,
        group_name=group.lower() if group else "",
        data=data,
    )
    event.message = _message(event, event_data, host, logon_type)
    return event


def _message(event: ParsedEvent, data: dict, host: str, logon_type: str) -> str:
    code = event.event_code
    who = event.user or "unknown account"
    ip = event.source_ip or _ci_get(data, "WorkstationName") or "local"
    if code == "4624":
        return f"Successful logon for {who} from {ip}" + (f" (logon type {logon_type})" if logon_type else "")
    if code == "4625":
        status = _ci_get(data, "Status", "FailureReason", "SubStatus")
        extra = f", status {status}" if status else ""
        return f"Failed logon for {who} from {ip}" + (
            f" (logon type {logon_type}{extra})" if logon_type else extra
        )
    if code in {"4634", "4647"}:
        return f"Logoff for {who}"
    if code == "4672":
        return f"Special privileges assigned to {who}"
    if code == "4688":
        command = f" {event.command_line}" if event.command_line else ""
        parent = f", parent {event.parent_process}" if event.parent_process else ""
        return f"Process created: {event.process_name}{command} (account {who}{parent})"
    if code == "4720":
        actor = _ci_get(data, "SubjectUserName") or "unknown"
        return f"User account created: {who} by {actor}"
    if code == "4722":
        return f"User account enabled: {who}"
    if code == "4724":
        return f"Password reset for {who}"
    if code == "4725":
        return f"User account disabled: {who}"
    if code == "4726":
        return f"User account deleted: {who}"
    if code == "4732":
        return f"{who} added to group {event.group_name or 'unknown'}"
    if code == "4733":
        return f"{who} removed from group {event.group_name or 'unknown'}"
    if code == "1102":
        return f"Security audit log cleared by {who}"
    if code == "104":
        return "System audit log cleared"
    if code == "7045":
        return f"Service installed: {event.process_name} ({event.command_line})"
    if code == "4697":
        return f"Service installed: {event.process_name}"
    return f"Windows event {code}" + (f" for {who}" if who != "unknown account" else "") + f" on {host}"
