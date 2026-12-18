"""Read-only investigation tools exposed to the triage agent.

Every tool is scoped to the case's client, returns compact JSON and records the
event ids it revealed so a verdict can only cite evidence the agent actually saw.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as OrmSession

from app.config import Settings
from app.models import Alert, Case, Client, Event, IpReputation
from app.timeutil import parse_iso, utcnow


@dataclass
class ToolContext:
    db: OrmSession
    settings: Settings
    case: Case
    alert: Alert
    client: Client
    seen_event_ids: set[int] = field(default_factory=set)

    def remember(self, events: list[Event]) -> None:
        for event in events:
            self.seen_event_ids.add(event.id)


class ToolInputError(ValueError):
    pass


def _event_brief(event: Event) -> dict:
    return {
        "id": event.id,
        "time": event.ts.isoformat(timespec="seconds") + "Z",
        "host": event.host,
        "user": event.user_name,
        "ip": event.source_ip,
        "event_code": event.event_code,
        "category": event.category,
        "process": event.process_name,
        "parent": event.parent_process,
        "command_line": event.command_line[:400],
        "message": event.message[:500],
        "line": event.raw[:500],
    }


def _int_arg(args: dict, name: str, default: int, minimum: int, maximum: int) -> int:
    value = args.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ToolInputError(f"{name} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"{name} must be an integer") from exc
    return max(minimum, min(maximum, number))


def _str_arg(args: dict, name: str, limit: int = 200) -> str:
    value = args.get(name, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ToolInputError(f"{name} must be a string")
    return value.strip()[:limit]


def _time_arg(args: dict, name: str) -> datetime | None:
    value = args.get(name)
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ToolInputError(f"{name} must be an ISO-8601 timestamp")
    parsed = parse_iso(value)
    if parsed is None:
        raise ToolInputError(f"{name} must be an ISO-8601 timestamp")
    return parsed


def search_logs(ctx: ToolContext, args: dict) -> dict:
    start = _time_arg(args, "start")
    end = _time_arg(args, "end")
    before = _int_arg(args, "minutes_before", 30, 0, 1440)
    after = _int_arg(args, "minutes_after", 30, 0, 1440)
    if start is None:
        start = ctx.alert.first_seen - timedelta(minutes=before)
    if end is None:
        end = ctx.alert.last_seen + timedelta(minutes=after)
    if start > end:
        raise ToolInputError("start must be before end")
    if end - start > timedelta(hours=24):
        raise ToolInputError("search window is limited to 24 hours")

    limit = _int_arg(args, "limit", 20, 1, 30)
    stmt = select(Event).where(
        Event.client_id == ctx.client.id, Event.ts >= start, Event.ts <= end
    )
    host = _str_arg(args, "host")
    user = _str_arg(args, "user")
    ip = _str_arg(args, "ip")
    category = _str_arg(args, "category")
    contains = _str_arg(args, "contains", 120)
    codes = args.get("event_code") or args.get("event_codes")
    if isinstance(codes, str):
        codes = [codes]
    if codes is not None:
        if not isinstance(codes, list) or not all(isinstance(code, str) for code in codes):
            raise ToolInputError("event_code must be a string or a list of strings")
        codes = [code.strip()[:40] for code in codes if code.strip()][:10]
        if codes:
            stmt = stmt.where(Event.event_code.in_(codes))
    if host:
        stmt = stmt.where(func.lower(Event.host) == host.lower())
    if user:
        stmt = stmt.where(func.lower(Event.user_name) == user.lower())
    if ip:
        stmt = stmt.where(func.lower(Event.source_ip) == ip.lower())
    if category:
        stmt = stmt.where(func.lower(Event.category) == category.lower())
    if contains:
        pattern = f"%{contains.lower()}%"
        stmt = stmt.where(
            or_(func.lower(Event.message).like(pattern), func.lower(Event.raw).like(pattern))
        )
    stmt = stmt.order_by(Event.ts.asc(), Event.id.asc()).limit(limit + 1)
    events = list(ctx.db.scalars(stmt))
    truncated = len(events) > limit
    events = events[:limit]
    ctx.remember(events)
    return {
        "window": {"start": start.isoformat() + "Z", "end": end.isoformat() + "Z"},
        "count": len(events),
        "truncated": truncated,
        "events": [_event_brief(event) for event in events],
    }


def get_event(ctx: ToolContext, args: dict) -> dict:
    raw_id = args.get("event_id")
    try:
        event_id = int(raw_id)
    except (TypeError, ValueError) as exc:
        raise ToolInputError("event_id must be an integer") from exc
    event = ctx.db.scalar(
        select(Event).where(Event.id == event_id, Event.client_id == ctx.client.id)
    )
    if event is None:
        raise ToolInputError(f"event {event_id} does not exist for this client")
    ctx.remember([event])
    raw = event.raw
    truncated = len(raw) > 8000
    return {
        "id": event.id,
        "time": event.ts.isoformat(timespec="seconds") + "Z",
        "host": event.host,
        "user": event.user_name,
        "ip": event.source_ip,
        "event_code": event.event_code,
        "category": event.category,
        "process": event.process_name,
        "parent_process": event.parent_process,
        "command_line": event.command_line,
        "group": event.group_name,
        "message": event.message,
        "raw": raw[:8000],
        "raw_truncated": truncated,
        "data": event.data,
    }


def ip_reputation(ctx: ToolContext, args: dict) -> dict:
    raw = _str_arg(args, "ip", 64)
    if not raw:
        raise ToolInputError("ip is required")
    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ToolInputError(f"{raw!r} is not a valid IP address") from exc
    ip = str(parsed)
    entry = ctx.db.scalar(select(IpReputation).where(IpReputation.ip == ip))
    if entry is None:
        return {
            "ip": ip,
            "listed": False,
            "verdict": "unknown",
            "scope": "local reputation list",
            "note": "No local reputation entry. Treat the address as unverified, not as safe.",
            "private": parsed.is_private,
        }
    return {
        "ip": ip,
        "listed": True,
        "verdict": entry.verdict,
        "category": entry.category,
        "note": entry.note,
        "scope": "local reputation list",
        "private": parsed.is_private,
    }


def process_tree(ctx: ToolContext, args: dict) -> dict:
    host = _str_arg(args, "host", 160)
    if not host:
        raise ToolInputError("host is required")
    before = _int_arg(args, "minutes_before", 10, 0, 120)
    after = _int_arg(args, "minutes_after", 10, 0, 120)
    anchor = _time_arg(args, "around")
    if anchor is None:
        event_id = args.get("around_event_id")
        if event_id not in (None, ""):
            try:
                event = ctx.db.scalar(
                    select(Event).where(
                        Event.id == int(event_id), Event.client_id == ctx.client.id
                    )
                )
            except (TypeError, ValueError) as exc:
                raise ToolInputError("around_event_id must be an integer") from exc
            if event is None:
                raise ToolInputError(f"event {event_id} does not exist for this client")
            anchor = event.ts
        else:
            anchor = ctx.alert.first_seen
    start = anchor - timedelta(minutes=before)
    end = anchor + timedelta(minutes=after)
    limit = 40
    processes = list(
        ctx.db.scalars(
            select(Event)
            .where(
                Event.client_id == ctx.client.id,
                func.lower(Event.host) == host.lower(),
                Event.ts >= start,
                Event.ts <= end,
                Event.category == "process",
            )
            .order_by(Event.ts.asc(), Event.id.asc())
            .limit(limit)
        )
    )
    account = list(
        ctx.db.scalars(
            select(Event)
            .where(
                Event.client_id == ctx.client.id,
                func.lower(Event.host) == host.lower(),
                Event.ts >= start,
                Event.ts <= end,
                Event.category == "account",
            )
            .order_by(Event.ts.asc(), Event.id.asc())
            .limit(20)
        )
    )
    ctx.remember(processes + account)
    note = ""
    if not processes:
        note = (
            "No process-creation events on this host in the window. Linux auth/syslog "
            "exports do not include process ancestry; use account and session events."
        )
    return {
        "host": host,
        "window": {"start": start.isoformat() + "Z", "end": end.isoformat() + "Z"},
        "processes": [
            {
                "id": event.id,
                "time": event.ts.isoformat(timespec="seconds") + "Z",
                "user": event.user_name,
                "process": event.process_name,
                "parent": event.parent_process,
                "command_line": event.command_line[:500],
            }
            for event in processes
        ],
        "account_events": [_event_brief(event) for event in account],
        "note": note,
    }


def past_cases(ctx: ToolContext, args: dict) -> dict:
    ip = _str_arg(args, "ip", 64)
    user = _str_arg(args, "user", 160)
    host = _str_arg(args, "host", 160)
    if not any((ip, user, host)):
        raise ToolInputError("give at least one of ip, user or host")
    stmt = (
        select(Case, Alert)
        .join(Alert, Case.alert_id == Alert.id)
        .where(Case.client_id == ctx.client.id, Case.id != ctx.case.id)
    )
    conditions = []
    if ip:
        conditions.append(func.lower(Alert.group_key) == ip.lower())
    if user:
        conditions.append(func.lower(Alert.group_key) == user.lower())
        conditions.append(func.lower(Case.summary).like(f"%{user.lower()}%"))
    if host:
        conditions.append(func.lower(Alert.group_key) == host.lower())
        conditions.append(func.lower(Case.summary).like(f"%{host.lower()}%"))
    stmt = stmt.where(or_(*conditions)).order_by(Case.created_at.desc()).limit(8)
    rows = list(ctx.db.execute(stmt))
    return {
        "count": len(rows),
        "cases": [
            {
                "ref": case.ref,
                "title": case.title,
                "status": case.status,
                "verdict": case.verdict,
                "close_reason": case.close_reason,
                "summary": case.summary[:600],
                "created_at": case.created_at.isoformat(timespec="seconds") + "Z",
                "matched_group": alert.group_key,
            }
            for case, alert in rows
        ],
        "note": "Only cases for this client are shown.",
    }


TOOL_SPECS = [
    {
        "type": "function",
        "function": {
            "name": "search_logs",
            "description": (
                "Search this client's stored log events in a time window. Use it to see what "
                "happened before and after the alert. Returns compact event ids and lines."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "ISO-8601 UTC start (optional)"},
                    "end": {"type": "string", "description": "ISO-8601 UTC end (optional)"},
                    "minutes_before": {"type": "integer", "description": "Default window before alert start (max 1440)"},
                    "minutes_after": {"type": "integer", "description": "Default window after alert end (max 1440)"},
                    "host": {"type": "string"},
                    "user": {"type": "string"},
                    "ip": {"type": "string"},
                    "event_code": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional event code filter, e.g. [\"4625\"]",
                    },
                    "category": {"type": "string", "enum": ["auth", "process", "account", "audit", "service", "privilege", "log"]},
                    "contains": {"type": "string", "description": "Case-insensitive text in the message or raw line"},
                    "limit": {"type": "integer", "description": "1-30, default 20"},
                },
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_event",
            "description": "Read one event in full, including its raw log line and parsed fields.",
            "parameters": {
                "type": "object",
                "properties": {"event_id": {"type": "integer"}},
                "required": ["event_id"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ip_reputation",
            "description": (
                "Look up an IP address in the local reputation list. It reports whether the "
                "address is listed and why, or that it is unverified."
            ),
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "process_tree",
            "description": (
                "Show process-creation events and account changes on a host around the alert, "
                "including parent process and command line where the log provides them."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "around": {"type": "string", "description": "ISO-8601 UTC centre time (optional)"},
                    "around_event_id": {"type": "integer"},
                    "minutes_before": {"type": "integer"},
                    "minutes_after": {"type": "integer"},
                },
                "required": ["host"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "past_cases",
            "description": "Find earlier cases for this client involving the same IP, user or host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "user": {"type": "string"},
                    "host": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
    },
]

SUBMIT_VERDICT_SPEC = {
    "type": "function",
    "function": {
        "name": "submit_verdict",
        "description": (
            "Submit the final first-pass triage. This ends the investigation. Cite only event "
            "ids that appeared in tool results or the alert evidence."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "verdict": {
                    "type": "string",
                    "enum": ["true_positive", "false_positive", "needs_investigation"],
                },
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "summary": {
                    "type": "string",
                    "maxLength": 2000,
                    "description": "What happened, why it matters, and what the evidence shows.",
                },
                "evidence_event_ids": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "minItems": 1,
                    "maxItems": 12,
                    "description": "1-12 event ids that support the verdict",
                },
                "recommended_actions": {
                    "type": "array",
                    "items": {"type": "string", "maxLength": 400},
                    "maxItems": 5,
                    "description": "Up to five concrete, safe next steps for the analyst",
                },
                "mitre_techniques": {
                    "type": "array",
                    "items": {"type": "string", "maxLength": 20},
                    "maxItems": 6,
                    "description": "Optional technique ids such as T1110",
                },
            },
            "required": ["verdict", "confidence", "summary", "evidence_event_ids"],
            "additionalProperties": False,
        },
    },
}


def execute_tool(ctx: ToolContext, name: str, raw_arguments: str | dict) -> dict:
    if isinstance(raw_arguments, str):
        try:
            arguments = json.loads(raw_arguments or "{}")
        except json.JSONDecodeError:
            return {"error": "Arguments were not valid JSON. Call the tool again with a JSON object."}
    elif isinstance(raw_arguments, dict):
        arguments = raw_arguments
    else:
        return {"error": "Arguments must be a JSON object."}
    if not isinstance(arguments, dict):
        return {"error": "Arguments must be a JSON object."}
    handlers = {
        "search_logs": search_logs,
        "get_event": get_event,
        "ip_reputation": ip_reputation,
        "process_tree": process_tree,
        "past_cases": past_cases,
    }
    handler = handlers.get(name)
    if handler is None:
        return {"error": f"Unknown tool {name!r}. Available: {', '.join(handlers)}."}
    try:
        return handler(ctx, arguments)
    except ToolInputError as exc:
        return {"error": str(exc)}
    except Exception as exc:  # tools must fail soft so the agent can recover
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}
