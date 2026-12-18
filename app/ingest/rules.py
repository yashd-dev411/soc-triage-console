"""Small, transparent detection engine driven by YAML rules.

Three rule types cover the analyst-relevant patterns in auth and security logs:
single-event ``match``, repeated-event ``threshold`` and ordered ``sequence``
(``min_count`` failures followed by a success, for example).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session as OrmSession

from app.models import Event
from app.timeutil import utcnow

ALLOWED_FIELDS = {
    "event_code",
    "category",
    "host",
    "user_name",
    "source_ip",
    "process_name",
    "parent_process",
    "command_line",
    "group_name",
    "message",
    "raw",
}
OPERATORS = {"", "contains", "startswith", "endswith", "regex", "ne", "in"}
SEVERITIES = {"critical", "high", "medium", "low"}
RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,119}$")
TOP_KEYS = {
    "id",
    "title",
    "description",
    "severity",
    "type",
    "logsource",
    "group_by",
    "window_minutes",
    "min_count",
    "match",
    "first",
    "then",
    "tags",
    "recommendation",
}


class RuleError(ValueError):
    pass


@dataclass(slots=True)
class Rule:
    id: str
    title: str
    description: str
    severity: str
    type: str
    logsource: dict
    group_by: str = ""
    window_minutes: int = 0
    min_count: int = 1
    match: dict = field(default_factory=dict)
    first: dict = field(default_factory=dict)
    then: dict = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    recommendation: str = ""
    source_file: str = ""


@dataclass(slots=True)
class AlertDraft:
    rule: Rule
    group_key: str
    evidence_ids: list[int]
    first_seen: datetime
    last_seen: datetime
    anchor_id: int

    def fingerprint(self, window_minutes: int) -> str:
        if self.rule.type == "match":
            bucket = str(self.anchor_id)
        else:
            span = max(1, window_minutes) * 60
            bucket = str(int(self.last_seen.replace(tzinfo=None).timestamp() // span))
        payload = f"{self.rule.id}|{self.group_key.lower()}|{bucket}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_rules(directory: str | Path) -> list[Rule]:
    path = Path(directory)
    if not path.exists():
        raise RuleError(f"Rules directory not found: {path}")
    rules: list[Rule] = []
    seen: set[str] = set()
    files = sorted(list(path.glob("*.yaml")) + list(path.glob("*.yml")))
    if not files:
        raise RuleError(f"No YAML rules found in {path}")
    for file in files:
        try:
            document = yaml.safe_load(file.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise RuleError(f"{file.name}: invalid YAML: {exc}") from exc
        if not isinstance(document, dict) or "rules" not in document:
            raise RuleError(f"{file.name}: expected a top-level 'rules' list")
        version = document.get("version", 1)
        if version != 1:
            raise RuleError(f"{file.name}: unsupported rules version {version!r}")
        raw_rules = document.get("rules")
        if not isinstance(raw_rules, list) or not raw_rules:
            raise RuleError(f"{file.name}: 'rules' must be a non-empty list")
        for index, raw in enumerate(raw_rules, start=1):
            rule = _parse_rule(raw, f"{file.name}#{index}")
            if rule.id in seen:
                raise RuleError(f"{file.name}: duplicate rule id {rule.id!r}")
            seen.add(rule.id)
            rules.append(rule)
    return rules


def rules_digest(rules: list[Rule]) -> str:
    payload = "\n".join(f"{rule.id}:{rule.title}:{rule.severity}" for rule in sorted(rules, key=lambda r: r.id))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def _parse_rule(raw: object, where: str) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"{where}: each rule must be a mapping")
    unknown = set(raw) - TOP_KEYS
    if unknown:
        raise RuleError(f"{where}: unknown keys {sorted(unknown)}")
    rule_id = str(raw.get("id", ""))
    if not RULE_ID_RE.match(rule_id):
        raise RuleError(f"{where}: invalid rule id {rule_id!r}")
    title = str(raw.get("title", "")).strip()
    if not title:
        raise RuleError(f"{where}: title is required")
    severity = str(raw.get("severity", "")).lower()
    if severity not in SEVERITIES:
        raise RuleError(f"{where}: severity must be one of {sorted(SEVERITIES)}")
    kind = str(raw.get("type", "")).lower()
    if kind not in {"match", "threshold", "sequence"}:
        raise RuleError(f"{where}: type must be match, threshold or sequence")

    logsource = raw.get("logsource") or {}
    if not isinstance(logsource, dict):
        raise RuleError(f"{where}: logsource must be a mapping")
    group_by = str(raw.get("group_by", ""))
    if group_by:
        _check_field(group_by, where, "group_by")
    window = int(raw.get("window_minutes", 0) or 0)
    count = int(raw.get("min_count", 1) or 1)
    match = _check_selector(raw.get("match") or {}, where, "match")
    first = _check_selector(raw.get("first") or {}, where, "first")
    then = _check_selector(raw.get("then") or {}, where, "then")

    if kind == "match":
        if not match:
            raise RuleError(f"{where}: match selectors are required")
    elif kind == "threshold":
        if not match:
            raise RuleError(f"{where}: threshold rules need match selectors")
        if not group_by:
            raise RuleError(f"{where}: threshold rules need group_by")
        if window <= 0:
            raise RuleError(f"{where}: threshold rules need window_minutes > 0")
        if count < 2:
            raise RuleError(f"{where}: threshold rules need min_count >= 2")
    else:
        if not first or not then:
            raise RuleError(f"{where}: sequence rules need first and then selectors")
        if not group_by:
            raise RuleError(f"{where}: sequence rules need group_by")
        if window <= 0:
            raise RuleError(f"{where}: sequence rules need window_minutes > 0")
        if count < 1:
            raise RuleError(f"{where}: sequence rules need min_count >= 1")

    tags = raw.get("tags") or []
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise RuleError(f"{where}: tags must be a list of strings")

    return Rule(
        id=rule_id,
        title=title,
        description=str(raw.get("description", "")).strip(),
        severity=severity,
        type=kind,
        logsource=logsource,
        group_by=group_by,
        window_minutes=window,
        min_count=count,
        match=match,
        first=first,
        then=then,
        tags=tags,
        recommendation=str(raw.get("recommendation", "")).strip(),
        source_file=where,
    )


def _check_field(name: str, where: str, context: str) -> None:
    if name not in ALLOWED_FIELDS:
        raise RuleError(f"{where}: unknown {context} field {name!r}")


def _check_selector(selector: object, where: str, context: str) -> dict:
    if not isinstance(selector, dict):
        raise RuleError(f"{where}: {context} must be a mapping")
    checked: dict = {}
    for key, expected in selector.items():
        field_name, _, operator = str(key).partition("__")
        _check_field(field_name, where, context)
        if operator not in OPERATORS:
            raise RuleError(f"{where}: unsupported operator {operator!r} in {key!r}")
        values = expected if isinstance(expected, list) else [expected]
        if not values or not all(isinstance(value, (str, int, float)) for value in values):
            raise RuleError(f"{where}: {key} needs a string or a list of strings")
        values = [str(value) for value in values]
        if operator == "regex":
            for value in values:
                try:
                    re.compile(value, re.IGNORECASE)
                except re.error as exc:
                    raise RuleError(f"{where}: bad regex {value!r}: {exc}") from exc
        checked[key] = values
    return checked


def selector_matches(event: Event, selector: dict) -> bool:
    for key, values in selector.items():
        field_name, _, operator = key.partition("__")
        actual = str(getattr(event, field_name, "") or "")
        lowered = actual.lower()
        wanted = [value.lower() for value in values]
        if operator == "":
            if lowered not in wanted:
                return False
        elif operator == "contains":
            if not any(value in lowered for value in wanted):
                return False
        elif operator == "startswith":
            if not any(lowered.startswith(value) for value in wanted):
                return False
        elif operator == "endswith":
            if not any(lowered.endswith(value) for value in wanted):
                return False
        elif operator == "ne":
            if lowered in wanted:
                return False
        elif operator == "in":
            if lowered not in wanted:
                return False
        elif operator == "regex":
            if not any(re.search(value, actual, re.IGNORECASE) for value in values):
                return False
    return True


def evaluate_rules(
    db: OrmSession,
    client_id: int,
    rules: list[Rule],
    trigger_event_ids: list[int],
) -> list[AlertDraft]:
    if not trigger_event_ids:
        return []
    triggers = list(
        db.scalars(
            select(Event)
            .where(Event.client_id == client_id, Event.id.in_(trigger_event_ids))
            .order_by(Event.ts.asc(), Event.id.asc())
        )
    )
    if not triggers:
        return []
    drafts: list[AlertDraft] = []
    for rule in rules:
        if rule.type == "match":
            drafts.extend(_match_rule(rule, triggers))
        elif rule.type == "threshold":
            drafts.extend(_threshold_rule(db, client_id, rule, triggers))
        else:
            drafts.extend(_sequence_rule(db, client_id, rule, triggers))
    return drafts


def _group_value(event: Event, field_name: str) -> str:
    return str(getattr(event, field_name, "") or "").strip().lower()


def _match_rule(rule: Rule, triggers: list[Event]) -> list[AlertDraft]:
    out: list[AlertDraft] = []
    for event in triggers:
        if not selector_matches(event, rule.match):
            continue
        group = _group_value(event, rule.group_by) if rule.group_by else event.host
        out.append(
            AlertDraft(
                rule=rule,
                group_key=group or event.host or "unknown",
                evidence_ids=[event.id],
                first_seen=event.ts,
                last_seen=event.ts,
                anchor_id=event.id,
            )
        )
    return out


def _window_events(
    db: OrmSession,
    client_id: int,
    rule: Rule,
    group: str,
    start: datetime,
    end: datetime,
    limit: int = 5000,
) -> list[Event]:
    stmt = select(Event).where(
        Event.client_id == client_id,
        Event.ts >= start,
        Event.ts <= end,
    )
    if rule.group_by:
        column = getattr(Event, rule.group_by)
        stmt = stmt.where(column == group)
    stmt = stmt.order_by(Event.ts.asc(), Event.id.asc()).limit(limit)
    return list(db.scalars(stmt))


def _threshold_rule(
    db: OrmSession, client_id: int, rule: Rule, triggers: list[Event]
) -> list[AlertDraft]:
    out: list[AlertDraft] = []
    groups: dict[str, list[Event]] = {}
    for event in triggers:
        if not selector_matches(event, rule.match):
            continue
        group = _group_value(event, rule.group_by)
        if not group:
            continue
        groups.setdefault(group, []).append(event)

    window = timedelta(minutes=rule.window_minutes)
    for group, group_triggers in groups.items():
        first_ts = min(event.ts for event in group_triggers)
        last_ts = max(event.ts for event in group_triggers)
        pool = _window_events(db, client_id, rule, group, first_ts - window, last_ts)
        matching = [event for event in pool if selector_matches(event, rule.match)]
        if not matching:
            continue
        suppressed_until: datetime | None = None
        for trigger in sorted(matching, key=lambda event: (event.ts, event.id)):
            if suppressed_until is not None and trigger.ts <= suppressed_until:
                continue
            recent = [event for event in matching if trigger.ts - window <= event.ts <= trigger.ts]
            if len(recent) < rule.min_count:
                continue
            evidence = recent[-20:]
            out.append(
                AlertDraft(
                    rule=rule,
                    group_key=group,
                    evidence_ids=[event.id for event in evidence],
                    first_seen=evidence[0].ts,
                    last_seen=trigger.ts,
                    anchor_id=trigger.id,
                )
            )
            suppressed_until = trigger.ts + window
    return out


def _sequence_rule(
    db: OrmSession, client_id: int, rule: Rule, triggers: list[Event]
) -> list[AlertDraft]:
    out: list[AlertDraft] = []
    window = timedelta(minutes=rule.window_minutes)
    groups: dict[str, list[Event]] = {}
    for event in triggers:
        if not selector_matches(event, rule.then):
            continue
        group = _group_value(event, rule.group_by)
        if not group:
            continue
        groups.setdefault(group, []).append(event)

    for group, then_events in groups.items():
        earliest = min(event.ts for event in then_events)
        pool = _window_events(db, client_id, rule, group, earliest - window, max(e.ts for e in then_events))
        firsts = [event for event in pool if selector_matches(event, rule.first)]
        if not firsts:
            continue
        suppressed_until: datetime | None = None
        for then_event in sorted(then_events, key=lambda event: (event.ts, event.id)):
            if suppressed_until is not None and then_event.ts <= suppressed_until:
                continue
            preceding = [event for event in firsts if then_event.ts - window <= event.ts <= then_event.ts]
            if len(preceding) < rule.min_count:
                continue
            evidence = preceding[-12:] + [then_event]
            out.append(
                AlertDraft(
                    rule=rule,
                    group_key=group,
                    evidence_ids=[event.id for event in evidence],
                    first_seen=preceding[0].ts,
                    last_seen=then_event.ts,
                    anchor_id=then_event.id,
                )
            )
            suppressed_until = then_event.ts + window
    return out
