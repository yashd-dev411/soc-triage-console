"""Shared shapes for parsed log records."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class ParsedEvent:
    ts: datetime
    raw: str
    host: str = ""
    user: str = ""
    source_ip: str = ""
    event_code: str = ""
    category: str = "log"
    process_name: str = ""
    parent_process: str = ""
    command_line: str = ""
    group_name: str = ""
    message: str = ""
    data: dict = field(default_factory=dict)


@dataclass(slots=True)
class ParseOutcome:
    events: list[ParsedEvent] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors
