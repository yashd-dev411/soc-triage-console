"""Time helpers. All timestamps are stored as naive UTC datetimes."""

from __future__ import annotations

from datetime import date, datetime, time, timezone
from zoneinfo import ZoneInfo


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def as_utc(value: datetime) -> datetime:
    """Normalise any datetime to naive UTC."""
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def from_timestamp(value: float) -> datetime:
    return datetime.fromtimestamp(value, tz=timezone.utc).replace(tzinfo=None)


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return as_utc(datetime.fromisoformat(text))
    except ValueError:
        return None


def to_local(value: datetime, tz: ZoneInfo) -> datetime:
    return as_utc(value).replace(tzinfo=timezone.utc).astimezone(tz)


def fmt_local(value: datetime | None, tz: ZoneInfo, pattern: str = "%Y-%m-%d %H:%M:%S") -> str:
    if value is None:
        return "—"
    return to_local(value, tz).strftime(pattern)


def local_day_bounds(day: date, tz: ZoneInfo) -> tuple[datetime, datetime]:
    """UTC bounds of a calendar day in the configured timezone."""
    start = datetime.combine(day, time.min, tzinfo=tz)
    end = datetime.combine(day, time.max, tzinfo=tz)
    return as_utc(start), as_utc(end)


def local_today(tz: ZoneInfo) -> date:
    return datetime.now(tz).date()


def human_duration(milliseconds: int | float | None) -> str:
    if milliseconds is None:
        return "—"
    seconds = float(milliseconds) / 1000.0
    if seconds < 1:
        return f"{int(milliseconds)} ms"
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, rest = divmod(int(seconds), 60)
    return f"{minutes}m {rest:02d}s"


def human_number(value: int | float) -> str:
    return f"{value:,}"
