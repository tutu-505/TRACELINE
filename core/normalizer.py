"""UTC ISO-8601 timestamp normalization and non-destructive noise filtering."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from core.models import UnifiedEvent

DEFAULT_NOISE_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "noise_allowlist.json"

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_MONTH_MAP = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

_ISO_FRAC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)


def to_utc_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 YYYY-MM-DDTHH:MM:SS.ffffffZ."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_iso(ts: str) -> datetime:
    """Parse a normalized UTC ISO-8601 timestamp back into a timezone-aware datetime."""
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts).astimezone(timezone.utc)


def webkit_to_utc_iso(webkit_microseconds: int | float | str) -> str:
    """Convert WebKit/Chromium timestamp (microseconds since 1601-01-01 UTC) to UTC ISO-8601."""
    us = int(webkit_microseconds)
    if us <= 0:
        return to_utc_iso(WEBKIT_EPOCH)
    dt = WEBKIT_EPOCH + timedelta(microseconds=us)
    return to_utc_iso(dt)


def unix_to_utc_iso(epoch_seconds: int | float | str) -> str:
    """Convert Unix epoch seconds (int or float) to UTC ISO-8601."""
    val = float(epoch_seconds)
    dt = datetime.fromtimestamp(val, tz=timezone.utc)
    return to_utc_iso(dt)


def parse_iso_to_utc_iso(raw_ts: str) -> str:
    """
    Normalize ISO-8601 / Sysmon / EVTX timestamps to YYYY-MM-DDTHH:MM:SS.ffffffZ.

    Handles space or 'T' separators, variable fractional precision (ms/us/ns),
    and explicit offsets or naive UTC timestamps.
    """
    cleaned = raw_ts.strip()
    m = _ISO_FRAC_RE.match(cleaned)
    if m:
        date_part, time_part, frac_part, tz_part = m.groups()
        micros = (frac_part or "")[:6].ljust(6, "0")
        tz_norm = "+00:00"
        if tz_part:
            if tz_part == "Z":
                tz_norm = "+00:00"
            elif ":" in tz_part:
                tz_norm = tz_part
            else:
                tz_norm = f"{tz_part[:3]}:{tz_part[3:]}"
        iso_str = f"{date_part}T{time_part}.{micros}{tz_norm}"
        dt = datetime.fromisoformat(iso_str).astimezone(timezone.utc)
        return to_utc_iso(dt)

    # Fallback through fromisoformat
    candidate = cleaned.replace("Z", "+00:00")
    dt = datetime.fromisoformat(candidate)
    return to_utc_iso(dt)


def parse_syslog_to_utc_iso(
    month_abbr: str,
    day_str: str,
    time_str: str,
    year: int,
    tz: timezone = timezone.utc,
) -> tuple[str, int]:
    """
    Convert classic syslog timestamp ('Dec 14 02:11:04') to UTC ISO-8601.

    Returns (utc_iso_str, resolved_year).
    """
    month_num = _MONTH_MAP[month_abbr.lower()]
    day_num = int(day_str)
    parts = [int(p) for p in time_str.split(":")]
    hour, minute, second = parts[0], parts[1], parts[2]
    dt = datetime(year, month_num, day_num, hour, minute, second, tzinfo=tz)
    return to_utc_iso(dt), year


class CompiledNoiseRule:
    """Compiled representation of one non-destructive noise allowlist rule."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.id: str = str(spec["id"])
        self.name: str = str(spec.get("name", self.id))
        self.source_types: Optional[set[str]] = (
            set(spec["source_types"]) if spec.get("source_types") else None
        )
        self.actions: Optional[set[str]] = (
            set(spec["actions"]) if spec.get("actions") else None
        )
        self.max_severity: Optional[set[str]] = (
            {s.upper() for s in spec["max_severity"]}
            if spec.get("max_severity")
            else None
        )
        self.actor_re = (
            re.compile(spec["actor_regex"]) if spec.get("actor_regex") else None
        )
        self.target_re = (
            re.compile(spec["target_regex"]) if spec.get("target_regex") else None
        )
        self.raw_re = (
            re.compile(spec["raw_regex"]) if spec.get("raw_regex") else None
        )
        self.exclude_target_re = (
            re.compile(spec["exclude_if_target_regex"])
            if spec.get("exclude_if_target_regex")
            else None
        )

    def matches(self, event: UnifiedEvent) -> bool:
        if self.source_types and event.source_type not in self.source_types:
            return False
        if self.actions and event.action not in self.actions:
            return False
        if self.max_severity and event.severity_hint.upper() not in self.max_severity:
            return False
        if self.exclude_target_re and self.exclude_target_re.search(event.target):
            return False
        if self.actor_re and not self.actor_re.search(event.actor):
            return False
        if self.target_re and not self.target_re.search(event.target):
            return False
        if self.raw_re and not self.raw_re.search(event.raw_json):
            return False
        return True


class NoiseFilter:
    """Non-destructive allowlist engine that marks routine OS noise without deleting events."""

    def __init__(self, rules_path: str | Path = DEFAULT_NOISE_RULES_PATH) -> None:
        self.rules_path = Path(rules_path)
        with open(self.rules_path, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8"))
        self.rules = [CompiledNoiseRule(item) for item in data.get("rules", [])]

    def apply_to_event(self, event: UnifiedEvent) -> UnifiedEvent:
        """Evaluate allowlist rules against a single event in place."""
        for rule in self.rules:
            if rule.matches(event):
                event.is_noise = 1
                event.noise_rule_id = rule.id
                return event
        event.is_noise = 0
        event.noise_rule_id = None
        return event

    def apply_stream(
        self, events: Iterable[UnifiedEvent]
    ) -> Iterator[UnifiedEvent]:
        """Generator wrapper that tags noise events non-destructively while streaming."""
        for ev in events:
            yield self.apply_to_event(ev)
