"""Data models for TRACELINE forensic artifacts, detections, and custody records."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(slots=True)
class CaseRecord:
    """Represents a DFIR investigation case stored in the SQLite case DB."""

    case_number: str
    title: str
    investigator: str
    notes: str = ""
    created_at: str = ""
    id: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "case_number": self.case_number,
            "title": self.title,
            "investigator": self.investigator,
            "notes": self.notes,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class EvidenceFile:
    """Represents an ingested evidence artifact and its cryptographic metadata."""

    case_id: int
    filename: str
    source_path: str
    parser_used: str
    sha256_hash: str
    file_size: int
    event_count: int = 0
    ingested_at: str = ""
    id: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "filename": self.filename,
            "source_path": self.source_path,
            "parser_used": self.parser_used,
            "sha256_hash": self.sha256_hash,
            "file_size": self.file_size,
            "event_count": self.event_count,
            "ingested_at": self.ingested_at,
        }


@dataclass(slots=True)
class UnifiedEvent:
    """Normalized forensic timeline event emitted by all TRACELINE parsers."""

    timestamp_utc: str
    source_type: str
    actor: str
    action: str
    target: str
    severity_hint: str = "INFO"
    raw_json: str = "{}"
    is_noise: int = 0
    noise_rule_id: Optional[str] = None
    id: Optional[int] = None
    case_id: Optional[int] = None
    evidence_id: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "timestamp_utc": self.timestamp_utc,
            "source_type": self.source_type,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "severity_hint": self.severity_hint,
            "raw_json": self.raw_json,
            "is_noise": self.is_noise,
            "noise_rule_id": self.noise_rule_id,
        }


@dataclass(slots=True)
class Detection:
    """Correlated multi-stage attack detection mapped to MITRE ATT&CK."""

    case_id: int
    rule_id: str
    rule_name: str
    mitre_id: str
    mitre_tactic: str
    severity: str
    description: str
    matched_event_ids: list[int] = field(default_factory=list)
    window_start: str = ""
    window_end: str = ""
    created_at: str = ""
    id: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "mitre_id": self.mitre_id,
            "mitre_tactic": self.mitre_tactic,
            "severity": self.severity,
            "description": self.description,
            "matched_event_ids": list(self.matched_event_ids),
            "window_start": self.window_start,
            "window_end": self.window_end,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class Bookmark:
    """Analyst bookmark and investigative annotation linked to a timeline event."""

    case_id: int
    event_id: int
    tag: str
    analyst_note: str = ""
    created_at: str = ""
    id: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "event_id": self.event_id,
            "tag": self.tag,
            "analyst_note": self.analyst_note,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class AuditEntry:
    """Tamper-evident hash-chained audit trail record."""

    case_id: int
    timestamp_utc: str
    action: str
    details: str
    prev_hash: str
    entry_hash: str
    id: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "timestamp_utc": self.timestamp_utc,
            "action": self.action,
            "details": self.details,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }
