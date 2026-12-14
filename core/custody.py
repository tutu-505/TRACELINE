"""Read-only evidence hashing, integrity verification, and tamper-evident audit chain."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Optional

from core.database import CaseDatabase, utc_now_iso
from core.models import AuditEntry, EvidenceFile

GENESIS_HASH = "0" * 64
READ_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming buffer


def hash_file_readonly(filepath: str | Path) -> tuple[str, int]:
    """
    Compute SHA-256 hex digest and byte size of a file opened strictly read-only binary.

    Returns (sha256_hex, file_size_bytes).
    """
    path = Path(filepath)
    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {path}")

    hasher = hashlib.sha256()
    total_bytes = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(READ_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total_bytes += len(chunk)
    return hasher.hexdigest(), total_bytes


def compute_audit_entry_hash(
    prev_hash: str, timestamp_utc: str, action: str, details: str
) -> str:
    """Compute SHA256(f'{prev_hash}|{timestamp_utc}|{action}|{details}')."""
    payload = f"{prev_hash}|{timestamp_utc}|{action}|{details}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def append_audit_entry(
    db: CaseDatabase,
    case_id: int,
    action: str,
    details: str | dict[str, Any],
    timestamp_utc: Optional[str] = None,
) -> AuditEntry:
    """Atomically append a hash-chained record to the audit_trail table."""
    ts = timestamp_utc or utc_now_iso()
    if isinstance(details, dict):
        details_str = json.dumps(details, sort_keys=True, ensure_ascii=False)
    else:
        details_str = str(details)

    with db.lock:
        with db.conn:
            last_row = db.conn.execute(
                "SELECT entry_hash FROM audit_trail ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row is not None else GENESIS_HASH
            entry_hash = compute_audit_entry_hash(prev_hash, ts, action, details_str)
            cur = db.conn.execute(
                """
                INSERT INTO audit_trail (
                    case_id, timestamp_utc, action, details, prev_hash, entry_hash
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (case_id, ts, action, details_str, prev_hash, entry_hash),
            )
            entry_id = int(cur.lastrowid)

    return AuditEntry(
        id=entry_id,
        case_id=case_id,
        timestamp_utc=ts,
        action=action,
        details=details_str,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def verify_audit_chain(db: CaseDatabase) -> dict[str, Any]:
    """
    Cryptographically verify the entire audit_trail hash chain from genesis to head.

    Detects altered fields, modified hashes, or deleted rows (beginning/middle).
    """
    entries = db.get_audit_trail()
    expected_prev = GENESIS_HASH
    verified_count = 0

    for entry in entries:
        if not hmac.compare_digest(entry.prev_hash, expected_prev):
            return {
                "valid": False,
                "total_entries": len(entries),
                "verified_entries": verified_count,
                "head_hash": expected_prev,
                "broken_entry_id": entry.id,
                "error": (
                    f"Chain link broken at audit entry id={entry.id}: "
                    f"prev_hash mismatch"
                ),
            }
        expected_hash = compute_audit_entry_hash(
            entry.prev_hash, entry.timestamp_utc, entry.action, entry.details
        )
        if not hmac.compare_digest(entry.entry_hash, expected_hash):
            return {
                "valid": False,
                "total_entries": len(entries),
                "verified_entries": verified_count,
                "head_hash": expected_prev,
                "broken_entry_id": entry.id,
                "error": (
                    f"Tampering detected at audit entry id={entry.id}: "
                    f"entry_hash mismatch"
                ),
            }
        expected_prev = entry.entry_hash
        verified_count += 1

    return {
        "valid": True,
        "total_entries": len(entries),
        "verified_entries": verified_count,
        "head_hash": expected_prev,
        "broken_entry_id": None,
        "error": None,
    }


def register_evidence_before_parse(
    db: CaseDatabase,
    case_id: int,
    filepath: str | Path,
    parser_used: str,
) -> EvidenceFile:
    """Hash and record an evidence file before parsing begins."""
    resolved = Path(filepath).resolve()
    sha256_hex, file_size = hash_file_readonly(resolved)
    ingested_at = utc_now_iso()

    evidence = EvidenceFile(
        case_id=case_id,
        filename=resolved.name,
        source_path=str(resolved),
        parser_used=parser_used,
        sha256_hash=sha256_hex,
        file_size=file_size,
        event_count=0,
        ingested_at=ingested_at,
    )
    return db.insert_evidence_file(evidence)


def verify_evidence_integrity(
    db: CaseDatabase,
    case_id: int,
    record_audit: bool = True,
) -> dict[str, Any]:
    """
    Re-hash every registered evidence file on disk and flag VERIFIED, MODIFIED, or MISSING.
    """
    evidence_list = db.get_evidence_files(case_id)
    results: list[dict[str, Any]] = []
    counts = {"VERIFIED": 0, "MODIFIED": 0, "MISSING": 0}

    for ev in evidence_list:
        path = Path(ev.source_path)
        current_sha256: Optional[str] = None
        current_size: Optional[int] = None

        if not path.is_file():
            status = "MISSING"
        else:
            try:
                current_sha256, current_size = hash_file_readonly(path)
                if (
                    hmac.compare_digest(current_sha256, ev.sha256_hash)
                    and current_size == ev.file_size
                ):
                    status = "VERIFIED"
                else:
                    status = "MODIFIED"
            except OSError:
                status = "MISSING"

        counts[status] += 1
        item = ev.to_dict()
        item["integrity_status"] = status
        item["current_sha256"] = current_sha256
        item["current_size"] = current_size
        results.append(item)

    if counts["MODIFIED"] > 0:
        overall = "MODIFIED"
    elif counts["MISSING"] > 0:
        overall = "MISSING"
    elif counts["VERIFIED"] > 0:
        overall = "VERIFIED"
    else:
        overall = "EMPTY"

    summary = {
        "overall_status": overall,
        "verified": counts["VERIFIED"],
        "modified": counts["MODIFIED"],
        "missing": counts["MISSING"],
        "total_files": len(results),
    }

    if record_audit:
        append_audit_entry(
            db,
            case_id=case_id,
            action="INTEGRITY_CHECK",
            details=summary,
        )

    return {
        "summary": summary,
        "files": results,
    }
