"""SQLite WAL + FTS5 storage engine for TRACELINE."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from core.models import (
    AuditEntry,
    Bookmark,
    CaseRecord,
    Detection,
    EvidenceFile,
    UnifiedEvent,
)


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as YYYY-MM-DDTHH:MM:SS.ffffffZ."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_fts5_query(raw_query: str) -> str:
    """Escape an untrusted search query into a safe SQLite FTS5 MATCH expression."""
    tokens = [tok for tok in raw_query.strip().split() if tok]
    if not tokens:
        return ""
    escaped_terms: list[str] = []
    for tok in tokens:
        escaped = tok.replace('"', '""')
        escaped_terms.append(f'"{escaped}"*')
    return " AND ".join(escaped_terms)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    investigator TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    source_path TEXT NOT NULL,
    parser_used TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_id INTEGER NOT NULL REFERENCES evidence_files(id) ON DELETE CASCADE,
    timestamp_utc TEXT NOT NULL,
    source_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    severity_hint TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    is_noise INTEGER NOT NULL DEFAULT 0,
    noise_rule_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_case_ts ON events(case_id, timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_events_case_source ON events(case_id, source_type);
CREATE INDEX IF NOT EXISTS idx_events_case_noise ON events(case_id, is_noise);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    actor,
    action,
    target,
    raw_json,
    content='events',
    content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, actor, action, target, raw_json)
    VALUES (new.id, new.actor, new.action, new.target, new.raw_json);
END;

CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, actor, action, target, raw_json)
    VALUES ('delete', old.id, old.actor, old.action, old.target, old.raw_json);
END;

CREATE TRIGGER IF NOT EXISTS events_au AFTER UPDATE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, actor, action, target, raw_json)
    VALUES ('delete', old.id, old.actor, old.action, old.target, old.raw_json);
    INSERT INTO events_fts(rowid, actor, action, target, raw_json)
    VALUES (new.id, new.actor, new.action, new.target, new.raw_json);
END;

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    mitre_id TEXT NOT NULL,
    mitre_tactic TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    matched_event_ids_json TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_detections_case ON detections(case_id, severity);

CREATE TABLE IF NOT EXISTS bookmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    analyst_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bookmarks_case_event ON bookmarks(case_id, event_id);

CREATE TABLE IF NOT EXISTS audit_trail (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    timestamp_utc TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


class CaseDatabase:
    """Thread-safe SQLite WAL + FTS5 persistence layer for a TRACELINE case database."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            timeout=30.0,
        )
        self.conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        self._init_schema()

    def _configure_pragmas(self) -> None:
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA foreign_keys=ON;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            self.conn.execute("PRAGMA busy_timeout=5000;")

    def _init_schema(self) -> None:
        with self.lock:
            self.conn.executescript(SCHEMA_SQL)

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    def __enter__(self) -> CaseDatabase:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Case Operations
    # ------------------------------------------------------------------
    def create_case(
        self,
        case_number: str,
        title: str,
        investigator: str,
        notes: str = "",
        record_audit: bool = True,
    ) -> CaseRecord:
        created_at = utc_now_iso()
        with self.lock:
            with self.conn:
                cur = self.conn.execute(
                    """
                    INSERT INTO cases (case_number, title, investigator, notes, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (case_number, title, investigator, notes, created_at),
                )
                case_id = int(cur.lastrowid)
            record = CaseRecord(
                id=case_id,
                case_number=case_number,
                title=title,
                investigator=investigator,
                notes=notes,
                created_at=created_at,
            )
            if record_audit:
                from core.custody import append_audit_entry

                append_audit_entry(
                    self,
                    case_id=case_id,
                    action="CASE_CREATED",
                    details={
                        "case_number": case_number,
                        "title": title,
                        "investigator": investigator,
                    },
                    timestamp_utc=created_at,
                )
            return record

    def get_or_create_case(
        self,
        case_number: str,
        title: str,
        investigator: str,
        notes: str = "",
    ) -> CaseRecord:
        existing = self.get_case(case_number=case_number)
        if existing is not None:
            return existing
        return self.create_case(
            case_number=case_number,
            title=title,
            investigator=investigator,
            notes=notes,
        )

    def get_case(
        self,
        case_id: Optional[int] = None,
        case_number: Optional[str] = None,
    ) -> Optional[CaseRecord]:
        with self.lock:
            if case_id is not None:
                row = self.conn.execute(
                    "SELECT * FROM cases WHERE id = ?", (case_id,)
                ).fetchone()
            elif case_number is not None:
                row = self.conn.execute(
                    "SELECT * FROM cases WHERE case_number = ?", (case_number,)
                ).fetchone()
            else:
                row = self.conn.execute(
                    "SELECT * FROM cases ORDER BY id ASC LIMIT 1"
                ).fetchone()
        if row is None:
            return None
        return CaseRecord(
            id=row["id"],
            case_number=row["case_number"],
            title=row["title"],
            investigator=row["investigator"],
            notes=row["notes"],
            created_at=row["created_at"],
        )

    def list_cases(self) -> list[CaseRecord]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM cases ORDER BY id ASC").fetchall()
        return [
            CaseRecord(
                id=r["id"],
                case_number=r["case_number"],
                title=r["title"],
                investigator=r["investigator"],
                notes=r["notes"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Evidence Operations
    # ------------------------------------------------------------------
    def insert_evidence_file(self, evidence: EvidenceFile) -> EvidenceFile:
        ingested_at = evidence.ingested_at or utc_now_iso()
        with self.lock:
            with self.conn:
                cur = self.conn.execute(
                    """
                    INSERT INTO evidence_files (
                        case_id, filename, source_path, parser_used,
                        sha256_hash, file_size, event_count, ingested_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence.case_id,
                        evidence.filename,
                        evidence.source_path,
                        evidence.parser_used,
                        evidence.sha256_hash,
                        evidence.file_size,
                        evidence.event_count,
                        ingested_at,
                    ),
                )
                evidence_id = int(cur.lastrowid)
        return EvidenceFile(
            id=evidence_id,
            case_id=evidence.case_id,
            filename=evidence.filename,
            source_path=evidence.source_path,
            parser_used=evidence.parser_used,
            sha256_hash=evidence.sha256_hash,
            file_size=evidence.file_size,
            event_count=evidence.event_count,
            ingested_at=ingested_at,
        )

    def update_evidence_event_count(self, evidence_id: int, event_count: int) -> None:
        with self.lock:
            with self.conn:
                self.conn.execute(
                    "UPDATE evidence_files SET event_count = ? WHERE id = ?",
                    (event_count, evidence_id),
                )

    def get_evidence_files(self, case_id: int) -> list[EvidenceFile]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM evidence_files WHERE case_id = ? ORDER BY id ASC",
                (case_id,),
            ).fetchall()
        return [
            EvidenceFile(
                id=r["id"],
                case_id=r["case_id"],
                filename=r["filename"],
                source_path=r["source_path"],
                parser_used=r["parser_used"],
                sha256_hash=r["sha256_hash"],
                file_size=r["file_size"],
                event_count=r["event_count"],
                ingested_at=r["ingested_at"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Event Ingestion & Queries
    # ------------------------------------------------------------------
    def insert_events_batch(
        self,
        case_id: int,
        evidence_id: int,
        events: Iterable[UnifiedEvent],
        batch_size: int = 1000,
    ) -> int:
        """Stream and batch-insert events using executemany inside transactions."""
        insert_sql = """
            INSERT INTO events (
                case_id, evidence_id, timestamp_utc, source_type,
                actor, action, target, severity_hint, raw_json,
                is_noise, noise_rule_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        total = 0
        batch: list[tuple[Any, ...]] = []
        with self.lock:
            with self.conn:
                for ev in events:
                    batch.append(
                        (
                            case_id,
                            evidence_id,
                            ev.timestamp_utc,
                            ev.source_type,
                            ev.actor,
                            ev.action,
                            ev.target,
                            ev.severity_hint,
                            ev.raw_json,
                            int(ev.is_noise),
                            ev.noise_rule_id,
                        )
                    )
                    if len(batch) >= batch_size:
                        self.conn.executemany(insert_sql, batch)
                        total += len(batch)
                        batch.clear()
                if batch:
                    self.conn.executemany(insert_sql, batch)
                    total += len(batch)
                    batch.clear()
        return total

    def get_events_for_correlation(
        self, case_id: int, include_noise: bool = False
    ) -> list[UnifiedEvent]:
        sql = """
            SELECT * FROM events
            WHERE case_id = ?
        """
        params: list[Any] = [case_id]
        if not include_noise:
            sql += " AND is_noise = 0"
        sql += " ORDER BY timestamp_utc ASC, id ASC"
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_event_by_id(self, case_id: int, event_id: int) -> Optional[dict[str, Any]]:
        with self.lock:
            row = self.conn.execute(
                """
                SELECT e.*, ef.filename AS evidence_filename
                FROM events e
                LEFT JOIN evidence_files ef ON ef.id = e.evidence_id
                WHERE e.case_id = ? AND e.id = ?
                """,
                (case_id, event_id),
            ).fetchone()
            if row is None:
                return None
            bm_rows = self.conn.execute(
                """
                SELECT id, tag, analyst_note, created_at
                FROM bookmarks
                WHERE case_id = ? AND event_id = ?
                ORDER BY id ASC
                """,
                (case_id, event_id),
            ).fetchall()
        item = self._row_to_event(row).to_dict()
        item["evidence_filename"] = row["evidence_filename"] or ""
        item["bookmarks"] = [dict(b) for b in bm_rows]
        return item

    def query_timeline(
        self,
        case_id: int,
        page: int = 1,
        page_size: int = 100,
        q: str = "",
        source_type: str = "",
        hide_noise: bool = True,
        severity: str = "",
        start: str = "",
        end: str = "",
        bookmarked_only: bool = False,
        event_ids: Optional[list[int]] = None,
    ) -> dict[str, Any]:
        page = max(1, int(page))
        page_size = max(1, min(500, int(page_size)))
        offset = (page - 1) * page_size

        joins: list[str] = ["LEFT JOIN evidence_files ef ON ef.id = e.evidence_id"]
        where_clauses: list[str] = ["e.case_id = ?"]
        params: list[Any] = [case_id]

        fts_query = build_fts5_query(q)
        if fts_query:
            where_clauses.append(
                "e.id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)"
            )
            params.append(fts_query)

        if source_type:
            where_clauses.append("e.source_type = ?")
            params.append(source_type)

        if hide_noise:
            where_clauses.append("e.is_noise = 0")

        if severity:
            where_clauses.append("e.severity_hint = ?")
            params.append(severity.upper())

        if start:
            where_clauses.append("e.timestamp_utc >= ?")
            params.append(start)

        if end:
            where_clauses.append("e.timestamp_utc <= ?")
            params.append(end)

        if bookmarked_only:
            where_clauses.append(
                "EXISTS (SELECT 1 FROM bookmarks b WHERE b.case_id = e.case_id AND b.event_id = e.id)"
            )

        if event_ids:
            clean_ids = [int(eid) for eid in event_ids]
            placeholders = ",".join("?" for _ in clean_ids)
            where_clauses.append(f"e.id IN ({placeholders})")
            params.extend(clean_ids)

        join_sql = " ".join(joins)
        where_sql = " AND ".join(where_clauses)

        count_sql = f"SELECT COUNT(*) AS cnt FROM events e {join_sql} WHERE {where_sql}"
        data_sql = (
            f"SELECT e.*, ef.filename AS evidence_filename "
            f"FROM events e {join_sql} "
            f"WHERE {where_sql} "
            f"ORDER BY e.timestamp_utc ASC, e.id ASC "
            f"LIMIT ? OFFSET ?"
        )

        with self.lock:
            total_filtered = int(
                self.conn.execute(count_sql, params).fetchone()["cnt"]
            )
            rows = self.conn.execute(
                data_sql, [*params, page_size, offset]
            ).fetchall()

            stats_row = self.conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN is_noise = 1 THEN 1 ELSE 0 END), 0) AS noise_events
                FROM events
                WHERE case_id = ?
                """,
                (case_id,),
            ).fetchone()

            row_ids = [int(r["id"]) for r in rows]
            bookmarks_by_event: dict[int, list[dict[str, Any]]] = {}
            if row_ids:
                placeholders = ",".join("?" for _ in row_ids)
                bm_rows = self.conn.execute(
                    f"""
                    SELECT id, event_id, tag, analyst_note, created_at
                    FROM bookmarks
                    WHERE case_id = ? AND event_id IN ({placeholders})
                    ORDER BY id ASC
                    """,
                    [case_id, *row_ids],
                ).fetchall()
                for bm in bm_rows:
                    eid = int(bm["event_id"])
                    bookmarks_by_event.setdefault(eid, []).append(
                        {
                            "id": bm["id"],
                            "event_id": eid,
                            "tag": bm["tag"],
                            "analyst_note": bm["analyst_note"],
                            "created_at": bm["created_at"],
                        }
                    )

        total_case_events = int(stats_row["total_events"])
        noise_events = int(stats_row["noise_events"])
        noise_reduction_pct = (
            round((noise_events / total_case_events) * 100.0, 1)
            if total_case_events > 0
            else 0.0
        )

        items: list[dict[str, Any]] = []
        for r in rows:
            ev_dict = self._row_to_event(r).to_dict()
            ev_dict["evidence_filename"] = r["evidence_filename"] or ""
            ev_dict["bookmarks"] = bookmarks_by_event.get(int(r["id"]), [])
            items.append(ev_dict)

        total_pages = max(1, (total_filtered + page_size - 1) // page_size)
        return {
            "items": items,
            "total": total_filtered,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "noise_hidden_count": noise_events if hide_noise else 0,
            "total_case_events": total_case_events,
            "total_noise_events": noise_events,
            "noise_reduction_pct": noise_reduction_pct,
        }

    def get_overview_stats(self, case_id: int) -> dict[str, Any]:
        with self.lock:
            ev_row = self.conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN is_noise = 0 THEN 1 ELSE 0 END), 0) AS signal_events,
                    COALESCE(SUM(CASE WHEN is_noise = 1 THEN 1 ELSE 0 END), 0) AS noise_events
                FROM events
                WHERE case_id = ?
                """,
                (case_id,),
            ).fetchone()

            det_rows = self.conn.execute(
                """
                SELECT severity, COUNT(*) AS cnt
                FROM detections
                WHERE case_id = ?
                GROUP BY severity
                """,
                (case_id,),
            ).fetchall()

            bm_count = int(
                self.conn.execute(
                    "SELECT COUNT(*) AS cnt FROM bookmarks WHERE case_id = ?",
                    (case_id,),
                ).fetchone()["cnt"]
            )

            ev_file_count = int(
                self.conn.execute(
                    "SELECT COUNT(*) AS cnt FROM evidence_files WHERE case_id = ?",
                    (case_id,),
                ).fetchone()["cnt"]
            )

            bucket_rows = self.conn.execute(
                """
                SELECT
                    substr(timestamp_utc, 1, 13) || ':00:00Z' AS hour_bucket,
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN is_noise = 0 THEN 1 ELSE 0 END), 0) AS signal,
                    COALESCE(SUM(CASE WHEN is_noise = 1 THEN 1 ELSE 0 END), 0) AS noise
                FROM events
                WHERE case_id = ?
                GROUP BY hour_bucket
                ORDER BY hour_bucket ASC
                """,
                (case_id,),
            ).fetchall()

            source_rows = self.conn.execute(
                """
                SELECT
                    source_type,
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN is_noise = 0 THEN 1 ELSE 0 END), 0) AS signal,
                    COALESCE(SUM(CASE WHEN is_noise = 1 THEN 1 ELSE 0 END), 0) AS noise
                FROM events
                WHERE case_id = ?
                GROUP BY source_type
                ORDER BY total DESC
                """,
                (case_id,),
            ).fetchall()

        total_events = int(ev_row["total_events"])
        signal_events = int(ev_row["signal_events"])
        noise_events = int(ev_row["noise_events"])
        noise_reduction_pct = (
            round((noise_events / total_events) * 100.0, 1)
            if total_events > 0
            else 0.0
        )

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for r in det_rows:
            sev_counts[str(r["severity"]).upper()] = int(r["cnt"])
        detection_count = sum(sev_counts.values())

        return {
            "total_events": total_events,
            "signal_events": signal_events,
            "noise_events": noise_events,
            "noise_reduction_pct": noise_reduction_pct,
            "detection_count": detection_count,
            "detection_severities": sev_counts,
            "bookmark_count": bm_count,
            "evidence_count": ev_file_count,
            "hourly_buckets": [
                {
                    "hour": r["hour_bucket"],
                    "total": int(r["total"]),
                    "signal": int(r["signal"]),
                    "noise": int(r["noise"]),
                }
                for r in bucket_rows
            ],
            "source_breakdown": [
                {
                    "source_type": r["source_type"],
                    "total": int(r["total"]),
                    "signal": int(r["signal"]),
                    "noise": int(r["noise"]),
                }
                for r in source_rows
            ],
        }

    # ------------------------------------------------------------------
    # Detections
    # ------------------------------------------------------------------
    def replace_detections(
        self, case_id: int, detections: list[Detection]
    ) -> list[Detection]:
        now = utc_now_iso()
        stored: list[Detection] = []
        with self.lock:
            with self.conn:
                self.conn.execute(
                    "DELETE FROM detections WHERE case_id = ?", (case_id,)
                )
                for det in detections:
                    created_at = det.created_at or now
                    cur = self.conn.execute(
                        """
                        INSERT INTO detections (
                            case_id, rule_id, rule_name, mitre_id, mitre_tactic,
                            severity, description, matched_event_ids_json,
                            window_start, window_end, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            case_id,
                            det.rule_id,
                            det.rule_name,
                            det.mitre_id,
                            det.mitre_tactic,
                            det.severity,
                            det.description,
                            json.dumps(det.matched_event_ids),
                            det.window_start,
                            det.window_end,
                            created_at,
                        ),
                    )
                    stored.append(
                        Detection(
                            id=int(cur.lastrowid),
                            case_id=case_id,
                            rule_id=det.rule_id,
                            rule_name=det.rule_name,
                            mitre_id=det.mitre_id,
                            mitre_tactic=det.mitre_tactic,
                            severity=det.severity,
                            description=det.description,
                            matched_event_ids=list(det.matched_event_ids),
                            window_start=det.window_start,
                            window_end=det.window_end,
                            created_at=created_at,
                        )
                    )
        return stored

    def get_detections(self, case_id: int) -> list[dict[str, Any]]:
        severity_order = (
            "CASE severity "
            "WHEN 'CRITICAL' THEN 1 "
            "WHEN 'HIGH' THEN 2 "
            "WHEN 'MEDIUM' THEN 3 "
            "WHEN 'LOW' THEN 4 "
            "ELSE 5 END"
        )
        with self.lock:
            rows = self.conn.execute(
                f"""
                SELECT * FROM detections
                WHERE case_id = ?
                ORDER BY {severity_order}, window_start ASC, id ASC
                """,
                (case_id,),
            ).fetchall()

            all_ids: set[int] = set()
            parsed_ids_map: dict[int, list[int]] = {}
            for r in rows:
                ids = [int(x) for x in json.loads(r["matched_event_ids_json"])]
                parsed_ids_map[int(r["id"])] = ids
                all_ids.update(ids)

            events_by_id: dict[int, dict[str, Any]] = {}
            if all_ids:
                placeholders = ",".join("?" for _ in all_ids)
                ev_rows = self.conn.execute(
                    f"""
                    SELECT e.*, ef.filename AS evidence_filename
                    FROM events e
                    LEFT JOIN evidence_files ef ON ef.id = e.evidence_id
                    WHERE e.case_id = ? AND e.id IN ({placeholders})
                    ORDER BY e.timestamp_utc ASC, e.id ASC
                    """,
                    [case_id, *sorted(all_ids)],
                ).fetchall()
                for er in ev_rows:
                    ev_dict = self._row_to_event(er).to_dict()
                    ev_dict["evidence_filename"] = er["evidence_filename"] or ""
                    events_by_id[int(er["id"])] = ev_dict

        result: list[dict[str, Any]] = []
        for r in rows:
            det_id = int(r["id"])
            ids = parsed_ids_map[det_id]
            matched_events = [
                events_by_id[eid] for eid in ids if eid in events_by_id
            ]
            matched_events.sort(key=lambda e: (e["timestamp_utc"], e["id"] or 0))
            result.append(
                {
                    "id": det_id,
                    "case_id": int(r["case_id"]),
                    "rule_id": r["rule_id"],
                    "rule_name": r["rule_name"],
                    "mitre_id": r["mitre_id"],
                    "mitre_tactic": r["mitre_tactic"],
                    "severity": r["severity"],
                    "description": r["description"],
                    "matched_event_ids": ids,
                    "matched_events": matched_events,
                    "window_start": r["window_start"],
                    "window_end": r["window_end"],
                    "created_at": r["created_at"],
                }
            )
        return result

    # ------------------------------------------------------------------
    # Bookmarks
    # ------------------------------------------------------------------
    def add_bookmark(
        self, case_id: int, event_id: int, tag: str, analyst_note: str = ""
    ) -> Bookmark:
        created_at = utc_now_iso()
        with self.lock:
            ev = self.conn.execute(
                "SELECT id FROM events WHERE id = ? AND case_id = ?",
                (event_id, case_id),
            ).fetchone()
            if ev is None:
                raise ValueError(
                    f"Event {event_id} does not exist in case {case_id}"
                )
            with self.conn:
                cur = self.conn.execute(
                    """
                    INSERT INTO bookmarks (case_id, event_id, tag, analyst_note, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (case_id, event_id, tag.strip(), analyst_note.strip(), created_at),
                )
                bm_id = int(cur.lastrowid)
        return Bookmark(
            id=bm_id,
            case_id=case_id,
            event_id=event_id,
            tag=tag.strip(),
            analyst_note=analyst_note.strip(),
            created_at=created_at,
        )

    def delete_bookmark(self, case_id: int, bookmark_id: int) -> Optional[Bookmark]:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM bookmarks WHERE id = ? AND case_id = ?",
                (bookmark_id, case_id),
            ).fetchone()
            if row is None:
                return None
            with self.conn:
                self.conn.execute(
                    "DELETE FROM bookmarks WHERE id = ? AND case_id = ?",
                    (bookmark_id, case_id),
                )
        return Bookmark(
            id=row["id"],
            case_id=row["case_id"],
            event_id=row["event_id"],
            tag=row["tag"],
            analyst_note=row["analyst_note"],
            created_at=row["created_at"],
        )

    def get_bookmarks(self, case_id: int) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT
                    b.id, b.case_id, b.event_id, b.tag, b.analyst_note, b.created_at,
                    e.timestamp_utc, e.source_type, e.actor, e.action, e.target,
                    e.severity_hint, e.raw_json, ef.filename AS evidence_filename
                FROM bookmarks b
                JOIN events e ON e.id = b.event_id
                LEFT JOIN evidence_files ef ON ef.id = e.evidence_id
                WHERE b.case_id = ?
                ORDER BY e.timestamp_utc ASC, b.id ASC
                """,
                (case_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Audit Trail Low-Level Queries
    # ------------------------------------------------------------------
    def get_audit_trail(self, case_id: Optional[int] = None) -> list[AuditEntry]:
        with self.lock:
            if case_id is not None:
                rows = self.conn.execute(
                    "SELECT * FROM audit_trail WHERE case_id = ? ORDER BY id ASC",
                    (case_id,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM audit_trail ORDER BY id ASC"
                ).fetchall()
        return [
            AuditEntry(
                id=r["id"],
                case_id=r["case_id"],
                timestamp_utc=r["timestamp_utc"],
                action=r["action"],
                details=r["details"],
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
            )
            for r in rows
        ]

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> UnifiedEvent:
        return UnifiedEvent(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            evidence_id=int(row["evidence_id"]),
            timestamp_utc=row["timestamp_utc"],
            source_type=row["source_type"],
            actor=row["actor"],
            action=row["action"],
            target=row["target"],
            severity_hint=row["severity_hint"],
            raw_json=row["raw_json"],
            is_noise=int(row["is_noise"]),
            noise_rule_id=row["noise_rule_id"],
        )
