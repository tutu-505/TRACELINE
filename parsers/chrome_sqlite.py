"""Read-only Chromium / Chrome / Edge History SQLite parser."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from core.models import UnifiedEvent
from core.normalizer import webkit_to_utc_iso
from parsers.base import BaseParser

SQLITE_MAGIC = b"SQLite format 3\x00"
_SUSPICIOUS_EXT_RE = (".sh", ".ps1", ".exe", ".bat", ".vbs", ".dll", ".scr", ".msi", ".py", ".elf")


def _readonly_sqlite_uri(filepath: Path) -> str:
    return f"{filepath.resolve().as_uri()}?mode=ro&immutable=1"


def _infer_profile_actor(filepath: Path) -> str:
    parts = [p for p in filepath.resolve().parts]
    for idx, part in enumerate(parts):
        if part.lower() in {"users", "home"} and idx + 1 < len(parts):
            return parts[idx + 1]
    return "chrome_user"


class ChromeSqliteParser(BaseParser):
    """Parses Chromium/Chrome/Edge History SQLite databases via strict read-only URI."""

    name = "chrome_sqlite"

    def can_parse(self, filepath: Path) -> bool:
        if not filepath.is_file():
            return False
        try:
            with open(filepath, "rb") as fh:
                header = fh.read(16)
            if header != SQLITE_MAGIC:
                return False
            conn = sqlite3.connect(_readonly_sqlite_uri(filepath), uri=True)
            try:
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                return "urls" in tables or "downloads" in tables
            finally:
                conn.close()
        except (OSError, sqlite3.Error):
            return False

    def parse(self, filepath: Path) -> Iterator[UnifiedEvent]:
        actor = _infer_profile_actor(filepath)
        conn = sqlite3.connect(_readonly_sqlite_uri(filepath), uri=True)
        conn.row_factory = sqlite3.Row
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }

            if "urls" in tables:
                yield from self._parse_visits(conn, tables, actor)

            if "downloads" in tables:
                yield from self._parse_downloads(conn, tables, actor)
        finally:
            conn.close()

    def _parse_visits(
        self, conn: sqlite3.Connection, tables: set[str], actor: str
    ) -> Iterator[UnifiedEvent]:
        has_visits = False
        if "visits" in tables:
            visit_cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(visits)").fetchall()
            }
            transition_col = "v.transition" if "transition" in visit_cols else "0 AS transition"
            from_col = "v.from_visit" if "from_visit" in visit_cols else "0 AS from_visit"
            rows = conn.execute(
                f"""
                SELECT
                    v.id AS visit_id,
                    v.visit_time AS visit_time,
                    {transition_col},
                    {from_col},
                    u.url AS url,
                    u.title AS title,
                    u.visit_count AS visit_count
                FROM visits v
                JOIN urls u ON u.id = v.url
                ORDER BY v.visit_time ASC, v.id ASC
                """
            )
            for row in rows:
                has_visits = True
                raw_ts = int(row["visit_time"] or 0)
                url = str(row["url"] or "")
                sev = "MEDIUM" if "<script" in url.lower() else "INFO"
                raw_payload: dict[str, Any] = {
                    "table": "visits+urls",
                    "visit_id": row["visit_id"],
                    "raw_visit_time": raw_ts,
                    "url": url,
                    "title": row["title"] or "",
                    "visit_count": row["visit_count"],
                    "transition": row["transition"],
                    "from_visit": row["from_visit"],
                }
                yield UnifiedEvent(
                    timestamp_utc=webkit_to_utc_iso(raw_ts),
                    source_type="browser_visit",
                    actor=actor,
                    action="visit",
                    target=url,
                    severity_hint=sev,
                    raw_json=json.dumps(raw_payload, ensure_ascii=False),
                )

        if not has_visits:
            rows = conn.execute(
                """
                SELECT id, url, title, visit_count, last_visit_time
                FROM urls
                ORDER BY last_visit_time ASC, id ASC
                """
            )
            for row in rows:
                raw_ts = int(row["last_visit_time"] or 0)
                url = str(row["url"] or "")
                sev = "MEDIUM" if "<script" in url.lower() else "INFO"
                raw_payload = {
                    "table": "urls",
                    "url_id": row["id"],
                    "raw_last_visit_time": raw_ts,
                    "url": url,
                    "title": row["title"] or "",
                    "visit_count": row["visit_count"],
                }
                yield UnifiedEvent(
                    timestamp_utc=webkit_to_utc_iso(raw_ts),
                    source_type="browser_visit",
                    actor=actor,
                    action="visit",
                    target=url,
                    severity_hint=sev,
                    raw_json=json.dumps(raw_payload, ensure_ascii=False),
                )

    def _parse_downloads(
        self, conn: sqlite3.Connection, tables: set[str], actor: str
    ) -> Iterator[UnifiedEvent]:
        dl_cols = {
            r["name"]
            for r in conn.execute("PRAGMA table_info(downloads)").fetchall()
        }
        url_chains: dict[int, list[str]] = {}
        if "downloads_url_chains" in tables:
            for cr in conn.execute(
                "SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id ASC, chain_index ASC"
            ):
                url_chains.setdefault(int(cr["id"]), []).append(str(cr["url"]))

        rows = conn.execute("SELECT * FROM downloads ORDER BY start_time ASC, id ASC")
        for row in rows:
            dl_id = int(row["id"])
            raw_start = int(row["start_time"] or 0) if "start_time" in dl_cols else 0
            target_path = (
                str(row["target_path"] or "")
                if "target_path" in dl_cols and row["target_path"]
                else (str(row["current_path"] or "") if "current_path" in dl_cols else "")
            )
            tab_url = str(row["tab_url"] or "") if "tab_url" in dl_cols else ""
            chain = url_chains.get(dl_id, [])
            source_url = chain[-1] if chain else tab_url
            if source_url and target_path:
                target_str = f"{target_path} (from {source_url})"
            else:
                target_str = target_path or source_url

            lower_target = target_path.lower()
            sev = "HIGH" if lower_target.endswith(_SUSPICIOUS_EXT_RE) else "LOW"

            raw_payload = {col: row[col] for col in dl_cols}
            raw_payload["table"] = "downloads"
            raw_payload["url_chain"] = chain
            yield UnifiedEvent(
                timestamp_utc=webkit_to_utc_iso(raw_start),
                source_type="browser_download",
                actor=actor,
                action="download",
                target=target_str,
                severity_hint=sev,
                raw_json=json.dumps(raw_payload, ensure_ascii=False, default=str),
            )
