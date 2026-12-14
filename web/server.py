"""Hardened local-only (127.0.0.1) HTTP & REST API server for TRACELINE."""

from __future__ import annotations

import hmac
import json
import mimetypes
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlparse

from core.custody import (
    append_audit_entry,
    verify_audit_chain,
    verify_evidence_integrity,
)
from core.database import CaseDatabase
from reports.exporter import export_html_report, export_json_report

STATIC_DIR = (Path(__file__).resolve().parent / "static").resolve()
ALLOWED_STATIC_EXTS = {".html", ".css", ".js", ".svg", ".json"}
MAX_JSON_BODY_BYTES = 64 * 1024  # 64 KiB cap for state-mutating requests

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "frame-ancestors 'none'"
)


def _is_truthy(val: Optional[str], default: bool = False) -> bool:
    if val is None or val == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


class TracelineHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound strictly to 127.0.0.1 with shared DB and CSRF state."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        host: str,
        port: int,
        db: CaseDatabase,
        case_id: int,
        quiet: bool = False,
    ) -> None:
        if host != "127.0.0.1":
            raise ValueError(
                f"Security policy violation: TRACELINE binds strictly to 127.0.0.1, got {host!r}"
            )
        self.db = db
        self.case_id = case_id
        self.csrf_token = secrets.token_urlsafe(32)
        self.quiet = quiet
        super().__init__((host, port), TracelineRequestHandler)


class TracelineRequestHandler(BaseHTTPRequestHandler):
    """Security-hardened request handler enforcing CSP, CSRF, and strict path safety."""

    server: TracelineHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        if not self.server.quiet:
            super().log_message(format, *args)

    # ------------------------------------------------------------------
    # Response Helpers
    # ------------------------------------------------------------------
    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8")

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    # ------------------------------------------------------------------
    # Security Guards
    # ------------------------------------------------------------------
    def _validate_csrf(self) -> bool:
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlparse(origin)
            if parsed.hostname not in {"127.0.0.1", "localhost"}:
                return False

        provided = self.headers.get("X-CSRF-Token", "")
        if not provided:
            return False
        return hmac.compare_digest(
            provided.encode("utf-8"),
            self.server.csrf_token.encode("utf-8"),
        )

    def _read_json_body(self) -> dict[str, Any]:
        length_str = self.headers.get("Content-Length", "0")
        try:
            length = int(length_str)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length < 0 or length > MAX_JSON_BODY_BYTES:
            raise ValueError("Request payload size out of bounds")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    # ------------------------------------------------------------------
    # HTTP Methods
    # ------------------------------------------------------------------
    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=False)

        try:
            if path == "/api/session":
                self._handle_session()
            elif path == "/api/overview":
                self._handle_overview()
            elif path == "/api/timeline":
                self._handle_timeline(qs)
            elif path.startswith("/api/events/"):
                self._handle_event_detail(path)
            elif path == "/api/detections":
                self._handle_detections()
            elif path == "/api/custody":
                self._handle_custody()
            elif path == "/api/export/report.html":
                self._handle_export_html(qs)
            elif path == "/api/export/report.json":
                self._handle_export_json()
            elif path.startswith("/api/"):
                self._send_error_json(HTTPStatus.NOT_FOUND, "API endpoint not found")
            else:
                self._handle_static(path)
        except Exception as exc:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, f"Internal error: {exc}"
            )

    def do_POST(self) -> None:
        if not self._validate_csrf():
            self._send_error_json(
                HTTPStatus.FORBIDDEN, "Invalid or missing CSRF token"
            )
            return

        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/bookmarks":
                self._handle_create_bookmark()
            elif path == "/api/verify":
                self._handle_verify()
            else:
                self._send_error_json(HTTPStatus.NOT_FOUND, "API endpoint not found")
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, f"Internal error: {exc}"
            )

    def do_DELETE(self) -> None:
        if not self._validate_csrf():
            self._send_error_json(
                HTTPStatus.FORBIDDEN, "Invalid or missing CSRF token"
            )
            return

        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path.startswith("/api/bookmarks/"):
                self._handle_delete_bookmark(path)
            else:
                self._send_error_json(HTTPStatus.NOT_FOUND, "API endpoint not found")
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:
            self._send_error_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, f"Internal error: {exc}"
            )

    # ------------------------------------------------------------------
    # Endpoint Handlers
    # ------------------------------------------------------------------
    def _handle_session(self) -> None:
        case = self.server.db.get_case(case_id=self.server.case_id)
        self._send_json(
            HTTPStatus.OK,
            {
                "csrf_token": self.server.csrf_token,
                "case_id": self.server.case_id,
                "case_number": case.case_number if case else "",
            },
        )

    def _handle_overview(self) -> None:
        db = self.server.db
        case_id = self.server.case_id
        case = db.get_case(case_id=case_id)
        stats = db.get_overview_stats(case_id)
        integrity = verify_evidence_integrity(db, case_id, record_audit=False)
        audit_chain = verify_audit_chain(db)

        self._send_json(
            HTTPStatus.OK,
            {
                "case": case.to_dict() if case else None,
                "csrf_token": self.server.csrf_token,
                **stats,
                "integrity_summary": integrity["summary"],
                "audit_chain": audit_chain,
            },
        )

    def _handle_timeline(self, qs: dict[str, list[str]]) -> None:
        def _arg(name: str, default: str = "") -> str:
            vals = qs.get(name)
            return vals[0] if vals else default

        try:
            page = int(_arg("page", "1"))
            page_size = int(_arg("page_size", "100"))
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid pagination parameters")
            return

        event_ids: Optional[list[int]] = None
        raw_ids = _arg("event_ids", "")
        if raw_ids:
            try:
                event_ids = [int(x.strip()) for x in raw_ids.split(",") if x.strip()]
            except ValueError:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid event_ids filter")
                return

        result = self.server.db.query_timeline(
            case_id=self.server.case_id,
            page=page,
            page_size=page_size,
            q=_arg("q", ""),
            source_type=_arg("source_type", ""),
            hide_noise=_is_truthy(_arg("hide_noise", "1"), default=True),
            severity=_arg("severity", ""),
            start=_arg("start", ""),
            end=_arg("end", ""),
            bookmarked_only=_is_truthy(_arg("bookmarked_only", "0"), default=False),
            event_ids=event_ids,
        )
        self._send_json(HTTPStatus.OK, result)

    def _handle_event_detail(self, path: str) -> None:
        raw_id = path.removeprefix("/api/events/").strip("/")
        try:
            event_id = int(raw_id)
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid event ID")
            return

        event = self.server.db.get_event_by_id(self.server.case_id, event_id)
        if event is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Event not found")
            return
        self._send_json(HTTPStatus.OK, event)

    def _handle_detections(self) -> None:
        detections = self.server.db.get_detections(self.server.case_id)
        self._send_json(
            HTTPStatus.OK,
            {
                "case_id": self.server.case_id,
                "count": len(detections),
                "detections": detections,
            },
        )

    def _handle_custody(self) -> None:
        db = self.server.db
        case_id = self.server.case_id
        case = db.get_case(case_id=case_id)
        integrity = verify_evidence_integrity(db, case_id, record_audit=False)
        audit_chain = verify_audit_chain(db)
        audit_trail = [a.to_dict() for a in db.get_audit_trail(case_id)]

        self._send_json(
            HTTPStatus.OK,
            {
                "case": case.to_dict() if case else None,
                "evidence_files": integrity["files"],
                "integrity_summary": integrity["summary"],
                "audit_chain": audit_chain,
                "audit_trail": audit_trail,
            },
        )

    def _handle_create_bookmark(self) -> None:
        body = self._read_json_body()
        if "event_id" not in body:
            raise ValueError("Missing event_id")
        try:
            event_id = int(body["event_id"])
        except (TypeError, ValueError) as exc:
            raise ValueError("event_id must be an integer") from exc

        tag = str(body.get("tag", "")).strip()
        if not tag or len(tag) > 64:
            raise ValueError("tag is required and must be <= 64 characters")
        note = str(body.get("analyst_note", "")).strip()
        if len(note) > 4000:
            raise ValueError("analyst_note must be <= 4000 characters")

        bm = self.server.db.add_bookmark(
            case_id=self.server.case_id,
            event_id=event_id,
            tag=tag,
            analyst_note=note,
        )
        append_audit_entry(
            self.server.db,
            case_id=self.server.case_id,
            action="BOOKMARK_ADDED",
            details={
                "bookmark_id": bm.id,
                "event_id": bm.event_id,
                "tag": bm.tag,
            },
        )
        self._send_json(HTTPStatus.CREATED, bm.to_dict())

    def _handle_delete_bookmark(self, path: str) -> None:
        raw_id = path.removeprefix("/api/bookmarks/").strip("/")
        try:
            bookmark_id = int(raw_id)
        except ValueError as exc:
            raise ValueError("Invalid bookmark ID") from exc

        deleted = self.server.db.delete_bookmark(self.server.case_id, bookmark_id)
        if deleted is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Bookmark not found")
            return

        append_audit_entry(
            self.server.db,
            case_id=self.server.case_id,
            action="BOOKMARK_REMOVED",
            details={
                "bookmark_id": deleted.id,
                "event_id": deleted.event_id,
                "tag": deleted.tag,
            },
        )
        self._send_json(HTTPStatus.OK, {"deleted": deleted.to_dict()})

    def _handle_verify(self) -> None:
        integrity = verify_evidence_integrity(
            self.server.db, self.server.case_id, record_audit=True
        )
        audit_chain = verify_audit_chain(self.server.db)
        audit_trail = [a.to_dict() for a in self.server.db.get_audit_trail(self.server.case_id)]
        self._send_json(
            HTTPStatus.OK,
            {
                "evidence_files": integrity["files"],
                "integrity_summary": integrity["summary"],
                "audit_chain": audit_chain,
                "audit_trail": audit_trail,
            },
        )

    def _handle_export_html(self, qs: dict[str, list[str]]) -> None:
        standalone = _is_truthy(
            qs.get("standalone", ["0"])[0] if "standalone" in qs else "0",
            default=False,
        )
        case = self.server.db.get_case(case_id=self.server.case_id)
        case_num = case.case_number if case else f"case_{self.server.case_id}"
        safe_case_num = "".join(
            ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in case_num
        )
        html_doc = export_html_report(
            self.server.db,
            self.server.case_id,
            embed_css=standalone,
            record_audit=True,
        )
        headers: dict[str, str] = {}
        if standalone:
            headers["Content-Disposition"] = (
                f'attachment; filename="traceline_report_{safe_case_num}.html"'
            )
        self._send_bytes(
            HTTPStatus.OK,
            html_doc.encode("utf-8"),
            "text/html; charset=utf-8",
            extra_headers=headers,
        )

    def _handle_export_json(self) -> None:
        case = self.server.db.get_case(case_id=self.server.case_id)
        case_num = case.case_number if case else f"case_{self.server.case_id}"
        safe_case_num = "".join(
            ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in case_num
        )
        bundle = export_json_report(
            self.server.db, self.server.case_id, record_audit=True
        )
        raw = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            HTTPStatus.OK,
            raw,
            "application/json; charset=utf-8",
            extra_headers={
                "Content-Disposition": (
                    f'attachment; filename="traceline_report_{safe_case_num}.json"'
                )
            },
        )

    def _handle_static(self, url_path: str) -> None:
        decoded = unquote(url_path)
        if "\x00" in decoded or "\\" in decoded:
            self._send_error_json(HTTPStatus.FORBIDDEN, "Invalid path")
            return

        rel = "index.html" if decoded in {"", "/"} else decoded.lstrip("/")
        if ".." in Path(rel).parts:
            self._send_error_json(HTTPStatus.FORBIDDEN, "Path traversal denied")
            return

        candidate = (STATIC_DIR / rel).resolve()
        if not candidate.is_relative_to(STATIC_DIR):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Path traversal denied")
            return

        if not candidate.is_file() or candidate.suffix.lower() not in ALLOWED_STATIC_EXTS:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Static asset not found")
            return

        mime_type, _ = mimetypes.guess_type(str(candidate))
        if candidate.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif candidate.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        elif candidate.suffix == ".html":
            ctype = "text/html; charset=utf-8"
        else:
            ctype = mime_type or "application/octet-stream"

        data = candidate.read_bytes()
        extra_headers: dict[str, str] = {}
        if rel == "index.html":
            extra_headers["Set-Cookie"] = (
                f"traceline_csrf={self.server.csrf_token}; SameSite=Strict; Path=/"
            )
        self._send_bytes(HTTPStatus.OK, data, ctype, extra_headers=extra_headers)


class TracelineServer:
    """Lifecycle wrapper for TRACELINE local HTTP server."""

    def __init__(
        self,
        db: CaseDatabase,
        case_id: int,
        port: int = 8765,
        host: str = "127.0.0.1",
        quiet: bool = False,
    ) -> None:
        self.httpd = TracelineHTTPServer(
            host=host,
            port=port,
            db=db,
            case_id=case_id,
            quiet=quiet,
        )

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    @property
    def csrf_token(self) -> str:
        return self.httpd.csrf_token

    def serve_forever(self) -> None:
        self.httpd.serve_forever()

    def shutdown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def start_server(
    db: CaseDatabase,
    case_id: int,
    port: int = 8765,
    host: str = "127.0.0.1",
    quiet: bool = False,
) -> TracelineServer:
    """Create and return a configured TracelineServer instance."""
    return TracelineServer(db=db, case_id=case_id, port=port, host=host, quiet=quiet)
