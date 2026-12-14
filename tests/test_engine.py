"""Automated verification suite for TRACELINE parsers, FTS5, correlation, custody, and security."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from core.correlator import CorrelationEngine
from core.custody import (
    append_audit_entry,
    hash_file_readonly,
    verify_audit_chain,
    verify_evidence_integrity,
)
from core.database import CaseDatabase
from core.models import UnifiedEvent
from core.normalizer import NoiseFilter, webkit_to_utc_iso
from main import ingest_evidence_path
from parsers import (
    ChromeSqliteParser,
    EvtxJsonParser,
    LinuxAuthParser,
    ShellHistoryParser,
)
from reports.exporter import export_html_report
from samples.generate_samples import generate_incident_dataset
from web.server import CSP_HEADER, TracelineServer


class TestTracelineEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="traceline_test_"))
        self.sample_dir = self.tmp_dir / "incident_01"
        generate_incident_dataset(self.sample_dir)
        self.db_path = self.tmp_dir / "case.db"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Parsers & Read-Only Forensic Integrity
    # ------------------------------------------------------------------
    def test_chrome_parser_readonly_and_webkit_timestamp(self) -> None:
        chrome_file = self.sample_dir / "chrome_history.sqlite"
        sha_before, size_before = hash_file_readonly(chrome_file)

        # 2026-12-10T14:01:12.000000Z in WebKit microseconds
        # 1601-01-01 to 2026-12-10T14:01:12Z
        parser = ChromeSqliteParser()
        self.assertTrue(parser.can_parse(chrome_file))
        events = list(parser.parse(chrome_file))
        self.assertGreaterEqual(len(events), 13)

        visits = [e for e in events if e.source_type == "browser_visit"]
        downloads = [e for e in events if e.source_type == "browser_download"]
        self.assertEqual(len(visits), 10)
        self.assertEqual(len(downloads), 3)
        self.assertEqual(visits[0].timestamp_utc, "2026-12-10T14:01:12.000000Z")
        self.assertTrue(any("<script>alert(1)</script>" in v.target for v in visits))
        self.assertTrue(any("update_patch.sh" in d.target for d in downloads))

        # Verify WebKit epoch math directly
        self.assertEqual(webkit_to_utc_iso(13253932800000000), "2021-01-01T00:00:00.000000Z")

        # Strict read-only check: file hash, size, and absence of -wal/-shm sidecars
        sha_after, size_after = hash_file_readonly(chrome_file)
        self.assertEqual(sha_before, sha_after)
        self.assertEqual(size_before, size_after)
        self.assertFalse(Path(f"{chrome_file}-wal").exists())
        self.assertFalse(Path(f"{chrome_file}-shm").exists())

    def test_linux_auth_parser_and_year_rollover(self) -> None:
        auth_file = self.sample_dir / "auth.log"
        parser = LinuxAuthParser()
        self.assertTrue(parser.can_parse(auth_file))
        events = list(parser.parse(auth_file))
        actions = {e.action for e in events}
        self.assertIn("ssh_failed", actions)
        self.assertIn("ssh_accepted", actions)
        self.assertIn("sudo_exec", actions)
        self.assertIn("user_add", actions)
        self.assertIn("cron_exec", actions)

        # Year rollover test: Dec 31 -> Jan 01
        rollover_log = self.tmp_dir / "rollover_auth.log"
        rollover_log.write_text(
            "Dec 31 23:59:50 host sshd[10]: Failed password for root from 1.2.3.4 port 1111 ssh2\n"
            "Jan  1 00:00:10 host sshd[11]: Accepted password for root from 1.2.3.4 port 1112 ssh2\n",
            encoding="utf-8",
        )
        # Set mtime in Jan 2027
        jan_2027 = 1798848000.0  # 2027-01-02T00:00:00Z
        os.utime(rollover_log, (jan_2027, jan_2027))
        roll_events = list(parser.parse(rollover_log))
        self.assertEqual(roll_events[0].timestamp_utc, "2026-12-31T23:59:50.000000Z")
        self.assertEqual(roll_events[1].timestamp_utc, "2027-01-01T00:00:10.000000Z")

    def test_shell_history_parsers_bash_zsh_powershell(self) -> None:
        parser = ShellHistoryParser()
        bash_file = self.sample_dir / ".bash_history"
        self.assertTrue(parser.can_parse(bash_file))
        bash_events = list(parser.parse(bash_file))
        self.assertTrue(any(e.target == "history -c" for e in bash_events))
        self.assertTrue(all(e.timestamp_utc.endswith("Z") for e in bash_events))

        zsh_file = self.tmp_dir / ".zsh_history"
        zsh_file.write_text(
            ": 1700000000:0;whoami\n"
            ": 1700000060:2;echo line1 \\\nline2\n",
            encoding="utf-8",
        )
        self.assertTrue(parser.can_parse(zsh_file))
        zsh_events = list(parser.parse(zsh_file))
        self.assertEqual(len(zsh_events), 2)
        self.assertEqual(zsh_events[0].timestamp_utc, "2023-11-14T22:13:20.000000Z")
        self.assertIn("line1", zsh_events[1].target)
        self.assertIn("line2", zsh_events[1].target)

        ps_file = self.tmp_dir / "ConsoleHost_history.txt"
        ps_file.write_text("Get-Process\npowershell -ExecutionPolicy Bypass -File evil.ps1\n", encoding="utf-8")
        self.assertTrue(parser.can_parse(ps_file))
        ps_events = list(parser.parse(ps_file))
        self.assertEqual(len(ps_events), 2)
        self.assertEqual(ps_events[1].severity_hint, "HIGH")

    def test_evtx_json_parser_flat_and_nested(self) -> None:
        parser = EvtxJsonParser()
        sysmon_file = self.sample_dir / "sysmon_events.jsonl"
        self.assertTrue(parser.can_parse(sysmon_file))
        events = list(parser.parse(sysmon_file))
        actions = {e.action for e in events}
        self.assertTrue({"process_create", "network_connect", "file_create", "logon_success", "logon_failed", "service_install"}.issubset(actions))

        nested_file = self.tmp_dir / "nested_evtx.json"
        nested_doc = [
            {
                "Event": {
                    "System": {
                        "EventID": 4688,
                        "Computer": "DC01",
                        "TimeCreated": {"#attributes": {"SystemTime": "2026-12-10T15:00:00.1234567Z"}},
                    },
                    "EventData": {
                        "SubjectUserName": "svc_admin",
                        "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                        "CommandLine": "cmd.exe /c whoami",
                    },
                }
            }
        ]
        nested_file.write_text(json.dumps(nested_doc), encoding="utf-8")
        self.assertTrue(parser.can_parse(nested_file))
        nested_events = list(parser.parse(nested_file))
        self.assertEqual(len(nested_events), 1)
        self.assertEqual(nested_events[0].timestamp_utc, "2026-12-10T15:00:00.123456Z")
        self.assertEqual(nested_events[0].actor, "svc_admin")
        self.assertEqual(nested_events[0].action, "process_create")

    # ------------------------------------------------------------------
    # 2. Non-Destructive Noise Filtering & FTS5 Triggers
    # ------------------------------------------------------------------
    def test_noise_filter_non_destructive_and_fts5_sync(self) -> None:
        with CaseDatabase(self.db_path) as db:
            case = db.create_case("INC-TEST", "Test", "Tester")
            assert case.id is not None
            for fname in ("chrome_history.sqlite", "auth.log", ".bash_history", "sysmon_events.jsonl"):
                ingest_evidence_path(db, case.id, self.sample_dir / fname)

            all_res = db.query_timeline(case.id, hide_noise=False, page_size=500)
            sig_res = db.query_timeline(case.id, hide_noise=True, page_size=500)
            self.assertGreater(all_res["total"], sig_res["total"])
            self.assertGreater(all_res["total_noise_events"], 0)

            # history -c must NEVER be filtered as noise
            hist_res = db.query_timeline(case.id, q="history", hide_noise=True)
            self.assertTrue(any(item["target"] == "history -c" for item in hist_res["items"]))

            # FTS5 special characters / XSS query safety
            xss_res = db.query_timeline(case.id, q="<script>alert(1)</script>", hide_noise=False)
            self.assertEqual(xss_res["total"], 1)
            for hostile_q in ['"', "a'b", "OR AND NOT", "col:val", "---", "C:\\Users\\jdoe"]:
                res = db.query_timeline(case.id, q=hostile_q, hide_noise=False)
                self.assertIn("items", res)

            # Verify UPDATE / DELETE triggers on events_fts
            ev_id = xss_res["items"][0]["id"]
            with db.lock, db.conn:
                db.conn.execute(
                    "UPDATE events SET target = ? WHERE id = ?",
                    ("https://updated-target.example/unique_token_xyz", ev_id),
                )
            updated_hits = db.query_timeline(case.id, q="unique_token_xyz", hide_noise=False)
            self.assertEqual(updated_hits["total"], 1)

            with db.lock, db.conn:
                db.conn.execute("DELETE FROM events WHERE id = ?", (ev_id,))
            deleted_hits = db.query_timeline(case.id, q="unique_token_xyz", hide_noise=False)
            self.assertEqual(deleted_hits["total"], 0)

    # ------------------------------------------------------------------
    # 3. Sliding-Window Correlation Rules (All 5 Rules + Window Boundaries)
    # ------------------------------------------------------------------
    def test_all_five_correlation_rules_fire_and_respect_windows(self) -> None:
        with CaseDatabase(self.db_path) as db:
            case = db.create_case("INC-CORR", "Correlation Test", "Tester")
            assert case.id is not None
            for fname in ("chrome_history.sqlite", "auth.log", ".bash_history", "sysmon_events.jsonl"):
                ingest_evidence_path(db, case.id, self.sample_dir / fname)

            detections = CorrelationEngine().correlate_case(db, case.id)
            rule_ids = {d.rule_id for d in detections}
            self.assertEqual(rule_ids, {"CORR-001", "CORR-002", "CORR-003", "CORR-004", "CORR-005"})

        # Window boundary negative test: Download at T0, Execution at T0 + 15 min (> 600s)
        boundary_db_path = self.tmp_dir / "boundary.db"
        with CaseDatabase(boundary_db_path) as db:
            case = db.create_case("INC-BOUND", "Boundary Test", "Tester")
            assert case.id is not None
            ev_file = db.insert_evidence_file(
                type("EF", (), {
                    "case_id": case.id,
                    "filename": "synthetic",
                    "source_path": str(boundary_db_path),
                    "parser_used": "manual",
                    "sha256_hash": "0" * 64,
                    "file_size": 1,
                    "event_count": 2,
                    "ingested_at": "",
                })()
            )
            assert ev_file.id is not None
            db.insert_events_batch(
                case.id,
                ev_file.id,
                [
                    UnifiedEvent(
                        timestamp_utc="2026-12-10T10:00:00.000000Z",
                        source_type="browser_download",
                        actor="alice",
                        action="download",
                        target="/tmp/dropper.sh (from http://bad.test/dropper.sh)",
                        severity_hint="HIGH",
                    ),
                    UnifiedEvent(
                        timestamp_utc="2026-12-10T10:15:00.000000Z",
                        source_type="shell_command",
                        actor="alice",
                        action="exec",
                        target="bash /tmp/dropper.sh",
                        severity_hint="HIGH",
                    ),
                ],
            )
            dets = CorrelationEngine().correlate_case(db, case.id)
            self.assertFalse(any(d.rule_id == "CORR-001" for d in dets))

    # ------------------------------------------------------------------
    # 4. Chain of Custody & Tamper-Evident Audit Chain
    # ------------------------------------------------------------------
    def test_custody_integrity_and_audit_chain_tamper_detection(self) -> None:
        with CaseDatabase(self.db_path) as db:
            case = db.create_case("INC-CUSTODY", "Custody Test", "Tester")
            assert case.id is not None
            auth_file = self.sample_dir / "auth.log"
            bash_file = self.sample_dir / ".bash_history"
            ingest_evidence_path(db, case.id, auth_file)
            ingest_evidence_path(db, case.id, bash_file)

            res1 = verify_evidence_integrity(db, case.id, record_audit=True)
            self.assertEqual(res1["summary"]["overall_status"], "VERIFIED")
            self.assertTrue(verify_audit_chain(db)["valid"])

            # Tamper evidence file on disk -> MODIFIED
            with open(auth_file, "ab") as fh:
                fh.write(b"\n# tampered byte\n")
            # Delete second evidence file -> MISSING
            bash_file.unlink()

            res2 = verify_evidence_integrity(db, case.id, record_audit=True)
            statuses = {f["filename"]: f["integrity_status"] for f in res2["files"]}
            self.assertEqual(statuses["auth.log"], "MODIFIED")
            self.assertEqual(statuses[".bash_history"], "MISSING")
            self.assertEqual(res2["summary"]["overall_status"], "MODIFIED")

            # Audit chain is still valid up to here
            self.assertTrue(verify_audit_chain(db)["valid"])

            # Now tamper with an audit_trail row directly in SQLite -> MUST FAIL
            with db.lock, db.conn:
                db.conn.execute(
                    "UPDATE audit_trail SET details = '{\"tampered\": true}' WHERE id = 2"
                )
            tamper_check = verify_audit_chain(db)
            self.assertFalse(tamper_check["valid"])
            self.assertEqual(tamper_check["broken_entry_id"], 2)

        # Also test deleting genesis row or middle row in a fresh DB
        chain_db_path = self.tmp_dir / "chain_del.db"
        with CaseDatabase(chain_db_path) as db:
            case = db.create_case("INC-DEL", "Delete Row Test", "Tester")
            assert case.id is not None
            append_audit_entry(db, case.id, "EVIDENCE_INGESTED", {"n": 1})
            append_audit_entry(db, case.id, "CORRELATION_RUN", {"n": 2})
            self.assertTrue(verify_audit_chain(db)["valid"])

            with db.lock, db.conn:
                db.conn.execute("DELETE FROM audit_trail WHERE id = 2")
            res_del = verify_audit_chain(db)
            self.assertFalse(res_del["valid"])

    # ------------------------------------------------------------------
    # 5. Hardened HTTP Server, CSP, CSRF, XSS, Path Traversal, Reports
    # ------------------------------------------------------------------
    def test_web_server_security_and_api_end_to_end(self) -> None:
        # Strict 127.0.0.1 enforcement
        with CaseDatabase(self.db_path) as db:
            case = db.create_case("INC-WEB", "Web Security Test", "Tester")
            assert case.id is not None
            for fname in ("chrome_history.sqlite", "auth.log", ".bash_history", "sysmon_events.jsonl"):
                ingest_evidence_path(db, case.id, self.sample_dir / fname)
            CorrelationEngine().correlate_case(db, case.id)

            with self.assertRaises(ValueError):
                TracelineServer(db=db, case_id=case.id, port=0, host="0.0.0.0", quiet=True)

            server = TracelineServer(db=db, case_id=case.id, port=0, host="127.0.0.1", quiet=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = server.url.rstrip("/")

                # 1. Static index & CSP headers (no inline JS/CSS)
                with urllib.request.urlopen(f"{base}/") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("Content-Security-Policy"), CSP_HEADER)
                    self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                    html_index = resp.read().decode("utf-8")
                    self.assertNotIn("onclick=", html_index.lower())
                    self.assertNotIn("style=", html_index.lower())

                # 2. Path traversal blocked
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/../core/database.py")
                self.assertEqual(ctx.exception.code, 403)

                # 3. Overview API & CSRF token retrieval
                with urllib.request.urlopen(f"{base}/api/overview") as resp:
                    overview = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(overview["detection_count"] >= 5, True)
                self.assertTrue(overview["audit_chain"]["valid"])
                token = overview["csrf_token"]
                self.assertTrue(len(token) >= 32)

                # 4. Timeline API + FTS5 XSS payload lookup
                xss_q = urllib.parse.quote("<script>alert(1)</script>")
                with urllib.request.urlopen(f"{base}/api/timeline?q={xss_q}&hide_noise=0") as resp:
                    tl_xss = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(tl_xss["total"], 1)
                xss_event_id = tl_xss["items"][0]["id"]

                # 5. CSRF enforcement on POST /api/bookmarks (missing & wrong token -> 403)
                req_no_csrf = urllib.request.Request(
                    f"{base}/api/bookmarks",
                    data=json.dumps({"event_id": xss_event_id, "tag": "IOC"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_no:
                    urllib.request.urlopen(req_no_csrf)
                self.assertEqual(ctx_no.exception.code, 403)

                req_bad_csrf = urllib.request.Request(
                    f"{base}/api/bookmarks",
                    data=json.dumps({"event_id": xss_event_id, "tag": "IOC"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-CSRF-Token": "wrong-token"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_bad:
                    urllib.request.urlopen(req_bad_csrf)
                self.assertEqual(ctx_bad.exception.code, 403)

                # 6. Valid POST /api/bookmarks & DELETE /api/bookmarks/<id>
                req_ok = urllib.request.Request(
                    f"{base}/api/bookmarks",
                    data=json.dumps({
                        "event_id": xss_event_id,
                        "tag": "IOC",
                        "analyst_note": "XSS test probe <img src=x onerror=alert(1)>",
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-CSRF-Token": token},
                    method="POST",
                )
                with urllib.request.urlopen(req_ok) as resp:
                    self.assertEqual(resp.status, 201)
                    bm = json.loads(resp.read().decode("utf-8"))
                bm_id = bm["id"]

                # 7. Exported HTML report escapes BOTH artifact XSS and bookmark note XSS, zero inline JS/CSS
                with urllib.request.urlopen(f"{base}/api/export/report.html") as resp:
                    self.assertEqual(resp.headers.get("Content-Security-Policy"), CSP_HEADER)
                    report_html = resp.read().decode("utf-8")
                self.assertNotIn("<script>alert(1)</script>", report_html)
                self.assertNotIn("<img src=x onerror=alert(1)>", report_html)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report_html)
                self.assertIn("&lt;img src=x onerror=alert(1)&gt;", report_html)
                self.assertNotIn("<script", report_html.lower())
                self.assertNotIn("<style", report_html.lower())

                # 8. Delete bookmark requires CSRF too
                del_no_csrf = urllib.request.Request(
                    f"{base}/api/bookmarks/{bm_id}", method="DELETE"
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_del:
                    urllib.request.urlopen(del_no_csrf)
                self.assertEqual(ctx_del.exception.code, 403)

                del_ok = urllib.request.Request(
                    f"{base}/api/bookmarks/{bm_id}",
                    headers={"X-CSRF-Token": token},
                    method="DELETE",
                )
                with urllib.request.urlopen(del_ok) as resp:
                    self.assertEqual(resp.status, 200)

                # 9. POST /api/verify requires CSRF & validates custody
                verify_ok = urllib.request.Request(
                    f"{base}/api/verify",
                    data=b"{}",
                    headers={"Content-Type": "application/json", "X-CSRF-Token": token},
                    method="POST",
                )
                with urllib.request.urlopen(verify_ok) as resp:
                    verify_res = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(verify_res["integrity_summary"]["overall_status"], "VERIFIED")
                self.assertTrue(verify_res["audit_chain"]["valid"])

                # 10. Standalone CLI HTML export & JSON report API
                with urllib.request.urlopen(f"{base}/api/export/report.json") as resp:
                    rep_json = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(rep_json["case"]["case_number"], "INC-WEB")
                self.assertTrue(rep_json["audit_chain"]["valid"])

                standalone_html = export_html_report(db, case.id, embed_css=True, record_audit=False)
                self.assertIn("<style>", standalone_html)
                self.assertNotIn("<script>alert(1)</script>", standalone_html)
            finally:
                server.shutdown()
                thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
