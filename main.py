"""TRACELINE unified CLI: demo | ingest | correlate | verify | report | serve."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path
from typing import Optional

from core.correlator import CorrelationEngine
from core.custody import (
    append_audit_entry,
    register_evidence_before_parse,
    verify_audit_chain,
    verify_evidence_integrity,
)
from core.database import CaseDatabase
from core.normalizer import NoiseFilter
from parsers import detect_parser
from reports.exporter import export_html_report, export_json_report
from samples.generate_samples import generate_incident_dataset
from web.server import start_server


def ingest_evidence_path(
    db: CaseDatabase,
    case_id: int,
    filepath: Path,
    parser_name: Optional[str] = None,
    noise_filter: Optional[NoiseFilter] = None,
) -> tuple[str, int, int]:
    """
    Strictly read-only ingestion pipeline:
    1. Auto-detect or select parser.
    2. Hash file read-only binary & register in evidence_files BEFORE parsing.
    3. Stream parsed UnifiedEvents through NoiseFilter into batch SQLite inserts.
    4. Record EVIDENCE_INGESTED in tamper-evident audit_trail.
    """
    resolved = filepath.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Evidence file does not exist: {resolved}")

    parser = detect_parser(resolved, parser_name=parser_name)
    if parser is None:
        raise ValueError(f"No compatible parser found for: {resolved}")

    nf = noise_filter or NoiseFilter()
    evidence = register_evidence_before_parse(
        db=db,
        case_id=case_id,
        filepath=resolved,
        parser_used=parser.name,
    )
    assert evidence.id is not None

    event_stream = nf.apply_stream(parser.parse(resolved))
    inserted_count = db.insert_events_batch(
        case_id=case_id,
        evidence_id=evidence.id,
        events=event_stream,
    )
    db.update_evidence_event_count(evidence.id, inserted_count)

    append_audit_entry(
        db,
        case_id=case_id,
        action="EVIDENCE_INGESTED",
        details={
            "evidence_id": evidence.id,
            "filename": evidence.filename,
            "parser": parser.name,
            "sha256": evidence.sha256_hash,
            "file_size": evidence.file_size,
            "event_count": inserted_count,
        },
    )
    return parser.name, evidence.id, inserted_count


def _resolve_case_id(db: CaseDatabase, case_number: Optional[str]) -> int:
    case = db.get_case(case_number=case_number)
    if case is None or case.id is None:
        raise ValueError(
            f"Case not found in {db.db_path}"
            + (f" (case_number={case_number})" if case_number else "")
        )
    return case.id


def cmd_demo(args: argparse.Namespace) -> int:
    samples_dir = Path(args.samples_dir).resolve()
    db_path = Path(args.db).resolve()

    if db_path.exists():
        # Remove stale WAL/SHM files for clean repeatable demo case DB
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{db_path}{suffix}")
            if p.exists():
                p.unlink()

    print(f"[+] Generating synthetic intrusion dataset in {samples_dir} ...")
    artifact_paths = generate_incident_dataset(samples_dir)

    db = CaseDatabase(db_path)
    try:
        case = db.create_case(
            case_number="INC-2026-001",
            title="Multi-Stage Endpoint & SSH Compromise Triage",
            investigator="Lead DFIR Responder",
            notes="Automated TRACELINE demo investigation covering Chrome, Linux auth, Bash, and Windows Sysmon.",
        )
        assert case.id is not None
        nf = NoiseFilter()
        for artifact in artifact_paths:
            parser_used, _, ev_count = ingest_evidence_path(
                db=db,
                case_id=case.id,
                filepath=artifact,
                noise_filter=nf,
            )
            print(f"    Ingested {artifact.name:<22} parser={parser_used:<14} events={ev_count}")

        correlator = CorrelationEngine()
        detections = correlator.correlate_case(db, case.id)
        overview = db.get_overview_stats(case.id)
        integrity = verify_evidence_integrity(db, case.id, record_audit=True)
        audit_chain = verify_audit_chain(db)

        print(
            f"[+] Triage Summary: total={overview['total_events']} | "
            f"signal={overview['signal_events']} | "
            f"noise={overview['noise_events']} ({overview['noise_reduction_pct']}% suppressed)"
        )
        print(f"[+] MITRE Detections Fired: {len(detections)}")
        for det in detections:
            print(
                f"    [{det.severity:<8}] {det.rule_id} ({det.mitre_id}) "
                f"{det.rule_name} -> {len(det.matched_event_ids)} linked events"
            )
        print(
            f"[+] Custody: evidence={integrity['summary']['overall_status']} | "
            f"audit_chain={'VERIFIED' if audit_chain['valid'] else 'TAMPERED'} "
            f"({audit_chain['verified_entries']} entries)"
        )

        server = start_server(db=db, case_id=case.id, port=args.port, host="127.0.0.1")
        print(f"[+] TRACELINE dashboard running strictly at {server.url}")
        if not args.no_browser:
            webbrowser.open(server.url)
        print("[+] Press Ctrl+C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[+] Shutting down TRACELINE server...")
        finally:
            server.shutdown()
    finally:
        db.close()
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    db = CaseDatabase(args.db)
    try:
        case = db.get_or_create_case(
            case_number=args.case_number,
            title=args.title,
            investigator=args.investigator,
            notes=args.notes or "",
        )
        assert case.id is not None
        nf = NoiseFilter()
        for raw_path in args.evidence:
            p = Path(raw_path)
            parser_used, ev_id, count = ingest_evidence_path(
                db=db,
                case_id=case.id,
                filepath=p,
                parser_name=args.parser,
                noise_filter=nf,
            )
            print(
                f"[+] Ingested evidence_id={ev_id} file={p.name} "
                f"parser={parser_used} events={count}"
            )

        if args.correlate:
            detections = CorrelationEngine().correlate_case(db, case.id)
            print(f"[+] Correlation complete: {len(detections)} detections")
    finally:
        db.close()
    return 0


def cmd_correlate(args: argparse.Namespace) -> int:
    db = CaseDatabase(args.db)
    try:
        case_id = _resolve_case_id(db, args.case_number)
        detections = CorrelationEngine().correlate_case(db, case_id)
        print(f"[+] Correlation complete: {len(detections)} detections fired")
        for det in detections:
            print(
                f"    [{det.severity:<8}] {det.rule_id} ({det.mitre_id}) "
                f"{det.rule_name} ({det.window_start} -> {det.window_end})"
            )
    finally:
        db.close()
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    db = CaseDatabase(args.db)
    try:
        case_id = _resolve_case_id(db, args.case_number)
        integrity = verify_evidence_integrity(db, case_id, record_audit=True)
        audit_chain = verify_audit_chain(db)

        print(f"[+] Evidence Integrity: {integrity['summary']['overall_status']}")
        for f in integrity["files"]:
            print(
                f"    {f['integrity_status']:<8} {f['filename']:<25} "
                f"sha256={f['sha256_hash']}"
            )
        print(
            f"[+] Audit Chain: {'VERIFIED' if audit_chain['valid'] else 'TAMPERED'} "
            f"({audit_chain['verified_entries']}/{audit_chain['total_entries']} entries)"
        )
        if not audit_chain["valid"]:
            print(f"[!] {audit_chain['error']}", file=sys.stderr)
            return 1
        if integrity["summary"]["overall_status"] in {"MODIFIED", "MISSING"}:
            return 1
    finally:
        db.close()
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    db = CaseDatabase(args.db)
    try:
        case_id = _resolve_case_id(db, args.case_number)
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "json":
            bundle = export_json_report(db, case_id, record_audit=True)
            out_path.write_text(
                json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8"
            )
        else:
            html_doc = export_html_report(
                db, case_id, embed_css=True, record_audit=True
            )
            out_path.write_text(html_doc, encoding="utf-8")
        print(f"[+] Forensic report exported to {out_path}")
    finally:
        db.close()
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    db = CaseDatabase(args.db)
    try:
        case_id = _resolve_case_id(db, args.case_number)
        server = start_server(db=db, case_id=case_id, port=args.port, host="127.0.0.1")
        print(f"[+] TRACELINE dashboard running strictly at {server.url}")
        if not args.no_browser:
            webbrowser.open(server.url)
        print("[+] Press Ctrl+C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[+] Shutting down TRACELINE server...")
        finally:
            server.shutdown()
    finally:
        db.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="traceline",
        description="TRACELINE — Zero-Dependency DFIR Forensic Triage & Unified Timeline Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Generate sample incident, ingest, correlate, and serve")
    p_demo.add_argument("--db", default="cases/incident_01.db", help="Case SQLite DB path")
    p_demo.add_argument("--samples-dir", default="samples/incident_01", help="Sample output dir")
    p_demo.add_argument("--port", type=int, default=8765, help="Localhost port (127.0.0.1)")
    p_demo.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    p_demo.set_defaults(func=cmd_demo)

    p_ingest = sub.add_parser("ingest", help="Ingest forensic evidence strictly read-only")
    p_ingest.add_argument("--db", required=True, help="Case SQLite DB path")
    p_ingest.add_argument("--case-number", default="CASE-001", help="Case number identifier")
    p_ingest.add_argument("--title", default="DFIR Investigation", help="Case title")
    p_ingest.add_argument("--investigator", default="DFIR Analyst", help="Lead investigator")
    p_ingest.add_argument("--notes", default="", help="Optional case notes")
    p_ingest.add_argument("--evidence", nargs="+", required=True, help="Evidence file paths")
    p_ingest.add_argument("--parser", default="auto", help="Parser plugin name or auto")
    p_ingest.add_argument("--correlate", action="store_true", help="Run correlation after ingest")
    p_ingest.set_defaults(func=cmd_ingest)

    p_corr = sub.add_parser("correlate", help="Run MITRE ATT&CK sliding-window correlation")
    p_corr.add_argument("--db", required=True, help="Case SQLite DB path")
    p_corr.add_argument("--case-number", default=None, help="Case number (optional)")
    p_corr.set_defaults(func=cmd_correlate)

    p_verify = sub.add_parser("verify", help="Verify evidence SHA-256 integrity & audit hash chain")
    p_verify.add_argument("--db", required=True, help="Case SQLite DB path")
    p_verify.add_argument("--case-number", default=None, help="Case number (optional)")
    p_verify.set_defaults(func=cmd_verify)

    p_rep = sub.add_parser("report", help="Export forensic HTML or JSON report")
    p_rep.add_argument("--db", required=True, help="Case SQLite DB path")
    p_rep.add_argument("--case-number", default=None, help="Case number (optional)")
    p_rep.add_argument("--format", choices=["html", "json"], default="html", help="Output format")
    p_rep.add_argument("--out", required=True, help="Destination file path")
    p_rep.set_defaults(func=cmd_report)

    p_serve = sub.add_parser("serve", help="Launch local-only web triage UI for an existing case DB")
    p_serve.add_argument("--db", required=True, help="Case SQLite DB path")
    p_serve.add_argument("--case-number", default=None, help="Case number (optional)")
    p_serve.add_argument("--port", type=int, default=8765, help="Localhost port (127.0.0.1)")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
