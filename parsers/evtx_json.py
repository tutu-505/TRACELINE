"""Read-only Windows Security & Sysmon JSON / JSONL event log parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from core.models import UnifiedEvent
from core.normalizer import parse_iso_to_utc_iso
from parsers.base import BaseParser

_EVENT_KEYS = {"EventID", "event_id", "Event", "Channel", "UtcTime", "System"}


def _extract_event_fields(record: dict[str, Any]) -> dict[str, Any]:
    """Flatten both flat EVTX/Sysmon JSON objects and nested Event.System/EventData JSON."""
    if "Event" in record and isinstance(record["Event"], dict):
        ev = record["Event"]
        system = ev.get("System", {}) or {}
        event_data = ev.get("EventData", {}) or {}
        merged: dict[str, Any] = {}
        if isinstance(system, dict):
            merged.update(system)
            tc = system.get("TimeCreated")
            if isinstance(tc, dict):
                attrs = tc.get("#attributes", tc)
                if isinstance(attrs, dict) and "SystemTime" in attrs:
                    merged["SystemTime"] = attrs["SystemTime"]
        if isinstance(event_data, dict):
            merged.update(event_data)
        return merged
    return record


def _normalize_event_id(val: Any) -> int:
    if isinstance(val, dict):
        val = val.get("#text", val.get("Value", 0))
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0


class EvtxJsonParser(BaseParser):
    """Parses exported Windows Security & Sysmon logs in JSON or JSONL format."""

    name = "evtx_json"

    def can_parse(self, filepath: Path) -> bool:
        if not filepath.is_file():
            return False
        try:
            with open(filepath, "rb") as fh:
                sample = fh.read(16384)
            if not sample or b"\x00" in sample:
                return False
            text = sample.decode("utf-8", errors="replace").lstrip()
            if not (text.startswith("{") or text.startswith("[")):
                return False

            if text.startswith("["):
                with open(filepath, "rb") as fh_full:
                    data = json.loads(fh_full.read().decode("utf-8", errors="replace"))
                if isinstance(data, list) and data and isinstance(data[0], dict):
                    return bool(_EVENT_KEYS & set(data[0].keys()))
                return False

            # Check single JSON object or first non-empty JSONL line
            first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
            if first_line.startswith("{"):
                try:
                    obj = json.loads(first_line)
                    if isinstance(obj, dict):
                        if "Events" in obj and isinstance(obj["Events"], list):
                            return True
                        return bool(_EVENT_KEYS & set(obj.keys()))
                except json.JSONDecodeError:
                    # Pretty-printed single JSON document
                    with open(filepath, "rb") as fh_full:
                        full_obj = json.loads(
                            fh_full.read().decode("utf-8", errors="replace")
                        )
                    if isinstance(full_obj, dict):
                        return "Events" in full_obj or bool(_EVENT_KEYS & set(full_obj.keys()))
            return False
        except (OSError, json.JSONDecodeError):
            return False

    def parse(self, filepath: Path) -> Iterator[UnifiedEvent]:
        with open(filepath, "rb") as fh:
            first_byte = fh.read(1)
            while first_byte and first_byte.isspace():
                first_byte = fh.read(1)
            fh.seek(0)

            if first_byte == b"[":
                data = json.loads(fh.read().decode("utf-8", errors="replace"))
                for idx, item in enumerate(data, start=1):
                    if isinstance(item, dict):
                        yield self._normalize_record(item, idx)
                return

            # Try streaming JSONL first
            streamed = False
            for idx, raw_bytes in enumerate(fh, start=1):
                line = raw_bytes.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    # Fallback to whole-file JSON object (e.g., {"Events": [...]})
                    if idx == 1:
                        fh.seek(0)
                        doc = json.loads(fh.read().decode("utf-8", errors="replace"))
                        if isinstance(doc, dict) and isinstance(doc.get("Events"), list):
                            for e_idx, item in enumerate(doc["Events"], start=1):
                                if isinstance(item, dict):
                                    yield self._normalize_record(item, e_idx)
                        elif isinstance(doc, dict):
                            yield self._normalize_record(doc, 1)
                        return
                    continue

                if isinstance(obj, dict):
                    if idx == 1 and isinstance(obj.get("Events"), list):
                        for e_idx, item in enumerate(obj["Events"], start=1):
                            if isinstance(item, dict):
                                yield self._normalize_record(item, e_idx)
                        return
                    streamed = True
                    yield self._normalize_record(obj, idx)

            if not streamed:
                return

    def _normalize_record(self, raw_record: dict[str, Any], idx: int) -> UnifiedEvent:
        fields = _extract_event_fields(raw_record)
        event_id = _normalize_event_id(
            fields.get("EventID") or fields.get("event_id") or 0
        )

        raw_ts = (
            fields.get("UtcTime")
            or fields.get("SystemTime")
            or fields.get("TimeCreated")
            or fields.get("@timestamp")
            or fields.get("Timestamp")
            or "1970-01-01T00:00:00Z"
        )
        ts_utc = parse_iso_to_utc_iso(str(raw_ts))

        actor = str(
            fields.get("User")
            or fields.get("TargetUserName")
            or fields.get("SubjectUserName")
            or fields.get("AccountName")
            or fields.get("Computer")
            or "SYSTEM"
        )

        action, target, severity = self._classify_event(event_id, fields)

        raw_payload = dict(raw_record)
        raw_payload["_normalized_event_id"] = event_id
        raw_payload["_record_index"] = idx

        return UnifiedEvent(
            timestamp_utc=ts_utc,
            source_type="windows_event",
            actor=actor,
            action=action,
            target=target,
            severity_hint=severity,
            raw_json=json.dumps(raw_payload, ensure_ascii=False),
        )

    @staticmethod
    def _classify_event(
        event_id: int, fields: dict[str, Any]
    ) -> tuple[str, str, str]:
        if event_id in {1, 4688}:
            cmd = str(
                fields.get("CommandLine")
                or fields.get("NewProcessName")
                or fields.get("Image")
                or ""
            )
            image = str(fields.get("Image") or fields.get("NewProcessName") or "")
            target = cmd if cmd else image
            lower = target.lower()
            if any(k in lower for k in ("wevtutil cl", "clear-eventlog")):
                sev = "CRITICAL"
            elif any(
                k in lower
                for k in (
                    "powershell",
                    "bypass",
                    "-enc",
                    ".ps1",
                    ".bat",
                    "cmd.exe /c",
                    "certutil",
                )
            ):
                sev = "HIGH"
            elif any(
                k in lower
                for k in ("whoami", "systeminfo", "ipconfig", "nltest", "net user", "tasklist")
            ):
                sev = "MEDIUM"
            else:
                sev = "INFO"
            return "process_create", target, sev

        if event_id == 3:
            image = str(fields.get("Image") or "unknown_process")
            dest_ip = str(fields.get("DestinationIp") or "")
            dest_port = str(fields.get("DestinationPort") or "")
            dest_host = str(fields.get("DestinationHostname") or "")
            endpoint = f"{dest_ip}:{dest_port}" if dest_ip else dest_port
            if dest_host:
                endpoint = f"{endpoint} ({dest_host})"
            target = f"{image} -> {endpoint}"
            sev = "HIGH" if dest_port in {"443", "4444", "8080", "8443", "9001"} else "MEDIUM"
            if "microsoftedgeupdate" in image.lower() or "svchost.exe" in image.lower():
                sev = "LOW"
            return "network_connect", target, sev

        if event_id == 11:
            image = str(fields.get("Image") or "")
            target_file = str(fields.get("TargetFilename") or "")
            target = f"{image} created {target_file}" if image else target_file
            lower = target_file.lower()
            sev = (
                "HIGH"
                if any(k in lower for k in ("\\programdata\\", "\\temp\\", ".exe", ".ps1", ".dll"))
                else "INFO"
            )
            return "file_create", target, sev

        if event_id == 4624:
            ip = str(fields.get("IpAddress") or "local")
            logon_type = str(fields.get("LogonType") or "")
            user = str(fields.get("TargetUserName") or "")
            return "logon_success", f"logon://{user}@{ip} (Type {logon_type})", "LOW"

        if event_id == 4625:
            ip = str(fields.get("IpAddress") or "local")
            user = str(fields.get("TargetUserName") or "")
            return "logon_failed", f"logon://{user}@{ip}", "MEDIUM"

        if event_id == 7045:
            svc_name = str(fields.get("ServiceName") or "UnknownService")
            img_path = str(fields.get("ImagePath") or "")
            return "service_install", f"Service: {svc_name} -> {img_path}", "HIGH"

        summary = (
            fields.get("Message")
            or fields.get("CommandLine")
            or fields.get("Image")
            or fields.get("Channel")
            or f"EventID {event_id}"
        )
        return f"event_{event_id}", str(summary), "INFO"
