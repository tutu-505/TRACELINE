"""Read-only Linux auth.log and syslog parser."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from core.models import UnifiedEvent
from core.normalizer import parse_iso_to_utc_iso, parse_syslog_to_utc_iso
from parsers.base import BaseParser

_SYSLOG_LINE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SUDO_CMD_RE = re.compile(
    r"^(?P<user>\S+)\s*:.*?(?:USER=(?P<run_as>\S+)\s*;\s*)?COMMAND=(?P<cmd>.+)$"
)
_USERADD_RE = re.compile(
    r"(?:new user:\s*name=(?P<name>[^,\s]+)|new group:\s*name=(?P<gname>[^,\s]+)|add\s+'(?P<uname>[^']+)'\s+to\s+group)"
)

_MONTH_NUM = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


class LinuxAuthParser(BaseParser):
    """Parses Linux auth.log and syslog entries strictly read-only."""

    name = "linux_auth"

    def can_parse(self, filepath: Path) -> bool:
        if not filepath.is_file():
            return False
        try:
            with open(filepath, "rb") as fh:
                sample = fh.read(8192)
            if not sample or b"\x00" in sample:
                return False
            text = sample.decode("utf-8", errors="replace")
            matched = 0
            for raw_line in text.splitlines()[:25]:
                line = raw_line.strip()
                if not line:
                    continue
                if _SYSLOG_LINE_RE.match(line) or _ISO_SYSLOG_RE.match(line):
                    matched += 1
            return matched > 0
        except OSError:
            return False

    def parse(self, filepath: Path) -> Iterator[UnifiedEvent]:
        stat = filepath.stat()
        mtime_dt = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
        current_year = mtime_dt.year
        prev_month: int | None = None

        with open(filepath, "rb") as fh:
            for line_num, raw_bytes in enumerate(fh, start=1):
                line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line.strip():
                    continue

                m_iso = _ISO_SYSLOG_RE.match(line)
                if m_iso:
                    ts_utc = parse_iso_to_utc_iso(m_iso.group("ts"))
                    raw_ts = m_iso.group("ts")
                    host = m_iso.group("host")
                    proc = m_iso.group("proc").strip()
                    pid = m_iso.group("pid")
                    msg = m_iso.group("msg")
                else:
                    m_sys = _SYSLOG_LINE_RE.match(line)
                    if not m_sys:
                        continue
                    month_abbr = m_sys.group("month")
                    month_int = _MONTH_NUM.get(month_abbr.lower(), mtime_dt.month)
                    if prev_month is None:
                        # Handle log written in Dec read/modified in Jan
                        if month_int > mtime_dt.month + 1 and mtime_dt.month <= 2:
                            current_year -= 1
                    elif prev_month == 12 and month_int == 1:
                        current_year += 1
                    prev_month = month_int

                    ts_utc, current_year = parse_syslog_to_utc_iso(
                        month_abbr,
                        m_sys.group("day"),
                        m_sys.group("time"),
                        current_year,
                    )
                    raw_ts = f"{month_abbr} {m_sys.group('day')} {m_sys.group('time')}"
                    host = m_sys.group("host")
                    proc = m_sys.group("proc").strip()
                    pid = m_sys.group("pid")
                    msg = m_sys.group("msg")

                actor, action, target, sev = self._classify_message(host, proc, msg)
                raw_payload = {
                    "line_number": line_num,
                    "raw_timestamp": raw_ts,
                    "host": host,
                    "process": proc,
                    "pid": pid,
                    "message": msg,
                    "raw_line": line,
                }
                yield UnifiedEvent(
                    timestamp_utc=ts_utc,
                    source_type="linux_auth",
                    actor=actor,
                    action=action,
                    target=target,
                    severity_hint=sev,
                    raw_json=json.dumps(raw_payload, ensure_ascii=False),
                )

    @staticmethod
    def _classify_message(host: str, proc: str, msg: str) -> tuple[str, str, str, str]:
        proc_lower = proc.lower()

        if "sshd" in proc_lower:
            if m := _SSH_FAILED_RE.search(msg):
                port = m.group("port")
                return (
                    m.group("user"),
                    "ssh_failed",
                    f"ssh://{m.group('ip')}:{port}",
                    "MEDIUM",
                )
            if m := _SSH_ACCEPTED_RE.search(msg):
                port = m.group("port")
                return (
                    m.group("user"),
                    "ssh_accepted",
                    f"ssh://{m.group('ip')}:{port}",
                    "HIGH",
                )
            if m := _SSH_INVALID_USER_RE.search(msg):
                port = m.group("port") or "22"
                return (
                    m.group("user"),
                    "ssh_invalid_user",
                    f"ssh://{m.group('ip')}:{port}",
                    "MEDIUM",
                )

        if "sudo" in proc_lower:
            if m := _SUDO_CMD_RE.search(msg):
                cmd = m.group("cmd").strip()
                run_as = (m.group("run_as") or "root").strip()
                sev = "HIGH" if run_as == "root" else "MEDIUM"
                return m.group("user"), "sudo_exec", cmd, sev

        if proc_lower in {"useradd", "usermod", "groupadd", "adduser"}:
            m = _USERADD_RE.search(msg)
            user_target = (
                (m.group("name") or m.group("gname") or m.group("uname"))
                if m
                else msg
            )
            action = "user_mod" if proc_lower == "usermod" else "user_add"
            return proc_lower, action, f"{proc_lower}: {user_target}", "HIGH"

        if "cron" in proc_lower:
            return host, "cron_exec", f"CRON: {msg}", "INFO"

        if "systemd" in proc_lower:
            return host, "systemd_status", f"systemd: {msg}", "INFO"

        if "pam_unix" in msg.lower():
            if "session opened" in msg.lower():
                return host, "session_open", f"pam_unix: {msg}", "INFO"
            if "session closed" in msg.lower():
                return host, "session_close", f"pam_unix: {msg}", "INFO"

        return host, "syslog_event", f"{proc}: {msg}", "INFO"
