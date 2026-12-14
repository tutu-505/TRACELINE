"""Read-only Bash, Zsh, and PowerShell command history parser."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator, Optional

from core.models import UnifiedEvent
from core.normalizer import unix_to_utc_iso
from parsers.base import BaseParser

_BASH_EPOCH_RE = re.compile(r"^#(\d{10,13})\s*$")
_ZSH_EXT_RE = re.compile(r"^:\s*(\d{10,13}):(\d+);(.*)$")
_HISTORY_NAMES = (
    "bash_history",
    "zsh_history",
    "sh_history",
    "consolehost_history",
    "ps_history",
)


def _infer_actor(filepath: Path) -> str:
    parts = filepath.resolve().parts
    for idx, part in enumerate(parts):
        if part.lower() in {"home", "users"} and idx + 1 < len(parts):
            return parts[idx + 1]
    return "local_user"


def _classify_command_severity(cmd: str) -> str:
    lower = cmd.lower()
    if any(
        pat in lower
        for pat in (
            "history -c",
            "unset histfile",
            "rm -rf /var/log",
            "rm -f /var/log",
            "truncate -s 0",
            "wevtutil cl",
            "clear-eventlog",
            "consolehost_history",
        )
    ):
        return "CRITICAL"
    if any(
        pat in lower
        for pat in (
            "chmod +x",
            "curl ",
            "wget ",
            "bash -i",
            "nc ",
            "ncat ",
            "powershell",
            "-enc ",
            "executionpolicy bypass",
            ".sh",
            ".ps1",
            "/tmp/",
            "sudo ",
        )
    ):
        return "HIGH"
    if any(
        pat in lower
        for pat in (
            "whoami",
            "uname",
            "cat /etc/passwd",
            "ip a",
            "ifconfig",
            "netstat",
            "ss -",
            "systeminfo",
            "ipconfig",
            "nltest",
        )
    ) or lower.strip() == "id":
        return "MEDIUM"
    return "INFO"


class ShellHistoryParser(BaseParser):
    """Parses .bash_history, .zsh_history, and PowerShell ConsoleHost_history logs."""

    name = "shell_history"

    def can_parse(self, filepath: Path) -> bool:
        if not filepath.is_file():
            return False
        try:
            with open(filepath, "rb") as fh:
                sample = fh.read(8192)
            if not sample or b"\x00" in sample:
                return False
            text = sample.decode("utf-8", errors="replace").lstrip()
            if text.startswith("{") or text.startswith("["):
                return False

            fname = filepath.name.lower()
            if any(h in fname for h in _HISTORY_NAMES) or fname.endswith("_history"):
                return True

            for line in text.splitlines()[:20]:
                stripped = line.strip()
                if _BASH_EPOCH_RE.match(stripped) or _ZSH_EXT_RE.match(stripped):
                    return True
            return False
        except OSError:
            return False

    def parse(self, filepath: Path) -> Iterator[UnifiedEvent]:
        actor = _infer_actor(filepath)
        fallback_epoch = float(filepath.stat().st_mtime)
        pending_epoch: Optional[float] = None
        zsh_buffer: Optional[tuple[float, str, list[str], int]] = None
        seq_offset = 0

        with open(filepath, "rb") as fh:
            for line_num, raw_bytes in enumerate(fh, start=1):
                line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")

                # Handle multi-line zsh continuation
                if zsh_buffer is not None:
                    epoch_val, dur_val, chunks, start_line = zsh_buffer
                    if line.endswith("\\"):
                        chunks.append(line[:-1])
                        continue
                    chunks.append(line)
                    full_cmd = "\n".join(chunks).strip()
                    zsh_buffer = None
                    if full_cmd:
                        yield self._make_event(
                            actor=actor,
                            cmd=full_cmd,
                            epoch_sec=epoch_val,
                            shell_flavor="zsh",
                            line_num=start_line,
                            raw_line=full_cmd,
                            extra={"duration_sec": int(dur_val)},
                        )
                    continue

                stripped = line.strip()
                if not stripped:
                    continue

                # Check bash #<epoch> line
                if m_bash := _BASH_EPOCH_RE.match(stripped):
                    raw_val = int(m_bash.group(1))
                    pending_epoch = raw_val / 1000.0 if raw_val > 10_000_000_000 else float(raw_val)
                    continue

                # Check zsh : <epoch>:<dur>;<cmd>
                if m_zsh := _ZSH_EXT_RE.match(line):
                    raw_val = int(m_zsh.group(1))
                    epoch_val = raw_val / 1000.0 if raw_val > 10_000_000_000 else float(raw_val)
                    dur_val = m_zsh.group(2)
                    cmd_part = m_zsh.group(3)
                    if cmd_part.endswith("\\"):
                        zsh_buffer = (epoch_val, dur_val, [cmd_part[:-1]], line_num)
                        continue
                    cmd_clean = cmd_part.strip()
                    if cmd_clean:
                        yield self._make_event(
                            actor=actor,
                            cmd=cmd_clean,
                            epoch_sec=epoch_val,
                            shell_flavor="zsh",
                            line_num=line_num,
                            raw_line=line,
                            extra={"duration_sec": int(dur_val)},
                        )
                    continue

                # Regular command line (bash with preceding epoch or plain PS/bash history)
                if pending_epoch is not None:
                    ts_epoch = pending_epoch
                    shell_flavor = "bash"
                    pending_epoch = None
                else:
                    seq_offset += 1
                    ts_epoch = fallback_epoch + (seq_offset * 0.001)
                    shell_flavor = (
                        "powershell"
                        if "consolehost" in filepath.name.lower() or "ps_history" in filepath.name.lower()
                        else "shell"
                    )

                yield self._make_event(
                    actor=actor,
                    cmd=stripped,
                    epoch_sec=ts_epoch,
                    shell_flavor=shell_flavor,
                    line_num=line_num,
                    raw_line=line,
                )

    @staticmethod
    def _make_event(
        actor: str,
        cmd: str,
        epoch_sec: float,
        shell_flavor: str,
        line_num: int,
        raw_line: str,
        extra: Optional[dict[str, int]] = None,
    ) -> UnifiedEvent:
        payload = {
            "shell": shell_flavor,
            "line_number": line_num,
            "raw_epoch": epoch_sec,
            "command": cmd,
            "raw_line": raw_line,
        }
        if extra:
            payload.update(extra)
        return UnifiedEvent(
            timestamp_utc=unix_to_utc_iso(epoch_sec),
            source_type="shell_command",
            actor=actor,
            action="exec",
            target=cmd,
            severity_hint=_classify_command_severity(cmd),
            raw_json=json.dumps(payload, ensure_ascii=False),
        )
