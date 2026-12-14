"""Auto-discovery registry of TRACELINE read-only evidence parsers."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from parsers.base import BaseParser
from parsers.chrome_sqlite import ChromeSqliteParser
from parsers.evtx_json import EvtxJsonParser
from parsers.linux_auth import LinuxAuthParser
from parsers.shell_history import ShellHistoryParser

PARSER_REGISTRY: list[BaseParser] = [
    ChromeSqliteParser(),
    EvtxJsonParser(),
    LinuxAuthParser(),
    ShellHistoryParser(),
]


def get_parser_by_name(name: str) -> Optional[BaseParser]:
    """Lookup a parser plugin by its registered name."""
    norm = name.strip().lower()
    for parser in PARSER_REGISTRY:
        if parser.name == norm:
            return parser
    return None


def detect_parser(
    filepath: Path, parser_name: Optional[str] = None
) -> Optional[BaseParser]:
    """Return an explicitly named parser or auto-discover the best matching parser."""
    if parser_name and parser_name.lower() != "auto":
        return get_parser_by_name(parser_name)
    for parser in PARSER_REGISTRY:
        if parser.can_parse(filepath):
            return parser
    return None


__all__ = [
    "BaseParser",
    "ChromeSqliteParser",
    "EvtxJsonParser",
    "LinuxAuthParser",
    "ShellHistoryParser",
    "PARSER_REGISTRY",
    "detect_parser",
    "get_parser_by_name",
]
