"""Abstract base parser interface for TRACELINE forensic plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator

from core.models import UnifiedEvent


class BaseParser(ABC):
    """Abstract base class all TRACELINE evidence parsers must implement."""

    name: str = "base"

    @abstractmethod
    def can_parse(self, filepath: Path) -> bool:
        """Inspect file metadata/header strictly read-only and return True if supported."""

    @abstractmethod
    def parse(self, filepath: Path) -> Iterator[UnifiedEvent]:
        """Yield normalized UnifiedEvent instances strictly read-only from filepath."""
