"""Port: turning packets into flows."""

from pathlib import Path
from typing import Protocol

from nids_reality.domain.capture import Capture
from nids_reality.domain.flow_table import FlowTable


class FlowExporter(Protocol):
    """Builds flows from a PCAP with one fixed, recorded configuration."""

    @property
    def fingerprint(self) -> str:
        """Identify the exporter, its version and its settings."""
        ...

    def export(self, capture: Capture, pcap: Path) -> FlowTable:
        """Extract every flow of the capture."""
        ...
