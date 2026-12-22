"""Port: where raw captures come from."""

from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from nids_reality.domain.capture import Capture


class PcapSource(Protocol):
    """Lists captures and materialises them as local, time-ordered PCAP files."""

    def captures(self) -> Sequence[Capture]:
        """Return every capture this source offers."""
        ...

    def fetch(self, capture: Capture) -> Path:
        """Return a local path for the capture, downloading and verifying it if needed."""
        ...
