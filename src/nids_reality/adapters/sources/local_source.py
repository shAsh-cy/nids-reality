"""PCAPs recorded in the project's own lab."""

from collections.abc import Sequence
from pathlib import Path

from nids_reality.domain.capture import Capture


class LocalDirectorySource:
    """Serves ``<day>__<name>.pcap`` files from a directory."""

    def __init__(self, dataset: str, directory: Path) -> None:
        self._dataset, self._directory = dataset, directory

    def captures(self) -> Sequence[Capture]:
        """Return one capture per file."""
        return [
            Capture(self._dataset, p.stem.split("__")[0], p.stem.split("__")[1], str(p))
            for p in sorted(self._directory.glob("*__*.pcap"))
        ]

    def fetch(self, capture: Capture) -> Path:
        """Return the file; it is already local."""
        return Path(capture.origin)
