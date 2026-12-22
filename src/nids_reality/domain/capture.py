"""Identity of one raw capture."""

from dataclasses import dataclass

from nids_reality.domain.errors import DomainError


@dataclass(frozen=True, slots=True)
class Capture:
    """One PCAP: which dataset and day it belongs to, and where it came from."""

    dataset: str
    day: str
    name: str
    origin: str
    checksum: str = ""

    def __post_init__(self) -> None:
        if not (self.dataset and self.day and self.name):
            raise DomainError("a capture needs a dataset, a day and a name")

    @property
    def slug(self) -> str:
        """Filesystem-safe identifier."""
        safe = "".join(c if c.isalnum() or c in "-." else "_" for c in self.name)
        return f"{self.dataset}__{self.day}__{safe}"
