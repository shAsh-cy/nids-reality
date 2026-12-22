"""Port: detectors whose running cost is worth reporting."""

from typing import Protocol

from nids_reality.domain.comparison import Usage
from nids_reality.ports.model import Detector


class MeteredDetector(Detector, Protocol):
    """A detector that keeps count of tokens and time."""

    @property
    def usage(self) -> Usage:
        """Return the cost accumulated so far."""
        ...
