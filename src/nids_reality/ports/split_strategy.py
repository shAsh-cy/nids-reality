"""Port: how data is divided."""

from collections.abc import Iterator
from typing import Protocol

from nids_reality.domain.samples import Samples, Split


class SplitStrategy(Protocol):
    """Yields every split of one evaluation scheme."""

    def splits(self, seed: int) -> Iterator[Split]:
        """Generate the splits for a seed."""
        ...


class SampleSource(Protocol):
    """Provides model-ready samples of a dataset."""

    def load(self, dataset: str) -> Samples:
        """Return all samples."""
        ...

    def load_by_day(self, dataset: str) -> dict[str, Samples]:
        """Return samples grouped by capture day, in chronological order."""
        ...
