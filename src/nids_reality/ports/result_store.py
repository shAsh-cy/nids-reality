"""Port: persistence of raw results."""

from collections.abc import Sequence
from typing import Protocol

from nids_reality.domain.evaluation import EvaluationResult, RunKey


class ResultStore(Protocol):
    """Append-only store that every reported number is recomputed from."""

    def has(self, key: RunKey) -> bool:
        """Tell whether a run is already stored."""
        ...

    def add(self, result: EvaluationResult) -> None:
        """Store one result."""
        ...

    def all(self) -> Sequence[EvaluationResult]:
        """Return every stored result."""
        ...
