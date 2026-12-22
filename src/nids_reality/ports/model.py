"""Port: anything that scores flows, from a decision tree to a language model."""

from collections.abc import Sequence
from typing import Protocol

from nids_reality.domain.evaluation import Scores
from nids_reality.domain.samples import Samples


class Detector(Protocol):
    """Learns from samples and returns higher scores for more suspicious flows."""

    def fit(self, train: Samples) -> None:
        """Learn from labelled samples."""
        ...

    def score(self, samples: Samples) -> Scores:
        """Return one finite score per flow."""
        ...


class DetectorFactory(Protocol):
    """Builds fresh detectors for each hyperparameter candidate."""

    @property
    def name(self) -> str:
        """Model name used in results."""
        ...

    @property
    def candidates(self) -> Sequence[str]:
        """Hyperparameter candidates to compare on validation data."""
        ...

    def build(self, candidate: str, seed: int) -> Detector:
        """Create an untrained detector."""
        ...
