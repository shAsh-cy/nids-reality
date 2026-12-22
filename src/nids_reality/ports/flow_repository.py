"""Port: persistence of flow tables."""

from collections.abc import Sequence
from typing import Protocol

from nids_reality.domain.capture import Capture
from nids_reality.domain.flow_table import FlowTable, LabelledFlowTable


class RawFlowRepository(Protocol):
    """Stores exporter output per capture."""

    def has(self, capture: Capture, fingerprint: str) -> bool:
        """Tell whether flows from this exact exporter configuration exist."""
        ...

    def save(self, capture: Capture, fingerprint: str, flows: FlowTable) -> None:
        """Persist the flows of one capture."""
        ...

    def load(self, dataset: str) -> FlowTable:
        """Load every flow of a dataset."""
        ...


class DatasetRepository(Protocol):
    """Stores final labelled datasets."""

    def save(self, name: str, flows: LabelledFlowTable) -> None:
        """Persist a labelled dataset."""
        ...

    def load(self, name: str) -> LabelledFlowTable:
        """Load a labelled dataset."""
        ...

    def names(self) -> Sequence[str]:
        """List the available datasets."""
        ...
