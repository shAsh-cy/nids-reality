"""Port: removing repeated flows."""

from typing import Protocol

from nids_reality.domain.flow_table import LabelledFlowTable


class Deduplicator(Protocol):
    """Removes repeated flows before any split is made."""

    def deduplicate(self, flows: LabelledFlowTable) -> LabelledFlowTable:
        """Return flows without repeats."""
        ...
