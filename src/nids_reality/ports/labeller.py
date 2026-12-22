"""Port: attaching ground truth."""

from typing import Protocol

from nids_reality.domain.flow_table import FlowTable, LabelledFlowTable


class Labeller(Protocol):
    """Labels every flow of one dataset."""

    def label(self, flows: FlowTable) -> LabelledFlowTable:
        """Return the same flows with labels."""
        ...
