"""Port: which columns a model may use."""

from typing import Protocol

from nids_reality.domain.flow_table import LabelledFlowTable
from nids_reality.domain.samples import Samples


class FeatureSelector(Protocol):
    """Turns a labelled table into samples without identifiers."""

    def select(self, flows: LabelledFlowTable) -> Samples:
        """Return model-ready samples."""
        ...
